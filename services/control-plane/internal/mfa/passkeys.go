package mfa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
)

const (
	redisKeyPasskeyLoginSession = "passkey_login:%s" // #nosec G101 -- Redis key prefix, not a credential
	redisKeyPasskeyTokenUsed    = "passkey_login_token_used:%s"
	passkeyLoginSessionTTL      = 2 * time.Minute
	passkeyLoginTokenTTL        = 5 * time.Minute
	passkeyTokenPurpose         = "passkey_login"
)

// PasskeyLoginBegin starts a discoverable user-verified passkey login ceremony
// (POST /api/v1/auth/passkey/begin, #109 / spec §6.9).
func (h *Handler) PasskeyLoginBegin(c *gin.Context) {
	if h.webauthn == nil || h.redis == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Passkey authentication is not available"})
		return
	}

	assertion, session, err := h.webauthn.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		h.log.Error("Passkey BeginDiscoverableLogin failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to start passkey sign-in"})
		return
	}

	challengeID := uuid.NewString()
	sessionJSON, err := json.Marshal(session)
	if err != nil {
		h.log.Error("Failed to encode passkey login session", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to start passkey sign-in"})
		return
	}

	ctx := c.Request.Context()
	if err := h.redis.Set(ctx, fmt.Sprintf(redisKeyPasskeyLoginSession, challengeID), sessionJSON, passkeyLoginSessionTTL).Err(); err != nil {
		h.log.Error("Failed to store passkey login session", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to start passkey sign-in"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challengeID,
		"publicKey":    assertion.Response,
	})
}

// PasskeyLoginFinish completes a discoverable user-verified passkey login
// ceremony (POST /api/v1/auth/passkey/finish, #109 / spec §6.9).
// Returns a short-lived single-use passkey_token that /auth/login accepts as
// the possession-factor proof alongside the account password for E2EE unlock.
func (h *Handler) PasskeyLoginFinish(c *gin.Context) {
	if h.webauthn == nil || h.redis == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Passkey authentication is not available"})
		return
	}

	var req struct {
		ChallengeID string          `json:"challenge_id" binding:"required"`
		Credential  json.RawMessage `json:"credential" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	if _, err := uuid.Parse(req.ChallengeID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid passkey challenge"})
		return
	}

	ctx := c.Request.Context()
	sessionJSON, err := h.redis.GetDel(ctx, fmt.Sprintf(redisKeyPasskeyLoginSession, req.ChallengeID)).Bytes()
	if errors.Is(err, redis.Nil) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Passkey sign-in session expired. Please try again."})
		return
	}
	if err != nil {
		h.log.Error("Failed to consume passkey login session", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Authentication temporarily unavailable"})
		return
	}

	var session webauthn.SessionData
	if err := json.Unmarshal(sessionJSON, &session); err != nil {
		h.log.Error("Failed to decode passkey login session", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgInvalidSessionData})
		return
	}

	var resolvedUserID, resolvedEmail, resolvedUsername, resolvedEpoch string
	var resolvedUser *WebAuthnUser

	discoverableHandler := func(rawID, userHandle []byte) (webauthn.User, error) {
		parsedID, parseErr := uuid.Parse(string(userHandle))
		if parseErr != nil {
			return nil, errors.New("invalid user handle")
		}
		uID := parsedID.String()

		var email, username, displayName, epoch string
		var disabled bool
		err := h.db.QueryRowContext(ctx, `
			SELECT email, username, COALESCE(display_name, username), COALESCE(credential_epoch::text, ''), disabled
			FROM users WHERE id = $1
		`, uID).Scan(&email, &username, &displayName, &epoch, &disabled)
		if err != nil || disabled {
			return nil, errors.New("account unavailable")
		}

		rows, err := h.db.QueryContext(ctx, `
			SELECT credential_id, public_key, aaguid, sign_count, transports, backup_eligible, backup_state
			FROM user_mfa_webauthn
			WHERE user_id = $1 AND is_passkey = TRUE AND maturity_contested_at IS NULL
		`, uID)
		if err != nil {
			return nil, fmt.Errorf("load passkeys: %w", err)
		}
		defer rows.Close() //nolint:errcheck

		var creds []webauthn.Credential
		for rows.Next() {
			var credID, pubKey, aaguid []byte
			var signCount int64
			var transports []string
			var be, bs bool
			if err := rows.Scan(&credID, &pubKey, &aaguid, &signCount, pq.Array(&transports), &be, &bs); err != nil {
				return nil, fmt.Errorf("scan passkey: %w", err)
			}
			cred := webauthn.Credential{
				ID:        credID,
				PublicKey: pubKey,
				Flags: webauthn.CredentialFlags{
					BackupEligible: be,
					BackupState:    bs,
					// Never trust latched DB UserVerified (spec §2.1 N6).
					UserVerified: false,
				},
				Authenticator: webauthn.Authenticator{
					AAGUID:    aaguid,
					SignCount: uint32(signCount), //nolint:gosec // sign count won't overflow uint32
				},
			}
			for _, t := range transports {
				cred.Transport = append(cred.Transport, protocol.AuthenticatorTransport(t))
			}
			creds = append(creds, cred)
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("iterate passkeys: %w", err)
		}
		if len(creds) == 0 {
			return nil, errors.New("no passkeys registered")
		}
		// Ensure the asserted credential ID belongs to this user's active passkeys.
		matched := false
		for _, cred := range creds {
			if bytes.Equal(cred.ID, rawID) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, errors.New("credential not found")
		}

		resolvedUserID = uID
		resolvedEmail = email
		resolvedUsername = username
		resolvedEpoch = epoch
		resolvedUser = &WebAuthnUser{
			ID:          []byte(uID),
			Name:        username,
			DisplayName: displayName,
			Credentials: creds,
		}
		return resolvedUser, nil
	}

	_, credential, parsed, err := h.webauthn.ValidatePasskeyLogin(discoverableHandler, session, req.Credential)
	if err != nil || resolvedUser == nil {
		h.log.Warn("Passkey assertion failed", "error", err)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Passkey verification failed"})
		return
	}
	// Spec §6.9 / §2.1 N6: UV must be asserted on THIS ceremony.
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		h.log.Warn("Passkey assertion lacked user verification", "user_id", resolvedUserID)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "User verification is required for passkey sign-in"})
		return
	}
	if credential.Authenticator.CloneWarning {
		h.log.Warn("Passkey clone warning", "user_id", resolvedUserID)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Passkey verification failed"})
		return
	}

	advanced, err := h.advanceWebAuthnSignCount(ctx, resolvedUserID, resolvedUser, credential)
	if err != nil {
		h.log.Error("Failed to update passkey sign count", "error", err, "user_id", resolvedUserID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Passkey verification failed"})
		return
	}
	if !advanced {
		h.log.Warn("Passkey counter did not advance", "user_id", resolvedUserID)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Passkey verification failed"})
		return
	}

	// Best-effort update of backup_state (non-material flag, spec §6.9).
	_, _ = h.db.ExecContext(ctx,
		`UPDATE user_mfa_webauthn SET backup_state = $1 WHERE credential_id = $2 AND user_id = $3 AND backup_state <> $1`,
		parsed.Response.AuthenticatorData.Flags.HasBackupState(), credential.ID, resolvedUserID,
	)

	passkeyToken, err := h.mintPasskeyLoginToken(resolvedUserID, resolvedEpoch)
	if err != nil {
		h.log.Error("Failed to mint passkey login token", "error", err, "user_id", resolvedUserID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to complete passkey sign-in"})
		return
	}

	h.emitHTTPEvent(c, securityevent.Event{
		EventType:  securityevent.EventMFA,
		Outcome:    securityevent.OutcomeSuccess,
		Severity:   securityevent.SeverityInformational,
		ReasonCode: securityevent.ReasonAuthenticationSucceeded,
		AuthMethod: securityevent.AuthWebAuthn,
	})

	c.JSON(http.StatusOK, gin.H{
		"passkey_token": passkeyToken,
		"email":         resolvedEmail,
		"username":      resolvedUsername,
	})
}

func (h *Handler) mintPasskeyLoginToken(userID, credEpoch string) (string, error) {
	now := time.Now()
	claims := jwt.MapClaims{
		"jti":        uuid.NewString(),
		"user_id":    userID,
		"purpose":    passkeyTokenPurpose,
		"cred_epoch": credEpoch,
		"iat":        now.Unix(),
		"exp":        now.Add(passkeyLoginTokenTTL).Unix(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString([]byte(h.jwtSecret))
}

// VerifyPasskeyLoginToken validates and consumes a single-use passkey_token
// issued by PasskeyLoginFinish, verifying user_id and credential_epoch match.
func (h *Handler) VerifyPasskeyLoginToken(ctx context.Context, rawToken, expectedUserID, expectedEpoch string) error {
	if rawToken == "" || h.redis == nil {
		return errors.New("passkey token unavailable")
	}
	parsed, err := jwt.Parse(rawToken, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(h.jwtSecret), nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))
	if err != nil || !parsed.Valid {
		return errors.New("invalid passkey token")
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return errors.New("invalid passkey token claims")
	}
	purpose, _ := claims["purpose"].(string)
	userID, _ := claims["user_id"].(string)
	epoch, _ := claims["cred_epoch"].(string)
	jti, _ := claims["jti"].(string)
	if purpose != passkeyTokenPurpose || userID != expectedUserID || epoch != expectedEpoch || jti == "" {
		return errors.New("passkey token mismatch")
	}
	set, err := h.redis.SetNX(ctx, fmt.Sprintf(redisKeyPasskeyTokenUsed, jti), "1", passkeyLoginTokenTTL).Result()
	if err != nil {
		return fmt.Errorf("consume passkey token: %w", err)
	}
	if !set {
		return errors.New("passkey token already used")
	}
	return nil
}

// checkPasskeyLiveUV enforces live UserVerified on the current assertion
// whenever the matched credential is a passkey (spec §6.9 / §2.1 N6).
func (h *Handler) checkPasskeyLiveUV(ctx context.Context, userID string, credID []byte, parsed *protocol.ParsedCredentialAssertionData) bool {
	var isPasskey bool
	err := h.db.QueryRowContext(ctx, `
		SELECT is_passkey FROM user_mfa_webauthn WHERE user_id = $1 AND credential_id = $2
	`, userID, credID).Scan(&isPasskey)
	if err != nil {
		return false
	}
	if !isPasskey {
		return true
	}
	return parsed != nil && parsed.Response.AuthenticatorData.Flags.HasUserVerified()
}
