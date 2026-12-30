package oauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
)

const (
	// ssoIntentReauth marks an ssoStateRecord as belonging to an authenticated
	// fresh-SSO re-authentication ceremony rather than sign-in/sign-up.
	ssoIntentReauth = "reauth"

	// maxReauthTokenAge bounds how old the OIDC id_token's iat claim may be
	// for fresh SSO re-authentication.
	maxReauthTokenAge = 5 * time.Minute

	// maxReauthClockSkew tolerates minor clock drift on future iat claims.
	maxReauthClockSkew = time.Minute
)

type reauthBeginRequest struct {
	Purpose       string `json:"purpose" binding:"required"`
	RedirectURI   string `json:"redirect_uri" binding:"required"`
	CodeChallenge string `json:"code_challenge" binding:"required"`
}

type reauthCompleteRequest struct {
	IDToken string `json:"id_token" binding:"required"`
	State   string `json:"state" binding:"required"`
}

type reauthCaller struct {
	userID   string
	epoch    string
	familyID string
}

// reauthVerifiedAccess is the seam for reading the middleware-verified access
// grant. Package-internal tests override it without touching middleware.
var reauthVerifiedAccess func(*gin.Context) (loginfamily.AccessIdentity, loginfamily.AccessGrant, bool) = middleware.VerifiedAccessFromContext

func extractReauthCaller(c *gin.Context) (reauthCaller, bool) {
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "unauthorized"})
		return reauthCaller{}, false
	}
	_, grant, ok := reauthVerifiedAccess(c)
	if !ok || grant.FamilyID == uuid.Nil || grant.UserID.String() != userID {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "unauthorized"})
		return reauthCaller{}, false
	}
	return reauthCaller{
		userID:   userID,
		epoch:    middleware.TokenCredentialEpoch(c),
		familyID: grant.FamilyID.String(),
	}, true
}

func isValidReauthProvider(name string) bool {
	return name == "google" || name == "apple"
}

func isValidReauthPurpose(purpose string) bool {
	return purpose == accountrecovery.SSOReauthPurposeEmailChange ||
		purpose == accountrecovery.SSOReauthPurposePasswordChange
}

// buildGoogleReauthURL constructs a Google authorization URL that forces fresh
// authentication (prompt=login and max_age=0) on the given loopback redirect.
func buildGoogleReauthURL(p Provider, state, nonce, challenge, redirectURI string) string {
	base := buildAuthURLWithRedirect(p, state, nonce, challenge, redirectURI)
	parsed, err := url.Parse(base)
	if err != nil {
		panic(fmt.Errorf("oauth: parse google reauth URL: %w", err))
	}
	q := parsed.Query()
	q.Set("prompt", "login")
	q.Set("max_age", "0")
	parsed.RawQuery = q.Encode()
	return parsed.String()
}

func isFreshIssuedAt(iat *time.Time, now time.Time) bool {
	if iat == nil {
		return false
	}
	if iat.After(now.Add(maxReauthClockSkew)) {
		return false
	}
	return now.Sub(*iat) <= maxReauthTokenAge
}

// ReauthBegin handles POST /api/v1/auth/sso/:provider/reauth/begin.
// It initiates a fresh, client-bound SSO re-authentication ceremony for an
// already-authenticated user whose account has the provider linked.
func (h *Handler) ReauthBegin(c *gin.Context) {
	caller, ok := extractReauthCaller(c)
	if !ok {
		return
	}

	providerName := c.Param("provider")
	if !isValidReauthProvider(providerName) {
		c.JSON(http.StatusNotFound, gin.H{"error_code": "unknown_provider"})
		return
	}
	provider, err := h.deps.Registry.Get(providerName)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error_code": "unknown_provider"})
		return
	}

	var req reauthBeginRequest
	if err := bindSSORequest(c, &req); err != nil {
		if errors.Is(err, errSSORequestTooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error_code": "request_too_large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return
	}
	if !isValidReauthPurpose(req.Purpose) {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_purpose"})
		return
	}
	if err := validateLoopbackRedirect(req.RedirectURI); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error_code": "invalid_redirect_uri",
			"detail":     err.Error(),
		})
		return
	}
	if !codeChallengePattern.MatchString(req.CodeChallenge) {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "code_challenge_required"})
		return
	}

	bridgePort, ok := h.initiateBridgePort(c, providerName, req.RedirectURI)
	if !ok {
		return
	}
	bindingDigest, ok := clientBindingDigest(c)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return
	}

	var linked bool
	if err := h.deps.DB.QueryRowContext(c.Request.Context(),
		`SELECT EXISTS (SELECT 1 FROM user_sso_identities WHERE user_id = $1 AND provider = $2)`,
		caller.userID, providerName,
	).Scan(&linked); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "db_unavailable"})
		return
	}
	if !linked {
		c.JSON(http.StatusNotFound, gin.H{
			"error": "Provider is not linked to this account",
			"code":  "sso_provider_not_linked",
		})
		return
	}

	state := randomString(entropyBytes)
	nonce := randomString(entropyBytes)

	var authURL string
	if providerName == "apple" {
		authURL = provider.AuthorizationURL(state, nonce, req.CodeChallenge)
	} else {
		authURL = buildGoogleReauthURL(provider, state, nonce, req.CodeChallenge, req.RedirectURI)
	}

	rec := ssoStateRecord{
		Provider:            providerName,
		State:               state,
		Nonce:               nonce,
		ClientBindingDigest: bindingDigest[:],
		CodeVerifier:        "",
		RedirectURI:         req.RedirectURI,
		CreatedAt:           time.Now().UTC(),
		Intent:              ssoIntentReauth,
		ReauthUserID:        caller.userID,
		ReauthPurpose:       req.Purpose,
		ReauthEpoch:         caller.epoch,
		ReauthFamilyID:      caller.familyID,
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		panic(fmt.Errorf("oauth: marshal reauth state record: %w", err))
	}
	if err := h.deps.Redis.Set(c.Request.Context(), stateKeyPrefix+state, payload, stateTTL).Err(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "redis_unavailable"})
		return
	}

	if providerName == "apple" && !h.publishAppleBridgeMapping(c, state, bridgePort) {
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"auth_url": authURL,
		"state":    state,
		"nonce":    nonce,
	})
}

// ReauthComplete handles POST /api/v1/auth/sso/:provider/reauth/complete.
// It atomically consumes the single-use state record, validates binding, OIDC
// claims, freshness (iat <= 5m), and strict (user_id, provider, sub) ownership,
// and mints a single-use sso_reauth_token proof.
func (h *Handler) ReauthComplete(c *gin.Context) {
	caller, ok := extractReauthCaller(c)
	if !ok {
		return
	}

	providerName := c.Param("provider")
	if !isValidReauthProvider(providerName) {
		c.JSON(http.StatusNotFound, gin.H{"error_code": "unknown_provider"})
		return
	}
	provider, err := h.deps.Registry.Get(providerName)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error_code": "unknown_provider"})
		return
	}

	var req reauthCompleteRequest
	if err := bindSSORequest(c, &req); err != nil {
		if errors.Is(err, errSSORequestTooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error_code": "request_too_large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return
	}
	if len(req.State) > maxStateLength {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return
	}

	ctx := c.Request.Context()
	rec, ok := h.consumeAndVerifySSOState(ctx, c, providerName, req.State)
	if !ok {
		return
	}
	if rec.Intent != ssoIntentReauth ||
		!isValidReauthPurpose(rec.ReauthPurpose) ||
		subtle.ConstantTimeCompare([]byte(rec.ReauthUserID), []byte(caller.userID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(rec.ReauthFamilyID), []byte(caller.familyID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(rec.ReauthEpoch), []byte(caller.epoch)) != 1 {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_state"})
		return
	}

	providerUserID, ok := h.verifyReauthIDToken(ctx, c, provider, req.IDToken, rec.Nonce)
	if !ok {
		return
	}

	// Strict ownership check: NEVER auto-link by email (preserves Apple
	// privaterelay non-auto-link rules as well).
	var matches bool
	if err := h.deps.DB.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM user_sso_identities WHERE user_id = $1 AND provider = $2 AND provider_user_id = $3)`,
		caller.userID, providerName, providerUserID,
	).Scan(&matches); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "db_unavailable"})
		return
	}
	if !matches {
		c.JSON(http.StatusForbidden, gin.H{
			"error": "SSO identity does not match linked account",
			"code":  "sso_identity_mismatch",
		})
		return
	}

	token, err := accountrecovery.MintSSOReauthProof(ctx, h.deps.DB, accountrecovery.MintSSOReauthInput{
		UserID:          caller.userID,
		Provider:        providerName,
		Purpose:         rec.ReauthPurpose,
		CredentialEpoch: caller.epoch,
		LoginFamilyID:   caller.familyID,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "reauth_proof_failed"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"sso_reauth_token": token,
		"provider":         providerName,
		"expires_in":       int(accountrecovery.SSOReauthTTL / time.Second),
	})
}

func (h *Handler) verifyReauthIDToken(ctx context.Context, c *gin.Context, provider Provider, idToken, nonce string) (string, bool) {
	switch p := provider.(type) {
	case *AppleProvider:
		claims, vErr := p.validateIDToken(ctx, idToken, nonce)
		if vErr != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_id_token"})
			return "", false
		}
		if !bool(claims.EmailVerified) {
			c.JSON(http.StatusForbidden, gin.H{"error_code": "oauth_email_unverified"})
			return "", false
		}
		var iat *time.Time
		if claims.IssuedAt != nil {
			t := claims.IssuedAt.Time
			iat = &t
		}
		now := time.Now()
		if p.clock != nil {
			now = p.clock()
		}
		if !isFreshIssuedAt(iat, now) {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Fresh SSO authentication required",
				"code":  "reauth_not_fresh",
			})
			return "", false
		}
		return claims.Subject, true
	case *GoogleProvider:
		claims, vErr := p.validateIDToken(ctx, idToken, nonce)
		if vErr != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_id_token"})
			return "", false
		}
		if !claims.EmailVerified {
			c.JSON(http.StatusForbidden, gin.H{"error_code": "oauth_email_unverified"})
			return "", false
		}
		var iat *time.Time
		if claims.IssuedAt != nil {
			t := claims.IssuedAt.Time
			iat = &t
		}
		if !isFreshIssuedAt(iat, time.Now()) {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Fresh SSO authentication required",
				"code":  "reauth_not_fresh",
			})
			return "", false
		}
		return claims.Sub, true
	default:
		c.JSON(http.StatusNotFound, gin.H{"error_code": "unknown_provider"})
		return "", false
	}
}
