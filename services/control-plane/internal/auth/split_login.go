package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

const loginNonceTTL = 5 * time.Minute

const maxLoginNameBytes = 255

// MaxSignInBodyBytes caps a request that carries a sign-in name and secrets.
const MaxSignInBodyBytes = 16 << 10

// spendPasswordCheck does the work of one password check for a sign-in that has
// no verifier to check, so the time does not show it.
func spendPasswordCheck(value string) {
	_, _ = VerifyPassword(value, dummyLoginPasswordHash)
}

// legacyLoginVerifier returns the salt and the Argon2id output that a legacy
// login proof needs. The verifier is nil when the hash does not use the one
// setting that clients accept, and the salt too when it is not 16 bytes.
func legacyLoginVerifier(hash string) (salt, verifier []byte) {
	p, salt, output, err := decodeHash(hash)
	if err != nil || len(salt) != 16 {
		return nil, nil
	}
	if *p != *DefaultParams() {
		return salt, nil
	}
	return salt, output
}

// loginNonceKey stores only a digest, so reading Redis gives no usable nonce.
func loginNonceKey(nonce []byte) string {
	return "login_nonce:" + sha256Hex(string(nonce))
}

// normalizeLoginName is the form of an email address or username that names are
// compared in, as resolveLoginIdentifier returns it. The made-up values and the
// nonce owner use only this form.
func normalizeLoginName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func loginNonceOwner(name string) string {
	return sha256Hex(normalizeLoginName(name))
}

// consumeLoginNonce spends a nonce of CredentialSettings and returns it, or nil
// when it is malformed, unknown, used, expired or another name's. An error
// means that Redis did not answer.
func consumeLoginNonce(ctx context.Context, rdb *redis.Client, name, encoded string) ([]byte, error) {
	if rdb == nil {
		return nil, ErrLockoutUnavailable
	}
	// Encoding it again refuses every spelling but the one that was handed out.
	nonce, _ := base64.StdEncoding.DecodeString(encoded)
	if len(nonce) != 32 || base64.StdEncoding.EncodeToString(nonce) != encoded {
		return nil, nil
	}
	owner, err := rdb.GetDel(ctx, loginNonceKey(nonce)).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, err
	}
	if owner != loginNonceOwner(name) {
		return nil, nil
	}
	return nonce, nil
}

// verifyLegacyLoginProof checks a legacy proof against the stored hash. name
// is the exact text of the settings request.
func verifyLegacyLoginProof(keys splitcredential.Keys, realm, name, encodedProof, hash string, nonce []byte) bool {
	proof, err := base64.StdEncoding.Strict().DecodeString(encodedProof)
	if err != nil {
		return false
	}
	_, verifier := legacyLoginVerifier(hash)
	return splitcredential.VerifyLegacyProof(proof, verifier, keys.SyntheticDescriptor(realm, normalizeLoginName(name)), name, nonce)
}

// refuseLoginName answers a name that resolveLoginIdentifier refused, or one
// that is too long.
func (h *Handler) refuseLoginName(c *gin.Context, code string, err error) {
	resp := gin.H{"error": errMsgInvalidRequestBody}
	if err != nil {
		resp["error"] = err.Error()
	}
	if code != "" {
		resp["code"] = code
	}
	c.JSON(http.StatusBadRequest, resp)
}

// CredentialKeys returns the server's credential realm and keys.
func (h *Handler) CredentialKeys(ctx context.Context) (string, splitcredential.Keys, error) {
	return splitcredential.ServerKeys(ctx, h.db, h.jwtSecret)
}

// CredentialSettings returns what a client needs to sign in with an email
// address or username. Every name gets the same shape: the made-up values of an
// unknown one are stable, and are computed for every name.
func (h *Handler) CredentialSettings(c *gin.Context) {
	var req LoginRequest
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxSignInBodyBytes)
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	name, isEmail, errCode, err := h.resolveLoginIdentifier(&req)
	if err != nil || len(name) > maxLoginNameBytes {
		h.refuseLoginName(c, errCode, err)
		return
	}
	ctx := c.Request.Context()
	fail := func(step string) {
		h.log.Error("Credential settings failed", "step", step)
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthCredentialSettings})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
	}

	realm, keys, err := h.CredentialKeys(ctx)
	if err != nil {
		fail("server_identity")
		return
	}
	// The same condition as the sign-in lookup, so every spelling that finds an
	// account gets its answer, as it does when the values are made up. A pending
	// sign-up counts only while no account has the address, and also after it
	// expired: until it is deleted, a repeated sign-up needs its proof.
	typed := typedLoginIdentifier(&req)
	var hash, descriptor string
	if err := h.db.QueryRowContext(ctx, `
		SELECT COALESCE(u.password_hash, ''),
		       COALESCE(CASE WHEN u.id IS NULL THEN p.credential_descriptor ELSE u.credential_descriptor END, '')
		FROM (SELECT 1) q
		LEFT JOIN users u ON u.id = (SELECT m.id FROM users m
			WHERE ($3 AND LOWER(m.email) = $1) OR (NOT $3 AND LOWER(m.username) = $1)
			ORDER BY m.email = $2 DESC, m.email = $1 DESC, m.id LIMIT 1)
		LEFT JOIN pending_registrations p ON p.email = $1`,
		normalizeLoginName(typed), typed, isEmail,
	).Scan(&hash, &descriptor); err != nil {
		fail("lookup")
		return
	}
	legacySalt := keys.SyntheticLegacySalt(name)
	synthetic := keys.SyntheticDescriptor(realm, name).String()
	if descriptor == "" {
		descriptor = synthetic
		if salt, _ := legacyLoginVerifier(hash); salt != nil {
			legacySalt = salt
		}
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		fail("nonce")
		return
	}
	if err := h.redis.Set(ctx, loginNonceKey(nonce), loginNonceOwner(name), loginNonceTTL).Err(); err != nil {
		fail("nonce_store")
		return
	}
	p := DefaultParams()
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"credential_descriptor": descriptor,
		"legacy_salt":           base64.StdEncoding.EncodeToString(legacySalt),
		"legacy_kdf": gin.H{
			"alg": splitcredential.LegacyAlg, "memory_kib": p.Memory, "iterations": p.Iterations, "parallelism": p.Parallelism,
		},
		"nonce": base64.StdEncoding.EncodeToString(nonce),
	})
}

// loginWithProofs is the sign-in of an app that never sends the password. It
// checks the one value that the account's protocol selects. Every wrong value,
// an unknown account and a bad nonce take the same path, at the cost of one
// Argon2id computation.
func (h *Handler) loginWithProofs(c *gin.Context, req *LoginRequest, identifier string, isEmail bool) {
	ctx := c.Request.Context()
	// The proof covers the text as the app sent it, in the field that
	// resolveLoginIdentifier chose.
	name := req.Identifier
	if strings.TrimSpace(name) == "" {
		name = req.Email
	}
	if len(name) > maxLoginNameBytes {
		h.refuseLoginName(c, "", nil)
		return
	}
	serverError := func(step string) {
		h.log.Error("Sign-in failed", "step", step)
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthLogin})
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
	}

	// Spent before anything else, so one nonce never serves two attempts.
	nonce, err := consumeLoginNonce(ctx, h.redis, identifier, req.Nonce)
	if err != nil {
		serverError("nonce")
		return
	}
	realm, keys, err := h.CredentialKeys(ctx)
	if err != nil {
		serverError("server_identity")
		return
	}
	login, err := h.lookupUserForLogin(ctx, typedLoginIdentifier(req), isEmail)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		serverError("lookup")
		return
	}
	found := err == nil
	lockoutKey := login.lockoutKey(identifier)
	if !h.reserveLoginOrRefuse(ctx, c, lockoutKey) {
		return
	}

	method := securityevent.AuthPassword
	var valid bool
	if login.split {
		valid = h.verifySplitAuth(login, req.Auth)
	} else {
		method = securityevent.AuthLegacyProof
		spendPasswordCheck(req.Auth)
		// Without a verifier this is false. It then skips two hashes, which is
		// nothing beside the Argon2id computation above.
		valid = verifyLegacyLoginProof(keys, realm, name, req.LegacyProof, login.user.PasswordHash, nonce)
		h.warnOtherArgon2Setting(login)
	}
	if !found || nonce == nil || !valid {
		h.refuseCheckedLogin(ctx, c, lockoutKey)
		return
	}
	if EffectivePasswordLoginDisabled(h.instanceType, login.user.PasswordLoginDisabled) {
		if err := h.clearLoginAttempts(ctx, lockoutKey); err != nil {
			h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthLogin})
		}
		h.handlePasswordLoginDisabled(ctx, c, login.user.ID)
		return
	}
	h.finishLogin(ctx, c, req, login, method)
}

// verifySplitAuth checks the auth text of a split account, at the cost of one
// Argon2id computation also when the stored hash cannot be read.
func (h *Handler) verifySplitAuth(login loginCandidate, authText string) bool {
	ok, err := VerifyPassword(authText, login.user.PasswordHash)
	if err != nil {
		h.log.Error("Failed to verify a split credential", "user_id", login.user.ID, "error", ErrPasswordHashCheck)
		spendPasswordCheck(authText)
	}
	return ok && splitcredential.ValidAuth(authText)
}

func (h *Handler) warnOtherArgon2Setting(login loginCandidate) {
	if login.user.PasswordHash == "" {
		return
	}
	if _, verifier := legacyLoginVerifier(login.user.PasswordHash); verifier == nil {
		h.log.Warn("Sign-in refused: the stored password hash uses another Argon2id setting", "user_id", login.user.ID)
	}
}

// IssueUpgradeTicketTx is splitcredential.IssueTicketTx with the server secret.
func (h *Handler) IssueUpgradeTicketTx(ctx context.Context, tx *sql.Tx, userID string) (splitcredential.Offer, error) {
	id, err := uuid.Parse(userID)
	if err != nil {
		return splitcredential.Offer{}, err
	}
	return splitcredential.IssueTicketTx(ctx, tx, h.jwtSecret, id)
}

// writeUpgradeTicket ends a sign-in by legacy proof: it gives the ticket for
// the credential upgrade and no session. The caller holds the users row lock
// and has made every check of a session mint.
func (h *Handler) writeUpgradeTicket(ctx context.Context, c *gin.Context, tx *sql.Tx, userID string) bool {
	offer, err := h.IssueUpgradeTicketTx(ctx, tx, userID)
	if errors.Is(err, splitcredential.ErrNotLegacy) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidCredentials})
		return false
	}
	if errors.Is(err, splitcredential.ErrNoAccountKey) {
		h.log.Error("Sign-in refused: the account does not have one usable public key", "user_id", userID)
		WriteCredentialError(c, err)
		return false
	}
	if err != nil {
		h.log.Error("Failed to issue a credential upgrade ticket", "error", err, "user_id", userID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return false
	}
	if err := tx.Commit(); err != nil {
		h.log.Error("Failed to commit a credential upgrade ticket", "error", err, "user_id", userID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgLoginFailed})
		return false
	}
	h.log.Info("Password proved with a legacy proof; upgrade ticket issued", "user_id", userID)
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"credential_upgrade": offer})
	return true
}

// refuseCheckedLogin answers a reserved guess that failed.
func (h *Handler) refuseCheckedLogin(ctx context.Context, c *gin.Context, lockoutKey string) {
	if err := h.recordCheckedFailure(ctx, lockoutKey); err != nil {
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable, RouteTemplate: securityevent.RouteAuthLogin})
	}
	if !middleware.RecordAuthFailure(c, h.redis, middleware.DefaultAuthBanConfig()) {
		return
	}
	h.emitHTTPEvent(c, loginInvalidCredentialsEvent())
	c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidCredentials})
}

// VerifyAccountLegacyProof is VerifyPassword for a legacy login proof of a
// signed-in account, under the same lockout. The proof covers the stored
// email address, or the stored username when the account has no address or the
// server takes none. A split account gets splitcredential.ErrNotLegacy.
func (h *Handler) VerifyAccountLegacyProof(ctx context.Context, userID, proof, nonce string) error {
	var name, hash string
	var split bool
	if err := h.db.QueryRowContext(ctx,
		`SELECT COALESCE(CASE WHEN $2 THEN NULL ELSE email END, username), password_hash,
		        credential_protocol = $3 FROM users WHERE id = $1`,
		userID, h.effectiveEmailPolicy() == config.EmailPolicyDisabled, splitcredential.Protocol,
	).Scan(&name, &hash, &split); err != nil {
		return fmt.Errorf("lookup user: %w", err)
	}
	if split {
		return splitcredential.ErrNotLegacy
	}
	spent, err := consumeLoginNonce(ctx, h.redis, name, nonce)
	if err != nil {
		return fmt.Errorf("consume login nonce: %w", err)
	}
	realm, keys, err := h.CredentialKeys(ctx)
	if err != nil {
		return err
	}
	return h.guessUnderLockout(ctx, userID, func() (bool, error) {
		return verifyLegacyLoginProof(keys, realm, name, proof, hash, spent) && spent != nil, nil
	})
}
