package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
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

func isValidReauthPurpose(purpose string) bool {
	return purpose == accountrecovery.SSOReauthPurposeEmailChange ||
		purpose == accountrecovery.SSOReauthPurposePasswordChange
}

// buildGoogleReauthURL constructs a Google authorization URL that asks for a
// fresh sign-in (prompt=login, max_age=0) on the given loopback redirect. Google
// does not document either parameter, so the answer proves which identity the
// browser is signed in to and nothing about when it signed in. Callers treat a
// change confirmed this way as risky for that reason.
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

func (h *Handler) parseReauthBeginRequest(c *gin.Context, providerName string) (reauthBeginRequest, string, [sha256.Size]byte, bool) {
	var req reauthBeginRequest
	if !bindBoundedSSORequest(c, &req) {
		return reauthBeginRequest{}, "", [sha256.Size]byte{}, false
	}
	if !isValidReauthPurpose(req.Purpose) {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_purpose"})
		return reauthBeginRequest{}, "", [sha256.Size]byte{}, false
	}
	if err := validateLoopbackRedirect(req.RedirectURI); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error_code": "invalid_redirect_uri",
			"detail":     err.Error(),
		})
		return reauthBeginRequest{}, "", [sha256.Size]byte{}, false
	}
	if !codeChallengePattern.MatchString(req.CodeChallenge) {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "code_challenge_required"})
		return reauthBeginRequest{}, "", [sha256.Size]byte{}, false
	}
	bridgePort, ok := h.initiateBridgePort(c, providerName, req.RedirectURI)
	if !ok {
		return reauthBeginRequest{}, "", [sha256.Size]byte{}, false
	}
	bindingDigest, ok := clientBindingDigest(c)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return reauthBeginRequest{}, "", [sha256.Size]byte{}, false
	}
	return req, bridgePort, bindingDigest, true
}

func (h *Handler) ensureProviderLinked(c *gin.Context, userID, providerName string) bool {
	var linked bool
	if err := h.deps.DB.QueryRowContext(c.Request.Context(),
		`SELECT EXISTS (SELECT 1 FROM user_sso_identities WHERE user_id = $1 AND provider = $2)`,
		userID, providerName,
	).Scan(&linked); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "db_unavailable"})
		return false
	}
	if !linked {
		c.JSON(http.StatusNotFound, gin.H{
			"error_code": "sso_provider_not_linked",
			"detail":     "Provider is not linked to this account",
		})
		return false
	}
	return true
}

func reauthAuthorizationURL(provider Provider, providerName, state, nonce, challenge, redirectURI string) string {
	if providerName == "apple" {
		return provider.AuthorizationURL(state, nonce, challenge)
	}
	return buildGoogleReauthURL(provider, state, nonce, challenge, redirectURI)
}

// ReauthBegin handles POST /api/v1/auth/sso/:provider/reauth/begin.
// It initiates a fresh, client-bound SSO re-authentication ceremony for an
// already-authenticated user whose account has the provider linked.
func (h *Handler) ReauthBegin(c *gin.Context) {
	caller, ok := extractReauthCaller(c)
	if !ok {
		return
	}

	providerName, provider, ok := h.resolveClientDrivenProvider(c)
	if !ok {
		return
	}

	req, bridgePort, bindingDigest, ok := h.parseReauthBeginRequest(c, providerName)
	if !ok {
		return
	}
	if !h.ensureProviderLinked(c, caller.userID, providerName) {
		return
	}

	state := randomString(entropyBytes)
	nonce := randomString(entropyBytes)
	authURL := reauthAuthorizationURL(provider, providerName, state, nonce, req.CodeChallenge, req.RedirectURI)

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
	h.persistAndRespondAuthStart(c, rec, bridgePort, authURL)
}

func matchesReauthState(rec *ssoStateRecord, caller reauthCaller) bool {
	return rec.Intent == ssoIntentReauth &&
		isValidReauthPurpose(rec.ReauthPurpose) &&
		subtle.ConstantTimeCompare([]byte(rec.ReauthUserID), []byte(caller.userID)) == 1 &&
		subtle.ConstantTimeCompare([]byte(rec.ReauthFamilyID), []byte(caller.familyID)) == 1 &&
		subtle.ConstantTimeCompare([]byte(rec.ReauthEpoch), []byte(caller.epoch)) == 1
}

func (h *Handler) ensureReauthIdentityOwned(ctx context.Context, c *gin.Context, userID, providerName, providerUserID string) bool {
	// Strict ownership check: NEVER auto-link by email (preserves Apple
	// privaterelay non-auto-link rules as well).
	var matches bool
	if err := h.deps.DB.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM user_sso_identities WHERE user_id = $1 AND provider = $2 AND provider_user_id = $3)`,
		userID, providerName, providerUserID,
	).Scan(&matches); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "db_unavailable"})
		return false
	}
	if !matches {
		c.JSON(http.StatusForbidden, gin.H{
			"error_code": "sso_identity_mismatch",
			"detail":     "SSO identity does not match linked account",
		})
		return false
	}
	return true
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

	providerName, provider, ok := h.resolveClientDrivenProvider(c)
	if !ok {
		return
	}

	var req reauthCompleteRequest
	if !bindBoundedSSORequest(c, &req) {
		return
	}

	ctx := c.Request.Context()
	rec, ok := h.consumeSessionState(c, providerName, req.State)
	if !ok {
		return
	}
	if !matchesReauthState(rec, caller) {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_state"})
		return
	}

	providerUserID, ok := h.verifyReauthIDToken(ctx, c, provider, req.IDToken, rec.Nonce)
	if !ok {
		return
	}
	if !h.ensureReauthIdentityOwned(ctx, c, caller.userID, providerName, providerUserID) {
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

// reauthClaims is what a re-authentication reads from an ID token.
type reauthClaims struct {
	subject       string
	emailVerified bool
	issuedAt      *jwt.NumericDate
	now           time.Time
}

// validateReauthIDToken validates idToken with the provider that issued it.
// known is false for a provider that has no re-authentication.
func validateReauthIDToken(ctx context.Context, provider Provider, idToken, nonce string) (claims reauthClaims, known bool, err error) {
	switch p := provider.(type) {
	case *AppleProvider:
		now := time.Now()
		if p.clock != nil {
			now = p.clock()
		}
		apple, err := p.validateIDToken(ctx, idToken, nonce)
		if err != nil {
			return reauthClaims{}, true, err
		}
		return reauthClaims{apple.Subject, bool(apple.EmailVerified), apple.IssuedAt, now}, true, nil
	case *GoogleProvider:
		google, err := p.validateIDToken(ctx, idToken, nonce)
		if err != nil {
			return reauthClaims{}, true, err
		}
		return reauthClaims{google.Sub, google.EmailVerified, google.IssuedAt, time.Now()}, true, nil
	default:
		return reauthClaims{}, false, nil
	}
}

func (h *Handler) verifyReauthIDToken(ctx context.Context, c *gin.Context, provider Provider, idToken, nonce string) (string, bool) {
	claims, known, err := validateReauthIDToken(ctx, provider, idToken, nonce)
	switch {
	case !known:
		c.JSON(http.StatusNotFound, gin.H{"error_code": "unknown_provider"})
	case err != nil:
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_id_token"})
	case !claims.emailVerified:
		c.JSON(http.StatusForbidden, gin.H{"error_code": "oauth_email_unverified"})
	case claims.issuedAt == nil || !isFreshIssuedAt(&claims.issuedAt.Time, claims.now):
		c.JSON(http.StatusUnauthorized, gin.H{
			"error_code": "reauth_not_fresh",
			"detail":     "Fresh SSO authentication required",
		})
	default:
		return claims.subject, true
	}
	return "", false
}
