package oauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
)

// appleSessionRequest is the POST body for AppleSession (#974). The desktop
// main process completes the Apple code exchange itself and posts the
// resulting id_token for server-side re-verification — the server NEVER
// trusts client-side verification (CWE-345 defense in depth).
//
// AppleUserData carries Apple's first-auth "user" JSON under the same wire
// name Callback used: same 64 KiB cap, same treat-as-opaque posture (a UX
// display-name suggestion, never an authoritative identity signal). Never
// logged in any error path.
type appleSessionRequest struct {
	IDToken       string `json:"id_token" binding:"required"`
	State         string `json:"state" binding:"required"`
	AppleUserData string `json:"apple_user_data,omitempty"`
}

func (h *Handler) resolveClientDrivenProvider(c *gin.Context) (string, Provider, bool) {
	providerName := c.Param("provider")
	if providerName != "apple" && providerName != "google" && providerName != CVNetProviderName {
		c.JSON(http.StatusNotFound, gin.H{"error_code": "unknown_provider"})
		return "", nil, false
	}
	provider, err := h.deps.Registry.Get(providerName)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error_code": "unknown_provider"})
		return "", nil, false
	}
	return providerName, provider, true
}

func bindBoundedSSORequest(c *gin.Context, dst any) bool {
	if err := bindSSORequest(c, dst); err != nil {
		if errors.Is(err, errSSORequestTooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error_code": "request_too_large"})
			return false
		}
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return false
	}
	return true
}

func (h *Handler) consumeSessionState(c *gin.Context, providerName, state string) (*ssoStateRecord, bool) {
	if len(state) > maxStateLength {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return nil, false
	}
	return h.consumeAndVerifySSOState(c.Request.Context(), c, providerName, state)
}

// ProviderSession implements POST /api/v1/auth/sso/:provider/session —
// the terminal server step of the client-driven OAuth exchange for supported
// providers (apple, google). Renamed from AppleSession (#975: widened to google).
//
// Flow:
//  1. Provider gate: apple|google only (404 for unknown providers, broker
//     parity). Type-switch on the concrete provider type gates per-provider
//     id_token verification without adding a new interface method.
//  2. State validation — error class `invalid_state` (401): record lookup via
//     atomic GET+DEL one-shot consume (CV-CAN-015), constant-time compare
//     against the record-embedded copy
//     (#972 / CWE-385; pre-#972 records decode State as "" and fail closed),
//     provider binding. Runs AFTER the broker consumed its sibling one-shot
//     key earlier in the flow — independent keys, compatible orderings.
//  3. id_token verification — error class `invalid_id_token` (401): the
//     existing #271 verifier (signature via JWKS with RS256-only keyfunc,
//     iss/aud/exp/iat, nonce binding against rec.Nonce, nonce_supported for
//     apple). The two 401 classes exist because the client remediation differs
//     (restart the flow vs never-retry-this-token); WHICH check failed
//     within a class stays opaque.
//  4. Email-verified gate (403, Callback parity).
//  5. Provider-specific UserInfo construction, then classifyCallback + the
//     existing respond* terminal step — byte-identical response shapes, so
//     the renderer's register/link/MFA paths are untouched.
func (h *Handler) ProviderSession(c *gin.Context) {
	providerName, provider, ok := h.resolveClientDrivenProvider(c)
	if !ok {
		return
	}

	var req appleSessionRequest
	if !bindBoundedSSORequest(c, &req) {
		return
	}

	ctx := c.Request.Context()

	rec, ok := h.consumeSessionState(c, providerName, req.State)
	if !ok {
		return
	}
	if rec.Intent == ssoIntentReauth {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_state"})
		return
	}

	// Per-provider id_token verification via concrete type-assertion.
	// This avoids adding Exchange (or a new interface method) for what is
	// purely server-side re-verification of a client-minted token.
	var info *UserInfo
	switch p := provider.(type) {
	case *AppleProvider:
		info, ok = h.appleSessionUserInfo(ctx, c, p, &req, rec.Nonce)
	case *GoogleProvider:
		info, ok = h.googleSessionUserInfo(ctx, c, p, rec.Nonce, req.IDToken)
	case *CVNetProvider:
		info, ok = h.cvnetSessionUserInfo(ctx, c, p, rec.Nonce, req.IDToken)
	default:
		c.JSON(http.StatusNotFound, gin.H{"error_code": "unknown_provider"})
		return
	}
	if !ok {
		h.releaseStateReservation(ctx, rec)
		return
	}

	if h.deps.ServiceInvites != nil {
		h.dispatchProviderSessionWithInvite(c, info, rec)
		return
	}

	switch h.classifyCallback(ctx, info) {
	case branchExistingSSO:
		h.respondExistingSSO(c, info)
	case branchAccountLink:
		h.respondAccountLink(c, info)
	default: // branchNewUser
		h.respondNewUser(c, info)
	}
}

func (h *Handler) consumeAndVerifySSOState(ctx context.Context, c *gin.Context, providerName, state string) (*ssoStateRecord, bool) {
	raw, err := h.deps.Redis.GetDel(ctx, stateKeyPrefix+state).Bytes()
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_state"})
		return nil, false
	}
	var rec ssoStateRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_state"})
		return nil, false
	}
	if subtle.ConstantTimeCompare([]byte(state), []byte(rec.State)) != 1 {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_state"})
		return nil, false
	}
	bindingDigest, bindingOK := clientBindingDigest(c)
	var recordedDigest [32]byte
	copy(recordedDigest[:], rec.ClientBindingDigest)
	if !bindingOK || len(rec.ClientBindingDigest) != len(recordedDigest) || subtle.ConstantTimeCompare(bindingDigest[:], recordedDigest[:]) != 1 {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_state"})
		return nil, false
	}
	if rec.Provider != providerName {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_state"})
		return nil, false
	}
	return &rec, true
}

// appleSessionUserInfo verifies the Apple id_token and builds UserInfo, writing
// the error response and returning ok=false on any failure.
func (h *Handler) appleSessionUserInfo(ctx context.Context, c *gin.Context, p *AppleProvider, req *appleSessionRequest, nonce string) (*UserInfo, bool) {
	claims, vErr := p.validateIDToken(ctx, req.IDToken, nonce)
	if vErr != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_id_token"})
		return nil, false
	}
	if !bool(claims.EmailVerified) {
		c.JSON(http.StatusForbidden, gin.H{"error_code": "oauth_email_unverified"})
		return nil, false
	}
	appleUserData := req.AppleUserData
	if len(appleUserData) > maxAppleUserDataBytes {
		appleUserData = ""
	}
	return &UserInfo{
		Provider:       "apple",
		ProviderUserID: claims.Subject,
		Email:          claims.Email,
		EmailVerified:  bool(claims.EmailVerified),
		Name:           parseAppleUserData(appleUserData),
		AvatarURL:      "",
		IsRelayEmail:   isAppleRelayEmail(claims.Email, bool(claims.IsPrivateEmail)),
	}, true
}

// googleSessionUserInfo verifies the Google id_token and builds UserInfo.
func (h *Handler) googleSessionUserInfo(ctx context.Context, c *gin.Context, p *GoogleProvider, nonce, idToken string) (*UserInfo, bool) {
	claims, vErr := p.validateIDToken(ctx, idToken, nonce)
	if vErr != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_id_token"})
		return nil, false
	}
	if !claims.EmailVerified {
		c.JSON(http.StatusForbidden, gin.H{"error_code": "oauth_email_unverified"})
		return nil, false
	}
	return &UserInfo{
		Provider:       "google",
		ProviderUserID: claims.Sub,
		Email:          claims.Email,
		EmailVerified:  claims.EmailVerified,
		Name:           claims.Name,
		AvatarURL:      claims.Picture,
		IsRelayEmail:   false,
	}, true
}

func (h *Handler) cvnetSessionUserInfo(ctx context.Context, c *gin.Context, p *CVNetProvider, nonce, idToken string) (*UserInfo, bool) {
	claims, vErr := p.ValidateIDToken(ctx, idToken, nonce)
	if vErr != nil {
		if errors.Is(vErr, ErrCVNetSSOUnavailable) {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error_code": "cvnet_sso_unavailable"})
			return nil, false
		}
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_id_token"})
		return nil, false
	}
	policy := h.effectiveEmailPolicy()
	claimed, err := h.deps.Redis.SetNX(ctx, cvnetReplayKey(claims.Issuer, claims.JTI), "1", cvnetReplayTTL(claims.ExpiresAt)).Result()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error_code": "redis_unavailable"})
		return nil, false
	}
	if !claimed {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_id_token"})
		return nil, false
	}
	email, emailVerified := applyCVNetEmailPolicy(policy, claims)
	if policy == config.EmailPolicyRequired && !emailVerified {
		c.JSON(http.StatusForbidden, gin.H{"error_code": "oauth_email_unverified"})
		return nil, false
	}
	return &UserInfo{
		Provider:       CVNetProviderName,
		ProviderIssuer: claims.Issuer,
		ProviderUserID: claims.Subject,
		Email:          email,
		EmailVerified:  emailVerified,
		IsRelayEmail:   false,
	}, true
}

func applyCVNetEmailPolicy(policy string, claims *CVNetIDClaims) (string, bool) {
	switch policy {
	case config.EmailPolicyDisabled:
		return "", false
	case config.EmailPolicyOptional:
		if claims.Email != "" && claims.EmailVerified {
			return claims.Email, true
		}
		return "", false
	default:
		if claims.Email != "" && claims.EmailVerified {
			return claims.Email, true
		}
		return "", false
	}
}
