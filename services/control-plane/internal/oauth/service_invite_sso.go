package oauth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/cvnetoidc"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	ssoIntentSignIn = "sign_in"
	ssoIntentCreate = "create"

	ssoKeyErrorCode = "error_code"

	errCodeInternalError         = "internal_error"
	errCodeInvalidRequest        = "invalid_request"
	errCodeInvalidState          = "invalid_state"
	errCodeInvalidClientBinding  = "invalid_client_binding"
	errCodeServiceInviteInvalid  = "service_invite_invalid"
	errCodeServiceInviteRequired = "service_invite_required"
	errCodeUnknownProvider       = "unknown_provider"
	errCodeRequestTooLarge       = "request_too_large"
)

var compareAndDeleteStateScript = redis.NewScript(
	`if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("DEL", KEYS[1]) else return 0 end`,
)

// SetServiceInvites attaches the service-admission invite service (Self-Hosted#115).
func (h *Handler) SetServiceInvites(svc *serviceinvites.Service) {
	h.deps.ServiceInvites = svc
}

// ServiceInviteAuthAdapter extends AuthAdapter with single-transaction session
// minting hooks required by self-hosted admission invites (Self-Hosted#115).
type ServiceInviteAuthAdapter interface {
	ResolveTier(ctx context.Context, userID string) string
	IssueAccessAndRefreshTx(ctx context.Context, tx *sql.Tx, userID, tier string) (accessToken, refreshToken, sessionID string, err error)
	IssueAccessAndRefreshWithHook(ctx context.Context, userID string, txHook func(ctx context.Context, tx *sql.Tx) error) (accessToken, refreshToken, sessionID string, err error)
	IssueAccessAndRefreshWithoutMFAWithHook(ctx context.Context, userID string, mfaSeen sql.NullTime, txHook func(ctx context.Context, tx *sql.Tx) error) (accessToken, refreshToken, sessionID string, err error)
}

type initiateBodyRequest struct {
	Intent            string `json:"intent"`
	RedirectURI       string `json:"redirect_uri"`
	CodeChallenge     string `json:"code_challenge"`
	ServiceInviteCode string `json:"service_invite_code"`
}

type cancelSSORequest struct {
	State string `json:"state"`
}

func setSSONoStoreHeaders(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
}

// InitiateWithBody handles POST /api/v1/auth/sso/:provider/initiate.
// Accepts service_invite_code strictly in the JSON body (never URL query params)
// and atomically reserves the invite before issuing the provider auth URL.
func (h *Handler) InitiateWithBody(c *gin.Context) {
	setSSONoStoreHeaders(c)
	providerName := c.Param("provider")
	provider, err := h.deps.Registry.Get(providerName)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{ssoKeyErrorCode: errCodeUnknownProvider})
		return
	}

	req, intent, bindingDigest, bridgePort, ok := h.parseInitiateBodyRequest(c, providerName)
	if !ok {
		return
	}

	state := randomString(entropyBytes)
	nonce := randomString(entropyBytes)
	rec := ssoStateRecord{
		Provider:            providerName,
		State:               state,
		Nonce:               nonce,
		ClientBindingDigest: bindingDigest[:],
		RedirectURI:         req.RedirectURI,
		CreatedAt:           time.Now().UTC(),
		Intent:              intent,
	}

	ctx := c.Request.Context()
	if h.deps.ServiceInvites != nil && intent == ssoIntentCreate {
		if !h.reserveSSOInvite(ctx, c, req.ServiceInviteCode, state, bindingDigest, &rec) {
			return
		}
	}

	authURL, extraResp, ok := h.persistSSOStateAndBuildURL(ctx, c, providerName, provider, bridgePort, req, &rec)
	if !ok {
		return
	}
	resp := gin.H{
		"auth_url": authURL,
		"state":    state,
		"nonce":    nonce,
		"intent":   intent,
	}
	for k, v := range extraResp {
		resp[k] = v
	}
	c.JSON(http.StatusOK, resp)
}

func (h *Handler) parseInitiateBodyRequest(c *gin.Context, providerName string) (initiateBodyRequest, string, [32]byte, string, bool) {
	var req initiateBodyRequest
	var zero [32]byte
	if err := bindSSORequest(c, &req); err != nil {
		if errors.Is(err, errSSORequestTooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{ssoKeyErrorCode: errCodeRequestTooLarge})
			return req, "", zero, "", false
		}
		c.JSON(http.StatusBadRequest, gin.H{ssoKeyErrorCode: errCodeInvalidRequest})
		return req, "", zero, "", false
	}

	intent := strings.TrimSpace(req.Intent)
	if intent == "" {
		intent = ssoIntentSignIn
	}
	if intent != ssoIntentSignIn && intent != ssoIntentCreate {
		c.JSON(http.StatusBadRequest, gin.H{ssoKeyErrorCode: "invalid_intent"})
		return req, "", zero, "", false
	}
	if providerName == CVNetProviderName {
		if err := cvnetoidc.ValidateLoopbackRedirectStrict(req.RedirectURI); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{ssoKeyErrorCode: errCodeInvalidRequest})
			return req, "", zero, "", false
		}
	} else if err := validateLoopbackRedirect(req.RedirectURI); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{ssoKeyErrorCode: errCodeInvalidRequest})
		return req, "", zero, "", false
	}
	if !codeChallengePattern.MatchString(req.CodeChallenge) {
		c.JSON(http.StatusBadRequest, gin.H{ssoKeyErrorCode: "code_challenge_required"})
		return req, "", zero, "", false
	}
	bridgePort, ok := h.initiateBridgePort(c, providerName, req.RedirectURI)
	if !ok {
		return req, "", zero, "", false
	}
	bindingDigest, ok := clientBindingDigest(c)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{ssoKeyErrorCode: errCodeInvalidClientBinding})
		return req, "", zero, "", false
	}
	return req, intent, bindingDigest, bridgePort, true
}

func (h *Handler) reserveSSOInvite(ctx context.Context, c *gin.Context, code, state string, bindingDigest [32]byte, rec *ssoStateRecord) bool {
	resID := uuid.New()
	ownerDigest := serviceinvites.OwnerDigest("sso-ceremony-v1", state, hex.EncodeToString(bindingDigest[:]))
	if _, err := h.deps.ServiceInvites.Reserve(ctx, serviceinvites.ReserveInput{
		Code:            code,
		ReservationID:   resID,
		ReservationKind: serviceinvites.ReservationSSOCeremony,
		OwnerDigest:     ownerDigest,
		ExpiresAt:       time.Now().UTC().Add(stateTTL),
	}); err != nil {
		errCode := errCodeServiceInviteInvalid
		if errors.Is(err, serviceinvites.ErrInviteRequired) {
			errCode = errCodeServiceInviteRequired
		}
		c.JSON(http.StatusForbidden, gin.H{ssoKeyErrorCode: errCode})
		return false
	}
	rec.ReservationID = resID.String()
	rec.ReservationOwnerDigest = ownerDigest
	return true
}

func (h *Handler) persistSSOStateAndBuildURL(
	ctx context.Context,
	c *gin.Context,
	providerName string,
	provider Provider,
	bridgePort string,
	req initiateBodyRequest,
	rec *ssoStateRecord,
) (string, map[string]any, bool) {
	if cvnetProvider, ok := provider.(*CVNetProvider); ok {
		endpoints, err := cvnetProvider.Endpoints(ctx)
		if err != nil {
			h.releaseStateReservation(ctx, rec)
			c.JSON(http.StatusServiceUnavailable, gin.H{ssoKeyErrorCode: "cvnet_sso_unavailable"})
			return "", nil, false
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			h.releaseStateReservation(ctx, rec)
			c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: errCodeInternalError})
			return "", nil, false
		}
		if err := h.deps.Redis.Set(ctx, stateKeyPrefix+rec.State, raw, stateTTL).Err(); err != nil {
			h.releaseStateReservation(ctx, rec)
			c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: errCodeInternalError})
			return "", nil, false
		}
		scope := "openid email"
		if h.effectiveEmailPolicy() == config.EmailPolicyDisabled {
			scope = "openid"
		}
		authURL := BuildCVNetAuthURL(endpoints.AuthorizationEndpoint, cvnetProvider.ClientID(), req.RedirectURI, scope, rec.State, rec.Nonce, req.CodeChallenge)
		extra := map[string]any{
			"issuer":         endpoints.Issuer,
			"token_endpoint": endpoints.TokenEndpoint,
			"client_id":      cvnetProvider.ClientID(),
			"scope":          scope,
		}
		return authURL, extra, true
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: errCodeInternalError})
		return "", nil, false
	}
	if err := h.deps.Redis.Set(ctx, stateKeyPrefix+rec.State, raw, stateTTL).Err(); err != nil {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: errCodeInternalError})
		return "", nil, false
	}
	if providerName == "apple" {
		if !h.publishAppleBridgeMapping(c, rec.State, bridgePort) {
			h.releaseStateReservation(ctx, rec)
			return "", nil, false
		}
		return provider.AuthorizationURL(rec.State, rec.Nonce, req.CodeChallenge), nil, true
	}
	return buildAuthURLWithRedirect(provider, rec.State, rec.Nonce, req.CodeChallenge, req.RedirectURI), nil, true
}

// Cancel handles POST /api/v1/auth/sso/:provider/cancel, verifying the caller's
// client binding before atomically deleting the pending SSO state and releasing
// any reserved service invite back to active.
func (h *Handler) Cancel(c *gin.Context) {
	setSSONoStoreHeaders(c)
	var req cancelSSORequest
	if err := bindSSORequest(c, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{ssoKeyErrorCode: errCodeInvalidRequest})
		return
	}
	if req.State == "" || len(req.State) > maxStateLength {
		c.JSON(http.StatusBadRequest, gin.H{ssoKeyErrorCode: errCodeInvalidRequest})
		return
	}
	bindingDigest, ok := clientBindingDigest(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{ssoKeyErrorCode: errCodeInvalidClientBinding})
		return
	}

	ctx := c.Request.Context()
	stateKey := stateKeyPrefix + req.State
	raw, err := h.deps.Redis.Get(ctx, stateKey).Bytes()
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{ssoKeyErrorCode: errCodeInvalidState})
		return
	}
	var rec ssoStateRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		c.JSON(http.StatusNotFound, gin.H{ssoKeyErrorCode: errCodeInvalidState})
		return
	}
	providerParam := c.Param("provider")
	if (providerParam != "" && rec.Provider != providerParam) ||
		subtle.ConstantTimeCompare([]byte(req.State), []byte(rec.State)) != 1 ||
		len(rec.ClientBindingDigest) != len(bindingDigest) ||
		subtle.ConstantTimeCompare(bindingDigest[:], rec.ClientBindingDigest) != 1 {
		c.JSON(http.StatusUnauthorized, gin.H{ssoKeyErrorCode: errCodeInvalidState})
		return
	}

	deleted, err := compareAndDeleteStateScript.Run(ctx, h.deps.Redis, []string{stateKey}, raw).Int64()
	if err != nil || deleted == 0 {
		c.JSON(http.StatusNotFound, gin.H{ssoKeyErrorCode: errCodeInvalidState})
		return
	}
	h.releaseStateReservation(ctx, &rec)
	c.Status(http.StatusNoContent)
}

func (h *Handler) releaseStateReservation(ctx context.Context, rec *ssoStateRecord) {
	if h.deps.ServiceInvites == nil || rec == nil || rec.ReservationID == "" || len(rec.ReservationOwnerDigest) == 0 {
		return
	}
	resID, err := uuid.Parse(rec.ReservationID)
	if err != nil {
		if h.deps.Log != nil {
			h.deps.Log.Warn("invalid service invite reservation id on SSO state release")
		}
		return
	}
	if err := h.deps.ServiceInvites.ReleaseReservation(context.WithoutCancel(ctx), resID, rec.ReservationOwnerDigest); err != nil && h.deps.Log != nil {
		h.deps.Log.Warn("failed to release service invite reservation on SSO state cleanup")
	}
}

func (h *Handler) releaseOwnerDigest(ctx context.Context, ownerDigest []byte) {
	if h.deps.ServiceInvites == nil || len(ownerDigest) == 0 {
		return
	}
	if err := h.deps.ServiceInvites.ReleaseByOwnerDigest(context.WithoutCancel(ctx), ownerDigest); err != nil && h.deps.Log != nil {
		h.deps.Log.Warn("failed to release service invite reservation by owner digest")
	}
}

func (h *Handler) dispatchProviderSessionWithInvite(c *gin.Context, info *UserInfo, rec *ssoStateRecord) {
	ctx := c.Request.Context()
	switch h.classifyCallback(ctx, info) {
	case branchExistingSSO:
		if rec.Intent == ssoIntentCreate && len(rec.ReservationOwnerDigest) > 0 {
			h.respondExistingSSOWithInvite(c, info, rec)
			return
		}
		h.respondExistingSSO(c, info)
	default:
		// Never auto-link by email on self-hosted; unknown SSO identity requires create intent + reservation.
		if rec.Intent != ssoIntentCreate || len(rec.ReservationOwnerDigest) == 0 {
			h.releaseStateReservation(ctx, rec)
			c.JSON(http.StatusForbidden, gin.H{ssoKeyErrorCode: errCodeServiceInviteRequired})
			return
		}
		h.respondNewUserWithInvite(c, info, rec)
	}
}

func (h *Handler) respondExistingSSOWithInvite(c *gin.Context, info *UserInfo, rec *ssoStateRecord) {
	ctx := c.Request.Context()
	txAdapter, ok := h.deps.AuthHandler.(ServiceInviteAuthAdapter)
	if !ok {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: errCodeInternalError})
		return
	}
	var userID string
	var trustSSO, disabled bool
	var mfaSeen sql.NullTime
	err := h.deps.DB.QueryRowContext(ctx,
		`SELECT u.id::text, u.trust_sso_security, u.mfa_enabled_at, u.disabled
		   FROM users u
		   JOIN user_sso_identities s ON s.user_id = u.id
		  WHERE s.provider = $1 AND s.provider_issuer = $2 AND s.provider_user_id = $3`,
		info.Provider, info.ProviderIssuer, info.ProviderUserID,
	).Scan(&userID, &trustSSO, &mfaSeen, &disabled)
	if err != nil {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: "user_lookup_failed"})
		return
	}
	if disabled {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusForbidden, gin.H{ssoKeyErrorCode: "account_disabled"})
		return
	}
	_, _ = h.deps.DB.ExecContext(ctx,
		`UPDATE user_sso_identities SET last_used_at = NOW() WHERE provider = $1 AND provider_issuer = $2 AND provider_user_id = $3`,
		info.Provider, info.ProviderIssuer, info.ProviderUserID)

	uid, err := uuid.Parse(userID)
	if err != nil {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: errCodeInternalError})
		return
	}
	consumeHook := func(txCtx context.Context, tx *sql.Tx) error {
		_, consumeErr := h.deps.ServiceInvites.ConsumeReservationTx(txCtx, tx, serviceinvites.ConsumeInput{
			OwnerDigest: rec.ReservationOwnerDigest,
			UserID:      uid,
			Via:         serviceinvites.ConsumedSSOExistingFallback,
		})
		return consumeErr
	}

	var access, refresh, sessionID string
	if !trustSSO {
		challenge, methods, recoveryOnly, webauthnOptions, phoneOffer, mfaEnabled, mfaErr := h.deps.AuthHandler.IssueMFAChallenge(ctx, userID)
		if mfaErr != nil {
			h.releaseStateReservation(ctx, rec)
			c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: "mfa_challenge_failed"})
			return
		}
		if mfaEnabled {
			h.releaseStateReservation(ctx, rec)
			resp := gin.H{
				"mfa_challenge_token":       challenge,
				"methods":                   methods,
				"existing_account_fallback": true,
			}
			if len(recoveryOnly) > 0 {
				resp["recovery_only_methods"] = recoveryOnly
			}
			addMFAChallengeOptions(resp, webauthnOptions, phoneOffer)
			if method := h.deps.AuthHandler.ChallengeDefaultMethod(ctx, userID, methods); method != "" {
				resp["default_method"] = method
			}
			c.JSON(http.StatusOK, resp)
			return
		}
		access, refresh, sessionID, err = txAdapter.IssueAccessAndRefreshWithoutMFAWithHook(ctx, userID, mfaSeen, consumeHook)
	} else {
		access, refresh, sessionID, err = txAdapter.IssueAccessAndRefreshWithHook(ctx, userID, consumeHook)
	}
	if err != nil {
		h.releaseStateReservation(ctx, rec)
		if errors.Is(err, serviceinvites.ErrInvalidInvite) || errors.Is(err, serviceinvites.ErrOwnerExists) {
			c.JSON(http.StatusForbidden, gin.H{ssoKeyErrorCode: errCodeServiceInviteInvalid})
			return
		}
		handleSSOIssueError(c, err)
		return
	}
	auth.SetRefreshCookie(c, refresh, 60*60*24*30)
	c.Header(middleware.SessionIDHeader, sessionID)
	c.JSON(http.StatusOK, gin.H{
		"access_token":              access,
		"refresh_token":             refresh,
		"session_id":                sessionID,
		"remember_me":               true,
		"existing_account_fallback": true,
	})
}

func (h *Handler) respondNewUserWithInvite(c *gin.Context, info *UserInfo, rec *ssoStateRecord) {
	ctx := c.Request.Context()
	ssoToken := randomString(entropyBytes)
	tokenOwner := serviceinvites.OwnerDigest("sso-token-v1", ssoToken)
	tx, err := h.deps.DB.BeginTx(ctx, nil)
	if err != nil {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: "db_unavailable"})
		return
	}
	defer func() { _ = tx.Rollback() }()
	rebound, err := h.deps.ServiceInvites.RebindReservationTx(ctx, tx, rec.ReservationOwnerDigest, tokenOwner, time.Now().UTC().Add(ssoTokenTTL))
	if err != nil || !rebound {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusForbidden, gin.H{ssoKeyErrorCode: errCodeServiceInviteInvalid})
		return
	}
	if err := tx.Commit(); err != nil {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: errCodeInternalError})
		return
	}

	payload := ssoTokenPayload{
		Provider:               info.Provider,
		ProviderIssuer:         info.ProviderIssuer,
		ProviderUserID:         info.ProviderUserID,
		ProviderEmail:          info.Email,
		IsRelayEmail:           info.IsRelayEmail,
		Branch:                 ssoBranchNewUser,
		ReservationOwnerDigest: tokenOwner,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		h.releaseOwnerDigest(ctx, tokenOwner)
		c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: errCodeInternalError})
		return
	}
	if err := h.deps.Redis.Set(ctx, ssoTokenKeyPrefix+ssoToken, raw, ssoTokenTTL).Err(); err != nil {
		h.releaseOwnerDigest(ctx, tokenOwner)
		c.JSON(http.StatusInternalServerError, gin.H{ssoKeyErrorCode: errCodeInternalError})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"status":    "registration_required",
		"sso_token": ssoToken,
		"provider":  info.Provider,
		"email":     info.Email,
	})
}

func (h *Handler) finalizeSSOInviteRegistrationTx(
	ctx context.Context,
	tx *sql.Tx,
	ownerDigest []byte,
	userID, tier string,
) (access, refresh, sessionID string, err error) {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return "", "", "", err
	}
	if _, err := h.deps.ServiceInvites.ConsumeReservationTx(ctx, tx, serviceinvites.ConsumeInput{
		OwnerDigest: ownerDigest,
		UserID:      uid,
		Via:         serviceinvites.ConsumedSSONewAccount,
	}); err != nil {
		return "", "", "", err
	}
	txAdapter, ok := h.deps.AuthHandler.(ServiceInviteAuthAdapter)
	if !ok {
		return "", "", "", errors.New("auth adapter lacks single-tx minting")
	}
	return txAdapter.IssueAccessAndRefreshTx(ctx, tx, userID, tier)
}
