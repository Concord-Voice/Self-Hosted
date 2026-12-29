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
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	ssoIntentSignIn = "sign_in"
	ssoIntentCreate = "create"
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
		c.JSON(http.StatusNotFound, gin.H{"error_code": "unknown_provider"})
		return
	}

	var req initiateBodyRequest
	if err := bindSSORequest(c, &req); err != nil {
		if errors.Is(err, errSSORequestTooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error_code": "request_too_large"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return
	}

	intent := strings.TrimSpace(req.Intent)
	if intent == "" {
		intent = ssoIntentSignIn
	}
	if intent != ssoIntentSignIn && intent != ssoIntentCreate {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_intent"})
		return
	}
	bindingDigest, ok := clientBindingDigest(c)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_client_binding"})
		return
	}
	if err := validateLoopbackRedirect(req.RedirectURI); err != nil || req.CodeChallenge == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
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
		resID := uuid.New()
		ownerDigest := serviceinvites.OwnerDigest("sso-ceremony-v1", state, hex.EncodeToString(bindingDigest[:]))
		if _, err := h.deps.ServiceInvites.Reserve(ctx, serviceinvites.ReserveInput{
			Code:            req.ServiceInviteCode,
			ReservationID:   resID,
			ReservationKind: serviceinvites.ReservationSSOCeremony,
			OwnerDigest:     ownerDigest,
			ExpiresAt:       time.Now().UTC().Add(stateTTL),
		}); err != nil {
			code := "service_invite_invalid"
			if errors.Is(err, serviceinvites.ErrInviteRequired) {
				code = "service_invite_required"
			}
			c.JSON(http.StatusForbidden, gin.H{"error_code": code})
			return
		}
		rec.ReservationID = resID.String()
		rec.ReservationOwnerDigest = ownerDigest
	}

	raw, err := json.Marshal(rec)
	if err != nil {
		h.releaseStateReservation(ctx, &rec)
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "internal_error"})
		return
	}
	if err := h.deps.Redis.Set(ctx, stateKeyPrefix+state, raw, stateTTL).Err(); err != nil {
		h.releaseStateReservation(ctx, &rec)
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "internal_error"})
		return
	}

	var authURL string
	if providerName == "apple" {
		authURL = provider.AuthorizationURL(state, nonce, req.CodeChallenge)
	} else {
		authURL = buildAuthURLWithRedirect(provider, state, nonce, req.CodeChallenge, req.RedirectURI)
	}
	c.JSON(http.StatusOK, gin.H{
		"auth_url": authURL,
		"state":    state,
		"intent":   intent,
	})
}

// Cancel handles POST /api/v1/auth/sso/:provider/cancel, consuming the pending
// SSO state and releasing any reserved service invite back to active.
func (h *Handler) Cancel(c *gin.Context) {
	setSSONoStoreHeaders(c)
	var req cancelSSORequest
	if err := bindSSORequest(c, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return
	}
	if req.State == "" || len(req.State) > maxStateLength {
		c.JSON(http.StatusBadRequest, gin.H{"error_code": "invalid_request"})
		return
	}
	bindingDigest, ok := clientBindingDigest(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_client_binding"})
		return
	}
	ctx := c.Request.Context()
	raw, err := h.deps.Redis.GetDel(ctx, stateKeyPrefix+req.State).Bytes()
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error_code": "invalid_state"})
		return
	}
	var rec ssoStateRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error_code": "invalid_state"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.State), []byte(rec.State)) != 1 ||
		len(rec.ClientBindingDigest) != len(bindingDigest) ||
		subtle.ConstantTimeCompare(bindingDigest[:], rec.ClientBindingDigest) != 1 {
		c.JSON(http.StatusUnauthorized, gin.H{"error_code": "invalid_state"})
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
		return
	}
	_ = h.deps.ServiceInvites.ReleaseReservation(context.WithoutCancel(ctx), resID, rec.ReservationOwnerDigest)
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
			c.JSON(http.StatusForbidden, gin.H{"error_code": "service_invite_required"})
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
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "internal_error"})
		return
	}
	var userID string
	err := h.deps.DB.QueryRowContext(ctx,
		`SELECT u.id::text
		   FROM users u
		   JOIN user_sso_identities s ON s.user_id = u.id
		  WHERE s.provider = $1 AND s.provider_user_id = $2`,
		info.Provider, info.ProviderUserID,
	).Scan(&userID)
	if err != nil {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "user_lookup_failed"})
		return
	}
	uid, err := uuid.Parse(userID)
	if err != nil {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "internal_error"})
		return
	}
	access, refresh, sessionID, err := txAdapter.IssueAccessAndRefreshWithHook(ctx, userID, func(txCtx context.Context, tx *sql.Tx) error {
		_, consumeErr := h.deps.ServiceInvites.ConsumeReservationTx(txCtx, tx, serviceinvites.ConsumeInput{
			OwnerDigest: rec.ReservationOwnerDigest,
			UserID:      uid,
			Via:         serviceinvites.ConsumedSSOExistingFallback,
		})
		return consumeErr
	})
	if err != nil {
		h.releaseStateReservation(ctx, rec)
		if errors.Is(err, serviceinvites.ErrInvalidInvite) || errors.Is(err, serviceinvites.ErrOwnerExists) {
			c.JSON(http.StatusForbidden, gin.H{"error_code": "service_invite_invalid"})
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
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "db_unavailable"})
		return
	}
	defer func() { _ = tx.Rollback() }()
	rebound, err := h.deps.ServiceInvites.RebindReservationTx(ctx, tx, rec.ReservationOwnerDigest, tokenOwner, time.Now().UTC().Add(ssoTokenTTL))
	if err != nil || !rebound {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusForbidden, gin.H{"error_code": "service_invite_invalid"})
		return
	}
	if err := tx.Commit(); err != nil {
		h.releaseStateReservation(ctx, rec)
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "internal_error"})
		return
	}

	payload := ssoTokenPayload{
		Provider:               info.Provider,
		ProviderUserID:         info.ProviderUserID,
		ProviderEmail:          info.Email,
		IsRelayEmail:           info.IsRelayEmail,
		Branch:                 ssoBranchNewUser,
		ReservationOwnerDigest: tokenOwner,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		_ = h.deps.ServiceInvites.ReleaseByOwnerDigest(context.WithoutCancel(ctx), tokenOwner)
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "internal_error"})
		return
	}
	if err := h.deps.Redis.Set(ctx, ssoTokenKeyPrefix+ssoToken, raw, ssoTokenTTL).Err(); err != nil {
		_ = h.deps.ServiceInvites.ReleaseByOwnerDigest(context.WithoutCancel(ctx), tokenOwner)
		c.JSON(http.StatusInternalServerError, gin.H{"error_code": "internal_error"})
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
	userID string,
	tier string,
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
