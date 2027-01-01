package accountrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

const (
	// PortalSessionCookieName is the HttpOnly cookie carrying the portal session token.
	PortalSessionCookieName = "concord_recovery_portal"
	// PortalSessionHeaderName is the native-client header carrying the portal session token.
	PortalSessionHeaderName = "X-Recovery-Portal-Session"
	// DeviceCredentialCookieName is the HttpOnly cookie carrying the device credential token.
	DeviceCredentialCookieName = "concord_recovery_device"
	// DeviceCredentialHeaderName is the native-client header carrying the device credential token.
	DeviceCredentialHeaderName = "X-Recovery-Device" // #nosec G101 -- HTTP header name, not a credential.

	defaultMaxBodyBytes  = 4 * 1024
	passwordMaxBodyBytes = 8 * 1024

	headerContentType   = "Content-Type"
	headerCacheControl  = "Cache-Control"
	headerOrigin        = "Origin"
	contentTypeJSON     = "application/json"
	contentTypeJSONUTF8 = "application/json; charset=utf-8"
	cacheControlNoStore = "no-store"

	errCodeUnsupportedMediaType = "unsupported_media_type"
	errCodeInvalidRequest       = "invalid_request"
	errCodePortalUnauthorized     = "portal_session_invalid"
	errCodeCrucibleRequired       = "crucible_required"
	errCodeDeviceReverifyRequired = "device_reverify_required"
	errCodeCrucibleFailed         = "crucible_verification_failed"
	errCodeChallengeRateLimited   = "challenge_rate_limited"
	errCodeAffirmationRequired    = "affirmation_required"
	errCodeServiceUnavailable     = "service_unavailable"
	errCodeInternalError          = "internal_error"

	errMsgUnsupportedMediaType   = "Content-Type must be application/json."
	errMsgInvalidRequest         = "Invalid request body."
	errMsgPortalUnauthorized     = "Recovery portal session is invalid or expired."
	errMsgCrucibleRequired       = "Authentication crucible verification is required."
	errMsgDeviceReverifyRequired = "Device verification required"
	errMsgServiceUnavailable     = "Recovery service is temporarily unavailable."
	errMsgInternalError          = "Unable to process recovery request."
	errMsgStatusUpdated          = "updated"

	recoveryPortalCookiePath = "/api/v1/auth/recovery/portal"

	portalStateInRecovery = "in_recovery"
	crucibleStagePending  = "pending_channels"
)

// RemediatePasswordInput describes a password and optional E2EE key remediation request.
type RemediatePasswordInput struct {
	UserID            string
	SnapshotID        string
	NewPassword       string
	WrappedPrivateKey []byte
	KeyDerivationSalt []byte
	KeyDerivationAlg  string
	PublicKey         []byte
	ResetE2EE         bool
}

// RemediateMFAInput describes an MFA add, update, or remove operation during Step 4b.
type RemediateMFAInput struct {
	Action   string
	Method   string
	FactorID string
	Code     string
}

// VerifySSOReauthInput carries the fresh OIDC re-authentication proof
// submitted for password-disabled SSO containment or Crucible verification.
type VerifySSOReauthInput struct {
	Provider      string
	IDToken       string
	Nonce         string
	ExpectedNonce string
	CodeChallenge string
	CodeVerifier  string
}

type ssoReauthReqFields struct {
	SSOProvider      string `json:"sso_provider"`
	SSOIDToken       string `json:"sso_id_token"`
	SSONonce         string `json:"sso_nonce"`
	SSOExpectedNonce string `json:"sso_expected_nonce"`
	SSOCodeChallenge string `json:"sso_code_challenge"`
	SSOCodeVerifier  string `json:"sso_code_verifier"`
}

func (f ssoReauthReqFields) toInput() VerifySSOReauthInput {
	return VerifySSOReauthInput{
		Provider:      strings.TrimSpace(f.SSOProvider),
		IDToken:       strings.TrimSpace(f.SSOIDToken),
		Nonce:         strings.TrimSpace(f.SSONonce),
		ExpectedNonce: strings.TrimSpace(f.SSOExpectedNonce),
		CodeChallenge: strings.TrimSpace(f.SSOCodeChallenge),
		CodeVerifier:  strings.TrimSpace(f.SSOCodeVerifier),
	}
}

// PortalHandlerDeps injects concrete adapters into PortalHandler while keeping
// internal/accountrecovery a leaf package.
type PortalHandlerDeps struct {
	DB                    *sql.DB
	HMACKey               []byte
	DescriptorLookup      func(ctx context.Context, normalizedOldEmail string, snap *SnapshotRow) (any, error)
	VerifyOldPassword     func(ctx context.Context, snap SnapshotData, oldPassword string) bool
	VerifyPreChangeMFA    func(ctx context.Context, tx *sql.Tx, snap SnapshotRow, method, code string) (bool, error)
	VerifySSOReauth       func(ctx context.Context, snap SnapshotData, in VerifySSOReauthInput) (bool, error)
	SendChannelCode       func(ctx context.Context, channel CrucibleChannel, snap SnapshotData, code string) error
	RotateEpochAndRevoke  func(ctx context.Context, tx *sql.Tx, userID string) (newEpoch string, err error)
	PostCommitEvict       func(ctx context.Context, userID string)
	PostCommitClearMarker func(ctx context.Context, userID string)
	RemediateEmail        func(ctx context.Context, tx *sql.Tx, userID string, snap SnapshotData, restorePrimary, restoreBackup bool) error
	RemediatePhone        func(ctx context.Context, tx *sql.Tx, userID string, snap SnapshotData, restore bool) error
	RemediatePassword     func(ctx context.Context, tx *sql.Tx, in RemediatePasswordInput) (newEpoch string, err error)
	RemediateMFA          func(ctx context.Context, tx *sql.Tx, userID string, in RemediateMFAInput) error
	EmitEvent             func(reason, outcome, severity, route, evidenceRef string)
	DummyArgon2Work       func()
	SecureCookies         bool
}

// PortalHandler serves the 14 recovery portal HTTP endpoints for #937.
type PortalHandler struct {
	deps PortalHandlerDeps
}

// NewPortalHandler constructs a PortalHandler with the given dependencies.
func NewPortalHandler(deps PortalHandlerDeps) *PortalHandler {
	return &PortalHandler{deps: deps}
}

type apiErrorBody struct {
	ErrorCode string `json:"error_code"`
	Error     string `json:"error"`
}

func (h *PortalHandler) emit(reason securityevent.ReasonCode, outcome securityevent.Outcome, severity securityevent.Severity, route securityevent.RouteTemplate, evidenceRef string) {
	if h.deps.EmitEvent != nil {
		h.deps.EmitEvent(string(reason), string(outcome), string(severity), string(route), evidenceRef)
	}
}

func (h *PortalHandler) writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set(headerCacheControl, cacheControlNoStore)
	w.Header().Set(headerContentType, contentTypeJSONUTF8)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (h *PortalHandler) writeError(w http.ResponseWriter, status int, code, msg string) {
	h.writeJSON(w, status, apiErrorBody{ErrorCode: code, Error: msg})
}

func (h *PortalHandler) uniformContainmentFail(w http.ResponseWriter) {
	if h.deps.DummyArgon2Work != nil {
		h.deps.DummyArgon2Work()
	}
	h.emit(
		securityevent.ReasonRecoveryContainmentDenied,
		securityevent.OutcomeDenied,
		securityevent.SeverityMedium,
		securityevent.RouteRecoveryPortalContainmentConfirm,
		"",
	)
	h.writeError(w, http.StatusUnauthorized, ErrCodeRecoveryContainmentFailed, ErrMsgRecoveryContainmentFailed)
}

func (h *PortalHandler) decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	ct := r.Header.Get(headerContentType)
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || mediaType != contentTypeJSON {
		h.writeError(w, http.StatusUnsupportedMediaType, errCodeUnsupportedMediaType, errMsgUnsupportedMediaType)
		return false
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return false
	}
	return true
}

func extractToken(r *http.Request, cookieName, headerName string) string {
	if c, err := r.Cookie(cookieName); err == nil {
		if v := strings.TrimSpace(c.Value); v != "" {
			return v
		}
	}
	return strings.TrimSpace(r.Header.Get(headerName))
}

func (h *PortalHandler) setCookie(w http.ResponseWriter, name, value string, sameSite http.SameSite, maxAge int) {
	h.setCookieWithPath(w, name, value, "/", sameSite, maxAge)
}

func (h *PortalHandler) setCookieWithPath(w http.ResponseWriter, name, value, path string, sameSite http.SameSite, maxAge int) {
	// #nosec G124 -- HttpOnly and Secure are always true; SameSite is passed as http.SameSiteStrictMode by all callers.
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		HttpOnly: true,
		Secure:   true,
		SameSite: sameSite,
		MaxAge:   maxAge,
	})
}

func (h *PortalHandler) clearPortalCookie(w http.ResponseWriter) {
	h.setCookie(w, PortalSessionCookieName, "", http.SameSiteStrictMode, -1)
}

func (h *PortalHandler) authenticatePortal(w http.ResponseWriter, r *http.Request) (PortalSession, bool) {
	if h.deps.DB == nil {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return PortalSession{}, false
	}
	raw := extractToken(r, PortalSessionCookieName, PortalSessionHeaderName)
	if raw == "" {
		h.writeError(w, http.StatusUnauthorized, errCodePortalUnauthorized, errMsgPortalUnauthorized)
		return PortalSession{}, false
	}
	ps, err := LoadPortalSessionByToken(r.Context(), h.deps.DB, raw)
	if err != nil {
		if errors.Is(err, ErrPortalSessionInvalid) {
			h.writeError(w, http.StatusUnauthorized, errCodePortalUnauthorized, errMsgPortalUnauthorized)
			return PortalSession{}, false
		}
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return PortalSession{}, false
	}
	return ps, true
}

func (h *PortalHandler) requireDeviceMatch(w http.ResponseWriter, r *http.Request, ps PortalSession) (string, bool) {
	deviceToken := extractToken(r, DeviceCredentialCookieName, DeviceCredentialHeaderName)
	if deviceToken == "" || !CheckDeviceMatchesContainment(ps.DeviceCredentialHash, HashDeviceCredential(deviceToken)) {
		h.writeError(w, http.StatusForbidden, errCodeDeviceReverifyRequired, errMsgDeviceReverifyRequired)
		return "", false
	}
	return deviceToken, true
}

func (h *PortalHandler) requireCrucibleVerified(w http.ResponseWriter, r *http.Request) (PortalSession, bool) {
	ps, ok := h.authenticatePortal(w, r)
	if !ok {
		return PortalSession{}, false
	}
	if ps.CrucibleVerifiedAt == nil {
		h.writeError(w, http.StatusForbidden, errCodeCrucibleRequired, errMsgCrucibleRequired)
		return PortalSession{}, false
	}
	if _, ok := h.requireDeviceMatch(w, r, ps); !ok {
		return PortalSession{}, false
	}
	return ps, true
}

func (h *PortalHandler) lockRemediationTx(w http.ResponseWriter, r *http.Request, tx *sql.Tx) (PortalSession, bool) {
	rawToken := extractToken(r, PortalSessionCookieName, PortalSessionHeaderName)
	ps, err := LoadPortalSessionForUpdateTx(r.Context(), tx, rawToken)
	if err != nil {
		if errors.Is(err, ErrPortalSessionInvalid) {
			h.writeError(w, http.StatusUnauthorized, errCodePortalUnauthorized, errMsgPortalUnauthorized)
			return PortalSession{}, false
		}
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return PortalSession{}, false
	}
	if ps.CrucibleVerifiedAt == nil {
		h.writeError(w, http.StatusForbidden, errCodeCrucibleRequired, errMsgCrucibleRequired)
		return PortalSession{}, false
	}
	if _, ok := h.requireDeviceMatch(w, r, ps); !ok {
		return PortalSession{}, false
	}
	inRecovery, err := IsInRecoveryTx(r.Context(), tx, ps.UserID)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return PortalSession{}, false
	}
	if !inRecovery {
		h.writeError(w, http.StatusUnauthorized, errCodePortalUnauthorized, errMsgPortalUnauthorized)
		return PortalSession{}, false
	}
	return ps, true
}

func (h *PortalHandler) verifyPrimaryCredential(ctx context.Context, snap SnapshotData, password string, sso VerifySSOReauthInput) bool {
	if strings.TrimSpace(password) != "" && h.deps.VerifyOldPassword != nil {
		if h.deps.VerifyOldPassword(ctx, snap, password) {
			return true
		}
	}
	if strings.TrimSpace(sso.IDToken) != "" && h.deps.VerifySSOReauth != nil {
		ok, err := h.deps.VerifySSOReauth(ctx, snap, sso)
		if err == nil && ok {
			return true
		}
	}
	return false
}

// ContainmentDescriptor handles POST /api/v1/auth/recovery/portal/containment/descriptor.
func (h *PortalHandler) ContainmentDescriptor(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if !h.decodeJSON(w, r, defaultMaxBodyBytes, &req) {
		return
	}
	normEmail := strings.ToLower(strings.TrimSpace(req.Email))
	if normEmail == "" {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return
	}
	if h.deps.DescriptorLookup == nil || h.deps.DB == nil {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return
	}

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	_, snap, found, err := LoadActiveSnapshotByOldEmailTx(r.Context(), tx, normEmail)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	var snapPtr *SnapshotRow
	if found {
		snapPtr = &snap
	}
	desc, err := h.deps.DescriptorLookup(r.Context(), normEmail, snapPtr)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"descriptor": desc})
}

type containmentConfirmReq struct {
	Email       string `json:"email"`
	OldPassword string `json:"old_password"`
	MFAMethod   string `json:"mfa_method"`
	MFACode     string `json:"mfa_code"`
	ssoReauthReqFields
	Reason string `json:"reason"`
}

func (h *PortalHandler) ensureDeviceToken(w http.ResponseWriter, r *http.Request) (token string, minted bool, err error) {
	if existing := extractToken(r, DeviceCredentialCookieName, DeviceCredentialHeaderName); existing != "" {
		return existing, false, nil
	}
	raw, _, err := GenerateOpaqueToken()
	if err != nil {
		return "", false, err
	}
	h.setCookieWithPath(w, DeviceCredentialCookieName, raw, recoveryPortalCookiePath, http.SameSiteStrictMode, int((30*24*time.Hour)/time.Second))
	return raw, true, nil
}

// ContainmentConfirm handles POST /api/v1/auth/recovery/portal/containment/confirm.
func (h *PortalHandler) ContainmentConfirm(w http.ResponseWriter, r *http.Request) {
	var req containmentConfirmReq
	if !h.decodeJSON(w, r, defaultMaxBodyBytes, &req) {
		return
	}
	if h.deps.DB == nil || len(h.deps.HMACKey) != sha256ByteLen {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return
	}

	deviceToken, mintedDevice, err := h.ensureDeviceToken(w, r)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}

	normEmail := strings.ToLower(strings.TrimSpace(req.Email))
	if normEmail == "" || strings.TrimSpace(req.MFAMethod) == "" || strings.TrimSpace(req.MFACode) == "" {
		h.uniformContainmentFail(w)
		return
	}

	identHMAC := ComputeIdentifierHMAC(h.deps.HMACKey, normEmail)
	deviceHash := HashDeviceCredential(deviceToken)

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.uniformContainmentFail(w)
		return
	}
	defer func() { _ = tx.Rollback() }()

	budget, err := ReserveBudgetAttemptTx(
		r.Context(), tx, identHMAC, deviceHash,
		BudgetScopeContainment, DefaultBudgetConfig(BudgetScopeContainment),
	)
	if err != nil {
		h.uniformContainmentFail(w)
		return
	}
	if !budget.Allowed {
		_ = tx.Commit()
		h.uniformContainmentFail(w)
		return
	}

	userID, snap, found, err := LoadActiveSnapshotByOldEmailTx(r.Context(), tx, normEmail)
	if err != nil || !found {
		_ = tx.Commit()
		h.uniformContainmentFail(w)
		return
	}

	if !h.verifyPrimaryCredential(r.Context(), snap.Data, req.OldPassword, req.toInput()) {
		_ = tx.Commit()
		h.uniformContainmentFail(w)
		return
	}

	if h.deps.VerifyPreChangeMFA == nil {
		_ = tx.Commit()
		h.uniformContainmentFail(w)
		return
	}
	mfaOK, err := h.deps.VerifyPreChangeMFA(r.Context(), tx, snap, req.MFAMethod, req.MFACode)
	if err != nil || !mfaOK {
		_ = tx.Commit()
		h.uniformContainmentFail(w)
		return
	}

	reqChannels, err := ComputeRequiredChannels(snap.Data)
	if errors.Is(err, ErrNoRecoveryChannel) {
		_ = tx.Commit()
		h.writeError(w, http.StatusConflict, ErrCodeRecoveryUnavailableNoChannel, "No verified recovery channel is available for this account.")
		return
	}
	if err != nil {
		_ = tx.Commit()
		h.uniformContainmentFail(w)
		return
	}

	h.finishContainmentTx(w, r, containmentCommitParams{
		tx:           tx,
		userID:       userID,
		snap:         snap,
		reqChannels:  reqChannels,
		deviceHash:   deviceHash,
		identHMAC:    identHMAC,
		deviceToken:  deviceToken,
		mintedDevice: mintedDevice,
		reason:       req.Reason,
	})
}

type containmentCommitParams struct {
	tx           *sql.Tx
	userID       string
	snap         SnapshotRow
	reqChannels  []CrucibleChannel
	deviceHash   []byte
	identHMAC    []byte
	deviceToken  string
	mintedDevice bool
	reason       string
}

func (h *PortalHandler) finishContainmentTx(w http.ResponseWriter, r *http.Request, p containmentCommitParams) {
	newEpoch := ""
	if h.deps.RotateEpochAndRevoke != nil {
		var err error
		newEpoch, err = h.deps.RotateEpochAndRevoke(r.Context(), p.tx, p.userID)
		if err != nil {
			h.uniformContainmentFail(w)
			return
		}
	}

	res, err := EnterInRecoveryTx(r.Context(), p.tx, EnterInRecoveryInput{
		UserID:               p.userID,
		SnapshotID:           p.snap.ID,
		DeviceCredentialHash: p.deviceHash,
		Reason:               p.reason,
		RequiredChannels:     p.reqChannels,
		IdentifierHMAC:       p.identHMAC,
		CredentialEpoch:      newEpoch,
		AnomalyHMACKey:       h.deps.HMACKey,
		OriginIP:             clientIP(r),
		UserAgent:            r.UserAgent(),
	})
	if err != nil {
		h.uniformContainmentFail(w)
		return
	}

	if err := p.tx.Commit(); err != nil {
		h.uniformContainmentFail(w)
		return
	}

	if h.deps.PostCommitEvict != nil {
		h.deps.PostCommitEvict(r.Context(), p.userID)
	}

	h.setCookie(w, PortalSessionCookieName, res.PortalToken, http.SameSiteStrictMode, int(PortalSessionMaxTTL/time.Second))
	h.emit(
		securityevent.ReasonRecoveryContainmentStarted,
		securityevent.OutcomeSuccess,
		securityevent.SeverityHigh,
		securityevent.RouteRecoveryPortalContainmentConfirm,
		"",
	)

	body := map[string]any{
		"state":                     portalStateInRecovery,
		"crucible_stage":            crucibleStagePending,
		"required_channels":         p.reqChannels,
		"portal_session_expires_at": res.PortalSession.ExpiresAt.UTC().Format(time.RFC3339),
	}
	if strings.TrimSpace(r.Header.Get(headerOrigin)) == "" {
		body["portal_session_token"] = res.PortalToken
		if p.mintedDevice {
			body["device_token"] = p.deviceToken
		}
	}
	h.writeJSON(w, http.StatusOK, body)
}

func clientIP(r *http.Request) string {
	host, _, found := strings.Cut(strings.TrimSpace(r.RemoteAddr), ":")
	if found {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

// PortalStatus handles GET /api/v1/auth/recovery/portal/status.
func (h *PortalHandler) PortalStatus(w http.ResponseWriter, r *http.Request) {
	ps, ok := h.authenticatePortal(w, r)
	if !ok {
		return
	}

	var (
		state             string
		crucibleStage     string
		requiredChannels  []string
		verifiedChannels  []string
		postRecoveryUntil sql.NullTime
	)
	err := h.deps.DB.QueryRowContext(r.Context(), `
		SELECT state,
		       crucible_stage,
		       COALESCE(crucible_required_channels, '{}'),
		       COALESCE(crucible_channels_verified, '{}'),
		       post_recovery_until
		FROM account_recovery_states
		WHERE user_id = $1`, ps.UserID,
	).Scan(&state, &crucibleStage, pq.Array(&requiredChannels), pq.Array(&verifiedChannels), &postRecoveryUntil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}

	resp := map[string]any{
		"state":                     state,
		"crucible_stage":            crucibleStage,
		"required_channels":         requiredChannels,
		"verified_channels":         verifiedChannels,
		"crucible_verified":         ps.CrucibleVerifiedAt != nil,
		"password_remediated":       ps.PasswordRemediatedAt != nil,
		"portal_session_expires_at": ps.ExpiresAt.UTC().Format(time.RFC3339),
	}
	if postRecoveryUntil.Valid {
		resp["post_recovery_until"] = postRecoveryUntil.Time.UTC().Format(time.RFC3339)
	}
	h.writeJSON(w, http.StatusOK, resp)
}

// CrucibleReverify handles POST /api/v1/auth/recovery/portal/crucible/reverify.
func (h *PortalHandler) CrucibleReverify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldPassword string `json:"old_password"`
		MFAMethod   string `json:"mfa_method"`
		MFACode     string `json:"mfa_code"`
		ssoReauthReqFields
	}
	if !h.decodeJSON(w, r, defaultMaxBodyBytes, &req) {
		return
	}
	ps, ok := h.authenticatePortal(w, r)
	if !ok {
		return
	}
	if len(h.deps.HMACKey) != sha256ByteLen {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return
	}
	deviceToken := extractToken(r, DeviceCredentialCookieName, DeviceCredentialHeaderName)
	if deviceToken == "" || strings.TrimSpace(req.MFAMethod) == "" || strings.TrimSpace(req.MFACode) == "" {
		h.crucibleFail(w, securityevent.RouteRecoveryPortalCrucibleReverify)
		return
	}

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	identifierHMAC := ComputeIdentifierHMAC(h.deps.HMACKey, ps.UserID)
	deviceHash := HashDeviceCredential(deviceToken)
	budgetRes, err := ReserveBudgetAttemptTx(
		r.Context(), tx, identifierHMAC, deviceHash,
		BudgetScopeCrucible, DefaultBudgetConfig(BudgetScopeCrucible),
	)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if !budgetRes.Allowed {
		_ = tx.Commit()
		h.crucibleFail(w, securityevent.RouteRecoveryPortalCrucibleReverify)
		return
	}

	snap, err := LoadEarliestActiveSnapshotTx(r.Context(), tx, ps.UserID)
	if err != nil {
		_ = tx.Commit()
		h.crucibleFail(w, securityevent.RouteRecoveryPortalCrucibleReverify)
		return
	}
	if !h.verifyPrimaryCredential(r.Context(), snap.Data, req.OldPassword, req.toInput()) {
		_ = tx.Commit()
		h.crucibleFail(w, securityevent.RouteRecoveryPortalCrucibleReverify)
		return
	}
	if h.deps.VerifyPreChangeMFA == nil {
		_ = tx.Commit()
		h.crucibleFail(w, securityevent.RouteRecoveryPortalCrucibleReverify)
		return
	}
	mfaOK, err := h.deps.VerifyPreChangeMFA(r.Context(), tx, snap, req.MFAMethod, req.MFACode)
	if err != nil || !mfaOK {
		_ = tx.Commit()
		h.crucibleFail(w, securityevent.RouteRecoveryPortalCrucibleReverify)
		return
	}

	if _, err := tx.ExecContext(r.Context(), `
		UPDATE recovery_portal_sessions
		SET device_credential_hash = $2,
		    last_seen_at = clock_timestamp()
		WHERE id = $1 AND revoked_at IS NULL`, ps.ID, deviceHash,
	); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if err := ResetBudgetTx(r.Context(), tx, identifierHMAC, deviceHash, BudgetScopeCrucible); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}

	h.emit(
		securityevent.ReasonRecoveryCrucibleVerified,
		securityevent.OutcomeSuccess,
		securityevent.SeverityInformational,
		securityevent.RouteRecoveryPortalCrucibleReverify,
		"",
	)
	h.writeJSON(w, http.StatusOK, map[string]any{"reverified": true})
}

func (h *PortalHandler) crucibleFail(w http.ResponseWriter, route securityevent.RouteTemplate) {
	if h.deps.DummyArgon2Work != nil {
		h.deps.DummyArgon2Work()
	}
	h.emit(
		securityevent.ReasonRecoveryCrucibleFailed,
		securityevent.OutcomeDenied,
		securityevent.SeverityMedium,
		route,
		"",
	)
	h.writeError(w, http.StatusUnauthorized, errCodeCrucibleFailed, "Verification failed.")
}

func isDeliverableCrucibleChannel(ch CrucibleChannel) bool {
	return ch == CrucibleChannelPrimaryEmail || ch == CrucibleChannelBackupEmail || ch == CrucibleChannelPhone
}

// CrucibleSendCode handles POST /api/v1/auth/recovery/portal/crucible/send-code.
func (h *PortalHandler) CrucibleSendCode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Channel string `json:"channel"`
	}
	if !h.decodeJSON(w, r, defaultMaxBodyBytes, &req) {
		return
	}
	ps, ok := h.authenticatePortal(w, r)
	if !ok {
		return
	}
	if _, ok := h.requireDeviceMatch(w, r, ps); !ok {
		return
	}
	ch := CrucibleChannel(strings.TrimSpace(req.Channel))
	if !isDeliverableCrucibleChannel(ch) {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return
	}
	if h.deps.SendChannelCode == nil {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return
	}

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	snap, err := LoadEarliestActiveSnapshotTx(r.Context(), tx, ps.UserID)
	if err != nil {
		h.writeError(w, http.StatusConflict, errCodeInvalidRequest, "Recovery snapshot unavailable.")
		return
	}

	challenge, code, err := CreateCrucibleChannelChallengeTx(r.Context(), tx, CreateCrucibleChallengeInput{
		UserID:          ps.UserID,
		PortalSessionID: ps.ID,
		SnapshotID:      snap.ID,
		Channel:         ch,
	})
	if errors.Is(err, ErrChallengeSendLimit) || errors.Is(err, ErrChallengeSendCooldown) {
		h.writeError(w, http.StatusTooManyRequests, errCodeChallengeRateLimited, "Please wait before requesting another code.")
		return
	}
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}

	if err := h.deps.SendChannelCode(r.Context(), ch, snap.Data, code); err != nil {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return
	}

	h.emit(
		securityevent.ReasonRecoveryCrucibleChallengeIssued,
		securityevent.OutcomeSuccess,
		securityevent.SeverityInformational,
		securityevent.RouteRecoveryPortalCrucibleSend,
		"",
	)
	h.writeJSON(w, http.StatusOK, map[string]any{
		"status":     "sent",
		"channel":    ch,
		"expires_at": challenge.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

type crucibleVerifyReq struct {
	Channel     string `json:"channel"`
	Code        string `json:"code"`
	OldPassword string `json:"old_password"`
	ssoReauthReqFields
}

func (h *PortalHandler) verifyCrucibleFactor(
	ctx context.Context,
	tx *sql.Tx,
	sessionID string,
	snap SnapshotRow,
	ch CrucibleChannel,
	req crucibleVerifyReq,
) (ok bool, exhausted bool, err error) {
	switch ch {
	case CrucibleChannelPrimaryEmail, CrucibleChannelBackupEmail, CrucibleChannelPhone:
		verErr := VerifyCrucibleChannelCodeTx(ctx, tx, sessionID, ch, req.Code)
		if verErr == nil {
			return true, false, nil
		}
		if errors.Is(verErr, ErrChallengeExhausted) {
			return false, true, nil
		}
		if errors.Is(verErr, ErrChallengeInvalidCode) || errors.Is(verErr, ErrChallengeNotFound) || errors.Is(verErr, ErrChallengeExpired) || errors.Is(verErr, ErrChallengeConsumed) {
			return false, false, nil
		}
		return false, false, verErr
	case CrucibleChannelOldPassword:
		return h.verifyPrimaryCredential(ctx, snap.Data, req.OldPassword, req.toInput()), false, nil
	case CrucibleChannelTOTP, CrucibleChannelWebAuthn, CrucibleChannelBackupCode:
		if h.deps.VerifyPreChangeMFA == nil {
			return false, false, nil
		}
		mfaOK, mfaErr := h.deps.VerifyPreChangeMFA(ctx, tx, snap, string(ch), req.Code)
		return mfaOK, false, mfaErr
	default:
		return false, false, ErrInvalidInput
	}
}

// CrucibleVerify handles POST /api/v1/auth/recovery/portal/crucible/verify.
func (h *PortalHandler) CrucibleVerify(w http.ResponseWriter, r *http.Request) {
	var req crucibleVerifyReq
	if !h.decodeJSON(w, r, defaultMaxBodyBytes, &req) {
		return
	}
	ps, ok := h.authenticatePortal(w, r)
	if !ok {
		return
	}
	deviceToken, ok := h.requireDeviceMatch(w, r, ps)
	if !ok {
		return
	}
	ch := CrucibleChannel(strings.TrimSpace(req.Channel))
	if !ValidCrucibleChannel(ch) {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return
	}
	if len(h.deps.HMACKey) != sha256ByteLen {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return
	}

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	identifierHMAC := ComputeIdentifierHMAC(h.deps.HMACKey, ps.UserID)
	deviceHash := HashDeviceCredential(deviceToken)
	budgetRes, err := ReserveBudgetAttemptTx(
		r.Context(), tx, identifierHMAC, deviceHash,
		BudgetScopeCrucible, DefaultBudgetConfig(BudgetScopeCrucible),
	)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if !budgetRes.Allowed {
		_ = tx.Commit()
		h.crucibleFail(w, securityevent.RouteRecoveryPortalCrucibleVerify)
		return
	}

	snap, err := LoadEarliestActiveSnapshotTx(r.Context(), tx, ps.UserID)
	if err != nil {
		_ = tx.Commit()
		h.crucibleFail(w, securityevent.RouteRecoveryPortalCrucibleVerify)
		return
	}
	reqChannels, err := ComputeRequiredChannels(snap.Data)
	if errors.Is(err, ErrNoRecoveryChannel) {
		h.writeError(w, http.StatusConflict, ErrCodeRecoveryUnavailableNoChannel, "No verified recovery channel is available for this account.")
		return
	}
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	reqMFACount := ComputeRequiredNonChannelMFACount(snap.Data)

	verified, exhausted, err := h.verifyCrucibleFactor(r.Context(), tx, ps.ID, snap, ch, req)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if !verified {
		_ = tx.Commit()
		if exhausted {
			h.emit(securityevent.ReasonRecoveryCrucibleFailed, securityevent.OutcomeDenied, securityevent.SeverityMedium, securityevent.RouteRecoveryPortalCrucibleVerify, "")
			h.writeError(w, http.StatusTooManyRequests, errCodeChallengeRateLimited, "Verification attempts exhausted.")
			return
		}
		h.crucibleFail(w, securityevent.RouteRecoveryPortalCrucibleVerify)
		return
	}

	passed, err := RecordCrucibleFactorVerifiedTx(r.Context(), tx, ps.UserID, ps.ID, ch, reqChannels, reqMFACount)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if passed {
		if err := ResetBudgetTx(r.Context(), tx, identifierHMAC, deviceHash, BudgetScopeCrucible); err != nil {
			h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}

	if passed {
		h.emit(
			securityevent.ReasonRecoveryCrucibleVerified,
			securityevent.OutcomeSuccess,
			securityevent.SeverityHigh,
			securityevent.RouteRecoveryPortalCrucibleVerify,
			"",
		)
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"verified":        true,
		"channel":         ch,
		"crucible_passed": passed,
	})
}

// RemediationSummary handles GET /api/v1/auth/recovery/portal/remediation/summary.
func (h *PortalHandler) RemediationSummary(w http.ResponseWriter, r *http.Request) {
	ps, ok := h.requireCrucibleVerified(w, r)
	if !ok {
		return
	}
	summary, err := BuildRemediationDiffSummary(r.Context(), h.deps.DB, ps.UserID, ps.SnapshotID)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	h.writeJSON(w, http.StatusOK, summary)
}

// RemediationEmail handles POST /api/v1/auth/recovery/portal/remediation/email.
func (h *PortalHandler) RemediationEmail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RestorePrimary bool `json:"restore_primary"`
		RestoreBackup  bool `json:"restore_backup"`
	}
	if !h.decodeJSON(w, r, defaultMaxBodyBytes, &req) {
		return
	}
	ps, ok := h.requireCrucibleVerified(w, r)
	if !ok {
		return
	}
	if h.deps.RemediateEmail == nil {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return
	}

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	ps, ok = h.lockRemediationTx(w, r, tx)
	if !ok {
		return
	}

	snap, err := LoadEarliestActiveSnapshotTx(r.Context(), tx, ps.UserID)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if err := h.deps.RemediateEmail(r.Context(), tx, ps.UserID, snap.Data, req.RestorePrimary, req.RestoreBackup); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if req.RestorePrimary {
		if err := RecordRemediationActionTx(r.Context(), tx, ps.UserID, snap.ID, ps.ID, RemediationRestorePrimaryEmail); err != nil {
			h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
			return
		}
	}
	if req.RestoreBackup {
		if err := RecordRemediationActionTx(r.Context(), tx, ps.UserID, snap.ID, ps.ID, RemediationRestoreBackupEmail); err != nil {
			h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"status": errMsgStatusUpdated})
}

// RemediationPhone handles POST /api/v1/auth/recovery/portal/remediation/phone.
func (h *PortalHandler) RemediationPhone(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Restore bool `json:"restore"`
	}
	if !h.decodeJSON(w, r, defaultMaxBodyBytes, &req) {
		return
	}
	ps, ok := h.requireCrucibleVerified(w, r)
	if !ok {
		return
	}
	if h.deps.RemediatePhone == nil {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return
	}

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	ps, ok = h.lockRemediationTx(w, r, tx)
	if !ok {
		return
	}

	snap, err := LoadEarliestActiveSnapshotTx(r.Context(), tx, ps.UserID)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if err := h.deps.RemediatePhone(r.Context(), tx, ps.UserID, snap.Data, req.Restore); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if req.Restore {
		if err := RecordRemediationActionTx(r.Context(), tx, ps.UserID, snap.ID, ps.ID, RemediationRestorePhone); err != nil {
			h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"status": errMsgStatusUpdated})
}

func decodeOptionalBase64(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(trimmed)
}

// RemediationPassword handles POST /api/v1/auth/recovery/portal/remediation/password.
func (h *PortalHandler) RemediationPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NewPassword       string `json:"new_password"`
		WrappedPrivateKey string `json:"wrapped_private_key"`
		KeyDerivationSalt string `json:"key_derivation_salt"`
		KeyDerivationAlg  string `json:"key_derivation_alg"`
		PublicKey         string `json:"public_key"`
		ResetE2EE         bool   `json:"reset_e2ee"`
	}
	if !h.decodeJSON(w, r, passwordMaxBodyBytes, &req) {
		return
	}
	ps, ok := h.requireCrucibleVerified(w, r)
	if !ok {
		return
	}
	if strings.TrimSpace(req.NewPassword) == "" {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return
	}
	if h.deps.RemediatePassword == nil {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return
	}

	wrappedKey, err := decodeOptionalBase64(req.WrappedPrivateKey)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return
	}
	keySalt, err := decodeOptionalBase64(req.KeyDerivationSalt)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return
	}
	pubKey, err := decodeOptionalBase64(req.PublicKey)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return
	}

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	ps, ok = h.lockRemediationTx(w, r, tx)
	if !ok {
		return
	}

	newEpoch, err := h.deps.RemediatePassword(r.Context(), tx, RemediatePasswordInput{
		UserID:            ps.UserID,
		SnapshotID:        ps.SnapshotID,
		NewPassword:       req.NewPassword,
		WrappedPrivateKey: wrappedKey,
		KeyDerivationSalt: keySalt,
		KeyDerivationAlg:  strings.TrimSpace(req.KeyDerivationAlg),
		PublicKey:         pubKey,
		ResetE2EE:         req.ResetE2EE,
	})
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if err := MarkPortalSessionPasswordRemediatedTx(r.Context(), tx, ps.ID, newEpoch); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if err := RecordRemediationActionTx(r.Context(), tx, ps.UserID, ps.SnapshotID, ps.ID, RemediationChangePassword); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if req.ResetE2EE {
		if err := RecordRemediationActionTx(r.Context(), tx, ps.UserID, ps.SnapshotID, ps.ID, RemediationResetE2EEKey); err != nil {
			h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
			return
		}
	} else if len(wrappedKey) > 0 {
		if err := RecordRemediationActionTx(r.Context(), tx, ps.UserID, ps.SnapshotID, ps.ID, RemediationRewrapE2EEKey); err != nil {
			h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"status": errMsgStatusUpdated})
}

func mapMFAAction(raw string) (RemediationAction, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "add":
		return RemediationAddMFAFactor, true
	case "update":
		return RemediationUpdateMFAFactor, true
	case "remove":
		return RemediationRemoveMFAFactor, true
	default:
		return "", false
	}
}

// RemediationMFA handles POST /api/v1/auth/recovery/portal/remediation/mfa.
func (h *PortalHandler) RemediationMFA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action   string `json:"action"`
		Method   string `json:"method"`
		FactorID string `json:"factor_id"`
		Code     string `json:"code"`
	}
	if !h.decodeJSON(w, r, defaultMaxBodyBytes, &req) {
		return
	}
	ps, ok := h.requireCrucibleVerified(w, r)
	if !ok {
		return
	}
	auditAction, valid := mapMFAAction(req.Action)
	if !valid {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return
	}
	if h.deps.RemediateMFA == nil {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return
	}

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	ps, ok = h.lockRemediationTx(w, r, tx)
	if !ok {
		return
	}

	if err := h.deps.RemediateMFA(r.Context(), tx, ps.UserID, RemediateMFAInput{
		Action:   strings.ToLower(strings.TrimSpace(req.Action)),
		Method:   strings.TrimSpace(req.Method),
		FactorID: strings.TrimSpace(req.FactorID),
		Code:     strings.TrimSpace(req.Code),
	}); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if err := RecordRemediationActionTx(r.Context(), tx, ps.UserID, ps.SnapshotID, ps.ID, auditAction); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"status": errMsgStatusUpdated})
}

func computeIOCDigest(key []byte, value string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(strings.TrimSpace(value)))
	return mac.Sum(nil)
}

// RemediationIOC handles POST /api/v1/auth/recovery/portal/remediation/ioc.
func (h *PortalHandler) RemediationIOC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind       string         `json:"kind"`
		Value      string         `json:"value"`
		Metadata   map[string]any `json:"metadata"`
		ObservedAt string         `json:"observed_at"`
	}
	if !h.decodeJSON(w, r, defaultMaxBodyBytes, &req) {
		return
	}
	ps, ok := h.requireCrucibleVerified(w, r)
	if !ok {
		return
	}
	kind := IOCKind(strings.TrimSpace(req.Kind))
	if !ValidIOCKind(kind) || strings.TrimSpace(req.Value) == "" {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return
	}
	if len(h.deps.HMACKey) != sha256ByteLen {
		h.writeError(w, http.StatusServiceUnavailable, errCodeServiceUnavailable, errMsgServiceUnavailable)
		return
	}

	var observedAt time.Time
	if strings.TrimSpace(req.ObservedAt) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(req.ObservedAt))
		if err != nil {
			h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
			return
		}
		observedAt = parsed.UTC()
	}

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	ps, ok = h.lockRemediationTx(w, r, tx)
	if !ok {
		return
	}

	rec, err := RecordIOCTx(r.Context(), tx, RecordIOCInput{
		UserID:      ps.UserID,
		SnapshotID:  ps.SnapshotID,
		Kind:        kind,
		ValueDigest: computeIOCDigest(h.deps.HMACKey, req.Value),
		Metadata:    req.Metadata,
		ObservedAt:  observedAt,
	})
	if err != nil {
		h.writeError(w, http.StatusBadRequest, errCodeInvalidRequest, errMsgInvalidRequest)
		return
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}

	h.emit(
		securityevent.ReasonRecoveryIOCRecorded,
		securityevent.OutcomeSuccess,
		securityevent.SeverityMedium,
		securityevent.RouteRecoveryPortalRemediationIOC,
		rec.EvidenceRef,
	)
	h.writeJSON(w, http.StatusCreated, map[string]any{
		"evidence_ref": rec.EvidenceRef,
		"kind":         rec.Kind,
		"expires_at":   rec.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

// CompleteRecovery handles POST /api/v1/auth/recovery/portal/complete.
func (h *PortalHandler) CompleteRecovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AffirmReviewedItems    bool `json:"affirm_reviewed_items"`
		AffirmSessionsReviewed bool `json:"affirm_sessions_reviewed"`
	}
	if !h.decodeJSON(w, r, defaultMaxBodyBytes, &req) {
		return
	}
	ps, ok := h.requireCrucibleVerified(w, r)
	if !ok {
		return
	}
	if ps.PasswordRemediatedAt == nil || !req.AffirmReviewedItems || !req.AffirmSessionsReviewed {
		h.writeError(w, http.StatusConflict, errCodeAffirmationRequired, "All recovery remediation prerequisites must be completed before finishing.")
		return
	}

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	until, err := CompleteRecoveryAffirmationTx(r.Context(), tx, CompleteAffirmationInput{
		UserID:                 ps.UserID,
		SnapshotID:             ps.SnapshotID,
		PortalSessionID:        ps.ID,
		CrucibleVerifiedAt:     ps.CrucibleVerifiedAt,
		PasswordRemediatedAt:   ps.PasswordRemediatedAt,
		AffirmReviewedItems:    req.AffirmReviewedItems,
		AffirmSessionsReviewed: req.AffirmSessionsReviewed,
	})
	if errors.Is(err, ErrAffirmationRequired) {
		h.writeError(w, http.StatusConflict, errCodeAffirmationRequired, "All recovery remediation prerequisites must be completed before finishing.")
		return
	}
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}

	if h.deps.PostCommitClearMarker != nil {
		h.deps.PostCommitClearMarker(r.Context(), ps.UserID)
	}
	h.clearPortalCookie(w)
	h.emit(
		securityevent.ReasonRecoveryRemediationCompleted,
		securityevent.OutcomeSuccess,
		securityevent.SeverityHigh,
		securityevent.RouteRecoveryPortalComplete,
		"",
	)
	h.emit(
		securityevent.ReasonRecoveryPortalSessionRevoked,
		securityevent.OutcomeSuccess,
		securityevent.SeverityInformational,
		securityevent.RouteRecoveryPortalComplete,
		"",
	)
	h.writeJSON(w, http.StatusOK, map[string]any{
		"state":               string(StatePostRecovery),
		"post_recovery_until": until.UTC().Format(time.RFC3339),
	})
}

// PortalLogout handles POST /api/v1/auth/recovery/portal/logout.
func (h *PortalHandler) PortalLogout(w http.ResponseWriter, r *http.Request) {
	ps, ok := h.authenticatePortal(w, r)
	if !ok {
		return
	}

	tx, err := h.deps.DB.BeginTx(r.Context(), nil)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	defer func() { _ = tx.Rollback() }()

	if err := RevokePortalSessionTx(r.Context(), tx, ps.ID); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}
	if err := tx.Commit(); err != nil {
		h.writeError(w, http.StatusInternalServerError, errCodeInternalError, errMsgInternalError)
		return
	}

	h.clearPortalCookie(w)
	h.emit(
		securityevent.ReasonRecoveryPortalSessionRevoked,
		securityevent.OutcomeSuccess,
		securityevent.SeverityInformational,
		securityevent.RouteRecoveryPortalLogout,
		"",
	)
	h.writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}
