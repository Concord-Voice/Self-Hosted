package users

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// SecondaryMFAChecker is the phone and delivery surface this package needs
// without importing internal/mfa. *mfa.Handler satisfies this interface.
type SecondaryMFAChecker interface {
	CheckPhoneSecondaryMFA(ctx context.Context, userID, challengeID, credEpoch, code string) (bool, error)
	// ConsumePhoneSecondaryTx spends the approval CheckPhoneSecondaryMFA left.
	ConsumePhoneSecondaryTx(ctx context.Context, tx *sql.Tx, userID, challengeID, credEpoch string) (bool, error)
	PhoneSecondaryOffer(ctx context.Context, userID string) (*auth.PhoneMFAOffer, error)
	SecondaryFactorAvailability() accountrecovery.FactorAvailability
	RecoveryPolicyTx(ctx context.Context, tx *sql.Tx, userID string) ([]string, error)
}

// VerificationMailer sends 6-digit verification codes by email.
// Satisfied by *email.Service.
type VerificationMailer interface {
	SendVerificationCode(to, code string) error
}

// SetAccountRecovery wires the account recovery state machine and notice sender.
func (h *Handler) SetAccountRecovery(svc *accountrecovery.Service) {
	h.accountRecovery = svc
}

// HasAccountRecovery reports whether account recovery enforcement is wired,
// with the checker that its risky-device step needs.
func (h *Handler) HasAccountRecovery() bool {
	return h.accountRecovery != nil && h.secondaryMFA != nil
}

// SetSecondaryMFAChecker wires secondary MFA verification without importing internal/mfa.
func (h *Handler) SetSecondaryMFAChecker(c SecondaryMFAChecker) {
	h.secondaryMFA = c
}

// SetEmailService wires verification-code email delivery.
func (h *Handler) SetEmailService(svc VerificationMailer) {
	h.emailService = svc
}

// SetSecurityEvents wires the structured security event emitter.
func (h *Handler) SetSecurityEvents(e securityevent.Emitter) {
	h.securityEvents = e
}

func (h *Handler) emitSecurityEvent(ctx context.Context, ev securityevent.Event) {
	if h.securityEvents != nil {
		h.securityEvents.Emit(ctx, ev)
	}
}

// SupplementalMFACredential carries the out-of-band proof required for
// in-session forgot-password flows (forgot_password: true).
type SupplementalMFACredential struct {
	Method         string `json:"method"`
	Code           string `json:"code"`
	ChallengeID    string `json:"challenge_id"`
	SSOReauthToken string `json:"sso_reauth_token"`
}

// SecondaryMFACredential carries the secondary factor required on risky devices.
type SecondaryMFACredential struct {
	Method string `json:"method"`
	Code   string `json:"code"`
}

const (
	forgotPasswordEmailMaxPerWindow = 3                // pragma: allowlist secret -- not a credential
	forgotPasswordEmailWindow       = 15 * time.Minute // pragma: allowlist secret -- not a credential
	forgotPasswordEmailMaxPerDay    = 10               // pragma: allowlist secret -- not a credential

	errCodePostRecoveryCooldown     = "post_recovery_cooldown"
	errCodeAccountRecoveryInProg    = "account_recovery_in_progress"
	errCodeSecondaryMFARequired     = "secondary_mfa_required"
	errCodeSecondaryMFANotReady     = "secondary_mfa_not_ready"
	errMsgPasswordChangeUnavailable = "Password change is temporarily unavailable" // pragma: allowlist secret -- not a credential
	errMsgInvalidVerificationCode   = "Invalid or expired verification code"
	errMsgInvalidSecondaryChallenge = "Invalid or expired secondary challenge"
	errMsgInvalidSecondaryCode      = "Invalid or expired secondary verification code"
	errMsgInvalidSecondaryMethod    = "Invalid secondary_mfa.method"
	errMsgSupplementalSameFamily    = "Supplemental MFA must use a different factor family than primary MFA"
)

func (h *Handler) respondRecoveryStateError(c *gin.Context, err error, route securityevent.RouteTemplate) bool {
	var cooldownErr *accountrecovery.PostRecoveryCooldownError
	if errors.As(err, &cooldownErr) {
		h.emitSecurityEvent(c.Request.Context(), securityevent.Event{
			EventType:     securityevent.EventSecurityControl,
			Outcome:       securityevent.OutcomeDenied,
			Severity:      securityevent.SeverityMedium,
			ReasonCode:    securityevent.ReasonPostRecoveryCooldownEnforced,
			AuthMethod:    securityevent.AuthPassword,
			RouteTemplate: route,
		})
		c.JSON(http.StatusForbidden, gin.H{
			"code":           errCodePostRecoveryCooldown,
			"error":          "Account changes are temporarily blocked following a recent account recovery.",
			"cooldown_until": cooldownErr.Until.UTC().Format(time.RFC3339),
		})
		return true
	}
	if errors.Is(err, accountrecovery.ErrRecoveryInProgress) {
		c.JSON(http.StatusConflict, gin.H{
			"code":  errCodeAccountRecoveryInProg,
			"error": "Account recovery is currently in progress. Please finish recovery before making changes.",
		})
		return true
	}
	return false
}

// dropRecoveryFields ignores what only the hardened change understands.
func (req *ChangePasswordRequest) dropRecoveryFields() {
	req.ForgotPassword, req.E2EEReset, req.AcknowledgeDataLoss = false, false, false
	req.PublicKey, req.SecondaryChallengeID = "", ""
	req.SupplementalMFA, req.SecondaryMFA = nil, nil
}

// validateChangePasswordRequest validates mode-specific fields across all three
// POST /api/v1/users/me/password modes.
func validateChangePasswordRequest(req *ChangePasswordRequest) (int, string) {
	if !req.ForgotPassword {
		if status, msg := validateStandardPasswordChange(req); status != 0 {
			return status, msg
		}
	} else {
		if status, msg := validateForgotPasswordChange(req); status != 0 {
			return status, msg
		}
	}
	return validateSecondaryMFACredential(req)
}

func validateStandardPasswordChange(req *ChangePasswordRequest) (int, string) {
	if req.CurrentPassword == "" {
		return http.StatusBadRequest, "Current password, new password, and re-wrapped keys are required"
	}
	if req.E2EEReset {
		return http.StatusBadRequest, "e2ee_reset is only allowed when forgot_password is true"
	}
	return 0, ""
}

func validateForgotPasswordChange(req *ChangePasswordRequest) (int, string) {
	if req.CurrentPassword != "" {
		return http.StatusBadRequest, "current_password must not be provided when forgot_password is true"
	}
	if req.E2EEReset {
		if !req.AcknowledgeDataLoss {
			return http.StatusBadRequest, "acknowledge_data_loss must be true when e2ee_reset is true"
		}
		if strings.TrimSpace(req.PublicKey) == "" {
			return http.StatusBadRequest, "public_key is required when e2ee_reset is true"
		}
	}
	if req.SupplementalMFA == nil {
		return http.StatusBadRequest, "supplemental_mfa is required when forgot_password is true"
	}
	return validateSupplementalMFACredential(req.SupplementalMFA)
}

func validateSecondaryMFACredential(req *ChangePasswordRequest) (int, string) {
	if req.SecondaryMFA == nil {
		return 0, ""
	}
	switch normalizeFactorMethod(req.SecondaryMFA.Method) {
	case "totp", "webauthn", "backup_email", "phone":
	default:
		return http.StatusBadRequest, errMsgInvalidSecondaryMethod
	}
	if strings.TrimSpace(req.SecondaryMFA.Code) == "" {
		return http.StatusBadRequest, "secondary_mfa.code is required"
	}
	if strings.TrimSpace(req.SecondaryChallengeID) == "" {
		return http.StatusBadRequest, "secondary_challenge_id is required with secondary_mfa"
	}
	return 0, ""
}

func validateSupplementalMFACredential(s *SupplementalMFACredential) (int, string) {
	method := normalizeFactorMethod(s.Method)
	switch method {
	case "sso_reauth":
		if strings.TrimSpace(s.SSOReauthToken) == "" {
			return http.StatusBadRequest, "supplemental_mfa.sso_reauth_token is required for sso_reauth"
		}
	case "email_code":
		if strings.TrimSpace(s.ChallengeID) == "" || strings.TrimSpace(s.Code) == "" {
			return http.StatusBadRequest, "supplemental_mfa.challenge_id and code are required for email_code"
		}
	case "totp", "webauthn":
		if strings.TrimSpace(s.Code) == "" {
			return http.StatusBadRequest, "supplemental_mfa.code is required"
		}
	default:
		return http.StatusBadRequest, "Invalid supplemental_mfa.method"
	}
	return 0, ""
}

func normalizeFactorMethod(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func forgotPasswordEmailBudgetKeys(userID string) (window, day string) {
	return "account_recovery:pwd_forgot_email:" + userID, "account_recovery:pwd_forgot_email_day:" + userID
}

// chargeForgotPasswordEmailBudget enforces a fail-closed per-user cap on
// forgot-password email codes, per 15 minutes and per day. The day cap bounds
// how many guesses a held session gets at the account's email code.
func (h *Handler) chargeForgotPasswordEmailBudget(ctx context.Context, userID string) (int, string) {
	if h.redis == nil {
		return http.StatusServiceUnavailable, errMsgPasswordChangeUnavailable
	}
	windowKey, dayKey := forgotPasswordEmailBudgetKeys(userID)
	var window, day *redis.IntCmd
	if _, err := h.redis.TxPipelined(ctx, func(p redis.Pipeliner) error {
		window = p.Incr(ctx, windowKey)
		p.ExpireNX(ctx, windowKey, forgotPasswordEmailWindow)
		day = p.Incr(ctx, dayKey)
		p.ExpireNX(ctx, dayKey, 24*time.Hour)
		return nil
	}); err != nil {
		h.log.Error("Forgot-password email budget check failed", "error_class", "redis_unavailable")
		return http.StatusServiceUnavailable, errMsgPasswordChangeUnavailable
	}
	if window.Val() > forgotPasswordEmailMaxPerWindow || day.Val() > forgotPasswordEmailMaxPerDay {
		h.refundForgotPasswordEmailBudget(ctx, userID)
		return http.StatusTooManyRequests, "Too many verification codes requested. Please try again later."
	}
	return 0, ""
}

func (h *Handler) refundForgotPasswordEmailBudget(ctx context.Context, userID string) {
	refundCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	windowKey, dayKey := forgotPasswordEmailBudgetKeys(userID)
	if _, err := h.redis.Pipelined(refundCtx, func(p redis.Pipeliner) error {
		p.Decr(refundCtx, windowKey)
		p.Decr(refundCtx, dayKey)
		return nil
	}); err != nil {
		h.log.Warn("Forgot-password email budget refund failed", "error_class", "redis_unavailable")
	}
}

// changeSession is the verified session a credential change runs under.
type changeSession struct {
	familyID  string
	sessionID string
	epoch     string
}

// requireChangeSession reads the login family AuthRequired resolved for the
// caller's token. Challenges and proofs are bound to it, so a request without
// one is refused and never bound to a guess.
func (h *Handler) requireChangeSession(c *gin.Context) (changeSession, bool) {
	identity, grant, ok := middleware.VerifiedAccessFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgUnauthorized})
		return changeSession{}, false
	}
	return changeSession{
		familyID:  grant.FamilyID.String(),
		sessionID: identity.SID.String(),
		epoch:     middleware.TokenCredentialEpoch(c),
	}, true
}

// lockCredentialSessionTx takes the users row and then refuses a session that
// ended, or whose credentials changed, while the request waited for it.
func lockCredentialSessionTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID, epoch string) (loginfamily.UserAuthority, error) {
	user, err := lockCredentialUserTx(ctx, tx, userID)
	if err != nil {
		return loginfamily.UserAuthority{}, err
	}
	if err := credepoch.GuardFamilyTx(ctx, tx, userID.String(), epoch); err != nil {
		return loginfamily.UserAuthority{}, err
	}
	return user, nil
}

// lockPasswordChangeTx locks the account for a password change. Only the
// hardened change also refuses a session that a credential change overtook.
func (h *Handler) lockPasswordChangeTx(ctx context.Context, tx *sql.Tx, change passwordChangeExecution) (loginfamily.UserAuthority, error) {
	if h.accountRecovery == nil {
		return lockCredentialUserTx(ctx, tx, change.userID)
	}
	return lockCredentialSessionTx(ctx, tx, change.userID, change.session.epoch)
}

// SendForgotPasswordEmailCode sends a 6-digit OTP to the authenticated user's
// current primary email for the inline forgot-password flow.
// POST /api/v1/users/me/password/forgot/send-code
func (h *Handler) SendForgotPasswordEmailCode(c *gin.Context) {
	userID, err := uuid.Parse(c.GetString("user_id"))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgUnauthorized})
		return
	}
	session, ok := h.requireChangeSession(c)
	if !ok {
		return
	}
	if h.emailService == nil || h.secondaryMFA == nil || !h.secondaryMFA.SecondaryFactorAvailability().Email {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Email codes are not available on this server"})
		return
	}
	ctx := c.Request.Context()
	if status, msg := h.chargeForgotPasswordEmailBudget(ctx, userID.String()); status != 0 {
		c.JSON(status, gin.H{"error": msg})
		return
	}
	sent := false
	defer func() {
		if !sent {
			h.refundForgotPasswordEmailBudget(ctx, userID.String())
		}
	}()

	code, err := accountrecovery.GenerateSixDigitCode()
	if err != nil {
		h.respondChangePasswordError(c, err)
		return
	}
	ch, primaryEmail, err := h.createForgotPasswordEmailChallenge(ctx, userID, session, code)
	if err != nil {
		h.respondChangePasswordError(c, err)
		return
	}
	// Deliver SMTP outside the SQL transaction.
	if err := h.emailService.SendVerificationCode(primaryEmail, code); err != nil {
		h.log.Warn("Forgot-password email code delivery failed", "error_class", "smtp_send_failed")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to send verification code email"})
		return
	}
	sent = true

	c.JSON(http.StatusOK, gin.H{
		"challenge_id": ch.ID,
		"masked_email": accountrecovery.MaskEmailAddress(primaryEmail),
		"expires_at":   ch.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

// createForgotPasswordEmailChallenge stores the code for the account's current
// primary email and returns that address.
func (h *Handler) createForgotPasswordEmailChallenge(ctx context.Context, userID uuid.UUID, session changeSession, code string) (*accountrecovery.Challenge, string, error) {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", fmt.Errorf("begin forgot-password challenge: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Failed to rollback forgot-password email challenge tx", "error", rbErr)
		}
	}()
	if _, err := lockCredentialSessionTx(ctx, tx, userID, session.epoch); err != nil {
		return nil, "", err
	}
	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, userID.String(), true); err != nil {
		return nil, "", err
	}
	var primaryEmail string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(email, '') FROM users WHERE id = $1`, userID).Scan(&primaryEmail); err != nil {
		return nil, "", fmt.Errorf("read primary email: %w", err)
	}
	if strings.TrimSpace(primaryEmail) == "" {
		return nil, "", &stepUpReauthenticationError{
			status: http.StatusBadRequest,
			body:   gin.H{"error": "No primary email address is configured on this account"},
		}
	}
	codeHash := sha256.Sum256([]byte(code))
	ch, err := accountrecovery.CreateChallengeTx(ctx, tx, accountrecovery.CreateChallengeInput{
		UserID:          userID.String(),
		ActionKind:      accountrecovery.ActionPasswordForgotEmail,
		CredentialEpoch: session.epoch,
		LoginFamilyID:   session.familyID,
		CodeHash:        codeHash[:],
		DeliveryChannel: "primary_email",
		SendCount:       1,
	})
	if err != nil {
		return nil, "", err
	}
	if err := tx.Commit(); err != nil {
		return nil, "", fmt.Errorf("commit forgot-password challenge: %w", err)
	}
	return ch, primaryEmail, nil
}

// enrichSecondaryMFAPhoneOffer populates phone_mfa on a secondary_mfa_required
// response strictly after the SQL transaction has committed so PhoneSecondaryOffer
// never runs inside a transaction.
func (h *Handler) enrichSecondaryMFAPhoneOffer(ctx context.Context, userID string, body gin.H) {
	methods, ok := body["secondary_methods"].([]string)
	if !ok || !slices.Contains(methods, "phone") {
		return
	}
	phoneOffer, err := h.secondaryMFA.PhoneSecondaryOffer(ctx, userID)
	if err != nil {
		h.log.Warn("Failed to load phone secondary MFA offer", "error_class", "phone_offer")
		return
	}
	body["phone_mfa"] = phoneOffer
}

func (h *Handler) chargeAnyMFACode(c *gin.Context, userID string, codes ...string) (stepup.Charged, bool) {
	for _, code := range codes {
		if strings.TrimSpace(code) != "" {
			return h.chargeDangerousMFA(c, userID, code)
		}
	}
	return stepup.Charged{}, true
}

func (h *Handler) parseAndValidateChangePasswordRequest(c *gin.Context, req *ChangePasswordRequest) (uuid.UUID, []byte, []byte, bool) {
	if err := c.ShouldBindJSON(req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Current password, new password, and re-wrapped keys are required"})
		return uuid.Nil, nil, nil, false
	}
	if h.accountRecovery == nil {
		req.dropRecoveryFields()
	}
	if status, msg := validateChangePasswordRequest(req); status != 0 {
		c.JSON(status, gin.H{"error": msg})
		return uuid.Nil, nil, nil, false
	}
	if err := validateChangePasswordPresenceOverride(req.PresenceOverride); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid presence_override"})
		return uuid.Nil, nil, nil, false
	}
	if err := validateChangePasswordSyncDomains(req.SyncDomains); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid sync_domains"})
		return uuid.Nil, nil, nil, false
	}
	wrappedKeyBytes, err := base64.StdEncoding.DecodeString(req.WrappedPrivateKey)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid wrapped_private_key format"})
		return uuid.Nil, nil, nil, false
	}
	saltBytes, err := base64.StdEncoding.DecodeString(req.KeyDerivationSalt)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid key_derivation_salt format"})
		return uuid.Nil, nil, nil, false
	}
	userID, _ := c.Get("user_id")
	parsedUID, parseErr := uuid.Parse(fmt.Sprint(userID))
	if parseErr != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgUnauthorized})
		return uuid.Nil, nil, nil, false
	}
	return parsedUID, wrappedKeyBytes, saltBytes, true
}

// checkPreTxSecondaryPhone checks a phone secondary factor strictly outside any
// SQL transaction, because the check calls the phone provider.
func (h *Handler) checkPreTxSecondaryPhone(c *gin.Context, userID uuid.UUID, epoch string, req ChangePasswordRequest) (verified, ok bool) {
	if h.secondaryMFA == nil || req.SecondaryMFA == nil || normalizeFactorMethod(req.SecondaryMFA.Method) != "phone" {
		return false, true
	}
	verified, err := h.secondaryMFA.CheckPhoneSecondaryMFA(c.Request.Context(), userID.String(), req.SecondaryChallengeID, epoch, req.SecondaryMFA.Code)
	if err != nil {
		h.log.Error("Phone secondary verification failed", "error_class", "phone_check")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgMFAVerificationFailed})
		return false, false
	}
	return verified, true
}

func (h *Handler) checkRiskyDeviceForPasswordChangeTx(
	ctx context.Context,
	tx *sql.Tx,
	change passwordChangeExecution,
	primaryMethod string,
) error {
	status, body, cause := h.handleRiskyDeviceSecondaryMFATx(ctx, tx, secondaryMFAInput{
		userID:        change.userID,
		session:       change.session,
		action:        accountrecovery.ActionPasswordChangeSecondary,
		consumed:      consumedFactors(primaryMethod),
		challengeID:   change.secondaryChallengeID,
		credential:    change.secondaryMFA,
		phoneVerified: change.phoneVerified,
	})
	if status == 0 {
		return nil
	}
	return &stepUpReauthenticationError{status: status, body: body, cause: cause}
}

func consumedFactors(methods ...string) []string {
	return slices.DeleteFunc(methods, func(m string) bool { return m == "" })
}

func (h *Handler) deviceIsRisky(c *gin.Context, userID uuid.UUID, session changeSession) bool {
	risk, err := accountrecovery.AssessDeviceRisk(c.Request.Context(), h.db, accountrecovery.DeviceSignal{
		UserID:         userID.String(),
		RefreshTokenID: session.sessionID,
		MachineID:      strings.TrimSpace(c.GetHeader("X-Machine-ID")),
		IPAddress:      c.ClientIP(),
		UserAgent:      c.Request.UserAgent(),
	})
	if err != nil {
		h.log.Warn("Device risk check failed closed", "error_class", "risk_db_error")
		return true
	}
	return risk.Risky
}

// verifyFactorTx judges an inline factor and returns the factor that matched,
// or "" for a wrong code. A busy backup-code check returns its cause, so the
// caller can refund the charge once the transaction has ended.
func (h *Handler) verifyFactorTx(ctx context.Context, tx *sql.Tx, userID string, purpose stepup.Purpose, code string) (string, int, gin.H, error) {
	if h.mfaVerifier == nil {
		h.log.Error("MFA verifier is not configured for MFA-enabled user")
		return "", http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
	}
	valid, method, err := h.mfaVerifier.VerifyCodeWithMethodTx(ctx, tx, userID, purpose, code)
	if stepup.IsBusy(err) {
		busy := stepup.BusyError(err)
		return "", busy.Status, busy.Body, err
	}
	if err != nil {
		h.log.Error("MFA verification error during reauthentication", "error", err)
		return "", http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
	}
	if !valid {
		return "", 0, nil, nil
	}
	return method, 0, nil, nil
}

type supplementalMFAInput struct {
	userID        uuid.UUID
	session       changeSession
	primaryMethod string
	supp          *SupplementalMFACredential
}

func (h *Handler) verifySupplementalMFATx(ctx context.Context, tx *sql.Tx, in supplementalMFAInput) (string, int, gin.H, error) {
	method := normalizeFactorMethod(in.supp.Method)
	switch method {
	case "totp", "webauthn":
		if hasFactorFamilyConflict(consumedFactors(in.primaryMethod), method) {
			return "", http.StatusForbidden, gin.H{"error": errMsgSupplementalSameFamily}, nil
		}
		used, status, body, cause := h.verifyFactorTx(ctx, tx, in.userID.String(), stepup.PurposePasswordForgotSupplemental, in.supp.Code)
		if status != 0 {
			return "", status, body, cause
		}
		if used == "" {
			return "", http.StatusForbidden, gin.H{"error": "Invalid supplemental MFA code"}, nil
		}
		// Judge the factor that matched, not the method the caller named.
		if hasFactorFamilyConflict(consumedFactors(in.primaryMethod), used) {
			return "", http.StatusForbidden, gin.H{"error": errMsgSupplementalSameFamily}, nil
		}
		return used, 0, nil, nil
	case "email_code":
		return h.verifySupplementalEmailCodeTx(ctx, tx, in)
	case "sso_reauth":
		return h.verifySupplementalSSOReauthTx(ctx, tx, in)
	default:
		return "", http.StatusBadRequest, gin.H{"error": "Invalid supplemental_mfa.method"}, nil
	}
}

func (h *Handler) verifySupplementalEmailCodeTx(ctx context.Context, tx *sql.Tx, in supplementalMFAInput) (string, int, gin.H, error) {
	target := challengeRef{id: in.supp.ChallengeID, userID: in.userID.String(), action: accountrecovery.ActionPasswordForgotEmail}
	if _, status, body := h.loadSessionChallengeTx(ctx, tx, target, in.session, errMsgInvalidVerificationCode); status != 0 {
		return "", status, body, nil
	}
	if status, body := h.verifyChallengeCodeTx(ctx, tx, target, in.supp.Code, errMsgInvalidVerificationCode); status != 0 {
		return "", status, body, nil
	}
	return "email_code", 0, nil, nil
}

// verifySupplementalSSOReauthTx accepts a provider sign-in only from an account
// that has no usable password login. Everyone else proves their own factor.
func (h *Handler) verifySupplementalSSOReauthTx(ctx context.Context, tx *sql.Tx, in supplementalMFAInput) (string, int, gin.H, error) {
	var passwordLoginDisabled bool
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(password_login_disabled, FALSE) FROM users WHERE id = $1`, in.userID).Scan(&passwordLoginDisabled); err != nil {
		h.log.Error("Password login preference read failed", "error", err)
		return "", http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
	}
	if !auth.EffectivePasswordLoginDisabled(h.instanceType, passwordLoginDisabled) {
		return "", http.StatusForbidden, gin.H{
			"error": "SSO re-authentication is only available to accounts without password sign-in",
			"code":  "sso_reauth_not_allowed",
		}, nil
	}
	provider, ok, err := accountrecovery.SpendSSOReauthProofTx(ctx, tx, accountrecovery.SpendSSOReauthInput{
		Token:           in.supp.SSOReauthToken,
		UserID:          in.userID.String(),
		Purpose:         accountrecovery.SSOReauthPurposePasswordChange,
		CredentialEpoch: in.session.epoch,
		LoginFamilyID:   in.session.familyID,
	})
	if err != nil {
		h.log.Error("SSO reauth proof check failed", "error", err)
		return "", http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
	}
	if !ok {
		return "", http.StatusForbidden, gin.H{"error": "Invalid or expired SSO re-authentication proof"}, nil
	}
	return "sso_reauth:" + provider, 0, nil, nil
}

// challengeRef names one account_change_challenges row.
type challengeRef struct {
	id     string
	userID string
	action accountrecovery.ActionKind
}

func isChallengeValidForSession(ch *accountrecovery.Challenge, session changeSession) bool {
	return ch.Usable() == nil &&
		subtle.ConstantTimeCompare([]byte(ch.CredentialEpoch), []byte(session.epoch)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ch.LoginFamilyID), []byte(session.familyID)) == 1
}

// loadSessionChallengeTx locks a challenge and refuses one that is spent, or
// that belongs to another session.
func (h *Handler) loadSessionChallengeTx(ctx context.Context, tx *sql.Tx, ref challengeRef, session changeSession, userErrMsg string) (*accountrecovery.Challenge, int, gin.H) {
	if _, err := uuid.Parse(ref.id); err != nil {
		return nil, http.StatusForbidden, gin.H{"error": userErrMsg}
	}
	ch, err := accountrecovery.LoadChallengeForUpdateTx(ctx, tx, ref.id, ref.userID, ref.action)
	if err != nil {
		status, body := h.challengeFailure(err, userErrMsg)
		return nil, status, body
	}
	if !isChallengeValidForSession(ch, session) {
		return nil, http.StatusForbidden, gin.H{"error": userErrMsg}
	}
	return ch, 0, nil
}

// challengeFailure answers a refused challenge or code with 403 and a fault
// with 500. It returns 0 for no error.
func (h *Handler) challengeFailure(err error, userErrMsg string) (int, gin.H) {
	if err == nil {
		return 0, nil
	}
	if accountrecovery.IsChallengeRefusal(err) {
		return http.StatusForbidden, gin.H{"error": userErrMsg}
	}
	h.log.Error("Account change challenge failed", "error", err)
	return http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}
}

// refuseFactorTx counts a wrong factor on its challenge and ends the
// transaction with only that count stored.
func (h *Handler) refuseFactorTx(ctx context.Context, tx *sql.Tx, ref challengeRef, userErrMsg string) (int, gin.H) {
	return h.challengeFailure(accountrecovery.RefuseFactorTx(ctx, tx, ref.id, ref.userID, ref.action), userErrMsg)
}

// verifyChallengeCodeTx checks and spends the code a challenge itself holds.
func (h *Handler) verifyChallengeCodeTx(ctx context.Context, tx *sql.Tx, ref challengeRef, code, userErrMsg string) (int, gin.H) {
	sum := sha256.Sum256([]byte(strings.TrimSpace(code)))
	err := accountrecovery.VerifyAndConsumeChallengeTx(ctx, tx, ref.id, ref.userID, ref.action, sum[:])
	if errors.Is(err, accountrecovery.ErrChallengeInvalidCode) || errors.Is(err, accountrecovery.ErrChallengeExhausted) {
		return h.refuseFactorTx(ctx, tx, ref, userErrMsg)
	}
	return h.challengeFailure(err, userErrMsg)
}

type secondaryMFAInput struct {
	userID        uuid.UUID
	session       changeSession
	action        accountrecovery.ActionKind
	consumed      []string
	challengeID   string
	credential    *SecondaryMFACredential
	phoneVerified bool
	// required names the one factor account recovery also demands. Empty when
	// any other factor will do.
	required string
}

// handleRiskyDeviceSecondaryMFATx checks the second factor a risky device owes,
// or issues the challenge for it. A status other than 0 ends the request.
func (h *Handler) handleRiskyDeviceSecondaryMFATx(ctx context.Context, tx *sql.Tx, in secondaryMFAInput) (int, gin.H, error) {
	if in.credential == nil || strings.TrimSpace(in.challengeID) == "" {
		status, body := h.issueSecondaryMFAChallengeTx(ctx, tx, in)
		return status, body, nil
	}
	ref := challengeRef{id: in.challengeID, userID: in.userID.String(), action: in.action}
	ch, status, body := h.loadSessionChallengeTx(ctx, tx, ref, in.session, errMsgInvalidSecondaryChallenge)
	if status != 0 {
		return status, body, nil
	}
	method := normalizeFactorMethod(in.credential.Method)
	if !slices.Contains(ch.AllowedSecondaryMethods, method) || (in.required != "" && method != in.required) {
		return http.StatusForbidden, gin.H{"error": errMsgInvalidSecondaryChallenge}, nil
	}

	verified := false
	switch method {
	case "backup_email":
		status, body = h.verifyChallengeCodeTx(ctx, tx, ref, in.credential.Code, errMsgInvalidSecondaryCode)
		return status, body, nil
	case "phone":
		var err error
		if verified, err = h.spendPhoneApprovalTx(ctx, tx, ref, in); err != nil {
			h.log.Error("Phone secondary approval could not be spent", "error", err)
			return http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
		}
	case "totp", "webauthn":
		used, status, body, cause := h.verifyFactorTx(ctx, tx, ref.userID, stepup.PurposePasswordChangeSecondary, in.credential.Code)
		if status != 0 {
			return status, body, cause
		}
		verified = used != "" && !hasFactorFamilyConflict(in.consumed, used)
	default:
		return http.StatusBadRequest, gin.H{"error": errMsgInvalidSecondaryMethod}, nil
	}
	if !verified {
		status, body = h.refuseFactorTx(ctx, tx, ref, errMsgInvalidSecondaryCode)
		return status, body, nil
	}
	status, body = h.challengeFailure(accountrecovery.ConsumeChallengeTx(ctx, tx, ref.id, ref.userID, ref.action), errMsgInvalidSecondaryChallenge)
	return status, body, nil
}

// spendPhoneApprovalTx reports whether a phone code that the provider approved
// for this challenge was still unused.
func (h *Handler) spendPhoneApprovalTx(ctx context.Context, tx *sql.Tx, ref challengeRef, in secondaryMFAInput) (bool, error) {
	if !in.phoneVerified {
		return false, nil
	}
	return h.secondaryMFA.ConsumePhoneSecondaryTx(ctx, tx, ref.userID, ref.id, in.session.epoch)
}

func hasFactorFamilyConflict(consumed []string, candidate string) bool {
	family := accountrecovery.CanonicalFactorFamily(candidate)
	return slices.ContainsFunc(consumed, func(c string) bool { return accountrecovery.CanonicalFactorFamily(c) == family })
}

// issueSecondaryMFAChallengeTx offers the factors the caller has not used yet.
// It returns the proofs of this request, stores the challenge and commits, so
// the caller sends the same proofs again with the second factor. A caller with
// no other factor goes on (0). One whose only other factor is still maturing is
// refused.
func (h *Handler) issueSecondaryMFAChallengeTx(ctx context.Context, tx *sql.Tx, in secondaryMFAInput) (int, gin.H) {
	fail := func(err error) (int, gin.H) {
		h.log.Error("Failed to issue the secondary MFA challenge", "error", err)
		return http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}
	}
	if h.secondaryMFA == nil {
		return fail(errors.New("secondary MFA checker is not configured"))
	}
	factors, err := accountrecovery.LoadSecondaryFactorsTx(ctx, tx, in.userID.String(), h.secondaryMFA.SecondaryFactorAvailability())
	if err != nil {
		return fail(err)
	}
	available, waiting := factors.Offer(in.consumed)
	if in.required != "" {
		waiting = !slices.Contains(available, in.required)
		available = []string{in.required}
	}
	if waiting {
		return http.StatusForbidden, gin.H{
			"code":  errCodeSecondaryMFANotReady,
			"error": "Your verification methods changed too recently. Try again from a device you use regularly, or wait up to three days.",
		}
	}
	if len(available) == 0 {
		h.emitRiskyDeviceEvent(ctx, securityevent.OutcomeDegraded, securityevent.ReasonRiskyDeviceSecondaryMFAExhausted)
		return 0, nil
	}

	primaryUsed := ""
	if len(in.consumed) > 0 {
		primaryUsed = in.consumed[0]
	}
	if err := accountrecovery.ReturnFactorsTx(ctx, tx); err != nil {
		return fail(err)
	}
	ch, err := accountrecovery.CreateChallengeTx(ctx, tx, accountrecovery.CreateChallengeInput{
		UserID:                  in.userID.String(),
		ActionKind:              in.action,
		CredentialEpoch:         in.session.epoch,
		LoginFamilyID:           in.session.familyID,
		PrimaryMethod:           primaryUsed,
		AllowedSecondaryMethods: available,
		PrimaryVerified:         primaryUsed != "",
	})
	if err != nil {
		return fail(err)
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	h.emitRiskyDeviceEvent(ctx, securityevent.OutcomeDenied, securityevent.ReasonRiskyDeviceSecondaryMFATriggered)

	body := gin.H{
		"code":                   errCodeSecondaryMFARequired,
		"error":                  "Additional verification is required on this device.",
		"secondary_challenge_id": ch.ID,
		"secondary_methods":      available,
		"webauthn_purpose":       string(stepup.PurposePasswordChangeSecondary),
		"backup_emails":          factors.BackupEmails,
		"phone_mfa":              nil,
	}
	h.enrichSecondaryMFAPhoneOffer(ctx, in.userID.String(), body)
	return http.StatusForbidden, body
}

func (h *Handler) emitRiskyDeviceEvent(ctx context.Context, outcome securityevent.Outcome, reason securityevent.ReasonCode) {
	h.emitSecurityEvent(ctx, securityevent.Event{
		EventType:     securityevent.EventSecurityControl,
		Outcome:       outcome,
		Severity:      securityevent.SeverityMedium,
		ReasonCode:    reason,
		AuthMethod:    securityevent.AuthPassword,
		RouteTemplate: securityevent.RouteUserPasswordChange,
	})
}

// announceRecoveryWindow records an opened recovery window and tells the
// addresses the account had before the change.
func (h *Handler) announceRecoveryWindow(ctx context.Context, recipients []string) {
	h.emitSecurityEvent(ctx, securityevent.Event{
		EventType:     securityevent.EventSecurityControl,
		Outcome:       securityevent.OutcomeSuccess,
		Severity:      securityevent.SeverityMedium,
		ReasonCode:    securityevent.ReasonRecoveryEligibleOpened,
		AuthMethod:    securityevent.AuthPassword,
		RouteTemplate: securityevent.RouteUserPasswordChange,
	})
	h.accountRecovery.NotifyRecoveryWindowOpened(ctx, accountrecovery.NoticeInput{Recipients: recipients, ChangeKind: "password"})
}

type forgotPasswordExecInput struct {
	c               *gin.Context
	parsedUID       uuid.UUID
	req             ChangePasswordRequest
	credential      splitcredential.Change
	wrappedKeyBytes []byte
	saltBytes       []byte
	publicKeyBytes  []byte
	charge          stepup.Charged
	session         changeSession
	phoneVerified   bool
	risky           bool
	isReset         bool
}

// handleForgotPasswordChange executes Mode 2 (forgot_password: true, e2ee_reset: false)
// and Mode 3 (forgot_password: true, e2ee_reset: true).
func (h *Handler) handleForgotPasswordChange(
	c *gin.Context,
	parsedUID uuid.UUID,
	req ChangePasswordRequest,
	wrappedKeyBytes, saltBytes []byte,
) {
	ctx := c.Request.Context()
	if !h.HasAccountRecovery() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgPasswordChangeUnavailable})
		return
	}
	session, ok := h.requireChangeSession(c)
	if !ok {
		return
	}

	var publicKeyBytes []byte
	if req.E2EEReset {
		publicKeyBytes, ok = h.validateForgotPasswordResetInput(c, parsedUID, req.PublicKey)
		if !ok {
			return
		}
	}

	if err := auth.CheckNewPassword(req.CredentialDescriptor, req.NewPassword); err != nil {
		auth.WriteNewPasswordError(c, err)
		return
	}
	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		h.log.Error("Failed to hash new password", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
		return
	}

	credential, ok := h.checkedCredentialChange(c, parsedUID, &req, newHash, saltBytes)
	if !ok {
		return
	}

	suppCode, secCode := forgotPasswordMFACodes(req)
	charge, ok := h.chargeAnyMFACode(c, parsedUID.String(), req.MFACode, suppCode, secCode)
	if !ok {
		return
	}

	phoneVerified, ok := h.checkPreTxSecondaryPhone(c, parsedUID, session.epoch, req)
	if !ok {
		return
	}

	execIn := forgotPasswordExecInput{
		c:               c,
		parsedUID:       parsedUID,
		req:             req,
		credential:      credential,
		wrappedKeyBytes: wrappedKeyBytes,
		saltBytes:       saltBytes,
		publicKeyBytes:  publicKeyBytes,
		charge:          charge,
		session:         session,
		phoneVerified:   phoneVerified,
		// A provider can return a proof from a sign-in the browser already had, so
		// it never stands alone where the account has another factor.
		risky:   h.deviceIsRisky(c, parsedUID, session) || normalizeFactorMethod(req.SupplementalMFA.Method) == "sso_reauth",
		isReset: req.E2EEReset,
	}

	if !req.E2EEReset {
		h.executeForgotPasswordTx(execIn)
		return
	}
	if h.presenceHistory == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedChangePassword})
		return
	}
	err = h.presenceHistory.WithReadySenderMode(ctx, parsedUID, presencehistory.ForcedSecurityClear, func() error {
		h.executeForgotPasswordTx(execIn)
		return nil
	})
	if err != nil && !c.Writer.Written() {
		h.respondPresenceWriterFailure(c, errMsgFailedChangePassword, err)
	}
}

func (h *Handler) validateForgotPasswordResetInput(c *gin.Context, parsedUID uuid.UUID, encodedPubKey string) ([]byte, bool) {
	publicKeyBytes, err := base64.StdEncoding.DecodeString(encodedPubKey)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid public_key format"})
		return nil, false
	}
	if err := auth.ValidateE2EEPublicKey(publicKeyBytes); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return nil, false
	}
	// Pre-check authority binding before spending any factor (matches ReplaceMyKeys).
	if errors.Is(preCheckBinding(c.Request.Context(), h.db, parsedUID.String()), keystatus.ErrBound) {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgAuthorityKeyBound, "code": errCodeAuthorityKeyBound})
		return nil, false
	}
	return publicKeyBytes, true
}

func forgotPasswordMFACodes(req ChangePasswordRequest) (string, string) {
	var suppCode, secCode string
	if req.SupplementalMFA != nil {
		suppCode = req.SupplementalMFA.Code
	}
	if req.SecondaryMFA != nil {
		secCode = req.SecondaryMFA.Code
	}
	return suppCode, secCode
}

func (h *Handler) executeForgotPasswordTx(in forgotPasswordExecInput) {
	ctx := in.c.Request.Context()
	fenceOp, fenceOK := h.beginCredentialFence(in.c, in.parsedUID.String(), errMsgFailedChangePassword)
	if !fenceOK {
		return
	}

	tx, err := h.beginForgotPasswordTx(ctx, in.isReset)
	if err != nil {
		fenceOp.Rollback(ctx)
		h.log.Error("Failed to begin forgot-password tx", "error", err, "is_reset", in.isReset)
		in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Failed to rollback forgot-password tx", "error", rbErr)
		}
	}()
	if in.isReset {
		defer h.rollbackKeyReplacement(tx)
	}

	userAuthority, ok := h.guardForgotPasswordTx(in, tx, fenceOp)
	if !ok {
		return
	}
	mfaVerified, ok := h.verifyForgotPasswordFactorsTx(in, tx, fenceOp)
	if !ok {
		return
	}

	owners, err := rotateCredentialFamiliesTx(ctx, tx, in.parsedUID, userAuthority, fenceOp)
	if err != nil {
		fenceOp.Rollback(ctx)
		if in.isReset {
			h.respondKeyReplacementReauthenticationFailure(in.c, err)
		} else {
			h.respondChangePasswordError(in.c, err)
		}
		return
	}

	res, ok := h.applyForgotPasswordMutationsTx(in, tx, fenceOp)
	if !ok {
		return
	}
	if !h.commitForgotPasswordTx(in, tx, res.forcedClear, fenceOp, owners) {
		return
	}
	h.finalizeForgotPasswordSuccess(in, mfaVerified, res, fenceOp.NewEpochValue())
}

func (h *Handler) beginForgotPasswordTx(ctx context.Context, isReset bool) (*sql.Tx, error) {
	if !isReset {
		return h.db.BeginTx(ctx, nil)
	}
	tx, err := h.presenceHistory.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	if tx == nil {
		return nil, errors.New("presence history returned nil transaction")
	}
	return tx, nil
}

func (h *Handler) guardForgotPasswordTx(in forgotPasswordExecInput, tx *sql.Tx, fenceOp *credepoch.Op) (loginfamily.UserAuthority, bool) {
	ctx := in.c.Request.Context()
	userAuthority, err := lockCredentialSessionTx(ctx, tx, in.parsedUID, in.session.epoch)
	if err != nil {
		fenceOp.Rollback(ctx)
		h.respondChangePasswordError(in.c, err)
		return loginfamily.UserAuthority{}, false
	}
	if in.isReset {
		if err := keystatus.RefuseIfBoundTx(ctx, tx, in.parsedUID.String()); err != nil {
			fenceOp.Rollback(ctx)
			if errors.Is(err, keystatus.ErrBound) {
				in.c.JSON(http.StatusConflict, gin.H{"error": errMsgAuthorityKeyBound, "code": errCodeAuthorityKeyBound})
				return loginfamily.UserAuthority{}, false
			}
			h.log.Error("Failed to read key binding before forgot-password reset", "error_class", "key_binding")
			in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
			return loginfamily.UserAuthority{}, false
		}
	}
	err = accountrecovery.EnforceChangeAllowedTx(ctx, tx, in.parsedUID.String(), true)
	if err == nil {
		err = accountrecovery.MarkFactorsTx(ctx, tx)
	}
	if err != nil {
		fenceOp.Rollback(ctx)
		h.respondChangePasswordError(in.c, err)
		return loginfamily.UserAuthority{}, false
	}
	return userAuthority, true
}

func (h *Handler) verifyForgotPasswordFactorsTx(in forgotPasswordExecInput, tx *sql.Tx, fenceOp *credepoch.Op) (mfaVerified, ok bool) {
	ctx := in.c.Request.Context()
	primaryMethod, status, body, cause := h.verifyMFAWithLockedUser(
		ctx, tx, in.parsedUID.String(), stepup.PurposePasswordChange, in.req.MFACode, in.charge.Made(),
	)
	suppMethod := ""
	if status == 0 {
		suppMethod, status, body, cause = h.verifySupplementalMFATx(ctx, tx, supplementalMFAInput{
			userID:        in.parsedUID,
			session:       in.session,
			primaryMethod: primaryMethod,
			supp:          in.req.SupplementalMFA,
		})
	}
	required := ""
	if status == 0 {
		required, status, body = h.recoveryFactorOwedTx(ctx, tx, in.parsedUID.String(), consumedFactors(primaryMethod, suppMethod))
	}
	if status == 0 && (in.risky || required != "") {
		status, body, cause = h.handleRiskyDeviceSecondaryMFATx(ctx, tx, secondaryMFAInput{
			userID:        in.parsedUID,
			session:       in.session,
			action:        accountrecovery.ActionPasswordForgotSecondary,
			consumed:      consumedFactors(primaryMethod, suppMethod),
			challengeID:   in.req.SecondaryChallengeID,
			credential:    in.req.SecondaryMFA,
			phoneVerified: in.phoneVerified,
			required:      required,
		})
	}
	if status == 0 {
		return primaryMethod != "", true
	}
	// End the transaction before the Redis refund. One that already stored its
	// refusal or challenge is committed.
	if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
		h.log.Error("Failed to rollback forgot-password tx", "error", rbErr)
	}
	fenceOp.Rollback(ctx)
	if !h.answerBusyStepUp(in.c, cause, in.charge) {
		in.c.JSON(status, body)
	}
	return false, false
}

// recoveryFactorOwedTx returns the factor that account recovery demands from this
// account and the caller has not proved. A signed-in reset by mailbox code must
// not accept less than the signed-out one does.
func (h *Handler) recoveryFactorOwedTx(ctx context.Context, tx *sql.Tx, userID string, consumed []string) (string, int, gin.H) {
	methods, err := h.secondaryMFA.RecoveryPolicyTx(ctx, tx, userID)
	if err != nil {
		h.log.Error("Account recovery refuses this account, so the forgot-password change does too", "error", err)
		return "", http.StatusServiceUnavailable, gin.H{"error": errMsgPasswordChangeUnavailable}
	}
	var owed []string
	for _, m := range methods {
		if m == "sms" {
			m = "phone"
		}
		if !hasFactorFamilyConflict(consumed, m) {
			owed = append(owed, m)
		}
	}
	switch len(owed) {
	case 0:
		return "", 0, nil
	case 1:
		return owed[0], 0, nil
	default:
		return "", http.StatusForbidden, gin.H{
			"code":  "account_recovery_required",
			"error": "This account needs more verification than this page can check. Sign out and use account recovery.",
		}
	}
}

type forgotPasswordMutationResult struct {
	domainVersions          map[string]int
	presenceOverrideVersion int
	recoveryRes             accountrecovery.OpenWindowResult
	forcedClear             presencehistory.ForcedClearResult
}

func (h *Handler) applyForgotPasswordMutationsTx(
	in forgotPasswordExecInput,
	tx *sql.Tx,
	fenceOp *credepoch.Op,
) (forgotPasswordMutationResult, bool) {
	var res forgotPasswordMutationResult
	ctx := in.c.Request.Context()
	trigger := accountrecovery.TriggerForgotPasswordChange
	if in.isReset {
		trigger = accountrecovery.TriggerForgotPasswordReset
	}
	var err error
	res.recoveryRes, err = accountrecovery.OpenRecoveryWindowTx(ctx, tx, accountrecovery.OpenWindowInput{
		UserID:      in.parsedUID.String(),
		TriggerKind: trigger,
	})
	if err != nil {
		fenceOp.Rollback(ctx)
		h.log.Error("Failed to open recovery window on forgot-password change", "error", err, "is_reset", in.isReset)
		in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
		return res, false
	}

	// Before the key material: the write judges the account key generation, which
	// a reset replaces.
	if err := splitcredential.WriteTx(ctx, tx, in.parsedUID, in.credential); err != nil {
		fenceOp.Rollback(ctx)
		h.respondChangePasswordError(in.c, err)
		return res, false
	}

	var ok bool
	if in.isReset {
		res.forcedClear, ok = h.applyForgotPasswordResetTx(in, tx, fenceOp)
	} else {
		res.domainVersions, res.presenceOverrideVersion, ok = h.applyForgotPasswordRewrapTx(in, tx, fenceOp)
	}
	if !ok {
		return res, false
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`,
		in.parsedUID,
	); err != nil {
		fenceOp.Rollback(ctx)
		h.log.Error("Failed to revoke refresh tokens", "error", err, "is_reset", in.isReset)
		in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
		return res, false
	}
	return res, true
}

func (h *Handler) applyForgotPasswordRewrapTx(
	in forgotPasswordExecInput,
	tx *sql.Tx,
	fenceOp *credepoch.Op,
) (map[string]int, int, bool) {
	ctx := in.c.Request.Context()
	domainVersions, err := rotateAllPasswordSyncDomains(ctx, tx, in.parsedUID, in.req.SyncDomains)
	if err != nil {
		fenceOp.Rollback(ctx)
		h.respondChangePasswordError(in.c, err)
		return nil, 0, false
	}
	presenceOverrideVersion, err := rotatePasswordPresenceOverride(ctx, tx, in.parsedUID, in.req.PresenceOverride)
	if err != nil {
		fenceOp.Rollback(ctx)
		h.respondChangePasswordError(in.c, err)
		return nil, 0, false
	}
	if err := rotateLinkPreviewPolicy(ctx, tx, in.parsedUID, in.req.SyncDomains, domainVersions); err != nil {
		fenceOp.Rollback(ctx)
		h.respondChangePasswordError(in.c, err)
		return nil, 0, false
	}
	if err := rotateConnectionVault(ctx, tx, in.parsedUID, in.req.SyncDomains, domainVersions); err != nil {
		fenceOp.Rollback(ctx)
		h.respondChangePasswordError(in.c, err)
		return nil, 0, false
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE user_keys SET wrapped_private_key = $1, key_derivation_salt = $2,
		 key_derivation_alg = $3, updated_at = NOW() WHERE user_id = $4`,
		in.wrappedKeyBytes, in.saltBytes, in.credential.KeyDerivationAlg, in.parsedUID,
	); err != nil {
		fenceOp.Rollback(ctx)
		h.log.Error("Failed to update E2EE keys", "error", err)
		in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
		return nil, 0, false
	}
	return domainVersions, presenceOverrideVersion, true
}

func (h *Handler) applyForgotPasswordResetTx(
	in forgotPasswordExecInput,
	tx *sql.Tx,
	fenceOp *credepoch.Op,
) (presencehistory.ForcedClearResult, bool) {
	ctx := in.c.Request.Context()
	forcedClear, err := h.presenceHistory.BeginForcedSecurityClear(ctx, tx, in.parsedUID)
	if err != nil {
		fenceOp.Rollback(ctx)
		h.log.Error("Failed to prepare forced Custom Status clear", "error_class", "prepare")
		in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
		return forcedClear, false
	}
	if err := replaceKeyMaterialTx(tx, in.parsedUID.String(), in.wrappedKeyBytes, in.saltBytes, in.credential.KeyDerivationAlg, in.publicKeyBytes); err != nil {
		fenceOp.Rollback(ctx)
		h.log.Error("Failed to replace E2EE key material on forgot-password reset", "error_class", "key_material")
		in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
		return forcedClear, false
	}
	// Delete stale password-derived sync domain rows that cannot be decrypted after E2EE reset.
	for _, stmt := range []string{
		`DELETE FROM user_preferences WHERE user_id = $1`,
		`DELETE FROM saved_gifs WHERE user_id = $1`,
		`DELETE FROM friend_organization WHERE user_id = $1`,
		`DELETE FROM link_preview_policies WHERE user_id = $1`,
		`DELETE FROM connection_vaults WHERE user_id = $1`,
	} {
		if _, err := tx.ExecContext(ctx, stmt, in.parsedUID); err != nil {
			fenceOp.Rollback(ctx)
			h.log.Error("Failed to clear stale password-derived sync domain", "error_class", "sync_domain_clear")
			in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
			return forcedClear, false
		}
	}
	return forcedClear, true
}

func (h *Handler) commitForgotPasswordTx(
	in forgotPasswordExecInput,
	tx *sql.Tx,
	forcedClear presencehistory.ForcedClearResult,
	fenceOp *credepoch.Op,
	owners []loginfamily.DeliveryOwner,
) bool {
	if in.isReset {
		return h.completeKeyReplacementClear(in.c, tx, forcedClear, fenceOp, owners)
	}
	ctx := in.c.Request.Context()
	if commitErr := tx.Commit(); commitErr != nil {
		detachCtx := context.WithoutCancel(ctx)
		settleCredentialFence(detachCtx, fenceOp, errors.Join(errCommitAmbiguous, commitErr))
		h.closeCredentialFamilies(detachCtx, owners)
		h.log.Error("Forgot-password rewrap commit failed", "error", commitErr)
		in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
		return false
	}
	detachCtx := context.WithoutCancel(ctx)
	settleCredentialFence(detachCtx, fenceOp, nil)
	h.closeCredentialFamilies(detachCtx, owners)
	return true
}

func (h *Handler) finalizeForgotPasswordSuccess(
	in forgotPasswordExecInput,
	mfaVerified bool,
	res forgotPasswordMutationResult,
	newEpoch string,
) {
	ctx := in.c.Request.Context()
	if mfaVerified {
		h.clearDangerousMFA(in.c, in.parsedUID.String())
	}
	h.announceRecoveryWindow(ctx, res.recoveryRes.NoticeRecipients)

	var resp gin.H
	if in.isReset {
		resp = gin.H{
			"message": "Password changed and encryption keys reset. Encrypted message history was reset.",
		}
	} else {
		resp = gin.H{
			"message":                   "Password changed successfully",
			"presence_override_version": res.presenceOverrideVersion,
		}
		if in.req.SyncDomains != nil {
			resp["sync_domain_versions"] = res.domainVersions
		}
	}
	h.appendContinuationPair(in.c, resp, in.parsedUID.String(), newEpoch)
	in.c.JSON(http.StatusOK, resp)
}
