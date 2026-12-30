package users

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// SecondaryMFAChecker is the secondary-factor surface this package needs
// without importing internal/mfa. *mfa.Handler satisfies this interface.
type SecondaryMFAChecker interface {
	VerifyCodeWithMethodTx(ctx context.Context, tx *sql.Tx, userID string, purpose stepup.Purpose, code string) (verified bool, method string, err error)
	CheckPhoneSecondaryMFA(ctx context.Context, userID, challengeID, credEpoch, code string) (bool, error)
	PhoneSecondaryOffer(ctx context.Context, userID string) (*auth.PhoneMFAOffer, error)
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

// HasAccountRecovery reports whether account recovery enforcement is wired.
func (h *Handler) HasAccountRecovery() bool {
	return h.accountRecovery != nil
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
		return
	}
	if h.accountRecovery != nil && h.accountRecovery.Events() != nil {
		h.accountRecovery.Events().Emit(ctx, ev)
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
	forgotPasswordEmailMaxPerWindow = 5
	forgotPasswordEmailWindow       = 15 * time.Minute
	forgotPasswordEmailTTL          = 10 * time.Minute

	errCodePostRecoveryCooldown     = "post_recovery_cooldown"
	errCodeAccountRecoveryInProg    = "account_recovery_in_progress"
	errCodeSecondaryMFARequired     = "secondary_mfa_required"
	errMsgPasswordChangeUnavailable = "Password change is temporarily unavailable"
	errMsgInvalidVerificationCode   = "Invalid or expired verification code"
	errMsgInvalidSecondaryChallenge = "Invalid or expired secondary challenge"
)

type recoveryStateError struct {
	cause error
}

func (e *recoveryStateError) Error() string { return e.cause.Error() }
func (e *recoveryStateError) Unwrap() error { return e.cause }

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
		return http.StatusBadRequest, "Invalid secondary_mfa.method"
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
	case "totp", "webauthn", "phone":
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

// canonicalFactorFamily collapses backup_code into the totp family so a user
// cannot satisfy two distinct steps with the same authenticator enrollment.
func canonicalFactorFamily(raw string) string {
	m := normalizeFactorMethod(raw)
	if m == "backup_code" {
		return "totp"
	}
	return m
}

func maskEmailAddress(email string) string {
	trimmed := strings.TrimSpace(email)
	at := strings.IndexByte(trimmed, '@')
	if at <= 0 || at >= len(trimmed)-1 {
		return "***"
	}
	local := trimmed[:at]
	domain := trimmed[at+1:]
	if len(local) == 1 {
		return "***@" + domain
	}
	return local[:1] + "***@" + domain
}

func generateSixDigitCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("generate verification code: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func forgotPasswordEmailBudgetKey(userID string) string {
	return "account_recovery:pwd_forgot_email:" + userID
}

// chargeForgotPasswordEmailBudget enforces a fail-closed per-user cap of 5
// forgot-password email OTP sends per 15-minute window.
func (h *Handler) chargeForgotPasswordEmailBudget(ctx context.Context, userID string) (int, string) {
	if h.redis == nil {
		return http.StatusServiceUnavailable, errMsgPasswordChangeUnavailable
	}
	key := forgotPasswordEmailBudgetKey(userID)
	count, err := h.redis.Incr(ctx, key).Result()
	if err != nil {
		h.log.Error("Forgot-password email budget check failed", "error_class", "redis_unavailable")
		return http.StatusServiceUnavailable, errMsgPasswordChangeUnavailable
	}
	if count == 1 && h.redis.Expire(ctx, key, forgotPasswordEmailWindow).Err() != nil {
		h.log.Error("Forgot-password email budget TTL set failed", "error_class", "redis_unavailable")
		_ = h.redis.Del(ctx, key).Err()
		return http.StatusServiceUnavailable, errMsgPasswordChangeUnavailable
	}
	if count > forgotPasswordEmailMaxPerWindow {
		_ = h.redis.Decr(ctx, key).Err()
		return http.StatusTooManyRequests, "Too many verification codes requested. Please try again later."
	}
	return 0, ""
}

func (h *Handler) refundForgotPasswordEmailBudget(ctx context.Context, userID string) {
	if h.redis == nil {
		return
	}
	refundCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	_ = h.redis.Decr(refundCtx, forgotPasswordEmailBudgetKey(userID)).Err()
}

func (h *Handler) resolveLoginFamilyID(ctx context.Context, c *gin.Context, userID uuid.UUID) string {
	if fid := strings.TrimSpace(c.GetString("login_family_id")); fid != "" {
		return fid
	}
	var sessionID string
	if identity, ok := loginfamily.AccessIdentityFromContext(ctx); ok {
		sessionID = identity.SID.String()
	} else {
		sessionID = strings.TrimSpace(c.GetString("session_id"))
	}
	if sessionID != "" && h.db != nil {
		var familyID sql.NullString
		err := h.db.QueryRowContext(ctx,
			`SELECT family_id FROM refresh_tokens WHERE id = $1 AND user_id = $2`,
			sessionID, userID,
		).Scan(&familyID)
		if err == nil && strings.TrimSpace(familyID.String) != "" {
			return strings.TrimSpace(familyID.String)
		}
	}
	return sessionID
}

// SendForgotPasswordEmailCode sends a 6-digit OTP to the authenticated user's
// current primary email for the inline forgot-password flow.
// POST /api/v1/users/me/password/forgot/send-code
func (h *Handler) SendForgotPasswordEmailCode(c *gin.Context) {
	userID, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgUnauthorized})
		return
	}
	parsedUID, err := uuid.Parse(fmt.Sprint(userID))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgUnauthorized})
		return
	}
	ctx := c.Request.Context()

	if status, msg := h.chargeForgotPasswordEmailBudget(ctx, parsedUID.String()); status != 0 {
		c.JSON(status, gin.H{"error": msg})
		return
	}

	code, err := generateSixDigitCode()
	if err != nil {
		h.refundForgotPasswordEmailBudget(ctx, parsedUID.String())
		h.log.Error("Failed to generate forgot-password email code", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgPasswordChangeUnavailable})
		return
	}
	codeHash := sha256.Sum256([]byte(code))
	familyID := h.resolveLoginFamilyID(ctx, c, parsedUID)

	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		h.refundForgotPasswordEmailBudget(ctx, parsedUID.String())
		h.log.Error("Failed to begin forgot-password email challenge tx", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgPasswordChangeUnavailable})
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Failed to rollback forgot-password email challenge tx", "error", rbErr)
		}
	}()

	if _, err := lockCredentialUserTx(ctx, tx, parsedUID); err != nil {
		h.refundForgotPasswordEmailBudget(ctx, parsedUID.String())
		h.respondChangePasswordError(c, err)
		return
	}
	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, parsedUID.String(), true); err != nil {
		h.refundForgotPasswordEmailBudget(ctx, parsedUID.String())
		if h.respondRecoveryStateError(c, err, securityevent.RouteUserPasswordChange) {
			return
		}
		h.log.Error("Failed to check account recovery state", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgPasswordChangeUnavailable})
		return
	}

	var primaryEmail, epoch string
	err = tx.QueryRowContext(ctx,
		`SELECT COALESCE(email, ''), COALESCE(credential_epoch, '') FROM users WHERE id = $1`,
		parsedUID,
	).Scan(&primaryEmail, &epoch)
	if err != nil {
		h.refundForgotPasswordEmailBudget(ctx, parsedUID.String())
		h.log.Error("Failed to read primary email for forgot-password code", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgPasswordChangeUnavailable})
		return
	}
	if strings.TrimSpace(primaryEmail) == "" {
		h.refundForgotPasswordEmailBudget(ctx, parsedUID.String())
		c.JSON(http.StatusBadRequest, gin.H{"error": "No primary email address is configured on this account"})
		return
	}

	ch, err := accountrecovery.CreateChallengeTx(ctx, tx, accountrecovery.CreateChallengeInput{
		UserID:          parsedUID.String(),
		ActionKind:      accountrecovery.ActionPasswordForgotEmail,
		CredentialEpoch: epoch,
		LoginFamilyID:   familyID,
		CodeHash:        codeHash[:],
		DeliveryChannel: "primary_email",
		SendCount:       1,
		TTL:             forgotPasswordEmailTTL,
	})
	if err != nil {
		h.refundForgotPasswordEmailBudget(ctx, parsedUID.String())
		h.log.Error("Failed to create forgot-password email challenge", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgPasswordChangeUnavailable})
		return
	}
	if err := tx.Commit(); err != nil {
		h.refundForgotPasswordEmailBudget(ctx, parsedUID.String())
		h.log.Error("Failed to commit forgot-password email challenge", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgPasswordChangeUnavailable})
		return
	}

	// Deliver SMTP outside the SQL transaction.
	if h.emailService == nil {
		h.refundForgotPasswordEmailBudget(ctx, parsedUID.String())
		h.log.Error("Email service not configured for forgot-password code")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgPasswordChangeUnavailable})
		return
	}
	if err := h.emailService.SendVerificationCode(primaryEmail, code); err != nil {
		h.refundForgotPasswordEmailBudget(ctx, parsedUID.String())
		h.log.Warn("Forgot-password email code delivery failed", "error_class", "smtp_send_failed")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to send verification code email"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"challenge_id": ch.ID,
		"masked_email": maskEmailAddress(primaryEmail),
		"expires_at":   ch.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

type maskedBackupEmailOffer struct {
	ID          string `json:"id"`
	MaskedEmail string `json:"masked_email"`
}

func (h *Handler) loadEnrolledFactorsTx(ctx context.Context, tx *sql.Tx, userID string) (accountrecovery.EnrolledFactors, []maskedBackupEmailOffer, error) {
	var factors accountrecovery.EnrolledFactors
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM user_mfa_totp WHERE user_id = $1 AND enabled AND confirmed
		), EXISTS (
			SELECT 1 FROM user_mfa_webauthn WHERE user_id = $1
		)
	`, userID).Scan(&factors.TOTPConfirmed, &factors.WebAuthn); err != nil {
		return factors, nil, fmt.Errorf("load primary mfa factors: %w", err)
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT id::text, email
		FROM user_backup_emails
		WHERE user_id = $1
		  AND verified_at IS NOT NULL
		  AND maturity_contested_at IS NULL
		  AND matures_at <= NOW()
		ORDER BY created_at ASC
	`, userID)
	if err != nil {
		return factors, nil, fmt.Errorf("load backup emails: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	var offers []maskedBackupEmailOffer
	for rows.Next() {
		var id, addr string
		if err := rows.Scan(&id, &addr); err != nil {
			return factors, nil, fmt.Errorf("scan backup email: %w", err)
		}
		offers = append(offers, maskedBackupEmailOffer{ID: id, MaskedEmail: maskEmailAddress(addr)})
	}
	if err := rows.Err(); err != nil {
		return factors, nil, fmt.Errorf("iterate backup emails: %w", err)
	}
	if h.emailService != nil && len(offers) > 0 {
		factors.BackupEmail = true
	}

	if h.secondaryMFA != nil {
		var hasPhone bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled)`,
			userID,
		).Scan(&hasPhone); err != nil {
			return factors, nil, fmt.Errorf("load phone mfa factors: %w", err)
		}
		factors.Phone = hasPhone
	}
	return factors, offers, nil
}

// enrichSecondaryMFAPhoneOffer populates phone_mfa on a secondary_mfa_required
// response strictly after the SQL transaction has committed so PhoneSecondaryOffer
// never runs inside a transaction.
func (h *Handler) enrichSecondaryMFAPhoneOffer(ctx context.Context, userID string, body gin.H) {
	if h.secondaryMFA == nil || body == nil {
		return
	}
	methods, ok := body["secondary_methods"].([]string)
	if !ok || !slices.Contains(methods, "phone") {
		return
	}
	phoneOffer, err := h.secondaryMFA.PhoneSecondaryOffer(ctx, userID)
	if err != nil {
		h.log.Warn("Failed to load phone secondary MFA offer", "error", err)
		return
	}
	body["phone_mfa"] = phoneOffer
}

// verifyStepUpWithMethodLockedUser mirrors verifyStepUpWithLockedUser while
// also returning the actual verified primary MFA method reported by
// SecondaryMFAChecker.VerifyCodeWithMethodTx.
func (h *Handler) verifyStepUpWithMethodLockedUser(
	ctx context.Context,
	tx *sql.Tx,
	userID uuid.UUID,
	purpose stepup.Purpose,
	currentPassword, mfaCode string,
	mfaCharged bool,
) (bool, string, error) {
	var passwordHash string
	err := tx.QueryRowContext(ctx,
		`SELECT password_hash FROM users WHERE id = $1 FOR NO KEY UPDATE`,
		userID,
	).Scan(&passwordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", &stepUpReauthenticationError{
			status: http.StatusNotFound,
			body:   gin.H{"error": errMsgUserNotFound},
		}
	}
	if err != nil {
		return false, "", fmt.Errorf("lock user for reauthentication: %w", err)
	}

	match, err := auth.VerifyPassword(currentPassword, passwordHash)
	if err != nil {
		return false, "", fmt.Errorf("verify locked password: %w", err)
	}
	if !match {
		return false, "", &stepUpReauthenticationError{
			status: http.StatusUnauthorized,
			body:   gin.H{"error": errMsgCurrentPasswordIncorrect},
		}
	}

	mfaVerified, method, status, body, cause := h.verifyPrimaryMFACodeWithMethodTx(
		ctx, tx, userID.String(), purpose, mfaCode, mfaCharged,
	)
	if status != 0 {
		return false, "", &stepUpReauthenticationError{status: status, body: body, cause: cause}
	}
	return mfaVerified, method, nil
}

func (h *Handler) assessPasswordChangeRisk(c *gin.Context, userID uuid.UUID) (accountrecovery.DeviceRiskResult, error) {
	if h.accountRecovery == nil {
		return accountrecovery.DeviceRiskResult{Risky: false}, nil
	}
	sig := accountrecovery.DeviceSignal{
		UserID:        userID.String(),
		LoginFamilyID: h.resolveLoginFamilyID(c.Request.Context(), c, userID),
		MachineID:     strings.TrimSpace(c.GetHeader("X-Machine-ID")),
		IPAddress:     c.ClientIP(),
		UserAgent:     c.Request.UserAgent(),
	}
	if identity, ok := loginfamily.AccessIdentityFromContext(c.Request.Context()); ok {
		sig.RefreshTokenID = identity.SID.String()
	} else {
		sig.RefreshTokenID = strings.TrimSpace(c.GetString("session_id"))
	}
	return accountrecovery.AssessDeviceRisk(c.Request.Context(), h.db, sig)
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

func (h *Handler) checkPreTxPhoneFactor(c *gin.Context, parsedUID uuid.UUID, currentEpoch *string, challengeID, code, logMsg string) (bool, bool) {
	ctx := c.Request.Context()
	if *currentEpoch == "" {
		_ = h.db.QueryRowContext(ctx, `SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1`, parsedUID).Scan(currentEpoch)
	}
	v, pErr := h.secondaryMFA.CheckPhoneSecondaryMFA(ctx, parsedUID.String(), challengeID, *currentEpoch, code)
	if pErr != nil {
		h.log.Error(logMsg, "error", pErr)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgMFAVerificationFailed})
		return false, false
	}
	return v, true
}

func (h *Handler) verifyPreTxSecondaryPhone(c *gin.Context, parsedUID uuid.UUID, req ChangePasswordRequest) (bool, bool) {
	if h.accountRecovery == nil || h.secondaryMFA == nil || req.SecondaryMFA == nil || normalizeFactorMethod(req.SecondaryMFA.Method) != "phone" {
		return false, true
	}
	var currentEpoch string
	return h.checkPreTxPhoneFactor(c, parsedUID, &currentEpoch, req.SecondaryChallengeID, req.SecondaryMFA.Code, "Phone secondary verification failed")
}

func (h *Handler) checkRiskyDeviceForPasswordChangeTx(
	ctx context.Context,
	tx *sql.Tx,
	change passwordChangeExecution,
	mfaVerified bool,
	primaryMethod string,
) error {
	var epoch string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1`, change.userID).Scan(&epoch); err != nil {
		return fmt.Errorf("read credential epoch: %w", err)
	}
	consumed := h.resolveConsumedPrimaryMethodsTx(ctx, tx, change.userID, mfaVerified, primaryMethod)
	status, body, cause := h.handleRiskyDeviceSecondaryMFATx(ctx, tx, secondaryMFAInput{
		userID:        change.userID,
		epoch:         epoch,
		familyID:      change.familyID,
		action:        accountrecovery.ActionPasswordChangeSecondary,
		consumed:      consumed,
		challengeID:   change.secondaryChallengeID,
		credential:    change.secondaryMFA,
		phoneVerified: change.phoneVerified,
	})
	if status == 0 {
		return nil
	}
	if body["code"] == errCodeSecondaryMFARequired {
		if commitErr := tx.Commit(); commitErr != nil {
			return fmt.Errorf("commit secondary MFA challenge: %w", commitErr)
		}
		h.enrichSecondaryMFAPhoneOffer(ctx, change.userID.String(), body)
	}
	return &stepUpReauthenticationError{status: status, body: body, cause: cause}
}

func (h *Handler) resolveConsumedPrimaryMethodsTx(
	ctx context.Context,
	tx *sql.Tx,
	userID uuid.UUID,
	mfaVerified bool,
	primaryMethod string,
) []string {
	if !mfaVerified {
		return nil
	}
	if primaryMethod != "" {
		return []string{primaryMethod}
	}
	if h.secondaryMFA != nil {
		return nil
	}
	var methods []string
	if err := tx.QueryRowContext(ctx, `SELECT mfa_methods FROM users WHERE id = $1`, userID).Scan(pq.Array(&methods)); err == nil && len(methods) > 0 {
		return []string{methods[0]}
	}
	return nil
}

func (h *Handler) resolveDeviceRisk(c *gin.Context, userID uuid.UUID) accountrecovery.DeviceRiskResult {
	if h.accountRecovery == nil {
		return accountrecovery.DeviceRiskResult{Risky: false}
	}
	risk, riskErr := h.assessPasswordChangeRisk(c, userID)
	if riskErr != nil {
		h.log.Warn("Device risk check failed closed", "error_class", "risk_db_error")
		return accountrecovery.DeviceRiskResult{Risky: true, Reason: accountrecovery.RiskReasonDBError}
	}
	return risk
}

func (h *Handler) handleMFAVerifyError(err error, logMsg string) (int, gin.H, error) {
	if stepup.IsBusy(err) {
		busy := stepup.BusyError(err)
		return busy.Status, busy.Body, err
	}
	h.log.Error(logMsg, "error", err)
	return http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
}

func (h *Handler) verifyPrimaryMFACodeWithMethodTx(
	ctx context.Context,
	tx *sql.Tx,
	userID string,
	purpose stepup.Purpose,
	mfaCode string,
	mfaCharged bool,
) (bool, string, int, gin.H, error) {
	var enabled bool
	var methods []string
	if err := tx.QueryRowContext(ctx,
		`SELECT mfa_enabled, mfa_methods FROM users WHERE id = $1`,
		userID,
	).Scan(&enabled, pq.Array(&methods)); err != nil {
		h.log.Error("MFA state query failed during reauthentication", "error", err)
		return false, "", http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
	}
	if !enabled {
		return false, "", 0, nil, nil
	}
	if mfaCode == "" {
		return false, "", http.StatusForbidden, gin.H{
			"error":   "mfa_required",
			"message": mfaRequiredMessage(purpose),
			"methods": methods,
		}, nil
	}
	if !mfaCharged {
		if status, body := h.refuseUnchargedInlineFactorTx(ctx, tx, userID); status != 0 {
			return false, "", status, body, nil
		}
	}
	if h.secondaryMFA != nil {
		valid, method, err := h.secondaryMFA.VerifyCodeWithMethodTx(ctx, tx, userID, purpose, mfaCode)
		if err != nil {
			status, body, cause := h.handleMFAVerifyError(err, "MFA verification error during reauthentication")
			return false, "", status, body, cause
		}
		if !valid {
			return false, "", http.StatusForbidden, gin.H{"error": "Invalid MFA code"}, nil
		}
		return true, method, 0, nil, nil
	}
	if h.mfaVerifier == nil {
		h.log.Error("MFA verifier is not configured for MFA-enabled user")
		return false, "", http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
	}
	valid, err := h.mfaVerifier.VerifyCodeTx(ctx, tx, userID, purpose, mfaCode)
	if err != nil {
		status, body, cause := h.handleMFAVerifyError(err, "MFA verification error during reauthentication")
		return false, "", status, body, cause
	}
	if !valid {
		return false, "", http.StatusForbidden, gin.H{"error": "Invalid MFA code"}, nil
	}
	return true, "", 0, nil, nil
}

type supplementalMFAInput struct {
	userID        uuid.UUID
	epoch         string
	familyID      string
	primaryMethod string
	supp          *SupplementalMFACredential
	phoneVerified bool
}

func (h *Handler) verifySupplementalMFATx(
	ctx context.Context,
	tx *sql.Tx,
	in supplementalMFAInput,
) (string, int, gin.H, error) {
	if in.supp == nil {
		return "", http.StatusBadRequest, gin.H{"error": "supplemental_mfa is required"}, nil
	}
	method := normalizeFactorMethod(in.supp.Method)
	primaryFam := canonicalFactorFamily(in.primaryMethod)

	switch method {
	case "totp", "webauthn":
		if primaryFam != "" && canonicalFactorFamily(method) == primaryFam {
			return "", http.StatusForbidden, gin.H{
				"error": "Supplemental MFA must use a different factor family than primary MFA",
			}, nil
		}
		if h.secondaryMFA != nil {
			valid, usedMethod, err := h.secondaryMFA.VerifyCodeWithMethodTx(
				ctx, tx, in.userID.String(), stepup.PurposePasswordForgotSupplemental, in.supp.Code,
			)
			if err != nil {
				status, body, cause := h.handleMFAVerifyError(err, "Supplemental MFA verification failed")
				return "", status, body, cause
			}
			return checkSupplementalVerifyResult(valid, usedMethod, primaryFam)
		}
		if h.mfaVerifier == nil {
			return "", http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
		}
		valid, err := h.mfaVerifier.VerifyCodeTx(
			ctx, tx, in.userID.String(), stepup.PurposePasswordForgotSupplemental, in.supp.Code,
		)
		if err != nil {
			status, body, cause := h.handleMFAVerifyError(err, "Supplemental MFA verification failed")
			return "", status, body, cause
		}
		return checkSupplementalVerifyResult(valid, method, "")
	case "phone":
		return h.verifySupplementalPhoneTx(ctx, tx, in)
	case "email_code":
		return h.verifySupplementalEmailCodeTx(ctx, tx, in)
	case "sso_reauth":
		return h.verifySupplementalSSOReauthTx(ctx, tx, in)
	default:
		return "", http.StatusBadRequest, gin.H{"error": "Invalid supplemental_mfa.method"}, nil
	}
}

func checkSupplementalVerifyResult(valid bool, usedMethod, primaryFam string) (string, int, gin.H, error) {
	if !valid {
		return "", http.StatusForbidden, gin.H{"error": "Invalid supplemental MFA code"}, nil
	}
	if primaryFam != "" && canonicalFactorFamily(usedMethod) == primaryFam {
		return "", http.StatusForbidden, gin.H{
			"error": "Supplemental MFA must use a different factor family than primary MFA",
		}, nil
	}
	return usedMethod, 0, nil, nil
}

func (h *Handler) verifySupplementalPhoneTx(ctx context.Context, tx *sql.Tx, in supplementalMFAInput) (string, int, gin.H, error) {
	if !in.phoneVerified {
		return "", http.StatusForbidden, gin.H{"error": "Invalid phone verification code"}, nil
	}
	status, body, err := h.consumeChallengeTx(
		ctx, tx, in.supp.ChallengeID, in.userID.String(), accountrecovery.ActionPasswordForgotSecondary,
		"Invalid or expired phone challenge", "Phone supplemental challenge consume failed",
	)
	if status != 0 {
		return "", status, body, err
	}
	return "phone", 0, nil, nil
}

func (h *Handler) verifySupplementalEmailCodeTx(ctx context.Context, tx *sql.Tx, in supplementalMFAInput) (string, int, gin.H, error) {
	if _, err := uuid.Parse(in.supp.ChallengeID); err != nil {
		return "", http.StatusForbidden, gin.H{"error": errMsgInvalidVerificationCode}, err
	}
	ch, err := accountrecovery.LoadChallengeForUpdateTx(
		ctx, tx, in.supp.ChallengeID, in.userID.String(), accountrecovery.ActionPasswordForgotEmail,
	)
	if err != nil {
		if errors.Is(err, accountrecovery.ErrChallengeNotFound) || errors.Is(err, accountrecovery.ErrInvalidInput) {
			return "", http.StatusForbidden, gin.H{"error": errMsgInvalidVerificationCode}, err
		}
		h.log.Error("Email supplemental challenge load failed", "error", err)
		return "", http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, err
	}
	if !isChallengeValidForSession(ch, in.epoch, in.familyID) {
		return "", http.StatusForbidden, gin.H{"error": errMsgInvalidVerificationCode}, nil
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(in.supp.Code)))
	if status, body, vErr := h.verifyAndConsumeChallengeTx(
		ctx, tx, in.supp.ChallengeID, in.userID.String(), accountrecovery.ActionPasswordForgotEmail, sum[:],
		errMsgInvalidVerificationCode, "Email supplemental challenge verification failed",
	); status != 0 {
		return "", status, body, vErr
	}
	return "email_code", 0, nil, nil
}

func (h *Handler) verifySupplementalSSOReauthTx(ctx context.Context, tx *sql.Tx, in supplementalMFAInput) (string, int, gin.H, error) {
	provider, ok, err := accountrecovery.SpendSSOReauthProofTx(ctx, tx, accountrecovery.SpendSSOReauthInput{
		Token:           in.supp.SSOReauthToken,
		UserID:          in.userID.String(),
		Purpose:         accountrecovery.SSOReauthPurposePasswordChange,
		CredentialEpoch: in.epoch,
		LoginFamilyID:   in.familyID,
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

func isChallengeValidForSession(ch *accountrecovery.Challenge, epoch, familyID string) bool {
	return ch != nil && !ch.ConsumedAt.Valid && !ch.Expired &&
		subtle.ConstantTimeCompare([]byte(ch.CredentialEpoch), []byte(epoch)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ch.LoginFamilyID), []byte(familyID)) == 1
}

func (h *Handler) consumeChallengeTx(
	ctx context.Context,
	tx *sql.Tx,
	challengeID, userID string,
	action accountrecovery.ActionKind,
	userErrMsg, logMsg string,
) (int, gin.H, error) {
	err := accountrecovery.ConsumeChallengeTx(ctx, tx, challengeID, userID, action)
	if err == nil {
		return 0, nil, nil
	}
	switch {
	case errors.Is(err, accountrecovery.ErrChallengeNotFound),
		errors.Is(err, accountrecovery.ErrChallengeExpired),
		errors.Is(err, accountrecovery.ErrChallengeConsumed),
		errors.Is(err, accountrecovery.ErrInvalidInput):
		return http.StatusForbidden, gin.H{"error": userErrMsg}, err
	default:
		h.log.Error(logMsg, "error", err)
		return http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, err
	}
}

func (h *Handler) verifyAndConsumeChallengeTx(
	ctx context.Context,
	tx *sql.Tx,
	challengeID, userID string,
	action accountrecovery.ActionKind,
	codeHash []byte,
	userErrMsg, logMsg string,
) (int, gin.H, error) {
	err := accountrecovery.VerifyAndConsumeChallengeTx(ctx, tx, challengeID, userID, action, codeHash)
	if err == nil {
		return 0, nil, nil
	}
	switch {
	case errors.Is(err, accountrecovery.ErrChallengeNotFound),
		errors.Is(err, accountrecovery.ErrChallengeExpired),
		errors.Is(err, accountrecovery.ErrChallengeConsumed),
		errors.Is(err, accountrecovery.ErrChallengeExhausted),
		errors.Is(err, accountrecovery.ErrChallengeInvalidCode):
		return http.StatusForbidden, gin.H{"error": userErrMsg}, err
	default:
		h.log.Error(logMsg, "error", err)
		return http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, err
	}
}

type secondaryMFAInput struct {
	userID        uuid.UUID
	epoch         string
	familyID      string
	action        accountrecovery.ActionKind
	consumed      []string
	challengeID   string
	credential    *SecondaryMFACredential
	phoneVerified bool
}

func (h *Handler) handleRiskyDeviceSecondaryMFATx(
	ctx context.Context,
	tx *sql.Tx,
	in secondaryMFAInput,
) (int, gin.H, error) {
	if in.credential == nil || strings.TrimSpace(in.challengeID) == "" {
		return h.issueSecondaryMFAChallengeTx(ctx, tx, in)
	}
	method, status, body, err := h.validateAndLoadSecondaryChallengeTx(ctx, tx, in)
	if status != 0 {
		return status, body, err
	}
	switch method {
	case "backup_email":
		sum := sha256.Sum256([]byte(strings.TrimSpace(in.credential.Code)))
		return h.verifyAndConsumeChallengeTx(
			ctx, tx, in.challengeID, in.userID.String(), in.action, sum[:],
			"Invalid or expired secondary verification code",
			"Secondary backup email challenge verification failed",
		)
	case "phone":
		if !in.phoneVerified {
			return http.StatusForbidden, gin.H{"error": "Invalid phone verification code"}, nil
		}
		return h.consumeChallengeTx(
			ctx, tx, in.challengeID, in.userID.String(), in.action,
			errMsgInvalidSecondaryChallenge, "Secondary phone challenge consume failed",
		)
	case "totp", "webauthn":
		if h.secondaryMFA != nil {
			valid, usedMethod, vErr := h.secondaryMFA.VerifyCodeWithMethodTx(
				ctx, tx, in.userID.String(), stepup.PurposePasswordChangeSecondary, in.credential.Code,
			)
			if vErr != nil {
				return h.handleMFAVerifyError(vErr, "Secondary MFA verification failed")
			}
			if !valid {
				return http.StatusForbidden, gin.H{"error": "Invalid secondary MFA code"}, nil
			}
			if hasFactorFamilyConflict(in.consumed, usedMethod) {
				return http.StatusForbidden, gin.H{"error": "Secondary MFA must use a distinct factor family"}, nil
			}
		} else if h.mfaVerifier != nil {
			valid, vErr := h.mfaVerifier.VerifyCodeTx(
				ctx, tx, in.userID.String(), stepup.PurposePasswordChangeSecondary, in.credential.Code,
			)
			if vErr != nil {
				return h.handleMFAVerifyError(vErr, "Secondary MFA verification failed")
			}
			if !valid {
				return http.StatusForbidden, gin.H{"error": "Invalid secondary MFA code"}, nil
			}
		} else {
			return http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
		}
		return h.consumeChallengeTx(
			ctx, tx, in.challengeID, in.userID.String(), in.action,
			errMsgInvalidSecondaryChallenge, "Secondary MFA challenge consume failed",
		)
	default:
		return http.StatusBadRequest, gin.H{"error": "Invalid secondary_mfa.method"}, nil
	}
}

func hasFactorFamilyConflict(consumed []string, candidate string) bool {
	fam := canonicalFactorFamily(candidate)
	for _, c := range consumed {
		if canonicalFactorFamily(c) == fam {
			return true
		}
	}
	return false
}

func (h *Handler) validateAndLoadSecondaryChallengeTx(
	ctx context.Context,
	tx *sql.Tx,
	in secondaryMFAInput,
) (string, int, gin.H, error) {
	method := normalizeFactorMethod(in.credential.Method)
	switch method {
	case "backup_email", "phone", "totp", "webauthn":
	default:
		return "", http.StatusBadRequest, gin.H{"error": "Invalid secondary_mfa.method"}, nil
	}
	if _, err := uuid.Parse(in.challengeID); err != nil {
		return "", http.StatusForbidden, gin.H{"error": errMsgInvalidSecondaryChallenge}, err
	}
	ch, err := accountrecovery.LoadChallengeForUpdateTx(ctx, tx, in.challengeID, in.userID.String(), in.action)
	if err != nil {
		if errors.Is(err, accountrecovery.ErrChallengeNotFound) || errors.Is(err, accountrecovery.ErrInvalidInput) {
			return "", http.StatusForbidden, gin.H{"error": errMsgInvalidSecondaryChallenge}, err
		}
		h.log.Error("Secondary MFA challenge load failed", "error", err)
		return "", http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, err
	}
	if !isChallengeValidForSession(ch, in.epoch, in.familyID) || !slices.Contains(ch.AllowedSecondaryMethods, method) {
		return "", http.StatusForbidden, gin.H{"error": errMsgInvalidSecondaryChallenge}, nil
	}
	return method, 0, nil, nil
}

func (h *Handler) issueSecondaryMFAChallengeTx(
	ctx context.Context,
	tx *sql.Tx,
	in secondaryMFAInput,
) (int, gin.H, error) {
	factors, backupOffers, err := h.loadEnrolledFactorsTx(ctx, tx, in.userID.String())
	if err != nil {
		h.log.Error("Failed to load enrolled factors for risky-device check", "error", err)
		return http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
	}
	available := accountrecovery.ComputeUnusedSecondaryMethods(factors, in.consumed)
	if len(available) == 0 {
		h.emitSecurityEvent(ctx, securityevent.Event{
			EventType:     securityevent.EventSecurityControl,
			Outcome:       securityevent.OutcomeDegraded,
			Severity:      securityevent.SeverityMedium,
			ReasonCode:    securityevent.ReasonRiskyDeviceSecondaryMFAExhausted,
			AuthMethod:    securityevent.AuthPassword,
			RouteTemplate: securityevent.RouteUserPasswordChange,
		})
		return 0, nil, nil
	}

	primaryUsed := ""
	if len(in.consumed) > 0 {
		primaryUsed = in.consumed[0]
	}
	ch, err := accountrecovery.CreateChallengeTx(ctx, tx, accountrecovery.CreateChallengeInput{
		UserID:                  in.userID.String(),
		ActionKind:              in.action,
		CredentialEpoch:         in.epoch,
		LoginFamilyID:           in.familyID,
		PrimaryMethod:           primaryUsed,
		AllowedSecondaryMethods: available,
		PrimaryVerified:         primaryUsed != "",
		TTL:                     accountrecovery.DefaultChallengeTTL,
	})
	if err != nil {
		h.log.Error("Failed to create secondary MFA challenge", "error", err)
		return http.StatusInternalServerError, gin.H{"error": errMsgMFAVerificationFailed}, nil
	}

	h.emitSecurityEvent(ctx, securityevent.Event{
		EventType:     securityevent.EventSecurityControl,
		Outcome:       securityevent.OutcomeDenied,
		Severity:      securityevent.SeverityMedium,
		ReasonCode:    securityevent.ReasonRiskyDeviceSecondaryMFATriggered,
		AuthMethod:    securityevent.AuthPassword,
		RouteTemplate: securityevent.RouteUserPasswordChange,
	})

	return http.StatusForbidden, gin.H{
		"code":                   errCodeSecondaryMFARequired,
		"error":                  "Additional verification is required on this device.",
		"secondary_challenge_id": ch.ID,
		"secondary_methods":      available,
		"webauthn_purpose":       string(stepup.PurposePasswordChangeSecondary),
		"backup_emails":          backupOffers,
		"phone_mfa":              nil,
	}, nil
}

type forgotPasswordExecInput struct {
	c                 *gin.Context
	parsedUID         uuid.UUID
	req               ChangePasswordRequest
	newHash           string
	wrappedKeyBytes   []byte
	saltBytes         []byte
	kdAlg             string
	publicKeyBytes    []byte
	charge            stepup.Charged
	mfaCharged        bool
	suppPhoneVerified bool
	secPhoneVerified  bool
	risk              accountrecovery.DeviceRiskResult
	isReset           bool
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

	var publicKeyBytes []byte
	if req.E2EEReset {
		var ok bool
		publicKeyBytes, ok = h.validateForgotPasswordResetInput(c, parsedUID, req.PublicKey)
		if !ok {
			return
		}
	}

	if err := auth.ValidatePasswordStrength(req.NewPassword); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		h.log.Error("Failed to hash new password", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
		return
	}

	suppCode, secCode := forgotPasswordMFACodes(req)
	charge, ok := h.chargeAnyMFACode(c, parsedUID.String(), req.MFACode, suppCode, secCode)
	if !ok {
		return
	}

	suppPhoneVerified, secPhoneVerified, ok := h.verifyPreTxPhoneFactors(c, parsedUID, req)
	if !ok {
		return
	}

	kdAlg := req.KeyDerivationAlg
	if kdAlg == "" {
		kdAlg = "argon2id"
	}

	execIn := forgotPasswordExecInput{
		c:                 c,
		parsedUID:         parsedUID,
		req:               req,
		newHash:           newHash,
		wrappedKeyBytes:   wrappedKeyBytes,
		saltBytes:         saltBytes,
		kdAlg:             kdAlg,
		publicKeyBytes:    publicKeyBytes,
		charge:            charge,
		mfaCharged:        charge.Made(),
		suppPhoneVerified: suppPhoneVerified,
		secPhoneVerified:  secPhoneVerified,
		risk:              h.resolveDeviceRisk(c, parsedUID),
		isReset:           req.E2EEReset,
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

// verifyPreTxPhoneFactors checks supplemental and secondary phone factors
// strictly outside any SQL transaction (never Twilio I/O inside tx).
func (h *Handler) verifyPreTxPhoneFactors(c *gin.Context, parsedUID uuid.UUID, req ChangePasswordRequest) (bool, bool, bool) {
	if h.secondaryMFA == nil {
		return false, false, true
	}
	var currentEpoch string
	var suppVerified, secVerified, ok bool

	if req.SupplementalMFA != nil && normalizeFactorMethod(req.SupplementalMFA.Method) == "phone" {
		suppVerified, ok = h.checkPreTxPhoneFactor(c, parsedUID, &currentEpoch, req.SupplementalMFA.ChallengeID, req.SupplementalMFA.Code, "Phone supplemental verification failed")
		if !ok {
			return false, false, false
		}
	}
	if req.SecondaryMFA != nil && normalizeFactorMethod(req.SecondaryMFA.Method) == "phone" {
		secVerified, ok = h.checkPreTxPhoneFactor(c, parsedUID, &currentEpoch, req.SecondaryChallengeID, req.SecondaryMFA.Code, "Phone secondary verification failed")
		if !ok {
			return false, false, false
		}
	}
	return suppVerified, secVerified, true
}

func (h *Handler) executeForgotPasswordTx(in forgotPasswordExecInput) {
	ctx := in.c.Request.Context()
	fenceOp, fenceOK := h.beginCredentialFence(in.c, in.parsedUID.String(), errMsgFailedChangePassword)
	if !fenceOK {
		return
	}
	familyID := h.resolveLoginFamilyID(ctx, in.c, in.parsedUID)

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
	mfaVerified, ok := h.verifyForgotPasswordFactorsTx(in, tx, familyID, fenceOp)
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
	userAuthority, err := lockCredentialUserTx(ctx, tx, in.parsedUID)
	if err != nil {
		fenceOp.Rollback(ctx)
		if in.isReset {
			h.respondKeyReplacementReauthenticationFailure(in.c, err)
		} else {
			h.respondChangePasswordError(in.c, err)
		}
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
	if h.accountRecovery != nil {
		if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, in.parsedUID.String(), true); err != nil {
			fenceOp.Rollback(ctx)
			if h.respondRecoveryStateError(in.c, err, securityevent.RouteUserPasswordChange) {
				return loginfamily.UserAuthority{}, false
			}
			in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
			return loginfamily.UserAuthority{}, false
		}
	}
	return userAuthority, true
}

func (h *Handler) verifyForgotPasswordFactorsTx(
	in forgotPasswordExecInput,
	tx *sql.Tx,
	familyID string,
	fenceOp *credepoch.Op,
) (bool, bool) {
	ctx := in.c.Request.Context()
	var epoch string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1`, in.parsedUID).Scan(&epoch); err != nil {
		fenceOp.Rollback(ctx)
		in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
		return false, false
	}

	mfaVerified, primaryMethod, status, body, cause := h.verifyPrimaryMFACodeWithMethodTx(
		ctx, tx, in.parsedUID.String(), stepup.PurposePasswordChange, in.req.MFACode, in.mfaCharged,
	)
	if status != 0 {
		h.abortForgotPasswordStep(in, fenceOp, status, body, cause)
		return false, false
	}

	suppMethod, status, body, cause := h.verifySupplementalMFATx(ctx, tx, supplementalMFAInput{
		userID:        in.parsedUID,
		epoch:         epoch,
		familyID:      familyID,
		primaryMethod: primaryMethod,
		supp:          in.req.SupplementalMFA,
		phoneVerified: in.suppPhoneVerified,
	})
	if status != 0 {
		h.abortForgotPasswordStep(in, fenceOp, status, body, cause)
		return false, false
	}

	if !in.risk.Risky {
		return mfaVerified, true
	}
	consumed := make([]string, 0, 2)
	if primaryMethod != "" {
		consumed = append(consumed, primaryMethod)
	}
	if suppMethod != "" {
		consumed = append(consumed, suppMethod)
	}
	status, body, cause = h.handleRiskyDeviceSecondaryMFATx(ctx, tx, secondaryMFAInput{
		userID:        in.parsedUID,
		epoch:         epoch,
		familyID:      familyID,
		action:        accountrecovery.ActionPasswordForgotSecondary,
		consumed:      consumed,
		challengeID:   in.req.SecondaryChallengeID,
		credential:    in.req.SecondaryMFA,
		phoneVerified: in.secPhoneVerified,
	})
	if status == 0 {
		return mfaVerified, true
	}
	// If a new secondary challenge was issued, commit it so the client can use it.
	if body["code"] == errCodeSecondaryMFARequired {
		fenceOp.Rollback(ctx)
		if commitErr := tx.Commit(); commitErr != nil {
			h.log.Error("Failed to commit secondary MFA challenge", "error", commitErr)
			in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
			return false, false
		}
		h.enrichSecondaryMFAPhoneOffer(ctx, in.parsedUID.String(), body)
		in.c.JSON(status, body)
		return false, false
	}
	h.abortForgotPasswordStep(in, fenceOp, status, body, cause)
	return false, false
}

func (h *Handler) abortForgotPasswordStep(in forgotPasswordExecInput, fenceOp *credepoch.Op, status int, body gin.H, cause error) {
	fenceOp.Rollback(in.c.Request.Context())
	if h.answerBusyStepUp(in.c, cause, in.charge) {
		return
	}
	in.c.JSON(status, body)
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
	var ok bool
	if in.isReset {
		res.forcedClear, ok = h.applyForgotPasswordResetTx(in, tx, fenceOp)
	} else {
		res.domainVersions, res.presenceOverrideVersion, ok = h.applyForgotPasswordRewrapTx(in, tx, fenceOp)
	}
	if !ok {
		return res, false
	}

	ctx := in.c.Request.Context()
	if h.accountRecovery != nil {
		trigger := accountrecovery.TriggerForgotPasswordChange
		if in.isReset {
			trigger = accountrecovery.TriggerForgotPasswordReset
		}
		var err error
		res.recoveryRes, err = accountrecovery.OpenRecoveryWindowTx(ctx, tx, accountrecovery.OpenWindowInput{
			UserID:          in.parsedUID.String(),
			TriggerKind:     trigger,
			NewPasswordHash: in.newHash,
		})
		if err != nil {
			fenceOp.Rollback(ctx)
			h.log.Error("Failed to open recovery window on forgot-password change", "error", err, "is_reset", in.isReset)
			in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
			return res, false
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`,
		in.newHash, in.parsedUID,
	); err != nil {
		fenceOp.Rollback(ctx)
		h.log.Error("Failed to update password", "error", err, "is_reset", in.isReset)
		in.c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedChangePassword})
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
	if _, err := tx.ExecContext(ctx,
		`UPDATE user_keys SET wrapped_private_key = $1, key_derivation_salt = $2,
		 key_derivation_alg = $3, updated_at = NOW() WHERE user_id = $4`,
		in.wrappedKeyBytes, in.saltBytes, in.kdAlg, in.parsedUID,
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
	if err := replaceKeyMaterialTx(tx, in.parsedUID.String(), in.wrappedKeyBytes, in.saltBytes, in.kdAlg, in.publicKeyBytes); err != nil {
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
	if h.accountRecovery != nil {
		h.emitSecurityEvent(ctx, securityevent.Event{
			EventType:     securityevent.EventSecurityControl,
			Outcome:       securityevent.OutcomeSuccess,
			Severity:      securityevent.SeverityMedium,
			ReasonCode:    securityevent.ReasonRecoveryEligibleOpened,
			AuthMethod:    securityevent.AuthPassword,
			RouteTemplate: securityevent.RouteUserPasswordChange,
		})
		h.accountRecovery.NotifyRecoveryWindowOpened(ctx, accountrecovery.NoticeInput{
			Recipients: res.recoveryRes.NoticeRecipients,
			ChangeKind: "password",
		})
	}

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
