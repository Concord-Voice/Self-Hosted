package mfa

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountguard"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	maxVerifiedBackupEmails          = 2
	backupEmailVerifyTTL             = 10 * time.Minute
	emailChangeIssueLimit            = 5
	emailChangeIssueWindow           = 15 * time.Minute
	redisKeyOTPAttemptsPfx           = "otp_attempts:"
	maxOTPAttempts                   = 5
	redisKeyBackupEmailVerifyCode    = "backup_email_verify:%s"
	redisKeyBackupEmailSelfRemove    = "backup_email_self_remove:%s"
	redisKeyPrimaryEmailChangePfx    = "primary_email_change:"
	redisKeyEmailChangeIssuePfx      = "primary_email_change_issue:"
	errMsgFailedLoadBackupEmails     = "Failed to load backup emails"
	errMsgFailedAddBackupEmail       = "Failed to add backup email"
	errMsgEmailAlreadyInUse          = "Email address is already in use"
	errMsgCodeMustBe6Digits          = "Verification code must be 6 digits"
	errMsgVerificationUnavailable    = "Verification service unavailable"
	errMsgFailedVerifyBackupEmail    = "Failed to verify backup email"
	errMsgFailedRemoveBackupEmail    = "Failed to remove backup email"
	errMsgFailedUpdateEmailTarget    = "Failed to update email MFA target"
	errMsgFailedStartEmailChange     = "Failed to start email change"
	errMsgFailedUpdateEmail          = "Failed to update email"
	errMsgFailedSendSecondaryMFA     = "Failed to send secondary verification code"
	errMsgFailedSendVerificationCode = "Failed to send verification code"
	errMsgInvalidBackupEmailID       = "Invalid backup email ID"
	errMsgInvalidEmailAddress        = "Invalid email address"
	codeSecondaryMFAInvalid          = "secondary_mfa_invalid"
	methodBackupEmail                = "backup_email"
	errMsgEmailChangeExpired         = "Email change request expired or not found"
	errMsgSecondaryChallengeInvalid  = "Secondary challenge is invalid or expired"
	errMsgInvalidSecondaryCode       = "Invalid secondary verification code"
	errMsgEmailCodesUnavailable      = "Email codes are not available on this server"
	errMsgEmailChangeUnavailable     = "Email change temporarily unavailable"
	errMsgRestartEmailChange         = "Multi-factor authentication was turned on after this change started. Start the email change again."

	// primaryEmailChangeMFAProved starts the last field of a pending change whose
	// begin proved MFA. The MFA enable it was proved against follows it, so
	// a later enable voids the proof (auth.MFAUpgradeBypassValue).
	primaryEmailChangeMFAProved = "mfa="
)

type backupEmailItem struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Verified  bool      `json:"verified"`
	Mature    bool      `json:"mature"`
	CreatedAt time.Time `json:"created_at"`
}

type secondaryMFAInput struct {
	Method string `json:"method"`
	Code   string `json:"code"`
}

func hashCodeSHA256(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

func hashCodeSHA256Bytes(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

// changeSession is the verified session a primary email change runs under.
type changeSession struct {
	familyID  string
	sessionID string
	epoch     string
}

// requireChangeSession reads the login family AuthRequired resolved for the
// caller's token. Challenges and SSO proofs are bound to it, so a request without
// one is refused and never bound to a guess.
func (h *Handler) requireChangeSession(c *gin.Context) (changeSession, bool) {
	identity, grant, ok := middleware.VerifiedAccessFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": stepup.ErrMsgAuthenticationRequired})
		return changeSession{}, false
	}
	return changeSession{
		familyID:  grant.FamilyID.String(),
		sessionID: identity.SID.String(),
		epoch:     middleware.TokenCredentialEpoch(c),
	}, true
}

// refuseRecoveryState answers a failed accountrecovery.EnforceChangeAllowedTx.
func (h *Handler) refuseRecoveryState(c *gin.Context, err error, failMsg string) {
	if !h.handleRecoveryStateErr(c, err) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
	}
}

// handleRecoveryStateErr writes the canonical 403/409 response for
// post_recovery_cooldown or account_recovery_in_progress.
func (h *Handler) handleRecoveryStateErr(c *gin.Context, err error) bool {
	if err == nil {
		return false
	}
	var cooldownErr *accountrecovery.PostRecoveryCooldownError
	if errors.As(err, &cooldownErr) {
		h.emitHTTPEvent(c, securityevent.Event{
			EventType:  securityevent.EventSecurityControl,
			Outcome:    securityevent.OutcomeDenied,
			Severity:   securityevent.SeverityMedium,
			ReasonCode: securityevent.ReasonPostRecoveryCooldownEnforced,
		})
		c.JSON(http.StatusForbidden, gin.H{
			"error":          "Account security changes are temporarily restricted following account recovery.",
			"code":           "post_recovery_cooldown",
			"cooldown_until": cooldownErr.Until.UTC().Format(time.RFC3339),
		})
		return true
	}
	if errors.Is(err, accountrecovery.ErrRecoveryInProgress) {
		c.JSON(http.StatusConflict, gin.H{
			"error": "Account recovery is currently in progress.",
			"code":  "account_recovery_in_progress",
		})
		return true
	}
	return false
}

// countInWindow adds one to key and starts its window when it has none. Both
// commands run as one transaction, so a count never stays without an expiry.
func (h *Handler) countInWindow(ctx context.Context, key string, window time.Duration) (int64, error) {
	var n *redis.IntCmd
	_, err := h.redis.TxPipelined(ctx, func(p redis.Pipeliner) error {
		n = p.Incr(ctx, key)
		p.ExpireNX(ctx, key, window)
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("count in window: %w", err)
	}
	return n.Val(), nil
}

// chargeEmailChangeIssueBudget enforces a fail-closed per-address issuance
// budget (max 5 codes / 15m per target mailbox).
func (h *Handler) chargeEmailChangeIssueBudget(ctx context.Context, normEmail string) (key string, ok bool, status int, msg string) {
	if h.redis == nil {
		return "", false, http.StatusServiceUnavailable, errMsgVerificationUnavailable
	}
	key = redisKeyEmailChangeIssuePfx + hashCodeSHA256(auth.MailboxKey(normEmail))
	n, err := h.countInWindow(ctx, key, emailChangeIssueWindow)
	if err != nil {
		return "", false, http.StatusServiceUnavailable, errMsgVerificationUnavailable
	}
	if n > emailChangeIssueLimit {
		_ = h.redis.Decr(ctx, key).Err()
		return key, false, http.StatusTooManyRequests, "Too many email change requests for this address. Try again later."
	}
	return key, true, 0, ""
}

func (h *Handler) refundEmailChangeIssueBudget(ctx context.Context, key string) {
	if h.redis == nil || key == "" {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	_ = h.redis.Decr(rctx, key).Err()
}

// ListBackupEmails returns the authenticated user's verified and pending
// backup email addresses (#108).
func (h *Handler) ListBackupEmails(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	rows, err := h.db.QueryContext(ctx, `
		SELECT id::text, email, verified_at IS NOT NULL,
		       (verified_at IS NOT NULL AND maturity_contested_at IS NULL AND matures_at <= NOW()),
		       created_at
		FROM user_backup_emails
		WHERE user_id = $1
		ORDER BY created_at ASC
	`, userID)
	if err != nil {
		h.log.Error("Failed to list backup emails", "error", err, "user_id", userID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedLoadBackupEmails})
		return
	}
	defer rows.Close() //nolint:errcheck

	items := make([]backupEmailItem, 0, maxVerifiedBackupEmails)
	for rows.Next() {
		var item backupEmailItem
		if err := rows.Scan(&item.ID, &item.Email, &item.Verified, &item.Mature, &item.CreatedAt); err != nil {
			h.log.Error("Failed to scan backup email", "error", err, "user_id", userID)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedLoadBackupEmails})
			return
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		h.log.Error("Failed iterating backup emails", "error", err, "user_id", userID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedLoadBackupEmails})
		return
	}

	c.JSON(http.StatusOK, gin.H{"backup_emails": items})
}

// AddBackupEmail begins adding a verified backup email address (#108).
// Enforces login-floor step-up, global address uniqueness (advisory lock
// before users lock), max 2 verified addresses per account, and sends a
// 6-digit verification code to the candidate address.
func (h *Handler) AddBackupEmail(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	var req struct {
		Email string `json:"email" binding:"required"`
		mfaStepUpCredentials
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	normalized := auth.NormalizeEmail(req.Email)
	if !isValidEmail(normalized) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidEmailAddress})
		return
	}

	attempt, ok := h.reserveStepUpPassword(c, userID, req.Password)
	if !ok {
		return
	}
	charged, admitted := h.chargeMFASettingsCode(c, userID, req.MFACode)
	if !admitted {
		return
	}

	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAddBackupEmail})
		return
	}
	defer h.endMFASettingsTx(tx, attempt)

	// Global lock order: advisory address lock -> users -> user_backup_emails.
	if err := auth.AcquireEmailAddressLockTx(ctx, tx, normalized); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAddBackupEmail})
		return
	}
	subj, e := stepup.LockSubjectTx(ctx, tx, userID, stepup.LockForShare, middleware.TokenCredentialEpoch(c))
	if e != nil {
		h.refuseMFASettingsStepUp(c, e, subjectStage(e))
		return
	}
	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, userID, false); err != nil {
		h.refuseRecoveryState(c, err, errMsgFailedAddBackupEmail)
		return
	}
	if e, stage := h.verifyMFASettingsStepUpTx(ctx, tx, userID, subj, req.mfaStepUpCredentials, backupEmailStepUp, stepUpCharge{attempt, charged}); e != nil {
		h.refuseMFASettingsStepUp(c, e, stage)
		return
	}

	if status, msg := checkBackupEmailQuotaAndAvailabilityTx(ctx, tx, userID, normalized, errMsgFailedAddBackupEmail); status != 0 {
		c.JSON(status, gin.H{"error": msg})
		return
	}

	// Clean up any stale unverified row for the same (user, address) before inserting.
	_, _ = tx.ExecContext(ctx, `DELETE FROM user_backup_emails WHERE user_id = $1 AND normalized_email = $2 AND verified_at IS NULL`, userID, normalized)

	enrolClass := 1
	if len(subj.MFAMethods) > 0 {
		enrolClass = 2
	}
	backupID, err := accountguard.InsertBackupEmailTx(ctx, tx, userID, strings.TrimSpace(req.Email), normalized, auth.MailboxKey(normalized), enrolClass)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAddBackupEmail})
		return
	}

	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAddBackupEmail})
		return
	}
	h.clearTxStepUpAfterCommit(c, userID)

	h.persistAndSendBackupEmailCode(c, userID, backupID, strings.TrimSpace(req.Email), normalized)
}

func (h *Handler) persistAndSendBackupEmailCode(c *gin.Context, userID, backupID, rawEmail, normalized string) {
	ctx := c.Request.Context()
	code, err := accountrecovery.GenerateSixDigitCode()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate verification code"})
		return
	}
	if h.redis != nil {
		val := fmt.Sprintf("%s:%s:%s", userID, normalized, hashCodeSHA256(code))
		codeKey := fmt.Sprintf(redisKeyBackupEmailVerifyCode, backupID)
		_, err := h.redis.TxPipelined(ctx, func(p redis.Pipeliner) error {
			p.Set(ctx, codeKey, val, backupEmailVerifyTTL)
			p.Del(ctx, redisKeyOTPAttemptsPfx+codeKey) // a new code gets its own attempts
			return nil
		})
		if err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to store verification code"})
			return
		}
	}
	if h.emailCodesAllowed() && h.emailSvc != nil {
		if err := h.emailSvc.SendVerificationCode(normalized, code); err != nil {
			h.log.Error("Failed to send backup email verification code", "failure_class", "backup_email_verify_send")
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedSendVerificationCode})
			return
		}
	} else {
		h.log.Info("Backup email verification code generated (SMTP unconfigured)", "backup_id", backupID)
	}

	c.JSON(http.StatusCreated, gin.H{
		"id":         backupID,
		"email":      rawEmail,
		"verified":   false,
		"expires_at": time.Now().Add(backupEmailVerifyTTL).UTC().Format(time.RFC3339),
	})
}

// VerifyBackupEmail confirms ownership of a pending backup email via its
// 6-digit verification code (#108).
func (h *Handler) VerifyBackupEmail(c *gin.Context) {
	userID := c.GetString("user_id")
	backupID := c.Param("id")
	ctx := c.Request.Context()

	if _, err := uuid.Parse(backupID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidBackupEmailID})
		return
	}
	var req struct {
		Code string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgCodeRequired})
		return
	}
	code := strings.TrimSpace(req.Code)
	if !isValidEmailCode(code) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgCodeMustBe6Digits})
		return
	}

	normalized, ok := h.checkBackupEmailCode(c, userID, backupID, code)
	if !ok {
		return
	}

	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedVerifyBackupEmail})
		return
	}
	defer func() { _ = tx.Rollback() }()

	if err := auth.AcquireEmailAddressLockTx(ctx, tx, normalized); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedVerifyBackupEmail})
		return
	}
	if _, err := stepup.LockSubjectTx(ctx, tx, userID, stepup.LockForShare, middleware.TokenCredentialEpoch(c)); err != nil {
		if err.Status >= http.StatusInternalServerError {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedVerifyBackupEmail})
			return
		}
		c.JSON(http.StatusUnauthorized, gin.H{"error": stepup.ErrMsgAuthenticationRequired})
		return
	}
	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, userID, false); err != nil {
		h.refuseRecoveryState(c, err, errMsgFailedVerifyBackupEmail)
		return
	}

	if status, msg := checkBackupEmailQuotaAndAvailabilityTx(ctx, tx, userID, normalized, errMsgFailedVerifyBackupEmail); status != 0 {
		c.JSON(status, gin.H{"error": msg})
		return
	}

	affected, err := accountguard.VerifyBackupEmailTx(ctx, tx, backupID, userID, normalized)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedVerifyBackupEmail})
		return
	}
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Pending backup email not found"})
		return
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedVerifyBackupEmail})
		return
	}

	_ = h.redis.Del(ctx, fmt.Sprintf(redisKeyBackupEmailVerifyCode, backupID)).Err()
	h.emitHTTPEvent(c, securityevent.Event{
		EventType:  securityevent.EventMFA,
		Outcome:    securityevent.OutcomeSuccess,
		Severity:   securityevent.SeverityInformational,
		ReasonCode: securityevent.ReasonFactorEnabled,
	})
	c.JSON(http.StatusOK, gin.H{"message": "Backup email verified", "id": backupID})
}

// checkBackupEmailCode counts the attempt, then compares the code with the
// stored one. It returns the pending address.
func (h *Handler) checkBackupEmailCode(c *gin.Context, userID, backupID, code string) (string, bool) {
	ctx := c.Request.Context()
	if h.redis == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgVerificationUnavailable})
		return "", false
	}
	codeKey := fmt.Sprintf(redisKeyBackupEmailVerifyCode, backupID)
	stored, err := h.redis.Get(ctx, codeKey).Result()
	if errors.Is(err, redis.Nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Verification code expired or not found"})
		return "", false
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgVerificationUnavailable})
		return "", false
	}

	parts := strings.SplitN(stored, ":", 3)
	if len(parts) != 3 || parts[0] != userID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid verification code"})
		return "", false
	}
	if status, msg := h.chargeOTPAttempt(ctx, codeKey); status != 0 {
		c.JSON(status, gin.H{"error": msg})
		return "", false
	}
	expectedHash := parts[2]
	actualHash := hashCodeSHA256(code)
	if subtle.ConstantTimeCompare([]byte(expectedHash), []byte(actualHash)) != 1 {
		// Not a 401: the apps read that as an ended session and send the code again.
		c.JSON(http.StatusBadRequest, gin.H{"error": "Incorrect verification code"})
		return "", false
	}
	return parts[1], true
}

// DeleteBackupEmail removes a backup email (step-up gated) and falls back
// email_mfa_target_id to primary when removed (#108 / #110).
func (h *Handler) DeleteBackupEmail(c *gin.Context) {
	userID := c.GetString("user_id")
	backupID := c.Param("id")
	ctx := c.Request.Context()

	if _, err := uuid.Parse(backupID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidBackupEmailID})
		return
	}
	var req mfaStepUpCredentials
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}

	tx, subj, attempt, charged, ok := h.openMFASettingsTx(c, userID, req, lockForNoKeyUpdate)
	if !ok {
		return
	}
	defer h.endMFASettingsTx(tx, attempt)

	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, userID, true); err != nil {
		h.refuseRecoveryState(c, err, errMsgFailedRemoveBackupEmail)
		return
	}
	if e, stage := h.verifyMFASettingsStepUpTx(ctx, tx, userID, subj, req, backupEmailStepUp, stepUpCharge{attempt, charged}); e != nil {
		h.refuseMFASettingsStepUp(c, e, stage)
		return
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM user_backup_emails WHERE id = $1 AND user_id = $2`, backupID, userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRemoveBackupEmail})
		return
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Backup email not found"})
		return
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRemoveBackupEmail})
		return
	}
	h.clearTxStepUpAfterCommit(c, userID)
	c.JSON(http.StatusOK, gin.H{"message": "Backup email removed"})
}

// SelfRemoveBackupEmailBegin initiates sessionless T2b removal of a verified
// backup address (POST /api/v1/auth/backup-email/remove/begin, uniform 202).
func (h *Handler) SelfRemoveBackupEmailBegin(c *gin.Context) {
	var req struct {
		Email string `json:"email" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || !isValidEmail(auth.NormalizeEmail(req.Email)) {
		c.JSON(http.StatusAccepted, gin.H{"message": "If that backup address is registered, a confirmation code has been sent."})
		return
	}
	ctx := c.Request.Context()
	norm := auth.NormalizeEmail(req.Email)
	var id string
	err := h.db.QueryRowContext(ctx, `
		SELECT id::text FROM user_backup_emails WHERE normalized_email = $1 AND verified_at IS NOT NULL
	`, norm).Scan(&id)
	if err == nil && h.redis != nil {
		if code, genErr := accountrecovery.GenerateSixDigitCode(); genErr == nil {
			_ = h.redis.Set(ctx, fmt.Sprintf(redisKeyBackupEmailSelfRemove, norm), hashCodeSHA256(code), backupEmailVerifyTTL).Err()
			if h.emailCodesAllowed() && h.emailSvc != nil {
				_ = h.emailSvc.SendVerificationCode(norm, code)
			}
		}
	}
	c.JSON(http.StatusAccepted, gin.H{"message": "If that backup address is registered, a confirmation code has been sent."})
}

// SelfRemoveBackupEmailConfirm completes sessionless T2b removal of a verified
// backup address (POST /api/v1/auth/backup-email/remove/confirm).
// Explicitly exempt from post_recovery cooldown so a third-party mailbox owner
// can always disavow an unwanted link.
func (h *Handler) SelfRemoveBackupEmailConfirm(c *gin.Context) {
	var req struct {
		Email string `json:"email" binding:"required"`
		Code  string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || h.redis == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	norm := auth.NormalizeEmail(req.Email)
	code := strings.TrimSpace(req.Code)
	if !isValidEmailCode(code) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgCodeMustBe6Digits})
		return
	}
	ctx := c.Request.Context()
	storedHash, err := h.redis.GetDel(ctx, fmt.Sprintf(redisKeyBackupEmailSelfRemove, norm)).Result()
	if err != nil || subtle.ConstantTimeCompare([]byte(storedHash), []byte(hashCodeSHA256(code))) != 1 {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired verification code"})
		return
	}
	if _, err := h.db.ExecContext(ctx, `DELETE FROM user_backup_emails WHERE normalized_email = $1 AND verified_at IS NOT NULL`, norm); err != nil {
		h.log.Error(errMsgFailedRemoveBackupEmail, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRemoveBackupEmail})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Backup email removed"})
}

// chargeOTPAttempt counts a guess at the code under codeKey BEFORE it is
// compared, so concurrent guesses cannot share one count. Past the limit it
// deletes the code. A returned status ends the request.
func (h *Handler) chargeOTPAttempt(ctx context.Context, codeKey string) (int, string) {
	n, err := h.countInWindow(ctx, redisKeyOTPAttemptsPfx+codeKey, backupEmailVerifyTTL)
	if err != nil {
		return http.StatusServiceUnavailable, errMsgVerificationUnavailable
	}
	if n <= maxOTPAttempts {
		return 0, ""
	}
	if err := h.redis.Del(ctx, codeKey).Err(); err != nil {
		h.log.Warn("Could not delete an exhausted email code", "error_class", "redis_unavailable")
	}
	return http.StatusBadRequest, "Too many incorrect codes. Request a new code."
}

// SetEmailMFATarget sets the user's email-MFA delivery target in Postgres
// (PUT /api/v1/mfa/email-target, #110). Passing null target_id selects primary;
// passing a UUID requires a verified, mature, uncontested backup email owned by
// the authenticated user.
func (h *Handler) SetEmailMFATarget(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	var req struct {
		TargetID *string `json:"target_id"`
		mfaStepUpCredentials
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	if req.TargetID != nil && *req.TargetID != "" {
		if _, err := uuid.Parse(*req.TargetID); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid backup email target ID"})
			return
		}
	}

	tx, subj, attempt, charged, ok := h.openMFASettingsTx(c, userID, req.mfaStepUpCredentials, lockForNoKeyUpdate)
	if !ok {
		return
	}
	defer h.endMFASettingsTx(tx, attempt)

	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, userID, true); err != nil {
		h.refuseRecoveryState(c, err, errMsgFailedUpdateEmailTarget)
		return
	}
	if e, stage := h.verifyMFASettingsStepUpTx(ctx, tx, userID, subj, req.mfaStepUpCredentials, backupEmailStepUp, stepUpCharge{attempt, charged}); e != nil {
		h.refuseMFASettingsStepUp(c, e, stage)
		return
	}

	var targetVal any
	if req.TargetID != nil && *req.TargetID != "" {
		if status, msg := validateMatureBackupTargetTx(ctx, tx, userID, *req.TargetID); status != 0 {
			c.JSON(status, gin.H{"error": msg})
			return
		}
		targetVal = *req.TargetID
	}

	if _, err := tx.ExecContext(ctx, `UPDATE users SET email_mfa_target_id = $1 WHERE id = $2`, targetVal, userID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateEmailTarget})
		return
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateEmailTarget})
		return
	}
	h.clearTxStepUpAfterCommit(c, userID)

	c.JSON(http.StatusOK, gin.H{"email_target_id": req.TargetID})
}

type primaryEmailChangeReq struct {
	NewEmail             string             `json:"new_email" binding:"required"`
	SSOReauthToken       string             `json:"sso_reauth_token"`
	SecondaryChallengeID string             `json:"secondary_challenge_id"`
	SecondaryMFA         *secondaryMFAInput `json:"secondary_mfa"`
	mfaStepUpCredentials
}

type primaryEmailChangeAuthInput struct {
	userID        string
	session       changeSession
	issueKey      string
	norm          string
	risky         bool
	phoneOK       bool
	subj          stepup.Subject
	attempt       *stepup.PasswordAttempt
	charged       stepup.Charged
	primaryMethod string
	req           primaryEmailChangeReq
}

// beginPlainEmailChange starts a primary email change (#108) while the recovery
// window is off: the password and the account's own factor, then a 6-digit code
// to the new address.
func (h *Handler) beginPlainEmailChange(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	var req struct {
		NewEmail string `json:"new_email" binding:"required"`
		mfaStepUpCredentials
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	norm := auth.NormalizeEmail(req.NewEmail)
	if !isValidEmail(norm) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidEmailAddress})
		return
	}

	tx, subj, attempt, charged, ok := h.openMFASettingsTx(c, userID, req.mfaStepUpCredentials, lockForShare)
	if !ok {
		return
	}
	defer h.endMFASettingsTx(tx, attempt)

	if e, stage := h.verifyMFASettingsStepUpTx(ctx, tx, userID, subj, req.mfaStepUpCredentials, backupEmailStepUp, stepUpCharge{attempt, charged}); e != nil {
		h.refuseMFASettingsStepUp(c, e, stage)
		return
	}
	mfaProof, status, msg := preparePlainEmailChangeTx(ctx, tx, userID, norm, subj.MFAEnabled)
	if status != 0 {
		c.JSON(status, gin.H{"error": msg})
		return
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	h.clearTxStepUpAfterCommit(c, userID)

	code, err := accountrecovery.GenerateSixDigitCode()
	if err != nil || h.redis == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	changeID := uuid.NewString()
	val := fmt.Sprintf("%s:%s:%s%s", userID, norm, hashCodeSHA256(code), mfaProof)
	if err := h.redis.Set(ctx, redisKeyPrimaryEmailChangePfx+changeID, val, backupEmailVerifyTTL).Err(); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	if h.canSendSetupEmail() {
		if err := h.emailSvc.SendVerificationCode(norm, code); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedSendVerificationCode})
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{"change_id": changeID, "email": strings.TrimSpace(req.NewEmail)})
}

// preparePlainEmailChangeTx checks that the account may move to norm, and names
// the MFA enable that this request proved.
func preparePlainEmailChangeTx(ctx context.Context, tx *sql.Tx, userID, norm string, mfaEnabled bool) (string, int, string) {
	if err := auth.CheckAddressAvailableTx(ctx, tx, norm, "", ""); err != nil {
		if errors.Is(err, auth.ErrEmailAddressTaken) {
			return "", http.StatusConflict, errMsgEmailAlreadyInUse
		}
		return "", http.StatusInternalServerError, errMsgFailedStartEmailChange
	}
	proof, err := emailChangeMFAProofTx(ctx, tx, userID, mfaEnabled)
	if err != nil {
		return "", http.StatusInternalServerError, errMsgFailedStartEmailChange
	}
	return proof, 0, ""
}

// emailChangeMFAProofTx is the mark that the begin step stores when the caller
// proved the MFA enable now in force.
func emailChangeMFAProofTx(ctx context.Context, tx *sql.Tx, userID string, mfaEnabled bool) (string, error) {
	if !mfaEnabled {
		return "", nil
	}
	stamp, err := mfaEnableStampTx(ctx, tx, userID)
	if err != nil {
		return "", err
	}
	return ":" + primaryEmailChangeMFAProved + stamp, nil
}

// ChangePrimaryEmailBegin starts a primary email change (#108 / #936) by
// verifying the caller's step-up credentials (or single-use SSO re-auth proof
// for SSO-only accounts), enforcing post_recovery cooldown, running the
// risky-device secondary-MFA check, reserving the target address for 10m, and
// emailing a 6-digit verification code to the new address.
func (h *Handler) ChangePrimaryEmailBegin(c *gin.Context) {
	if h.acctRecovery == nil {
		h.beginPlainEmailChange(c)
		return
	}
	userID := c.GetString("user_id")
	ctx := c.Request.Context()
	session, ok := h.requireChangeSession(c)
	if !ok {
		return
	}

	var req primaryEmailChangeReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	norm := auth.NormalizeEmail(req.NewEmail)
	if !isValidEmail(norm) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidEmailAddress})
		return
	}

	if !h.canSendSetupEmail() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgEmailCodesUnavailable})
		return
	}
	issueKey, issueOK, issueStatus, issueMsg := h.chargeEmailChangeIssueBudget(ctx, norm)
	if !issueOK {
		c.JSON(issueStatus, gin.H{"error": issueMsg})
		return
	}

	// A provider can return a proof from a sign-in the browser already had, so it
	// never stands alone where the account has another factor.
	risky := req.SSOReauthToken != ""
	if !risky {
		risky = h.assessEmailChangeRisk(c, userID, session)
	}
	phoneOK, aborted := h.precheckPhoneSecondaryMFA(c, userID, session.epoch, issueKey, req)
	if aborted {
		return
	}
	charged, attempt, ok := h.admitEmailChangeStepUp(c, userID, issueKey, req)
	if !ok {
		return
	}

	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		h.settleStepUpPassword(attempt)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	defer h.endMFASettingsTx(tx, attempt)

	subj, ok := h.lockPrimaryEmailChangeTx(c, tx, userID, norm, session.epoch, issueKey)
	if !ok {
		return
	}

	in := primaryEmailChangeAuthInput{
		userID: userID, session: session,
		issueKey: issueKey, norm: norm, risky: risky, phoneOK: phoneOK,
		subj: subj, attempt: attempt, charged: charged, req: req,
	}
	primaryMethod, ok := h.authenticatePrimaryEmailChangeTx(c, tx, in)
	if !ok {
		return
	}
	in.primaryMethod = primaryMethod

	if !h.handleEmailChangeSecondaryMFATx(c, tx, in) {
		return
	}

	expiresAt, status, msg := reservePendingEmailChangeTx(ctx, tx, userID, norm)
	if status != 0 {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		c.JSON(status, gin.H{"error": msg})
		return
	}
	mfaProof, err := emailChangeMFAProofTx(ctx, tx, userID, subj.MFAEnabled)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	h.clearTxStepUpAfterCommit(c, userID)
	h.issuePrimaryEmailChangeCode(c, pendingEmailChange{
		userID: userID, rawEmail: strings.TrimSpace(req.NewEmail), norm: norm,
		mfaProof: mfaProof, issueKey: issueKey, expiresAt: expiresAt,
	})
}

func (h *Handler) assessEmailChangeRisk(c *gin.Context, userID string, session changeSession) bool {
	riskRes, riskErr := accountrecovery.AssessDeviceRisk(c.Request.Context(), h.db, accountrecovery.DeviceSignal{
		UserID:         userID,
		RefreshTokenID: session.sessionID,
		MachineID:      c.GetHeader("X-Machine-Id"),
		IPAddress:      c.ClientIP(),
		UserAgent:      c.GetHeader("User-Agent"),
	})
	if riskErr != nil {
		h.log.Warn("Device risk assessment failed; defaulting to risky", "failure_class", "device_risk_assess_failed")
		return true
	}
	return riskRes.Risky
}

func (h *Handler) precheckPhoneSecondaryMFA(c *gin.Context, userID, credEpoch, issueKey string, req primaryEmailChangeReq) (phoneOK, aborted bool) {
	if req.SecondaryChallengeID == "" || req.SecondaryMFA == nil {
		return false, false
	}
	if strings.ToLower(strings.TrimSpace(req.SecondaryMFA.Method)) != "phone" {
		return false, false
	}
	ctx := c.Request.Context()
	if _, err := uuid.Parse(req.SecondaryChallengeID); err != nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid secondary challenge ID"})
		return false, true
	}
	ok, err := h.CheckPhoneSecondaryMFA(ctx, userID, req.SecondaryChallengeID, credEpoch, strings.TrimSpace(req.SecondaryMFA.Code))
	if err != nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		if errors.Is(err, ErrPhoneMFAUnavailable) {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Phone verification is currently unavailable"})
			return false, true
		}
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgVerificationUnavailable})
		return false, true
	}
	return ok, false
}

func (h *Handler) admitEmailChangeStepUp(c *gin.Context, userID, issueKey string, req primaryEmailChangeReq) (stepup.Charged, *stepup.PasswordAttempt, bool) {
	ctx := c.Request.Context()
	var charged stepup.Charged
	shouldCharge := req.sent() || (req.SecondaryMFA != nil && (req.SecondaryMFA.Method == "totp" || req.SecondaryMFA.Method == "webauthn"))
	if shouldCharge {
		var ok bool
		if charged, ok = h.allowMFASettingsStepUp(c, userID); !ok {
			h.refundEmailChangeIssueBudget(ctx, issueKey)
			return stepup.Charged{}, nil, false
		}
	}
	var attempt *stepup.PasswordAttempt
	if req.SSOReauthToken == "" {
		var ok bool
		attempt, ok = h.reserveStepUpPassword(c, userID, req.Password)
		if !ok {
			h.refundEmailChangeIssueBudget(ctx, issueKey)
			return stepup.Charged{}, nil, false
		}
	}
	return charged, attempt, true
}

func (h *Handler) lockPrimaryEmailChangeTx(c *gin.Context, tx *sql.Tx, userID, norm, credEpoch, issueKey string) (stepup.Subject, bool) {
	ctx := c.Request.Context()
	// Canonical lock order: advisory email lock -> writer barrier -> users -> recovery state.
	if err := auth.AcquireEmailAddressLockTx(ctx, tx, norm); err != nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return stepup.Subject{}, false
	}
	if err := loginfamily.EnsureWriterBarrierTx(ctx, tx); err != nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return stepup.Subject{}, false
	}
	subj, e := stepup.LockSubjectTx(ctx, tx, userID, stepup.LockForNoKeyUpdate, credEpoch)
	if e != nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		h.refuseMFASettingsStepUp(c, e, subjectStage(e))
		return stepup.Subject{}, false
	}
	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, userID, true); err != nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		h.refuseRecoveryState(c, err, errMsgFailedStartEmailChange)
		return stepup.Subject{}, false
	}
	if err := accountrecovery.MarkFactorsTx(ctx, tx); err != nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return stepup.Subject{}, false
	}
	return subj, true
}

func (h *Handler) authenticatePrimaryEmailChangeTx(c *gin.Context, tx *sql.Tx, in primaryEmailChangeAuthInput) (string, bool) {
	ctx := c.Request.Context()
	var pld bool
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(password_login_disabled, FALSE) FROM users WHERE id = $1`, in.userID).Scan(&pld); err != nil {
		h.refundEmailChangeIssueBudget(ctx, in.issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return "", false
	}
	passwordless := auth.EffectivePasswordLoginDisabled(h.instanceType, pld)
	if in.req.SSOReauthToken != "" {
		if !passwordless {
			h.refundEmailChangeIssueBudget(ctx, in.issueKey)
			c.JSON(http.StatusForbidden, gin.H{
				"error": "Confirm this change with your password",
				"code":  "sso_reauth_not_allowed",
			})
			return "", false
		}
		return h.authenticateEmailChangeSSOTx(c, tx, in)
	}
	if passwordless && in.req.Password == "" {
		h.refundEmailChangeIssueBudget(ctx, in.issueKey)
		c.JSON(http.StatusForbidden, gin.H{
			"error": "Re-authenticate with your SSO provider to change your email",
			"code":  "sso_reauth_required",
		})
		return "", false
	}
	return h.authenticateEmailChangePasswordTx(c, tx, in)
}

func (h *Handler) authenticateEmailChangeSSOTx(c *gin.Context, tx *sql.Tx, in primaryEmailChangeAuthInput) (string, bool) {
	ctx := c.Request.Context()
	_, spent, spendErr := accountrecovery.SpendSSOReauthProofTx(ctx, tx, accountrecovery.SpendSSOReauthInput{
		Token:           in.req.SSOReauthToken,
		UserID:          in.userID,
		Purpose:         accountrecovery.SSOReauthPurposeEmailChange,
		CredentialEpoch: in.session.epoch,
		LoginFamilyID:   in.session.familyID,
	})
	if spendErr != nil {
		h.refundEmailChangeIssueBudget(ctx, in.issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return "", false
	}
	if !spent {
		h.refundEmailChangeIssueBudget(ctx, in.issueKey)
		c.JSON(http.StatusForbidden, gin.H{
			"error": "Invalid or expired SSO re-authentication proof",
			"code":  "sso_reauth_invalid",
		})
		return "", false
	}
	if !in.subj.MFAEnabled {
		return "", true
	}
	method, e := h.verifyEmailChangeMFATx(ctx, tx, in)
	if e != nil {
		stage := stageMFAInvalid
		switch {
		case e.Status >= http.StatusInternalServerError:
			stage = stageInternal
		case in.req.MFACode == "":
			stage = stageMFAMissing
		}
		h.refuseEmailChangeStepUp(c, tx, in, e, stage)
		return "", false
	}
	return method, true
}

// verifyEmailChangeMFATx checks the account's own factor and names the family
// that matched.
func (h *Handler) verifyEmailChangeMFATx(ctx context.Context, tx *sql.Tx, in primaryEmailChangeAuthInput) (string, *stepup.Error) {
	if in.req.MFACode == "" {
		return "", &stepup.Error{Status: http.StatusForbidden, Body: gin.H{
			"error": "MFA verification required", "mfa_required": true, "methods": in.subj.MFAMethods,
		}}
	}
	verified, method, err := h.VerifyCodeWithMethodTx(ctx, tx, in.userID, stepup.PurposePrimaryEmailChange, in.req.MFACode)
	if err == nil && !verified {
		// Released apps ask for a security-key token under the backup-email purpose
		// here. Both actions are settings of the same address book, so that one
		// purpose stays valid for this step.
		method = string(stepup.FactorWebAuthn)
		verified, err = h.consumeWebAuthnInlineToken(ctx, tx, in.userID, stepup.PurposeBackupEmailSet, in.req.MFACode)
	}
	switch {
	case stepup.IsBusy(err):
		return "", stepup.BusyError(fmt.Errorf("mfa verify: %w", err))
	case err != nil:
		return "", &stepup.Error{
			Status: http.StatusInternalServerError,
			Body:   gin.H{"error": stepup.ErrMsgVerificationFailed},
			Cause:  fmt.Errorf("mfa verify: %w", err),
		}
	case !verified:
		return "", &stepup.Error{Status: http.StatusForbidden, Body: gin.H{"error": stepup.ErrMsgInvalidMFACode}}
	}
	return accountrecovery.CanonicalFactorFamily(method), nil
}

// refuseEmailChangeStepUp answers a refused factor. A check that was only busy
// is not charged, and its transaction ends before the refund's Redis call.
func (h *Handler) refuseEmailChangeStepUp(c *gin.Context, tx *sql.Tx, in primaryEmailChangeAuthInput, e *stepup.Error, stage gateStage) {
	ctx := c.Request.Context()
	if stepup.IsBusy(e) {
		h.rollbackQuietly(tx)
		h.refundBusyStepUp(ctx, in.charged, e)
	}
	h.refundEmailChangeIssueBudget(ctx, in.issueKey)
	h.refuseMFASettingsStepUp(c, e, stage)
}

func (h *Handler) authenticateEmailChangePasswordTx(c *gin.Context, tx *sql.Tx, in primaryEmailChangeAuthInput) (string, bool) {
	primaryMethod := ""
	e, stage := verifyStepUpFactors(in.attempt, in.subj, in.req.mfaStepUpCredentials, primaryEmailChangeStepUp.wording, func() *stepup.Error {
		var mfaErr *stepup.Error
		primaryMethod, mfaErr = h.verifyEmailChangeMFATx(c.Request.Context(), tx, in)
		return mfaErr
	})
	if e != nil {
		h.refuseEmailChangeStepUp(c, tx, in, e, stage)
		return "", false
	}
	return primaryMethod, true
}

// handleEmailChangeSecondaryMFATx checks the second factor, or asks for one on a
// risky device. It returns false once it has answered the request.
func (h *Handler) handleEmailChangeSecondaryMFATx(c *gin.Context, tx *sql.Tx, in primaryEmailChangeAuthInput) bool {
	if in.req.SecondaryChallengeID != "" && in.req.SecondaryMFA != nil {
		if e := h.verifyEmailChangeSecondaryMFATx(c.Request.Context(), tx, in); e != nil {
			h.refuseEmailChangeSecondary(c, tx, in, e)
			return false
		}
		return true
	}
	if !in.risky {
		return true
	}
	return h.requestEmailChangeSecondaryMFATx(c, tx, in)
}

func (h *Handler) refuseEmailChangeSecondary(c *gin.Context, tx *sql.Tx, in primaryEmailChangeAuthInput, e *stepup.Error) {
	h.rollbackQuietly(tx)
	ctx := c.Request.Context()
	h.refundBusyStepUp(ctx, in.charged, e)
	h.refundEmailChangeIssueBudget(ctx, in.issueKey)
	e.Write(c)
}

// requestEmailChangeSecondaryMFATx offers the factors the caller has not used
// yet. It returns the proofs of this request, so the caller sends them again
// with the second factor. A caller with no other factor goes on (true). One
// whose only other factor is still maturing is refused.
func (h *Handler) requestEmailChangeSecondaryMFATx(c *gin.Context, tx *sql.Tx, in primaryEmailChangeAuthInput) bool {
	ctx := c.Request.Context()
	fail := func(err error) bool {
		h.log.Error("Failed to issue the email change secondary challenge", "error", err)
		h.refuseEmailChangeSecondary(c, tx, in, emailChangeSecondaryFault(err))
		return false
	}
	factors, err := accountrecovery.LoadSecondaryFactorsTx(ctx, tx, in.userID, h.SecondaryFactorAvailability())
	if err != nil {
		return fail(err)
	}
	var consumed []string
	if in.primaryMethod != "" {
		consumed = append(consumed, in.primaryMethod)
	}
	unused, waiting := factors.Offer(consumed)
	if waiting {
		h.refuseEmailChangeSecondary(c, tx, in, &stepup.Error{Status: http.StatusForbidden, Body: gin.H{
			"code":  "secondary_mfa_not_ready",
			"error": "Your verification methods changed too recently. Try again from a device you use regularly, or wait up to three days.",
		}})
		return false
	}
	if len(unused) == 0 {
		h.emitHTTPEvent(c, securityevent.Event{
			EventType:  securityevent.EventSecurityControl,
			Outcome:    securityevent.OutcomeDegraded,
			Severity:   securityevent.SeverityMedium,
			ReasonCode: securityevent.ReasonRiskyDeviceSecondaryMFAExhausted,
		})
		return true
	}
	if err := accountrecovery.ReturnFactorsTx(ctx, tx); err != nil {
		return fail(err)
	}
	ch, err := accountrecovery.CreateChallengeTx(ctx, tx, accountrecovery.CreateChallengeInput{
		UserID:                  in.userID,
		ActionKind:              accountrecovery.ActionEmailChangeSecondary,
		CredentialEpoch:         in.session.epoch,
		LoginFamilyID:           in.session.familyID,
		TargetEmailNorm:         in.norm,
		PrimaryMethod:           in.primaryMethod,
		AllowedSecondaryMethods: unused,
		PrimaryVerified:         true,
	})
	if err != nil {
		return fail(err)
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	h.refundEmailChangeIssueBudget(ctx, in.issueKey)
	var phoneOffer *auth.PhoneMFAOffer
	if slices.Contains(unused, "phone") {
		if phoneOffer, err = h.PhoneSecondaryOffer(ctx, in.userID); err != nil {
			h.log.Warn("Failed to load phone secondary MFA offer", "error_class", "phone_offer")
		}
	}
	h.emitHTTPEvent(c, securityevent.Event{
		EventType:  securityevent.EventSecurityControl,
		Outcome:    securityevent.OutcomeDenied,
		Severity:   securityevent.SeverityMedium,
		ReasonCode: securityevent.ReasonRiskyDeviceSecondaryMFATriggered,
	})
	c.JSON(http.StatusForbidden, gin.H{
		"error":                  "Additional verification is required on this device.",
		"code":                   "secondary_mfa_required",
		"secondary_challenge_id": ch.ID,
		"secondary_methods":      unused,
		"webauthn_purpose":       string(stepup.PurposePrimaryEmailChangeSecondary),
		"backup_emails":          factors.BackupEmails,
		"phone_mfa":              phoneOffer,
	})
	return false
}

func reservePendingEmailChangeTx(ctx context.Context, tx *sql.Tx, userID, norm string) (time.Time, int, string) {
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM user_email_reservations
		WHERE user_id = $1 AND normalized_email = $2 AND reason = 'pending_change'
	`, userID, norm); err != nil {
		return time.Time{}, http.StatusInternalServerError, errMsgFailedStartEmailChange
	}
	if err := auth.CheckAddressAvailableTx(ctx, tx, norm, "", ""); err != nil {
		if errors.Is(err, auth.ErrEmailAddressTaken) {
			return time.Time{}, http.StatusConflict, errMsgEmailAlreadyInUse
		}
		return time.Time{}, http.StatusInternalServerError, errMsgFailedStartEmailChange
	}
	var expiresAt time.Time
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO user_email_reservations (user_id, normalized_email, reason, reserved_until)
		VALUES ($1, $2, 'pending_change', clock_timestamp() + interval '10 minutes')
		RETURNING reserved_until
	`, userID, norm).Scan(&expiresAt); err != nil {
		return time.Time{}, http.StatusInternalServerError, errMsgFailedStartEmailChange
	}
	return expiresAt, 0, ""
}

// pendingEmailChange is one started change that waits for its code.
type pendingEmailChange struct {
	userID    string
	rawEmail  string
	norm      string
	mfaProof  string
	issueKey  string
	expiresAt time.Time
}

func (h *Handler) issuePrimaryEmailChangeCode(c *gin.Context, change pendingEmailChange) {
	ctx := c.Request.Context()
	code, err := accountrecovery.GenerateSixDigitCode()
	if err != nil || h.redis == nil {
		h.refundEmailChangeIssueBudget(ctx, change.issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	changeID := uuid.NewString()
	val := fmt.Sprintf("%s:%s:%s%s", change.userID, change.norm, hashCodeSHA256(code), change.mfaProof)
	if err := h.redis.Set(ctx, redisKeyPrimaryEmailChangePfx+changeID, val, backupEmailVerifyTTL).Err(); err != nil {
		h.refundEmailChangeIssueBudget(ctx, change.issueKey)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	if err := h.emailSvc.SendVerificationCode(change.norm, code); err != nil {
		h.refundEmailChangeIssueBudget(ctx, change.issueKey)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedSendVerificationCode})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"change_id":  changeID,
		"email":      change.rawEmail,
		"expires_at": change.expiresAt.UTC().Format(time.RFC3339),
	})
}

func emailChangeSecondaryFault(cause error) *stepup.Error {
	return &stepup.Error{
		Status: http.StatusInternalServerError,
		Body:   gin.H{"error": errMsgFailedStartEmailChange},
		Cause:  cause,
	}
}

// emailChangeSecondaryFailure answers a refused challenge or code with 403 and
// a fault with 500.
func emailChangeSecondaryFailure(err error, msg string) *stepup.Error {
	if err == nil {
		return nil
	}
	if accountrecovery.IsChallengeRefusal(err) {
		return &stepup.Error{Status: http.StatusForbidden, Body: gin.H{"error": msg, "code": codeSecondaryMFAInvalid}}
	}
	return emailChangeSecondaryFault(err)
}

// verifyEmailChangeSecondaryMFATx checks the second factor against its challenge
// and spends both. A wrong factor is counted on the challenge, and that count is
// already committed when this returns.
func (h *Handler) verifyEmailChangeSecondaryMFATx(ctx context.Context, tx *sql.Tx, in primaryEmailChangeAuthInput) *stepup.Error {
	id := in.req.SecondaryChallengeID
	if _, err := uuid.Parse(id); err != nil {
		return &stepup.Error{Status: http.StatusBadRequest, Body: gin.H{"error": "Invalid secondary challenge ID"}}
	}
	method := strings.ToLower(strings.TrimSpace(in.req.SecondaryMFA.Method))
	code := strings.TrimSpace(in.req.SecondaryMFA.Code)
	const action = accountrecovery.ActionEmailChangeSecondary
	ch, err := accountrecovery.LoadChallengeForUpdateTx(ctx, tx, id, in.userID, action)
	if err != nil {
		return emailChangeSecondaryFailure(err, errMsgSecondaryChallengeInvalid)
	}
	if !challengeUsableBy(ch, in.session) || ch.TargetEmailNorm.String != in.norm || !slices.Contains(ch.AllowedSecondaryMethods, method) {
		return emailChangeSecondaryFailure(accountrecovery.ErrChallengeNotFound, errMsgSecondaryChallengeInvalid)
	}

	refuse := func() *stepup.Error {
		return emailChangeSecondaryFailure(accountrecovery.RefuseFactorTx(ctx, tx, id, in.userID, action), errMsgInvalidSecondaryCode)
	}
	if method == methodBackupEmail {
		if !isValidEmailCode(code) {
			return &stepup.Error{Status: http.StatusBadRequest, Body: gin.H{"error": errMsgCodeMustBe6Digits}}
		}
		err := accountrecovery.VerifyAndConsumeChallengeTx(ctx, tx, id, in.userID, action, hashCodeSHA256Bytes(code))
		if errors.Is(err, accountrecovery.ErrChallengeInvalidCode) || errors.Is(err, accountrecovery.ErrChallengeExhausted) {
			return refuse()
		}
		return emailChangeSecondaryFailure(err, errMsgSecondaryChallengeInvalid)
	}
	verified, e := h.verifyEmailChangeSecondaryFactorTx(ctx, tx, in, ch, code)
	if e != nil {
		return e
	}
	if !verified {
		return refuse()
	}
	return emailChangeSecondaryFailure(accountrecovery.ConsumeChallengeTx(ctx, tx, id, in.userID, action), errMsgSecondaryChallengeInvalid)
}

// verifyEmailChangeSecondaryFactorTx checks the factors the challenge row does
// not hold a code for: an authenticator, a security key or the phone.
func (h *Handler) verifyEmailChangeSecondaryFactorTx(ctx context.Context, tx *sql.Tx, in primaryEmailChangeAuthInput, ch *accountrecovery.Challenge, code string) (bool, *stepup.Error) {
	if strings.EqualFold(strings.TrimSpace(in.req.SecondaryMFA.Method), "phone") {
		if !in.phoneOK {
			return false, nil
		}
		spent, err := h.ConsumePhoneSecondaryTx(ctx, tx, in.userID, ch.ID, in.session.epoch)
		if err != nil {
			return false, emailChangeSecondaryFault(err)
		}
		return spent, nil
	}
	verified, used, err := h.VerifyCodeWithMethodTx(ctx, tx, in.userID, stepup.PurposePrimaryEmailChangeSecondary, code)
	if stepup.IsBusy(err) {
		return false, stepup.BusyError(fmt.Errorf("mfa verify: %w", err))
	}
	if err != nil {
		return false, emailChangeSecondaryFault(err)
	}
	// Judge the factor that matched, not the method the caller named.
	return verified && accountrecovery.CanonicalFactorFamily(used) != accountrecovery.CanonicalFactorFamily(ch.PrimaryMethod.String), nil
}

// challengeUsableBy reports whether ch is live and belongs to the session.
func challengeUsableBy(ch *accountrecovery.Challenge, session changeSession) bool {
	return ch.Usable() == nil &&
		subtle.ConstantTimeCompare([]byte(ch.CredentialEpoch), []byte(session.epoch)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ch.LoginFamilyID), []byte(session.familyID)) == 1
}

type sendSecondaryMFAReq struct {
	ChallengeID   string `json:"challenge_id" binding:"required"`
	Method        string `json:"method" binding:"required"`
	BackupEmailID string `json:"backup_email_id"`
	Route         string `json:"route"`
}

// SendAccountChangeSecondaryMFA dispatches a secondary verification code
// (backup_email or phone) for an active account_change_challenges row
// (POST /api/v1/users/me/account-change/secondary-mfa/send).
func (h *Handler) SendAccountChangeSecondaryMFA(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()
	session, ok := h.requireChangeSession(c)
	if !ok {
		return
	}

	var req sendSecondaryMFAReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	if _, err := uuid.Parse(req.ChallengeID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid challenge ID"})
		return
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method != methodBackupEmail && method != "phone" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Method must be backup_email or phone"})
		return
	}

	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendSecondaryMFA})
		return
	}
	defer h.rollbackQuietly(tx)

	ch, err := accountrecovery.LoadChallengeAnyActionForUpdateTx(ctx, tx, req.ChallengeID, userID)
	if err != nil {
		if errors.Is(err, accountrecovery.ErrChallengeNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Challenge not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendSecondaryMFA})
		return
	}
	if !challengeUsableBy(ch, session) || !slices.Contains(ch.AllowedSecondaryMethods, method) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Challenge is invalid or expired"})
		return
	}

	if method == methodBackupEmail {
		if !h.chargeSecondaryEmailDay(c, userID) {
			return
		}
		h.sendSecondaryBackupEmailCodeTx(c, tx, userID, ch, req)
		return
	}
	h.sendSecondaryPhoneCodeTx(c, tx, userID, session.epoch, req)
}

// secondaryEmailMaxPerDay bounds how many codes somebody can guess at: each
// code allows five tries.
const secondaryEmailMaxPerDay = 10

func (h *Handler) chargeSecondaryEmailDay(c *gin.Context, userID string) bool {
	if h.redis == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgVerificationUnavailable})
		return false
	}
	n, err := h.countInWindow(c.Request.Context(), "account_recovery:secondary_email_day:"+userID, 24*time.Hour)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgVerificationUnavailable})
		return false
	}
	if n > secondaryEmailMaxPerDay {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "Too many verification codes requested. Please try again later."})
		return false
	}
	return true
}

func (h *Handler) sendSecondaryBackupEmailCodeTx(c *gin.Context, tx *sql.Tx, userID string, ch *accountrecovery.Challenge, req sendSecondaryMFAReq) {
	ctx := c.Request.Context()
	if _, err := uuid.Parse(req.BackupEmailID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidBackupEmailID})
		return
	}
	if !h.SecondaryFactorAvailability().Email {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgEmailCodesUnavailable})
		return
	}
	var targetEmail string
	err := tx.QueryRowContext(ctx, `
		SELECT email
		FROM user_backup_emails
		WHERE id = $1 AND user_id = $2
		  AND verified_at IS NOT NULL
		  AND maturity_contested_at IS NULL
		  AND matures_at <= NOW()
	`, req.BackupEmailID, userID).Scan(&targetEmail)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Backup email not found or not eligible"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendSecondaryMFA})
		return
	}
	code, err := accountrecovery.GenerateSixDigitCode()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendSecondaryMFA})
		return
	}
	if err := accountrecovery.RecordChallengeCodeTx(ctx, tx, req.ChallengeID, userID, hashCodeSHA256Bytes(code), methodBackupEmail, req.BackupEmailID); err != nil {
		h.writeChallengeSendErr(c, err)
		return
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendSecondaryMFA})
		return
	}
	// Send SMTP strictly after commit.
	if err := h.emailSvc.SendVerificationCode(targetEmail, code); err != nil {
		h.log.Error("Failed to send secondary MFA backup email code", "failure_class", "secondary_mfa_email_send")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedSendVerificationCode})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"sent":        true,
		"method":      methodBackupEmail,
		"expires_at":  ch.ExpiresAt.UTC().Format(time.RFC3339),
		"retry_after": time.Now().Add(accountrecovery.ChallengeSendCooldown).UTC().Format(time.RFC3339),
	})
}

func (h *Handler) sendSecondaryPhoneCodeTx(c *gin.Context, tx *sql.Tx, userID, credEpoch string, req sendSecondaryMFAReq) {
	ctx := c.Request.Context()
	if h.phone == nil || !h.phone.PhoneAvailable() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Phone verification is currently unavailable"})
		return
	}
	route := config.PhoneMFARoute(strings.ToLower(strings.TrimSpace(req.Route)))
	if route == "" {
		route = config.PhoneMFARouteText
	}
	if route != config.PhoneMFARouteText && route != config.PhoneMFARouteWhatsApp {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Route must be text or whatsapp"})
		return
	}
	if err := accountrecovery.RecordChallengePhoneSendTx(ctx, tx, req.ChallengeID, userID, ""); err != nil {
		h.writeChallengeSendErr(c, err)
		return
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendSecondaryMFA})
		return
	}
	// Dispatch via Verify strictly after commit.
	op, err := h.phone.StartChallenge(ctx, PhoneChallengeStart{
		UserID:          userID,
		ChallengeJTI:    req.ChallengeID,
		CredentialEpoch: credEpoch,
		Purpose:         PhonePurposeSecondaryMFA,
		Route:           route,
	})
	if err != nil {
		if errors.Is(err, ErrPhoneMFACooldown) {
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "Please wait before requesting another code"})
			return
		}
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to send phone verification code"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"sent":        true,
		"method":      "phone",
		"expires_at":  op.ExpiresAt.UTC().Format(time.RFC3339),
		"retry_after": op.RetryAfter.UTC().Format(time.RFC3339),
	})
}

func (h *Handler) writeChallengeSendErr(c *gin.Context, err error) {
	switch {
	case errors.Is(err, accountrecovery.ErrChallengeSendLimit), errors.Is(err, accountrecovery.ErrChallengeSendCooldown):
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
	case errors.Is(err, accountrecovery.ErrChallengeConsumed), errors.Is(err, accountrecovery.ErrChallengeExpired), errors.Is(err, accountrecovery.ErrChallengeExhausted):
		c.JSON(http.StatusForbidden, gin.H{"error": "Challenge is invalid or expired"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendSecondaryMFA})
	}
}

// emailChangeOutcome is what a primary email change does after it commits.
type emailChangeOutcome struct {
	owners           []loginfamily.DeliveryOwner
	noticeRecipients []string
	// recoveryStateErr is a refusal of accountrecovery.EnforceChangeAllowedTx.
	recoveryStateErr error
}

// ChangePrimaryEmailConfirm completes a primary email change (#108, #936): opens
// the 24-hour recovery window, reserves the displaced primary for 72h, updates
// users.email, rotates credential_epoch, and returns a continuation token pair
// for the caller.
func (h *Handler) ChangePrimaryEmailConfirm(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	changeID, code, ok := h.parseEmailChangeConfirmReq(c)
	if !ok {
		return
	}
	newEmail, mfaProof, status, msg := h.consumePrimaryEmailChangeCode(ctx, userID, changeID, code)
	if status != 0 {
		c.JSON(status, gin.H{"error": msg})
		return
	}
	fenceOp, status, msg := h.beginEmailChangeFence(ctx, userID)
	if status != 0 {
		c.JSON(status, gin.H{"error": msg})
		return
	}

	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		fenceOp.Rollback(ctx)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateEmail})
		return
	}
	commitTried := false
	defer func() {
		if !commitTried {
			_ = tx.Rollback()
			fenceOp.Rollback(ctx)
		}
	}()

	outcome, status, msg := h.applyPrimaryEmailChangeTx(ctx, tx, userID, newEmail, middleware.TokenCredentialEpoch(c), mfaProof, fenceOp)
	if outcome.recoveryStateErr != nil {
		if !h.handleRecoveryStateErr(c, outcome.recoveryStateErr) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateEmail})
		}
		return
	}
	if status != 0 {
		c.JSON(status, gin.H{"error": msg})
		return
	}

	// Read under the row lock apply took: the mint refuses if MFA turns on later.
	var mfaSeen sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT mfa_enabled_at FROM users WHERE id = $1`, userID).Scan(&mfaSeen); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateEmail})
		return
	}

	// A failed Commit is ambiguous: the change may be durable. So the fence is not
	// rolled back, and the sessions that did end are still closed.
	commitTried = true
	if err := tx.Commit(); err != nil {
		fenceOp.ReconcileCommittedEviction(ctx)
		h.closeEmailChangeFamilies(ctx, outcome.owners)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateEmail})
		return
	}
	fenceOp.Commit(ctx)
	h.closeEmailChangeFamilies(ctx, outcome.owners)

	_ = h.redis.Del(ctx, redisKeyPrimaryEmailChangePfx+changeID).Err()
	resp := gin.H{"message": "Primary email updated", "email": newEmail}
	h.appendEmailChangeContinuation(c, resp, userID, fenceOp, mfaSeen)
	h.announceEmailChangeRecovery(c, outcome.noticeRecipients)
	c.JSON(http.StatusOK, resp)
}

// announceEmailChangeRecovery records the opened recovery window and tells the
// addresses the account had before the change.
func (h *Handler) announceEmailChangeRecovery(c *gin.Context, recipients []string) {
	if h.acctRecovery == nil {
		return
	}
	h.emitHTTPEvent(c, securityevent.Event{
		EventType:  securityevent.EventSecurityControl,
		Outcome:    securityevent.OutcomeSuccess,
		Severity:   securityevent.SeverityMedium,
		ReasonCode: securityevent.ReasonRecoveryEligibleOpened,
	})
	if len(recipients) > 0 {
		h.acctRecovery.NotifyRecoveryWindowOpened(c.Request.Context(), accountrecovery.NoticeInput{
			Recipients: recipients,
			ChangeKind: "email",
		})
	}
}

func (h *Handler) parseEmailChangeConfirmReq(c *gin.Context) (changeID, code string, ok bool) {
	var req struct {
		ChangeID string `json:"change_id" binding:"required"`
		Code     string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || h.redis == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return "", "", false
	}
	if _, err := uuid.Parse(req.ChangeID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid change ID"})
		return "", "", false
	}
	code = strings.TrimSpace(req.Code)
	if !isValidEmailCode(code) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgCodeMustBe6Digits})
		return "", "", false
	}
	return req.ChangeID, code, true
}

// appendEmailChangeContinuation adds a token pair minted under the epoch this
// change committed, because the rotation ended the caller's own session. It is
// best-effort, like the password change: a mint failure, or a later credential
// change that already advanced the epoch, leaves the fields out and the client
// signs in again. The committed email change never fails here.
func (h *Handler) appendEmailChangeContinuation(c *gin.Context, resp gin.H, userID string, fenced *credepoch.Op, mfaSeen sql.NullTime) {
	if h.tokenPairs == nil {
		return
	}
	accessToken, refreshToken, sessionID, err := h.tokenPairs.IssueTokenPairWithoutNewMFA(c, userID, fenced.NewEpochValue(), mfaSeen)
	if err != nil {
		h.log.Error("Continuation pair skipped; client re-login required", "error_class", "continuation_mint")
		return
	}
	resp["access_token"] = accessToken
	resp["refresh_token"] = refreshToken
	resp["session_id"] = sessionID
}

func checkBackupEmailQuotaAndAvailabilityTx(ctx context.Context, tx *sql.Tx, userID, normalized, fallbackErr string) (int, string) {
	var verifiedCount int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM user_backup_emails WHERE user_id = $1 AND verified_at IS NOT NULL
	`, userID).Scan(&verifiedCount); err != nil {
		return http.StatusInternalServerError, fallbackErr
	}
	if verifiedCount >= maxVerifiedBackupEmails {
		return http.StatusConflict, "Maximum of 2 verified backup email addresses reached"
	}
	if err := auth.CheckAddressAvailableTx(ctx, tx, normalized, "", ""); err != nil {
		if errors.Is(err, auth.ErrEmailAddressTaken) {
			return http.StatusConflict, errMsgEmailAlreadyInUse
		}
		return http.StatusInternalServerError, fallbackErr
	}
	return 0, ""
}

func validateMatureBackupTargetTx(ctx context.Context, tx *sql.Tx, userID, targetID string) (int, string) {
	var mature bool
	err := tx.QueryRowContext(ctx, `
		SELECT (verified_at IS NOT NULL AND maturity_contested_at IS NULL AND matures_at <= NOW())
		FROM user_backup_emails
		WHERE id = $1 AND user_id = $2
	`, targetID, userID).Scan(&mature)
	if errors.Is(err, sql.ErrNoRows) {
		return http.StatusNotFound, "Backup email not found"
	}
	if err != nil {
		return http.StatusInternalServerError, errMsgFailedUpdateEmailTarget
	}
	if !mature {
		return http.StatusBadRequest, "Backup email must be verified and ready before it can receive MFA codes"
	}
	return 0, ""
}

// consumePrimaryEmailChangeCode checks the code of a pending change and returns
// its new address, and the MFA enable the begin step proved ("" for none).
func (h *Handler) consumePrimaryEmailChangeCode(ctx context.Context, userID, changeID, code string) (string, string, int, string) {
	key := redisKeyPrimaryEmailChangePfx + changeID
	stored, err := h.redis.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return "", "", http.StatusBadRequest, errMsgEmailChangeExpired
	}
	if err != nil {
		return "", "", http.StatusServiceUnavailable, errMsgVerificationUnavailable
	}
	// Judge only the LAST field, which the server always writes (the code hash or
	// this marker). Searching for the marker would let an address that contains it
	// choose where the hash field starts.
	mfaProof := ""
	if i := strings.LastIndexByte(stored, ':'); i >= 0 {
		if stamp, ok := strings.CutPrefix(stored[i+1:], primaryEmailChangeMFAProved); ok {
			stored, mfaProof = stored[:i], stamp
		}
	}
	parts := strings.SplitN(stored, ":", 3)
	if len(parts) != 3 || parts[0] != userID {
		return "", "", http.StatusBadRequest, errMsgEmailChangeExpired
	}
	if status, msg := h.chargeOTPAttempt(ctx, key); status != 0 {
		return "", "", status, msg
	}
	if subtle.ConstantTimeCompare([]byte(parts[2]), []byte(hashCodeSHA256(code))) != 1 {
		// Not a 401: the apps read that as an ended session and send the code again.
		return "", "", http.StatusBadRequest, "Incorrect verification code"
	}
	return parts[1], mfaProof, 0, ""
}

// mfaEnableStampTx names the MFA enable now in force.
func mfaEnableStampTx(ctx context.Context, tx *sql.Tx, userID string) (string, error) {
	var enabledAt sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT mfa_enabled_at FROM users WHERE id = $1`, userID).Scan(&enabledAt); err != nil {
		return "", fmt.Errorf("read MFA enablement for the email change: %w", err)
	}
	return auth.MFAUpgradeBypassValue(enabledAt.Time), nil
}

// checkEmailChangeMFAProofTx refuses a proof of an MFA enable that is no longer
// in force.
func checkEmailChangeMFAProofTx(ctx context.Context, tx *sql.Tx, userID string, mfaEnabled bool, proof string) (int, string) {
	if !mfaEnabled {
		return 0, ""
	}
	stamp, err := mfaEnableStampTx(ctx, tx, userID)
	if err != nil {
		return http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	if proof != stamp {
		return http.StatusConflict, errMsgRestartEmailChange
	}
	return 0, ""
}

func (h *Handler) beginEmailChangeFence(ctx context.Context, userID string) (*credepoch.Op, int, string) {
	if h.credFence == nil {
		return nil, http.StatusServiceUnavailable, errMsgEmailChangeUnavailable
	}
	op, err := h.credFence.Begin(ctx, userID)
	if err != nil {
		return nil, http.StatusServiceUnavailable, errMsgEmailChangeUnavailable
	}
	return op, 0, ""
}

// releasePendingEmailChangeTx drops the caller's own reservation, which must not
// make its address unavailable. A change begun with the recovery window off has
// none and never had the device check, so it is refused once the window is on.
func (h *Handler) releasePendingEmailChangeTx(ctx context.Context, tx *sql.Tx, userID, newEmail string) (int, string) {
	res, err := tx.ExecContext(ctx, `
		DELETE FROM user_email_reservations
		WHERE user_id = $1 AND normalized_email = $2 AND reason = 'pending_change'
	`, userID, newEmail)
	if err != nil {
		return http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	released, err := res.RowsAffected()
	if err != nil {
		return http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	if h.acctRecovery != nil && released == 0 {
		return http.StatusBadRequest, errMsgEmailChangeExpired
	}
	return 0, ""
}

// applyPrimaryEmailChangeTx moves the account to newEmail and rotates the
// credential epoch. mfaProof names the MFA enable the begin step proved. It is
// judged again here, under the users row lock: a session that never proved a
// factor of the enable now in force must not move the email, or receive a
// session newer than mfa_enabled_at.
func (h *Handler) applyPrimaryEmailChangeTx(ctx context.Context, tx *sql.Tx, userID, newEmail, credEpoch, mfaProof string, fenceOp *credepoch.Op) (emailChangeOutcome, int, string) {
	var out emailChangeOutcome
	if err := auth.AcquireEmailAddressLockTx(ctx, tx, newEmail); err != nil {
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	authority, err := lockEmailChangeUserTx(ctx, tx, userID)
	if err != nil {
		status, msg := emailChangeLockFailure(err)
		return out, status, msg
	}
	subj, stepErr := stepup.LockSubjectTx(ctx, tx, userID, stepup.LockForNoKeyUpdate, credEpoch)
	if stepErr != nil {
		if stepErr.Status >= http.StatusInternalServerError {
			return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
		return out, http.StatusUnauthorized, stepup.ErrMsgAuthenticationRequired
	}
	if status, msg := checkEmailChangeMFAProofTx(ctx, tx, userID, subj.MFAEnabled, mfaProof); status != 0 {
		return out, status, msg
	}
	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, userID, true); err != nil {
		out.recoveryStateErr = err
		return out, http.StatusForbidden, errMsgFailedUpdateEmail
	}
	if status, msg := h.releasePendingEmailChangeTx(ctx, tx, userID, newEmail); status != 0 {
		return out, status, msg
	}
	if err := auth.CheckAddressAvailableTx(ctx, tx, newEmail, "", ""); err != nil {
		if errors.Is(err, auth.ErrEmailAddressTaken) {
			return out, http.StatusConflict, errMsgEmailAlreadyInUse
		}
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}

	// The snapshot reads the account as it was before the change.
	if out.noticeRecipients, err = h.openEmailChangeWindowTx(ctx, tx, userID, newEmail); err != nil {
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	if err := moveEmailTx(ctx, tx, userID, newEmail); err != nil {
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	out.owners, err = rotateEmailChangeFamiliesTx(ctx, tx, userID, authority, fenceOp)
	if err != nil {
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	return out, 0, ""
}

// openEmailChangeWindowTx opens the recovery window and returns the addresses to
// tell. It does nothing while the recovery window is off.
func (h *Handler) openEmailChangeWindowTx(ctx context.Context, tx *sql.Tx, userID, newEmail string) ([]string, error) {
	if h.acctRecovery == nil {
		return nil, nil
	}
	window, err := accountrecovery.OpenRecoveryWindowTx(ctx, tx, accountrecovery.OpenWindowInput{
		UserID:              userID,
		TriggerKind:         accountrecovery.TriggerEmailChange,
		NewPrimaryEmail:     newEmail,
		NewPrimaryEmailNorm: newEmail,
	})
	return window.NoticeRecipients, err
}

// lockEmailChangeUserTx takes the family authority prefix, as ChangePassword
// does: the writer barrier, then the users row.
func lockEmailChangeUserTx(ctx context.Context, tx *sql.Tx, userID string) (loginfamily.UserAuthority, error) {
	id, err := uuid.Parse(userID)
	if err != nil {
		return loginfamily.UserAuthority{}, fmt.Errorf("%w: %w", loginfamily.ErrDenied, err)
	}
	barrier, err := loginfamily.AcquireWriterBarrierTx(ctx, tx)
	if err != nil {
		return loginfamily.UserAuthority{}, err
	}
	users, err := loginfamily.LockUsersTx(ctx, tx, barrier, []uuid.UUID{id}, loginfamily.UserNoKeyUpdate)
	if err != nil {
		return loginfamily.UserAuthority{}, err
	}
	return users.ForUser(id)
}

// emailChangeLockFailure keeps a storage failure apart from a refused caller: a
// 401 would tell a valid client that its session ended.
func emailChangeLockFailure(err error) (int, string) {
	if errors.Is(err, loginfamily.ErrDenied) {
		return http.StatusUnauthorized, stepup.ErrMsgAuthenticationRequired
	}
	return http.StatusServiceUnavailable, errMsgEmailChangeUnavailable
}

// moveEmailTx reserves the displaced address and stores the new one.
func moveEmailTx(ctx context.Context, tx *sql.Tx, userID, newEmail string) error {
	var oldEmail sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&oldEmail); err != nil {
		return fmt.Errorf("read the displaced email: %w", err)
	}
	if oldEmail.Valid && oldEmail.String != "" {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_email_reservations (user_id, normalized_email, reason, reserved_until)
			VALUES ($1, $2, 'displaced_primary', NOW() + interval '72 hours')
		`, userID, auth.NormalizeEmail(oldEmail.String)); err != nil {
			return fmt.Errorf("reserve the displaced email: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET email = $1, email_verified = TRUE WHERE id = $2`, newEmail, userID); err != nil {
		return fmt.Errorf("store the new email: %w", err)
	}
	return nil
}

// closeEmailChangeFamilies closes the sockets of the sessions a committed change
// ended. A failure never fails the change: the reconciler retries it.
func (h *Handler) closeEmailChangeFamilies(ctx context.Context, owners []loginfamily.DeliveryOwner) {
	if h.familyCloser == nil || len(owners) == 0 {
		return
	}
	if err := loginfamily.CloseCommittedFamilies(ctx, h.db, h.familyCloser, owners); err != nil {
		h.log.Warn("Email change socket close deferred to reconciliation")
	}
}

// rotateEmailChangeFamiliesTx rotates the epoch and ends every session: the
// refresh rows are revoked here, the sockets close after commit.
func rotateEmailChangeFamiliesTx(ctx context.Context, tx *sql.Tx, userID string, user loginfamily.UserAuthority, op *credepoch.Op) ([]loginfamily.DeliveryOwner, error) {
	var previous string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1`, userID).Scan(&previous); err != nil {
		return nil, fmt.Errorf("read the superseded epoch: %w", err)
	}
	targets, err := loginfamily.CaptureEpochTargetsTx(ctx, tx, user, previous)
	if err != nil {
		return nil, err
	}
	owner, err := op.RotateTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	revoked, err := loginfamily.RevokeFamiliesForEpochTx(ctx, tx, targets, owner)
	if err != nil {
		return nil, err
	}
	// Also the rows that no family of the old epoch holds, as ChangePassword does.
	if _, err := tx.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, userID); err != nil {
		return nil, fmt.Errorf("revoke refresh tokens: %w", err)
	}
	return revoked.Owners, nil
}
