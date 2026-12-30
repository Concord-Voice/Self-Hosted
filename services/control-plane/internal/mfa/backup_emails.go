package mfa

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountguard"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	maxVerifiedBackupEmails       = 2
	backupEmailVerifyTTL          = 10 * time.Minute
	redisKeyBackupEmailVerifyCode = "backup_email_verify:%s"
	redisKeyBackupEmailSelfRemove = "backup_email_self_remove:%s"
	redisKeyPrimaryEmailChangePfx = "primary_email_change:"
	errMsgFailedLoadBackupEmails  = "Failed to load backup emails"
	errMsgFailedAddBackupEmail    = "Failed to add backup email"
	errMsgEmailAlreadyInUse       = "Email address is already in use"
	errMsgCodeMustBe6Digits       = "Verification code must be 6 digits"
	errMsgVerificationUnavailable = "Verification service unavailable"
	errMsgFailedVerifyBackupEmail = "Failed to verify backup email"
	errMsgFailedRemoveBackupEmail = "Failed to remove backup email"
	errMsgFailedUpdateEmailTarget = "Failed to update email MFA target"
	errMsgFailedStartEmailChange  = "Failed to start email change"
	errMsgFailedUpdateEmail       = "Failed to update email"
	errMsgEmailChangeUnavailable  = "Email change temporarily unavailable"
	errMsgRestartEmailChange      = "Multi-factor authentication was turned on after this change started. Start the email change again."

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

func generateSixDigitCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func hashCodeSHA256(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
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
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid email address"})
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

	code, err := generateSixDigitCode()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate verification code"})
		return
	}
	if h.redis != nil {
		val := fmt.Sprintf("%s:%s:%s", userID, normalized, hashCodeSHA256(code))
		if err := h.redis.Set(ctx, fmt.Sprintf(redisKeyBackupEmailVerifyCode, backupID), val, backupEmailVerifyTTL).Err(); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to store verification code"})
			return
		}
	}
	if h.emailCodesAllowed() && h.emailSvc != nil {
		if err := h.emailSvc.SendVerificationCode(normalized, code); err != nil {
			h.log.Error("Failed to send backup email verification code", "failure_class", "backup_email_verify_send")
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to send verification code"})
			return
		}
	} else {
		h.log.Info("Backup email verification code generated (SMTP unconfigured)", "backup_id", backupID)
	}

	c.JSON(http.StatusCreated, gin.H{
		"id":         backupID,
		"email":      strings.TrimSpace(req.Email),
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
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid backup email ID"})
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

	if h.redis == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgVerificationUnavailable})
		return
	}
	stored, err := h.redis.Get(ctx, fmt.Sprintf(redisKeyBackupEmailVerifyCode, backupID)).Result()
	if errors.Is(err, redis.Nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Verification code expired or not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgVerificationUnavailable})
		return
	}

	parts := strings.SplitN(stored, ":", 3)
	if len(parts) != 3 || parts[0] != userID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid verification code"})
		return
	}
	normalized := parts[1]
	expectedHash := parts[2]
	actualHash := hashCodeSHA256(code)
	if subtle.ConstantTimeCompare([]byte(expectedHash), []byte(actualHash)) != 1 {
		h.recordWrongOTPAttempt(ctx, fmt.Sprintf(redisKeyBackupEmailVerifyCode, backupID))
		// Not a 401: the apps read that as an ended session and send the code again.
		c.JSON(http.StatusBadRequest, gin.H{"error": "Incorrect verification code"})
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

// DeleteBackupEmail removes a backup email (step-up gated) and falls back
// email_mfa_target_id to primary when removed (#108 / #110).
func (h *Handler) DeleteBackupEmail(c *gin.Context) {
	userID := c.GetString("user_id")
	backupID := c.Param("id")
	ctx := c.Request.Context()

	if _, err := uuid.Parse(backupID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid backup email ID"})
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
		if code, genErr := generateSixDigitCode(); genErr == nil {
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

func (h *Handler) recordWrongOTPAttempt(ctx context.Context, codeKey string) {
	if h.redis == nil {
		return
	}
	attemptKey := "otp_attempts:" + codeKey
	n, err := h.redis.Incr(ctx, attemptKey).Result()
	if err == nil {
		_ = h.redis.Expire(ctx, attemptKey, backupEmailVerifyTTL).Err()
		if n >= 5 {
			_ = h.redis.Del(ctx, codeKey, attemptKey).Err()
		}
	}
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

// ChangePrimaryEmailBegin starts a primary email change (#108) by verifying
// the caller's step-up credentials and emailing a 6-digit code to the new address.
func (h *Handler) ChangePrimaryEmailBegin(c *gin.Context) {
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
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid email address"})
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
	if err := auth.CheckAddressAvailableTx(ctx, tx, norm, "", ""); err != nil {
		if errors.Is(err, auth.ErrEmailAddressTaken) {
			c.JSON(http.StatusConflict, gin.H{"error": errMsgEmailAlreadyInUse})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	mfaProof := ""
	if subj.MFAEnabled {
		stamp, err := mfaEnableStampTx(ctx, tx, userID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
			return
		}
		mfaProof = ":" + primaryEmailChangeMFAProved + stamp
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	h.clearTxStepUpAfterCommit(c, userID)

	code, err := generateSixDigitCode()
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
	if h.emailCodesAllowed() && h.emailSvc != nil {
		if err := h.emailSvc.SendVerificationCode(norm, code); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to send verification code"})
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{"change_id": changeID, "email": strings.TrimSpace(req.NewEmail)})
}

// ChangePrimaryEmailConfirm completes a primary email change (#108): reserves
// the displaced primary for 72h, updates users.email, rotates credential_epoch,
// and returns a continuation token pair for the caller.
func (h *Handler) ChangePrimaryEmailConfirm(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	var req struct {
		ChangeID string `json:"change_id" binding:"required"`
		Code     string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || h.redis == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	if _, err := uuid.Parse(req.ChangeID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid change ID"})
		return
	}
	code := strings.TrimSpace(req.Code)
	if !isValidEmailCode(code) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgCodeMustBe6Digits})
		return
	}

	newEmail, mfaProof, status, msg := h.consumePrimaryEmailChangeCode(ctx, userID, req.ChangeID, code)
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

	owners, status, msg := applyPrimaryEmailChangeTx(ctx, tx, userID, newEmail, middleware.TokenCredentialEpoch(c), mfaProof, fenceOp)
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
		h.closeEmailChangeFamilies(ctx, owners)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateEmail})
		return
	}
	fenceOp.Commit(ctx)
	h.closeEmailChangeFamilies(ctx, owners)

	_ = h.redis.Del(ctx, redisKeyPrimaryEmailChangePfx+req.ChangeID).Err()
	resp := gin.H{"message": "Primary email updated", "email": newEmail}
	h.appendEmailChangeContinuation(c, resp, userID, fenceOp, mfaSeen)
	c.JSON(http.StatusOK, resp)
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
		return "", "", http.StatusBadRequest, "Email change request expired or not found"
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
	if len(parts) != 3 || parts[0] != userID || subtle.ConstantTimeCompare([]byte(parts[2]), []byte(hashCodeSHA256(code))) != 1 {
		h.recordWrongOTPAttempt(ctx, key)
		// Not a 401, for the same reason as in VerifyBackupEmail.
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

// applyPrimaryEmailChangeTx moves the account to newEmail and rotates the
// credential epoch. mfaProof names the MFA enable the begin step proved. It is
// judged again here, under the users row lock: a session that never proved a
// factor of the enable now in force must not move the email, or receive a
// session newer than mfa_enabled_at.
func applyPrimaryEmailChangeTx(ctx context.Context, tx *sql.Tx, userID, newEmail, credEpoch, mfaProof string, fenceOp *credepoch.Op) ([]loginfamily.DeliveryOwner, int, string) {
	if err := auth.AcquireEmailAddressLockTx(ctx, tx, newEmail); err != nil {
		return nil, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	authority, err := lockEmailChangeUserTx(ctx, tx, userID)
	if err != nil {
		return emailChangeLockFailure(err)
	}
	subj, stepErr := stepup.LockSubjectTx(ctx, tx, userID, stepup.LockForNoKeyUpdate, credEpoch)
	if stepErr != nil {
		if stepErr.Status >= http.StatusInternalServerError {
			return nil, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
		return nil, http.StatusUnauthorized, stepup.ErrMsgAuthenticationRequired
	}
	if subj.MFAEnabled {
		stamp, err := mfaEnableStampTx(ctx, tx, userID)
		if err != nil {
			return nil, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
		if mfaProof != stamp {
			return nil, http.StatusConflict, errMsgRestartEmailChange
		}
	}
	if err := auth.CheckAddressAvailableTx(ctx, tx, newEmail, "", ""); err != nil {
		if errors.Is(err, auth.ErrEmailAddressTaken) {
			return nil, http.StatusConflict, errMsgEmailAlreadyInUse
		}
		return nil, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}

	if err := moveEmailTx(ctx, tx, userID, newEmail); err != nil {
		return nil, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	owners, err := rotateEmailChangeFamiliesTx(ctx, tx, userID, authority, fenceOp)
	if err != nil {
		return nil, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	return owners, 0, ""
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
func emailChangeLockFailure(err error) ([]loginfamily.DeliveryOwner, int, string) {
	if errors.Is(err, loginfamily.ErrDenied) {
		return nil, http.StatusUnauthorized, stepup.ErrMsgAuthenticationRequired
	}
	return nil, http.StatusServiceUnavailable, errMsgEmailChangeUnavailable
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
