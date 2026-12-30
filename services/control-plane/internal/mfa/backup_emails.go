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
	maxVerifiedBackupEmails       = 2
	backupEmailVerifyTTL          = 10 * time.Minute
	emailChangeIssueLimit         = 5
	emailChangeIssueWindow        = 15 * time.Minute
	secondaryChallengeTTL         = 10 * time.Minute
	redisKeyBackupEmailVerifyCode = "backup_email_verify:%s"
	redisKeyBackupEmailSelfRemove = "backup_email_self_remove:%s"
	redisKeyPrimaryEmailChangePfx = "primary_email_change:"
	redisKeyEmailChangeIssuePfx   = "primary_email_change_issue:"
	errMsgFailedLoadBackupEmails  = "Failed to load backup emails"
	errMsgFailedAddBackupEmail    = "Failed to add backup email"
	errMsgEmailAlreadyInUse       = "Email address is already in use"
	errMsgCodeMustBe6Digits       = "Verification code must be 6 digits"
	errMsgVerificationUnavailable = "Verification service unavailable"
	errMsgFailedVerifyBackupEmail = "Failed to verify backup email"
	errMsgFailedRemoveBackupEmail = "Failed to remove backup email"
	errMsgFailedUpdateEmailTarget = "Failed to update email MFA target"
	errMsgFailedStartEmailChange     = "Failed to start email change"
	errMsgFailedUpdateEmail          = "Failed to update email"
	errMsgFailedSendSecondaryMFA     = "Failed to send secondary verification code"
	errMsgFailedSendVerificationCode = "Failed to send verification code"
	errMsgInvalidBackupEmailID       = "Invalid backup email ID"
	errMsgSecondaryChallengeInvalid  = "Secondary challenge is invalid or expired"
	errMsgInvalidSecondaryCode       = "Invalid secondary verification code"
)

type backupEmailItem struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Verified  bool      `json:"verified"`
	Mature    bool      `json:"mature"`
	CreatedAt time.Time `json:"created_at"`
}

type maskedBackupEmailOffer struct {
	ID          string `json:"id"`
	MaskedEmail string `json:"masked_email"`
}

type secondaryMFAInput struct {
	Method string `json:"method"`
	Code   string `json:"code"`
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

func hashCodeSHA256Bytes(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

func maskEmailAddress(raw string) string {
	trimmed := strings.TrimSpace(raw)
	at := strings.IndexByte(trimmed, '@')
	if at <= 0 || at >= len(trimmed)-1 {
		return "***"
	}
	local := trimmed[:at]
	domain := trimmed[at+1:]
	if len(local) <= 1 {
		return "*@" + domain
	}
	return local[:1] + "***@" + domain
}

func (h *Handler) requestLoginFamilyID(c *gin.Context) string {
	if c == nil {
		return uuid.Nil.String()
	}
	if _, grant, ok := middleware.VerifiedAccessFromContext(c); ok && grant.FamilyID != uuid.Nil {
		return grant.FamilyID.String()
	}
	if fid := strings.TrimSpace(c.GetString("login_family_id")); fid != "" {
		return fid
	}
	var sessionID string
	var userID string
	ctx := context.Background()
	if c.Request != nil {
		ctx = c.Request.Context()
		if identity, ok := loginfamily.AccessIdentityFromContext(ctx); ok {
			sessionID = identity.SID.String()
			if identity.UserID != uuid.Nil {
				userID = identity.UserID.String()
			}
		}
	}
	if sessionID == "" {
		sessionID = strings.TrimSpace(c.GetString("session_id"))
	}
	if userID == "" {
		userID = strings.TrimSpace(c.GetString("user_id"))
	}
	if sessionID != "" && userID != "" && h.db != nil {
		var familyID sql.NullString
		err := h.db.QueryRowContext(ctx,
			`SELECT family_id::text FROM refresh_tokens WHERE id = $1 AND user_id = $2`,
			sessionID, userID,
		).Scan(&familyID)
		if err == nil && strings.TrimSpace(familyID.String) != "" {
			return strings.TrimSpace(familyID.String)
		}
	}
	if sessionID != "" {
		return sessionID
	}
	return uuid.Nil.String()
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

// chargeEmailChangeIssueBudget enforces a fail-closed per-address issuance
// budget (max 5 codes / 15m per normalized target email).
func (h *Handler) chargeEmailChangeIssueBudget(ctx context.Context, normEmail string) (key string, ok bool, status int, msg string) {
	if h.redis == nil {
		return "", false, http.StatusServiceUnavailable, errMsgVerificationUnavailable
	}
	key = redisKeyEmailChangeIssuePfx + hashCodeSHA256(normEmail)
	n, err := h.redis.Incr(ctx, key).Result()
	if err != nil {
		return "", false, http.StatusServiceUnavailable, errMsgVerificationUnavailable
	}
	if n == 1 {
		if err := h.redis.Expire(ctx, key, emailChangeIssueWindow).Err(); err != nil {
			_ = h.redis.Del(ctx, key).Err()
			return "", false, http.StatusServiceUnavailable, errMsgVerificationUnavailable
		}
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
	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, userID, false); err != nil {
		if !h.handleRecoveryStateErr(c, err) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAddBackupEmail})
		}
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
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Incorrect verification code"})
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
		c.JSON(http.StatusUnauthorized, gin.H{"error": stepup.ErrMsgAuthenticationRequired})
		return
	}
	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, userID, false); err != nil {
		if !h.handleRecoveryStateErr(c, err) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedVerifyBackupEmail})
		}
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
		if !h.handleRecoveryStateErr(c, err) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRemoveBackupEmail})
		}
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

	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, userID, true); err != nil {
		if !h.handleRecoveryStateErr(c, err) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateEmailTarget})
		}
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
	credEpoch     string
	familyID      string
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

// ChangePrimaryEmailBegin starts a primary email change (#108 / #936) by
// verifying the caller's step-up credentials (or single-use SSO re-auth proof
// for SSO-only accounts), enforcing post_recovery cooldown, running the
// risky-device secondary-MFA check, reserving the target address for 10m, and
// emailing a 6-digit verification code to the new address.
func (h *Handler) ChangePrimaryEmailBegin(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()
	credEpoch := middleware.TokenCredentialEpoch(c)
	familyID := h.requestLoginFamilyID(c)

	var req primaryEmailChangeReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	norm := auth.NormalizeEmail(req.NewEmail)
	if !isValidEmail(norm) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid email address"})
		return
	}

	issueKey, issueOK, issueStatus, issueMsg := h.chargeEmailChangeIssueBudget(ctx, norm)
	if !issueOK {
		c.JSON(issueStatus, gin.H{"error": issueMsg})
		return
	}

	risky := h.assessEmailChangeRisk(c, userID, familyID)
	phoneOK, aborted := h.precheckPhoneSecondaryMFA(c, userID, credEpoch, issueKey, req)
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
	committed := false
	defer func() {
		if !committed {
			h.rollbackQuietly(tx)
		}
		h.settleStepUpPassword(attempt)
	}()

	subj, ok := h.lockPrimaryEmailChangeTx(c, tx, userID, norm, credEpoch, issueKey)
	if !ok {
		return
	}

	in := primaryEmailChangeAuthInput{
		userID: userID, credEpoch: credEpoch, familyID: familyID,
		issueKey: issueKey, norm: norm, risky: risky, phoneOK: phoneOK,
		subj: subj, attempt: attempt, charged: charged, req: req,
	}
	primaryMethod, ok := h.authenticatePrimaryEmailChangeTx(c, tx, in)
	if !ok {
		return
	}
	in.primaryMethod = primaryMethod

	secCommitted, done := h.handleEmailChangeSecondaryMFATx(c, tx, in)
	committed = secCommitted
	if done {
		return
	}

	expiresAt, status, msg := reservePendingEmailChangeTx(ctx, tx, userID, norm)
	if status != 0 {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		c.JSON(status, gin.H{"error": msg})
		return
	}
	if err := tx.Commit(); err != nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	committed = true
	h.clearTxStepUpAfterCommit(c, userID)
	h.issuePrimaryEmailChangeCode(c, userID, strings.TrimSpace(req.NewEmail), norm, issueKey, expiresAt)
}

func (h *Handler) assessEmailChangeRisk(c *gin.Context, userID, familyID string) bool {
	if h.acctRecovery == nil {
		return false
	}
	riskRes, riskErr := accountrecovery.AssessDeviceRisk(c.Request.Context(), h.db, accountrecovery.DeviceSignal{
		UserID:        userID,
		LoginFamilyID: familyID,
		MachineID:     c.GetHeader("X-Machine-Id"),
		IPAddress:     c.ClientIP(),
		UserAgent:     c.GetHeader("User-Agent"),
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
		if !h.handleRecoveryStateErr(c, err) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		}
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
	if in.req.SSOReauthToken != "" {
		return h.authenticateEmailChangeSSOTx(c, tx, in)
	}
	if auth.EffectivePasswordLoginDisabled(h.instanceType, pld) && in.req.Password == "" {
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
		CredentialEpoch: in.credEpoch,
		LoginFamilyID:   in.familyID,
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
	verified, method, mfaErr := h.VerifyCodeWithMethodTx(ctx, tx, in.userID, stepup.PurposePrimaryEmailChange, in.req.MFACode)
	if mfaErr != nil {
		h.refundEmailChangeIssueBudget(ctx, in.issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return "", false
	}
	if !verified {
		h.refundEmailChangeIssueBudget(ctx, in.issueKey)
		c.JSON(http.StatusForbidden, gin.H{"error": stepup.ErrMsgInvalidMFACode})
		return "", false
	}
	return canonicalFactorFamily(method), true
}

func (h *Handler) authenticateEmailChangePasswordTx(c *gin.Context, tx *sql.Tx, in primaryEmailChangeAuthInput) (string, bool) {
	ctx := c.Request.Context()
	primaryMethod := ""
	if e, stage := verifyStepUpFactors(in.attempt, in.subj, in.req.mfaStepUpCredentials, primaryEmailChangeStepUp.wording, func() *stepup.Error {
		if in.req.MFACode == "" {
			return &stepup.Error{Status: http.StatusForbidden, Body: gin.H{
				"error": "MFA verification required", "mfa_required": true, "methods": in.subj.MFAMethods,
			}}
		}
		verified, method, mfaErr := h.VerifyCodeWithMethodTx(ctx, tx, in.userID, stepup.PurposePrimaryEmailChange, in.req.MFACode)
		if stepup.IsBusy(mfaErr) {
			return stepup.BusyError(fmt.Errorf("mfa verify: %w", mfaErr))
		}
		if mfaErr != nil {
			return &stepup.Error{
				Status: http.StatusInternalServerError,
				Body:   gin.H{"error": stepup.ErrMsgVerificationFailed},
				Cause:  fmt.Errorf("mfa verify: %w", mfaErr),
			}
		}
		if !verified {
			return &stepup.Error{Status: http.StatusForbidden, Body: gin.H{"error": stepup.ErrMsgInvalidMFACode}}
		}
		primaryMethod = canonicalFactorFamily(method)
		return nil
	}); e != nil {
		if stepup.IsBusy(e) {
			h.rollbackQuietly(tx)
			h.refundBusyStepUp(ctx, in.charged, e)
		}
		h.refundEmailChangeIssueBudget(ctx, in.issueKey)
		h.refuseMFASettingsStepUp(c, e, stage)
		return "", false
	}
	return primaryMethod, true
}

func (h *Handler) handleEmailChangeSecondaryMFATx(c *gin.Context, tx *sql.Tx, in primaryEmailChangeAuthInput) (committed, done bool) {
	ctx := c.Request.Context()
	if in.req.SecondaryChallengeID != "" && in.req.SecondaryMFA != nil {
		status, body := h.verifyEmailChangeSecondaryMFATx(ctx, tx, secondaryMFACheckInput{
			userID:           in.userID,
			credEpoch:        in.credEpoch,
			familyID:         in.familyID,
			challengeID:      in.req.SecondaryChallengeID,
			input:            in.req.SecondaryMFA,
			phoneSecondaryOK: in.phoneOK,
		})
		if status != 0 {
			h.refundEmailChangeIssueBudget(ctx, in.issueKey)
			c.JSON(status, body)
			return false, true
		}
		return false, false
	}
	if !in.risky || h.acctRecovery == nil {
		return false, false
	}
	enrolled, backupOffers, err := h.loadSecondaryMFAOptionsTx(ctx, tx, in.userID)
	if err != nil {
		h.refundEmailChangeIssueBudget(ctx, in.issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return false, true
	}
	var consumed []string
	if in.primaryMethod != "" {
		consumed = append(consumed, in.primaryMethod)
	}
	unused := accountrecovery.ComputeUnusedSecondaryMethods(enrolled, consumed)
	if len(unused) == 0 {
		h.emitHTTPEvent(c, securityevent.Event{
			EventType:  securityevent.EventSecurityControl,
			Outcome:    securityevent.OutcomeDegraded,
			Severity:   securityevent.SeverityMedium,
			ReasonCode: securityevent.ReasonRiskyDeviceSecondaryMFAExhausted,
		})
		return false, false
	}
	ch, chErr := accountrecovery.CreateChallengeTx(ctx, tx, accountrecovery.CreateChallengeInput{
		UserID:                  in.userID,
		ActionKind:              accountrecovery.ActionEmailChangeSecondary,
		CredentialEpoch:         in.credEpoch,
		LoginFamilyID:           in.familyID,
		TargetEmailNorm:         in.norm,
		PrimaryMethod:           in.primaryMethod,
		AllowedSecondaryMethods: unused,
		PrimaryVerified:         true,
		TTL:                     secondaryChallengeTTL,
	})
	if chErr != nil || tx.Commit() != nil {
		h.refundEmailChangeIssueBudget(ctx, in.issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return false, true
	}
	h.clearTxStepUpAfterCommit(c, in.userID)
	var phoneOffer *auth.PhoneMFAOffer
	if slices.Contains(unused, "phone") {
		phoneOffer, _ = h.PhoneSecondaryOffer(ctx, in.userID)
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
		"backup_emails":          backupOffers,
		"phone_mfa":              phoneOffer,
	})
	return true, true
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

func (h *Handler) issuePrimaryEmailChangeCode(c *gin.Context, userID, rawEmail, norm, issueKey string, expiresAt time.Time) {
	ctx := c.Request.Context()
	code, err := generateSixDigitCode()
	if err != nil || h.redis == nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	changeID := uuid.NewString()
	val := fmt.Sprintf("%s:%s:%s", userID, norm, hashCodeSHA256(code))
	if err := h.redis.Set(ctx, redisKeyPrimaryEmailChangePfx+changeID, val, backupEmailVerifyTTL).Err(); err != nil {
		h.refundEmailChangeIssueBudget(ctx, issueKey)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedStartEmailChange})
		return
	}
	if h.emailCodesAllowed() && h.emailSvc != nil {
		if err := h.emailSvc.SendVerificationCode(norm, code); err != nil {
			h.refundEmailChangeIssueBudget(ctx, issueKey)
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedSendVerificationCode})
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"change_id":  changeID,
		"email":      rawEmail,
		"expires_at": expiresAt.UTC().Format(time.RFC3339),
	})
}

func canonicalFactorFamily(method string) string {
	m := strings.ToLower(strings.TrimSpace(method))
	if m == "backup_code" {
		return "totp"
	}
	return m
}

func (h *Handler) loadSecondaryMFAOptionsTx(ctx context.Context, tx *sql.Tx, userID string) (accountrecovery.EnrolledFactors, []maskedBackupEmailOffer, error) {
	var enrolled accountrecovery.EnrolledFactors
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM user_mfa_totp WHERE user_id = $1 AND enabled AND confirmed
		), EXISTS (
			SELECT 1 FROM user_mfa_webauthn WHERE user_id = $1
		)
	`, userID).Scan(&enrolled.TOTPConfirmed, &enrolled.WebAuthn); err != nil {
		return enrolled, nil, err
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
		return enrolled, nil, err
	}
	defer rows.Close() //nolint:errcheck

	var offers []maskedBackupEmailOffer
	for rows.Next() {
		var id, addr string
		if err := rows.Scan(&id, &addr); err != nil {
			return enrolled, nil, err
		}
		offers = append(offers, maskedBackupEmailOffer{ID: id, MaskedEmail: maskEmailAddress(addr)})
	}
	if err := rows.Err(); err != nil {
		return enrolled, nil, err
	}
	if h.emailCodesAllowed() && len(offers) > 0 {
		enrolled.BackupEmail = true
	}

	if h.phone != nil && h.phone.PhoneAvailable() {
		var hasPhone bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled)`, userID).Scan(&hasPhone); err != nil {
			return enrolled, nil, err
		}
		enrolled.Phone = hasPhone
	}
	return enrolled, offers, nil
}

type secondaryMFACheckInput struct {
	userID           string
	credEpoch        string
	familyID         string
	challengeID      string
	input            *secondaryMFAInput
	phoneSecondaryOK bool
}

func (h *Handler) verifyEmailChangeSecondaryMFATx(ctx context.Context, tx *sql.Tx, in secondaryMFACheckInput) (int, gin.H) {
	if _, err := uuid.Parse(in.challengeID); err != nil {
		return http.StatusBadRequest, gin.H{"error": "Invalid secondary challenge ID"}
	}
	method := strings.ToLower(strings.TrimSpace(in.input.Method))
	code := strings.TrimSpace(in.input.Code)
	ch, err := accountrecovery.LoadChallengeForUpdateTx(ctx, tx, in.challengeID, in.userID, accountrecovery.ActionEmailChangeSecondary)
	if err != nil {
		if errors.Is(err, accountrecovery.ErrChallengeNotFound) {
			return http.StatusForbidden, gin.H{"error": "Secondary challenge not found or expired", "code": "secondary_mfa_invalid"}
		}
		return http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange}
	}
	epochMatch := subtle.ConstantTimeCompare([]byte(ch.CredentialEpoch), []byte(in.credEpoch)) == 1
	familyMatch := subtle.ConstantTimeCompare([]byte(ch.LoginFamilyID), []byte(in.familyID)) == 1
	if ch.ConsumedAt.Valid || ch.Expired || !epochMatch || !familyMatch || !slices.Contains(ch.AllowedSecondaryMethods, method) {
		return http.StatusForbidden, gin.H{"error": errMsgSecondaryChallengeInvalid, "code": "secondary_mfa_invalid"}
	}

	switch method {
	case "backup_email":
		if !isValidEmailCode(code) {
			return http.StatusBadRequest, gin.H{"error": errMsgCodeMustBe6Digits}
		}
		if err := accountrecovery.VerifyAndConsumeChallengeTx(ctx, tx, in.challengeID, in.userID, accountrecovery.ActionEmailChangeSecondary, hashCodeSHA256Bytes(code)); err != nil {
			if errors.Is(err, accountrecovery.ErrChallengeInvalidCode) || errors.Is(err, accountrecovery.ErrChallengeExhausted) {
				return http.StatusForbidden, gin.H{"error": errMsgInvalidSecondaryCode, "code": "secondary_mfa_invalid"}
			}
			return http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange}
		}
		return 0, nil
	case "totp", "webauthn":
		verified, _, verErr := h.VerifyCodeWithMethodTx(ctx, tx, in.userID, stepup.PurposePrimaryEmailChangeSecondary, code)
		if verErr != nil {
			return http.StatusInternalServerError, gin.H{"error": errMsgFailedStartEmailChange}
		}
		if !verified {
			return http.StatusForbidden, gin.H{"error": errMsgInvalidSecondaryCode, "code": "secondary_mfa_invalid"}
		}
		if err := accountrecovery.ConsumeChallengeTx(ctx, tx, in.challengeID, in.userID, accountrecovery.ActionEmailChangeSecondary); err != nil {
			return http.StatusForbidden, gin.H{"error": errMsgSecondaryChallengeInvalid, "code": "secondary_mfa_invalid"}
		}
		return 0, nil
	case "phone":
		if !in.phoneSecondaryOK {
			return http.StatusForbidden, gin.H{"error": errMsgInvalidSecondaryCode, "code": "secondary_mfa_invalid"}
		}
		if err := accountrecovery.ConsumeChallengeTx(ctx, tx, in.challengeID, in.userID, accountrecovery.ActionEmailChangeSecondary); err != nil {
			return http.StatusForbidden, gin.H{"error": errMsgSecondaryChallengeInvalid, "code": "secondary_mfa_invalid"}
		}
		return 0, nil
	default:
		return http.StatusBadRequest, gin.H{"error": "Unsupported secondary verification method"}
	}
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
	credEpoch := middleware.TokenCredentialEpoch(c)
	familyID := h.requestLoginFamilyID(c)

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
	if method != "backup_email" && method != "phone" {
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
	epochMatch := subtle.ConstantTimeCompare([]byte(ch.CredentialEpoch), []byte(credEpoch)) == 1
	familyMatch := subtle.ConstantTimeCompare([]byte(ch.LoginFamilyID), []byte(familyID)) == 1
	if ch.ConsumedAt.Valid || ch.Expired || !epochMatch || !familyMatch || !slices.Contains(ch.AllowedSecondaryMethods, method) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Challenge is invalid or expired"})
		return
	}

	if method == "backup_email" {
		h.sendSecondaryBackupEmailCodeTx(c, tx, userID, ch, req)
		return
	}
	h.sendSecondaryPhoneCodeTx(c, tx, userID, credEpoch, req)
}

func (h *Handler) sendSecondaryBackupEmailCodeTx(c *gin.Context, tx *sql.Tx, userID string, ch *accountrecovery.Challenge, req sendSecondaryMFAReq) {
	ctx := c.Request.Context()
	if _, err := uuid.Parse(req.BackupEmailID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidBackupEmailID})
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
	code, err := generateSixDigitCode()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendSecondaryMFA})
		return
	}
	if err := accountrecovery.RecordChallengeCodeTx(ctx, tx, req.ChallengeID, userID, hashCodeSHA256Bytes(code), "backup_email", req.BackupEmailID); err != nil {
		h.writeChallengeSendErr(c, err)
		return
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendSecondaryMFA})
		return
	}
	// Send SMTP strictly after commit.
	if h.emailCodesAllowed() && h.emailSvc != nil {
		if err := h.emailSvc.SendVerificationCode(targetEmail, code); err != nil {
			h.log.Error("Failed to send secondary MFA backup email code", "failure_class", "secondary_mfa_email_send")
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedSendVerificationCode})
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"sent":        true,
		"method":      "backup_email",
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
	case errors.Is(err, accountrecovery.ErrChallengeConsumed), errors.Is(err, accountrecovery.ErrChallengeExpired):
		c.JSON(http.StatusForbidden, gin.H{"error": "Challenge is invalid or expired"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendSecondaryMFA})
	}
}

type emailChangeOutcome struct {
	noticeRecipients []string
	owners           []loginfamily.DeliveryOwner
	newEpoch         string
	recoveryStateErr error
}

// ChangePrimaryEmailConfirm completes a primary email change (#108 / #936):
// opens a 24h recovery window with pre-change snapshot, reserves the displaced
// primary for 72h, updates users.email, rotates credential_epoch + revokes
// prior login families & refresh tokens, and sends the tokenless recovery notice.
func (h *Handler) ChangePrimaryEmailConfirm(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	changeID, code, ok := h.parseEmailChangeConfirmReq(c)
	if !ok {
		return
	}
	newEmail, status, msg := h.consumePrimaryEmailChangeCode(ctx, userID, changeID, code)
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
		h.rollbackFenceOp(ctx, fenceOp)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateEmail})
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
			h.rollbackFenceOp(ctx, fenceOp)
		}
	}()

	outcome, status, msg := applyPrimaryEmailChangeHardenedTx(ctx, tx, userID, newEmail, middleware.TokenCredentialEpoch(c), fenceOp)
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

	// Once Commit is called, do not roll back fenceOp on an ambiguous error.
	fenced := fenceOp
	fenceOp = nil
	if err := tx.Commit(); err != nil {
		if fenced != nil {
			fenced.ReconcileCommittedEviction(context.WithoutCancel(ctx))
		}
		h.closeCommittedEmailChangeFamilies(context.WithoutCancel(ctx), outcome.owners)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateEmail})
		return
	}
	committed = true
	h.finishEmailChangeCommit(c, userID, changeID, newEmail, fenced, outcome)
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

func (h *Handler) rollbackFenceOp(ctx context.Context, fenceOp *credepoch.Op) {
	if fenceOp != nil {
		fenceOp.Rollback(ctx)
	}
}

func (h *Handler) finishEmailChangeCommit(c *gin.Context, userID, changeID, newEmail string, fenced *credepoch.Op, outcome emailChangeOutcome) {
	ctx := c.Request.Context()
	if fenced != nil {
		fenced.Commit(ctx)
	}
	h.closeCommittedEmailChangeFamilies(context.WithoutCancel(ctx), outcome.owners)
	_ = h.redis.Del(ctx, redisKeyPrimaryEmailChangePfx+changeID).Err()

	resp := gin.H{
		"message": "Primary email updated",
		"email":   newEmail,
	}
	if h.tokenPairs != nil && outcome.newEpoch != "" {
		accessToken, refreshToken, sessionID, tokErr := h.tokenPairs.IssueTokenPair(c, userID, outcome.newEpoch)
		if tokErr != nil {
			h.log.Warn("Failed to issue continuation token pair after email change", "failure_class", "email_change_continuation_failed")
		} else {
			resp["access_token"] = accessToken
			resp["refresh_token"] = refreshToken
			resp["session_id"] = sessionID
		}
	}

	h.emitHTTPEvent(c, securityevent.Event{
		EventType:  securityevent.EventSecurityControl,
		Outcome:    securityevent.OutcomeSuccess,
		Severity:   securityevent.SeverityMedium,
		ReasonCode: securityevent.ReasonRecoveryEligibleOpened,
	})
	if h.acctRecovery != nil && len(outcome.noticeRecipients) > 0 {
		h.acctRecovery.NotifyRecoveryWindowOpened(ctx, accountrecovery.NoticeInput{
			Recipients: outcome.noticeRecipients,
			ChangeKind: "email",
		})
	}
	c.JSON(http.StatusOK, resp)
}

func (h *Handler) closeCommittedEmailChangeFamilies(ctx context.Context, owners []loginfamily.DeliveryOwner) {
	if h.sessionDisconnector == nil || len(owners) == 0 {
		return
	}
	if err := loginfamily.CloseCommittedFamilies(ctx, h.db, h.sessionDisconnector, owners); err != nil {
		h.log.Warn("Email change family socket close deferred to reconciliation")
	}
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

func (h *Handler) consumePrimaryEmailChangeCode(ctx context.Context, userID, changeID, code string) (string, int, string) {
	key := redisKeyPrimaryEmailChangePfx + changeID
	stored, err := h.redis.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return "", http.StatusBadRequest, "Email change request expired or not found"
	}
	if err != nil {
		return "", http.StatusServiceUnavailable, errMsgVerificationUnavailable
	}
	parts := strings.SplitN(stored, ":", 3)
	if len(parts) != 3 || parts[0] != userID || subtle.ConstantTimeCompare([]byte(parts[2]), []byte(hashCodeSHA256(code))) != 1 {
		h.recordWrongOTPAttempt(ctx, key)
		return "", http.StatusUnauthorized, "Incorrect verification code"
	}
	return parts[1], 0, ""
}

func (h *Handler) beginEmailChangeFence(ctx context.Context, userID string) (*credepoch.Op, int, string) {
	if h.credFence == nil {
		return nil, http.StatusServiceUnavailable, "Email change temporarily unavailable"
	}
	op, err := h.credFence.Begin(ctx, userID)
	if err != nil {
		return nil, http.StatusServiceUnavailable, "Email change temporarily unavailable"
	}
	return op, 0, ""
}

func applyPrimaryEmailChangeTx(ctx context.Context, tx *sql.Tx, userID, newEmail, credEpoch string, fenceOp *credepoch.Op) (int, string) {
	out, status, msg := applyPrimaryEmailChangeHardenedTx(ctx, tx, userID, newEmail, credEpoch, fenceOp)
	if out.recoveryStateErr != nil {
		return http.StatusForbidden, out.recoveryStateErr.Error()
	}
	return status, msg
}

func applyPrimaryEmailChangeHardenedTx(ctx context.Context, tx *sql.Tx, userID, newEmail, credEpoch string, fenceOp *credepoch.Op) (emailChangeOutcome, int, string) {
	var out emailChangeOutcome
	if err := auth.AcquireEmailAddressLockTx(ctx, tx, newEmail); err != nil {
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	var userAuth loginfamily.UserAuthority
	if fenceOp != nil {
		uid, parseErr := uuid.Parse(userID)
		if parseErr != nil {
			return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
		barrier, barErr := loginfamily.AcquireWriterBarrierTx(ctx, tx)
		if barErr != nil {
			return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
		lockedUsers, lockErr := loginfamily.LockUsersTx(ctx, tx, barrier, []uuid.UUID{uid}, loginfamily.UserNoKeyUpdate)
		if lockErr != nil {
			var lfErr *loginfamily.Error
			if errors.As(lockErr, &lfErr) && lfErr.Reason() == loginfamily.ReasonAccessIdentity {
				return out, http.StatusUnauthorized, stepup.ErrMsgSessionNoLongerValid
			}
			return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
		var authErr error
		userAuth, authErr = lockedUsers.ForUser(uid)
		if authErr != nil {
			return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
	}
	if _, err := stepup.LockSubjectTx(ctx, tx, userID, stepup.LockForNoKeyUpdate, credEpoch); err != nil {
		return out, http.StatusUnauthorized, stepup.ErrMsgAuthenticationRequired
	}
	if err := accountrecovery.EnforceChangeAllowedTx(ctx, tx, userID, true); err != nil {
		out.recoveryStateErr = err
		return out, 0, ""
	}

	// Delete caller's matching pending_change reservation before checking global availability.
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM user_email_reservations
		WHERE user_id = $1 AND normalized_email = $2 AND reason = 'pending_change'
	`, userID, newEmail); err != nil {
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	if err := auth.CheckAddressAvailableTx(ctx, tx, newEmail, "", ""); err != nil {
		if errors.Is(err, auth.ErrEmailAddressTaken) {
			return out, http.StatusConflict, errMsgEmailAlreadyInUse
		}
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}

	var rawOldEmail sql.NullString
	var previousEpoch string
	if err := tx.QueryRowContext(ctx, `SELECT email, COALESCE(credential_epoch, '') FROM users WHERE id = $1`, userID).Scan(&rawOldEmail, &previousEpoch); err != nil {
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	oldEmail := rawOldEmail.String

	// Capture pre-change snapshot and open 24h recovery window BEFORE updating users.email.
	winRes, winErr := accountrecovery.OpenRecoveryWindowTx(ctx, tx, accountrecovery.OpenWindowInput{
		UserID:              userID,
		TriggerKind:         accountrecovery.TriggerEmailChange,
		NewPrimaryEmail:     newEmail,
		NewPrimaryEmailNorm: newEmail,
	})
	if winErr != nil {
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	out.noticeRecipients = winRes.NoticeRecipients

	if oldEmail != "" {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_email_reservations (user_id, normalized_email, reason, reserved_until)
			VALUES ($1, $2, 'displaced_primary', clock_timestamp() + interval '72 hours')
		`, userID, auth.NormalizeEmail(oldEmail)); err != nil {
			return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET email = $1, email_verified = TRUE WHERE id = $2`, newEmail, userID); err != nil {
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}

	if fenceOp != nil {
		targets, tgtErr := loginfamily.CaptureEpochTargetsTx(ctx, tx, userAuth, previousEpoch)
		if tgtErr != nil {
			return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
		owner, rotErr := fenceOp.RotateTx(ctx, tx)
		if rotErr != nil {
			return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
		revRes, revErr := loginfamily.RevokeFamiliesForEpochTx(ctx, tx, targets, owner)
		if revErr != nil {
			return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
		out.owners = revRes.Owners
		out.newEpoch = fenceOp.NewEpochValue()
	} else {
		if err := tx.QueryRowContext(ctx, `
			UPDATE users
			SET credential_epoch = replace(gen_random_uuid()::text, '-', '')
			WHERE id = $1
			RETURNING credential_epoch
		`, userID).Scan(&out.newEpoch); err != nil {
			return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
		}
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL
	`, userID); err != nil {
		return out, http.StatusInternalServerError, errMsgFailedUpdateEmail
	}
	return out, 0, ""
}
