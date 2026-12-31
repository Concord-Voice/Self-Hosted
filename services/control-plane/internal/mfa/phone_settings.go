package mfa

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

const redisKeyPhoneEnrollmentEmailProof = "phone_mfa_enrollment_email:%s:%s"

// Each phone-only endpoint accepts one small object. In particular, public
// delivery requests cannot select another account, destination, or Verify SID.
func bindPhoneJSON(c *gin.Context, target any, allowEmpty bool) bool {
	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Request body too large"})
		return false
	}
	body = bytes.TrimSpace(body)
	if err == nil && allowEmpty && len(body) == 0 {
		return true
	}
	if err == nil && len(body) > 0 && body[0] == '{' && json.Valid(body) {
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if decoder.Decode(target) == nil {
			return true
		}
	}
	c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
	return false
}

var (
	phoneEnrollmentStepUp = newSettingsStepUp(stepup.PurposePhoneEnrollment, "Setting up a phone verification method",
		"Enter your password to set up a phone verification method.")
	phoneDisableStepUp = newSettingsStepUp(stepup.PurposePhoneDisable, "Removing a phone verification method",
		"Enter your password to remove a phone verification method.")
)

// phoneOperations provides local factor reads and withdrawal even while the
// provider is disabled. Enrollment and provider checks use the stricter helper.
func (h *Handler) phoneOperations(c *gin.Context) (*PhoneOperations, bool) {
	if h.phone == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Phone MFA settings are unavailable on this server"})
		return nil, false
	}
	return h.phone, true
}

func (h *Handler) phoneEnrollmentOperations(c *gin.Context) (*PhoneOperations, bool) {
	phone, ok := h.phoneOperations(c)
	if !ok {
		return nil, false
	}
	if !phone.PhoneAvailable() {
		c.JSON(http.StatusForbidden, gin.H{"error": "Phone MFA is not available on this server"})
		return nil, false
	}
	return phone, true
}

type phoneEnrollmentRequest struct {
	mfaStepUpCredentials
	Phone          string               `json:"phone"`
	Route          config.PhoneMFARoute `json:"route"`
	ConsentVersion string               `json:"consent_version"`
	Consented      bool                 `json:"consented"`
}

type phoneRetryRequest struct {
	EnrollmentID   string               `json:"enrollment_id"`
	Route          config.PhoneMFARoute `json:"route"`
	ConsentVersion string               `json:"consent_version"`
	Consented      bool                 `json:"consented"`
}

type phoneVerificationRequest struct {
	EnrollmentID string `json:"enrollment_id"`
	Code         string `json:"code"`
	EmailCode    string `json:"email_code"`
}

// phoneEnrollmentEmailProof is intentionally short-lived Redis state. It
// cannot authorize a different enrollment, session, epoch, or primary email.
type phoneEnrollmentEmailProof struct {
	Code             string `json:"code"`
	UserID           string `json:"user_id"`
	SessionID        string `json:"session_id"`
	CredentialEpoch  string `json:"credential_epoch"`
	EmailFingerprint string `json:"email_fingerprint"`
}

type phoneEnrollmentEmailRequirement struct {
	email            string
	emailFingerprint string
	required         bool
}

func phoneEnrollmentEmailProofKey(userID, enrollmentID string) string {
	return fmt.Sprintf(redisKeyPhoneEnrollmentEmailProof, userID, enrollmentID)
}

// enrollmentEmailRequirement reads the current policy before an outbound send.
// Completion repeats this decision under the users-row lock.
func (h *Handler) enrollmentEmailRequirement(ctx context.Context, phone *PhoneOperations, userID string) (phoneEnrollmentEmailRequirement, error) {
	var hardened bool
	var rawEmail sql.NullString
	if err := h.db.QueryRowContext(ctx, `SELECT (recovery_hardened OR email_phone_hardened), email FROM users WHERE id = $1`, userID).Scan(&hardened, &rawEmail); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return phoneEnrollmentEmailRequirement{}, errSubjectGone
		}
		return phoneEnrollmentEmailRequirement{}, fmt.Errorf("read phone enrollment email requirement: %w", err)
	}
	email := rawEmail.String
	if !hardened {
		return phoneEnrollmentEmailRequirement{}, nil
	}
	if h.emailSvc == nil || h.emailSvc.IsDevMode() || !isValidEmail(email) {
		return phoneEnrollmentEmailRequirement{}, ErrPhoneMFAUnavailable
	}
	fingerprint, err := phone.RecoveryEmailFingerprint(email)
	if err != nil {
		return phoneEnrollmentEmailRequirement{}, fmt.Errorf("fingerprint phone enrollment email: %w", err)
	}
	return phoneEnrollmentEmailRequirement{email: email, emailFingerprint: fingerprint, required: true}, nil
}

// issueEnrollmentEmailProof stores before delivery. On a delivery failure it
// removes only the exact value it created, preserving a newer retry's proof.
func (h *Handler) issueEnrollmentEmailProof(
	ctx context.Context,
	requirement phoneEnrollmentEmailRequirement,
	userID, sessionID, credentialEpoch, enrollmentID string,
) error {
	if !requirement.required {
		return nil
	}
	if h.redis == nil || h.emailSvc == nil {
		return ErrPhoneMFAUnavailable
	}
	code, err := generateNumericCode(6)
	if err != nil {
		return fmt.Errorf("generate enrollment email code: %w", err)
	}
	proof := phoneEnrollmentEmailProof{
		Code:             code,
		UserID:           userID,
		SessionID:        sessionID,
		CredentialEpoch:  credentialEpoch,
		EmailFingerprint: requirement.emailFingerprint,
	}
	encoded, err := json.Marshal(proof)
	if err != nil {
		return fmt.Errorf("encode enrollment email proof: %w", err)
	}
	key := phoneEnrollmentEmailProofKey(userID, enrollmentID)
	if err := h.redis.Set(ctx, key, encoded, phoneOperationTTL).Err(); err != nil {
		return fmt.Errorf("store enrollment email proof: %w", err)
	}
	if err := h.emailSvc.SendVerificationCode(requirement.email, code); err != nil {
		if releaseErr := releaseOwnedScript.Run(ctx, h.redis, []string{key}, string(encoded)).Err(); releaseErr != nil {
			h.log.Warn("Failed to discard unsent phone enrollment email proof", "error", releaseErr)
		}
		return fmt.Errorf("%w: send enrollment email proof: %v", ErrPhoneMFAUnavailable, err)
	}
	return nil
}

// loadEnrollmentEmailProof validates the caller-bound portion before Verify is
// checked. The email fingerprint remains checked after the users row is locked.
func (h *Handler) loadEnrollmentEmailProof(
	ctx context.Context,
	userID, sessionID, credentialEpoch, enrollmentID, code string,
) (phoneEnrollmentEmailProof, string, error) {
	if code == "" || h.redis == nil {
		return phoneEnrollmentEmailProof{}, "", ErrPhoneMFAInvalid
	}
	key := phoneEnrollmentEmailProofKey(userID, enrollmentID)
	raw, err := h.redis.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return phoneEnrollmentEmailProof{}, "", ErrPhoneMFAInvalid
		}
		return phoneEnrollmentEmailProof{}, "", fmt.Errorf("read enrollment email proof: %w", err)
	}
	var proof phoneEnrollmentEmailProof
	if err := json.Unmarshal(raw, &proof); err != nil || proof.UserID != userID || proof.SessionID != sessionID || proof.CredentialEpoch != credentialEpoch || subtle.ConstantTimeCompare([]byte(code), []byte(proof.Code)) != 1 {
		return phoneEnrollmentEmailProof{}, "", ErrPhoneMFAInvalid
	}
	return proof, string(raw), nil
}

// PhoneEnrollmentStart begins a replacement-safe enrollment after a password
// plus current MFA step-up. Hardened accounts receive a second, operation-bound
// SMTP code; email-only enrollment retains its historical behavior.
func (h *Handler) PhoneEnrollmentStart(c *gin.Context) {
	var req phoneEnrollmentRequest
	if !bindPhoneJSON(c, &req, false) {
		return
	}
	if !req.Consented || req.Phone == "" || req.Route == "" || req.ConsentVersion == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Phone, route, consent version, and consent are required"})
		return
	}
	phone, ok := h.phoneEnrollmentOperations(c)
	if !ok {
		return
	}
	// Before the step-up: a refused number must not cost a backup code.
	if _, err := phone.enrollmentNumber(req.Phone); h.writePhoneOperationError(c, err) {
		return
	}
	userID := c.GetString("user_id")
	subj, ok := h.requirePasswordAndMFA(c, userID, req.mfaStepUpCredentials, phoneEnrollmentStepUp)
	if !ok {
		return
	}
	if !subj.MFAEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Enable a Standard or higher MFA method first"})
		return
	}
	ctx := c.Request.Context()
	requirement, err := h.enrollmentEmailRequirement(ctx, phone, userID)
	if err != nil {
		h.writePhoneEnrollmentEmailRequirementError(c, err)
		return
	}
	sessionID := middleware.TokenSessionID(c)
	credentialEpoch := middleware.TokenCredentialEpoch(c)
	operation, err := phone.StartEnrollment(ctx, PhoneStartRequest{
		UserID:          userID,
		SessionID:       sessionID,
		CredentialEpoch: credentialEpoch,
		Phone:           req.Phone,
		Route:           req.Route,
		ConsentVersion:  req.ConsentVersion,
		Purpose:         PhonePurposeEnrollment,
	})
	if h.writePhoneOperationError(c, err) {
		return
	}
	if err := h.issueEnrollmentEmailProof(ctx, requirement, userID, sessionID, credentialEpoch, operation.ID); err != nil {
		writePhoneEnrollmentEmailDeliveryFailure(c, operation)
		return
	}
	h.clearStepUpAfterSuccess(c, userID)
	h.writePhoneOperation(c, http.StatusCreated, operation, requirement.required)
}

// PhoneEnrollmentRetry sends one bounded retry for the owner-bound enrollment.
func (h *Handler) PhoneEnrollmentRetry(c *gin.Context) {
	var req phoneRetryRequest
	if !bindPhoneJSON(c, &req, false) {
		return
	}
	if req.EnrollmentID == "" || req.Route == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Enrollment ID and route are required"})
		return
	}
	if (!req.Consented && req.ConsentVersion != "") || (req.Consented && req.ConsentVersion == "") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "A route change requires affirmative consent and a consent version"})
		return
	}
	phone, ok := h.phoneEnrollmentOperations(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	userID := c.GetString("user_id")
	sessionID := middleware.TokenSessionID(c)
	credentialEpoch := middleware.TokenCredentialEpoch(c)
	requirement, err := h.enrollmentEmailRequirement(ctx, phone, userID)
	if err != nil {
		h.writePhoneEnrollmentEmailRequirementError(c, err)
		return
	}
	var operation PhoneOperation
	if req.Consented {
		operation, err = phone.RetryEnrollment(ctx, userID, sessionID, req.EnrollmentID, req.Route, req.ConsentVersion)
	} else {
		operation, err = phone.RetryEnrollment(ctx, userID, sessionID, req.EnrollmentID, req.Route)
	}
	if h.writePhoneOperationError(c, err) {
		return
	}
	if err := h.issueEnrollmentEmailProof(ctx, requirement, userID, sessionID, credentialEpoch, operation.ID); err != nil {
		writePhoneEnrollmentEmailDeliveryFailure(c, operation)
		return
	}
	h.writePhoneOperation(c, http.StatusAccepted, operation, requirement.required)
}

func bindPhoneVerification(c *gin.Context, req *phoneVerificationRequest) bool {
	if !bindPhoneJSON(c, req, false) {
		return false
	}
	if req.EnrollmentID == "" || req.Code == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Enrollment ID and verification code are required"})
		return false
	}
	return true
}

// PhoneEnrollmentVerify checks Verify before opening the local write
// transaction; provider I/O must never run while the users row is locked.
func (h *Handler) PhoneEnrollmentVerify(c *gin.Context) {
	var req phoneVerificationRequest
	if !bindPhoneVerification(c, &req) {
		return
	}
	phone, ok := h.phoneEnrollmentOperations(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	userID := c.GetString("user_id")
	sessionID := middleware.TokenSessionID(c)
	credentialEpoch := middleware.TokenCredentialEpoch(c)
	requirement, err := h.enrollmentEmailRequirement(ctx, phone, userID)
	if err != nil {
		h.writePhoneEnrollmentEmailRequirementError(c, err)
		return
	}
	check := PhoneEnrollmentCheck{
		UserID:          userID,
		SessionID:       sessionID,
		CredentialEpoch: credentialEpoch,
		OperationID:     req.EnrollmentID,
		Code:            req.Code,
	}
	emailProof, emailProofValue, ok := h.enrollmentEmailForActivation(c, check, req.EmailCode, requirement.required)
	if !ok {
		return
	}
	proof, err := phone.CheckEnrollment(ctx, check)
	resume := errors.Is(err, errNoPendingEnrollment)
	if !resume && h.writePhoneOperationError(c, err) {
		return
	}

	// Only the email Redis flag is retained. The durable phone factor—not the
	// legacy SMS flag—is the source of truth for the newly enabled method.
	emailEnabled, _, err := h.readEmailSmsEnabled(ctx, userID)
	if err != nil {
		h.failMFAFactorWrite(c, "Failed to read email MFA state before phone enrollment", errMsgFailedActivateMFA, err)
		return
	}
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.failMFAFactorWrite(c, "Failed to begin phone enrollment transaction", errMsgFailedActivateMFA, err)
		return
	}
	defer h.rollbackQuietly(tx)
	if !h.authorizePhoneActivationTx(c, tx, phone, check, requirement.required, emailProof) {
		return
	}
	if h.writePhoneOperationError(c, phone.activateCheckedEnrollmentTx(ctx, tx, check, proof, resume)) {
		return
	}
	if err := h.syncMFAFlagsTx(ctx, tx, userID, emailSmsState{known: true, email: emailEnabled, sms: true}); err != nil {
		h.failMFAFactorWrite(c, "Failed to update MFA flags after phone enrollment", errMsgFailedActivateMFA, err)
		return
	}
	if err := tx.Commit(); err != nil {
		h.invalidatePermissionState(ctx, userID)
		h.failMFAFactorWrite(c, "Failed to commit phone enrollment", errMsgFailedActivateMFA, err)
		return
	}
	if requirement.required {
		h.releaseEnrollmentEmailProof(ctx, userID, req.EnrollmentID, emailProofValue)
	}
	h.invalidatePermissionState(ctx, userID)
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonFactorEnabled})
	c.JSON(http.StatusOK, gin.H{"enabled": true})
}

// Resume only an approval bound to this same enrollment and session. Both
// paths consume the proof under the owner lock in the activation transaction.
func (p *PhoneOperations) activateCheckedEnrollmentTx(ctx context.Context, tx *sql.Tx,
	check PhoneEnrollmentCheck, proof PhoneProof, resume bool) error {
	if resume {
		var err error
		proof, err = p.approvedEnrollmentTx(ctx, tx, check)
		if err != nil {
			return err
		}
	}
	return p.CompleteEnrollmentTx(ctx, tx, proof, check.SessionID)
}

// Lock the original enrollment owner and verify the current email requirement
// before accepting either a new approval or a saved one.
func (h *Handler) authorizePhoneActivationTx(c *gin.Context, tx *sql.Tx, phone *PhoneOperations,
	check PhoneEnrollmentCheck, required bool, emailProof phoneEnrollmentEmailProof) bool {
	ctx := c.Request.Context()
	epoch, err := lockPhoneOwner(ctx, tx, check.UserID, PhonePurposeEnrollment, check.SessionID)
	if h.writePhoneOperationError(c, err) {
		return false
	}
	if epoch != check.CredentialEpoch {
		c.JSON(http.StatusUnauthorized, gin.H{"error": stepup.ErrMsgSessionNoLongerValid})
		return false
	}
	if err := h.verifyEnrollmentEmailProofTx(ctx, tx, phone, check.UserID, check.CredentialEpoch, required, emailProof); err != nil {
		if errors.Is(err, ErrPhoneMFAInvalid) {
			c.JSON(http.StatusForbidden, gin.H{"error": "Email verification could not be completed"})
		} else {
			h.failMFAFactorWrite(c, "Failed to verify phone enrollment email proof", errMsgFailedActivateMFA, err)
		}
		return false
	}
	return true
}

func (h *Handler) enrollmentEmailForActivation(c *gin.Context, check PhoneEnrollmentCheck, code string, required bool) (phoneEnrollmentEmailProof, string, bool) {
	if !required {
		return phoneEnrollmentEmailProof{}, "", true
	}
	proof, value, err := h.loadEnrollmentEmailProof(c.Request.Context(), check.UserID, check.SessionID, check.CredentialEpoch, check.OperationID, code)
	if err == nil {
		return proof, value, true
	}
	if errors.Is(err, ErrPhoneMFAInvalid) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Email verification could not be completed"})
	} else {
		h.log.Error("Failed to read phone enrollment email proof", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Email verification is temporarily unavailable"})
	}
	return phoneEnrollmentEmailProof{}, "", false
}

func (h *Handler) releaseEnrollmentEmailProof(ctx context.Context, userID, enrollmentID, value string) {
	key := phoneEnrollmentEmailProofKey(userID, enrollmentID)
	if err := releaseOwnedScript.Run(ctx, h.redis, []string{key}, value).Err(); err != nil {
		h.log.Warn("Failed to consume phone enrollment email proof", "error", err)
	}
}

func (h *Handler) verifyEnrollmentEmailProofTx(
	ctx context.Context,
	tx *sql.Tx,
	phone *PhoneOperations,
	userID, credentialEpoch string,
	required bool,
	proof phoneEnrollmentEmailProof,
) error {
	var hardened bool
	var rawEmail sql.NullString
	var currentEpoch string
	if err := tx.QueryRowContext(ctx, `SELECT (recovery_hardened OR email_phone_hardened), email, COALESCE(credential_epoch, '') FROM users WHERE id = $1`, userID).Scan(&hardened, &rawEmail, &currentEpoch); err != nil {
		return err
	}
	email := rawEmail.String
	if !hardened {
		if required {
			return ErrPhoneMFAInvalid
		}
		return nil
	}
	if !required {
		return ErrPhoneMFAInvalid
	}
	if currentEpoch != credentialEpoch {
		return ErrPhoneMFAInvalid
	}
	fingerprint, err := phone.RecoveryEmailFingerprint(email)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(fingerprint), []byte(proof.EmailFingerprint)) != 1 {
		return ErrPhoneMFAInvalid
	}
	return nil
}

// PhoneStatus returns the authenticated owner projection, including withdrawal availability.
func (h *Handler) PhoneStatus(c *gin.Context) {
	phone, ok := h.phoneOperations(c)
	if !ok {
		return
	}
	status, err := phone.PhoneStatus(c.Request.Context(), c.GetString("user_id"))
	if h.writePhoneOperationError(c, err) {
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"enabled":              status.Enabled,
		"enrollment_allowed":   status.EnrollmentAllowed,
		"masked_destination":   status.MaskedPhone,
		"routes":               status.Routes,
		"consent_version":      status.ConsentVersion,
		"withdrawal_available": true,
	})
}

// PhoneDisable withdraws the durable phone factor under the factor-removal step-up.
func (h *Handler) PhoneDisable(c *gin.Context) {
	var creds mfaStepUpCredentials
	if !bindPhoneJSON(c, &creds, true) {
		return
	}
	phone, ok := h.phoneOperations(c)
	if !ok {
		return
	}
	userID := c.GetString("user_id")
	emailEnabled, _, err := h.readEmailSmsEnabled(c.Request.Context(), userID)
	if err != nil {
		h.failMFAFactorWrite(c, "Failed to read email MFA state before phone withdrawal", errMsgFailedDisableEmailSms, err)
		return
	}
	tx, subj, attempt, charged, ok := h.openMFASettingsTx(c, userID, creds, lockForNoKeyUpdate)
	if !ok {
		return
	}
	defer h.endMFASettingsTx(tx, attempt)
	ctx := c.Request.Context()
	if e, stage := h.verifyMFASettingsStepUpTx(ctx, tx, userID, subj, creds, phoneDisableStepUp, stepUpCharge{attempt, charged}); e != nil {
		h.refuseMFASettingsStepUp(c, e, stage)
		return
	}
	if h.refuseEmailPhonePairedMutationTx(c, tx, userID) {
		return
	}
	if err := phone.WithdrawTx(ctx, tx, userID); err != nil {
		h.failMFAFactorWrite(c, "Failed to withdraw phone MFA factor", errMsgFailedDisableEmailSms, err)
		return
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET recovery_only_methods = array_remove(recovery_only_methods, 'sms') WHERE id = $1`, userID); err != nil {
		h.failMFAFactorWrite(c, "Failed to clear phone recovery-only method", errMsgFailedDisableEmailSms, err)
		return
	}
	if err := h.writeMFAFlagsTx(ctx, tx, userID, subj.MFAMethods, emailSmsState{known: true, email: emailEnabled}); err != nil {
		h.failMFAFactorWrite(c, "Failed to update MFA flags after phone withdrawal", errMsgFailedDisableEmailSms, err)
		return
	}
	if err := tx.Commit(); err != nil {
		h.invalidatePermissionState(ctx, userID)
		h.failMFAFactorWrite(c, "Failed to commit phone withdrawal", errMsgFailedDisableEmailSms, err)
		return
	}
	h.invalidatePermissionState(ctx, userID)
	h.clearTxStepUpAfterCommit(c, userID)
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonFactorDisabled})
	c.Status(http.StatusNoContent)
}

func (h *Handler) writePhoneOperation(c *gin.Context, status int, operation PhoneOperation, requiresEmailCode bool) {
	c.JSON(status, gin.H{
		"enrollment_id":       operation.ID,
		"expires_at":          operation.ExpiresAt,
		"retry_after":         operation.RetryAfter,
		"masked_destination":  operation.MaskedPhone,
		"route":               operation.Route,
		"requires_email_code": requiresEmailCode,
	})
}

// After a confirmed phone dispatch, the owner can retry the same enrollment
// if delivery of its required email proof fails.
func writePhoneEnrollmentEmailDeliveryFailure(c *gin.Context, operation PhoneOperation) {
	c.JSON(http.StatusServiceUnavailable, gin.H{
		"error":         "Email verification is temporarily unavailable",
		"enrollment_id": operation.ID,
		"expires_at":    operation.ExpiresAt,
		"retry_after":   operation.RetryAfter,
	})
}

func (h *Handler) writePhoneEnrollmentEmailRequirementError(c *gin.Context, err error) {
	if errors.Is(err, errSubjectGone) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": stepup.ErrMsgSessionNoLongerValid})
		return
	}
	if errors.Is(err, ErrPhoneMFAUnavailable) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Email verification is unavailable"})
		return
	}
	h.log.Error("Failed to prepare phone enrollment email proof", "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to prepare phone enrollment"})
}

// writePhoneRejection reports a send the provider definitely refused. The code
// tells the client what the owner can do next.
func writePhoneRejection(c *gin.Context, err error) bool {
	var rejection *phoneverify.Rejection
	if !errors.As(err, &rejection) {
		return false
	}
	status := http.StatusUnprocessableEntity
	if rejection.Reason == phoneverify.ReasonRateLimited {
		status = http.StatusTooManyRequests
		setPhoneRetryAfter(c, err)
	}
	c.JSON(status, gin.H{"error": "The verification code could not be sent", "code": rejection.Reason})
	return true
}

func (h *Handler) writePhoneOperationError(c *gin.Context, err error) bool {
	if err == nil {
		return false
	}
	if writePhoneRejection(c, err) {
		return true
	}
	switch {
	case errors.Is(err, ErrPhoneMFAUnavailable), errors.Is(err, ErrPhoneMFAUncertain):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Phone MFA is temporarily unavailable"})
	case errors.Is(err, ErrPhoneMFAConflict):
		c.JSON(http.StatusConflict, gin.H{"error": "Phone verification is already in progress"})
	case errors.Is(err, ErrPhoneMFACooldown):
		setPhoneRetryAfter(c, err)
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "Please wait before requesting another verification"})
	case errors.Is(err, ErrPhoneMFAInvalid):
		c.JSON(http.StatusForbidden, gin.H{"error": "Phone verification could not be completed"})
	default:
		h.log.Error("Phone MFA operation failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Phone MFA operation failed"})
	}
	return true
}
