package mfa

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
	defaultAuthenticatorName       = "Authenticator App"
	maxAuthenticatorNameRunes      = 64
	totpRotateSessionTTL           = 10 * time.Minute
	totpRotateEmailCodeTTL         = 10 * time.Minute
	totpRotatePhoneChallengeTTL    = 10 * time.Minute
	redisKeyTOTPRotate             = "mfa_totp_rotate:%s"
	redisKeyTOTPRotateAttempts     = "mfa_totp_rotate_attempts:%s"
	redisKeyTOTPRotateEmailCode    = "mfa_totp_rotate_email_code:%s"
	redisKeyTOTPRotatePhoneChal    = "mfa_totp_rotate_phone_challenge:%s"
	errMsgTOTPNotEnabled           = "TOTP is not enabled"
	errMsgFailedRotateTOTP         = "Failed to rotate authenticator app"
	errMsgFailedRevealTOTP         = "Failed to reveal authenticator key"
	errMsgTOTPRotateExpired        = "Rotation session expired or not found. Start rotation again."
	errMsgTOTPRotateStateChanged   = "Your authenticator settings changed during rotation. Start rotation again."
	errMsgTOTPRotateKeyAdded       = "A passkey or security key was added during rotation. Start rotation again using that key."
	errMsgTOTPRotateNeedWebAuthn   = "Verify with a passkey or security key to rotate your authenticator app."
	errMsgInvalidEmailCode         = "Invalid or expired email verification code"
	errMsgInvalidPhoneCode         = "Invalid or expired phone verification code"
	errMsgInvalidAuthenticatorName = "authenticator name must be between 1 and 64 characters and contain no control characters"
)

var (
	totpRevealWording = stepup.Copy{
		CredentialRequired: "Enter your password to reveal your authenticator key.",
		NoFactors:          "No verification methods are available.",
	}
	totpRotateWording = stepup.Copy{
		CredentialRequired: "Enter your password to rotate your authenticator app.",
		NoFactors:          "No verification methods are available.",
	}
)

// releaseIfFieldMatchesScript deletes key only when its JSON field matches expected.
var releaseTOTPRotateScript = redis.NewScript(`
local raw = redis.call("GET", KEYS[1])
if not raw then return 0 end
local ok, parsed = pcall(cjson.decode, raw)
if not ok then return 0 end
if parsed[ARGV[1]] == ARGV[2] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

type totpRotatePending struct {
	RotationID           string `json:"rotation_id"`
	SecretEnc            []byte `json:"secret_enc"`
	SecretNonce          []byte `json:"secret_nonce"`
	KeyVersion           int    `json:"key_version"`
	AuthenticatorName    string `json:"authenticator_name"`
	PriorSecretNonce     []byte `json:"prior_secret_nonce"`
	SessionID            string `json:"session_id"`
	CredEpoch            string `json:"cred_epoch"`
	VerifiedWithWebAuthn bool   `json:"verified_with_webauthn"`
}

type totpRotateEmailCode struct {
	ChallengeID string `json:"challenge_id"`
	CodeHash    string `json:"code_hash"`
	SessionID   string `json:"session_id"`
	CredEpoch   string `json:"cred_epoch"`
}

type totpRotatePhoneChallenge struct {
	ChallengeID string `json:"challenge_id"`
	OperationID string `json:"operation_id"`
	SessionID   string `json:"session_id"`
	CredEpoch   string `json:"cred_epoch"`
}

// normalizeAuthenticatorName trims raw and checks length (1..64 runes) and
// absence of ASCII control characters (C0/DEL). When allowEmpty is true, an
// empty/blank input returns defaultAuthenticatorName.
func normalizeAuthenticatorName(raw string, allowEmpty bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if allowEmpty {
			return defaultAuthenticatorName, nil
		}
		return "", errors.New(errMsgInvalidAuthenticatorName)
	}
	if utf8.RuneCountInString(trimmed) > maxAuthenticatorNameRunes {
		return "", errors.New(errMsgInvalidAuthenticatorName)
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", errors.New(errMsgInvalidAuthenticatorName)
		}
	}
	return trimmed, nil
}

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func setNoStoreHeaders(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
}

// sendTOTPSecurityAlert sends a best-effort out-of-band notice when a user
// reveals or rotates their TOTP seed. Never includes secret or code material.
func (h *Handler) sendTOTPSecurityAlert(ctx context.Context, userID, subject, bodyText string) {
	if h.emailSvc == nil {
		return
	}
	var emailAddr sql.NullString
	if err := h.db.QueryRowContext(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&emailAddr); err != nil || !emailAddr.Valid || emailAddr.String == "" {
		h.log.Warn("Could not look up email for TOTP security alert", "user_id", userID, "error", err)
		return
	}
	if err := h.emailSvc.SendSecurityNotice(emailAddr.String, subject, bodyText); err != nil {
		h.log.Warn("Could not send TOTP security alert email", "user_id", userID, "error", err)
	}
}

func countUsableWebAuthnTx(ctx context.Context, tx *sql.Tx, userID string) (int, error) {
	var count int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_mfa_webauthn WHERE user_id = $1 AND maturity_contested_at IS NULL`,
		userID,
	).Scan(&count); err != nil {
		return 0, fmt.Errorf("count usable WebAuthn credentials: %w", err)
	}
	return count, nil
}

// verifyExactTOTPTx checks a 6-digit code strictly against the user's active
// confirmed TOTP secret and advances last_used_step / last_used_at atomically.
// Never falls back to backup codes or WebAuthn inline tokens.
func (h *Handler) verifyExactTOTPTx(
	ctx context.Context, tx *sql.Tx, userID, rawCode string,
) (secretPlain []byte, secretNonce []byte, authName string, matched bool, err error) {
	var secretEnc []byte
	var keyVersion int
	var enabled, confirmed bool
	err = tx.QueryRowContext(ctx,
		`SELECT totp_secret_enc, totp_secret_nonce, key_version, enabled, confirmed, authenticator_name
		   FROM user_mfa_totp WHERE user_id = $1 FOR UPDATE`,
		userID,
	).Scan(&secretEnc, &secretNonce, &keyVersion, &enabled, &confirmed, &authName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, "", false, sql.ErrNoRows
	}
	if err != nil {
		return nil, nil, "", false, fmt.Errorf("read TOTP secret: %w", err)
	}
	if !enabled || !confirmed {
		return nil, nil, "", false, sql.ErrNoRows
	}
	secretPlain, err = h.keyring.Open(secretEnc, secretNonce, keyVersion)
	if err != nil {
		h.log.Error("TOTP secret decryption failed",
			"user_id", userID, "sealed_version", keyVersion, "active_version", h.keyring.ActiveVersion(), "error", err)
		return nil, nil, "", false, fmt.Errorf("decrypt TOTP secret: %w", err)
	}
	step, ok := MatchCodeStep(string(secretPlain), rawCode)
	if !ok {
		return nil, nil, authName, false, nil
	}
	accepted, _, err := acceptTOTPStep(ctx, tx, userID, step, secretNonce)
	if err != nil {
		return nil, nil, "", false, err
	}
	if !accepted {
		return nil, nil, authName, false, nil
	}
	return secretPlain, secretNonce, authName, true, nil
}

// TOTPRename updates the display name of an active, confirmed TOTP authenticator.
// PATCH /api/v1/mfa/totp
func (h *Handler) TOTPRename(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	var req struct {
		AuthenticatorName string `json:"authenticator_name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	authName, err := normalizeAuthenticatorName(req.AuthenticatorName, false)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.log.Error("Failed to begin TOTP rename transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateSettings})
		return
	}
	defer h.rollbackQuietly(tx)

	if err := loginfamily.EnsureWriterBarrierTx(ctx, tx); err != nil {
		h.log.Error("Failed writer barrier on TOTP rename", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateSettings})
		return
	}
	if err := credepoch.GuardFamilyTx(ctx, tx, userID, middleware.TokenCredentialEpoch(c)); err != nil {
		if errors.Is(err, credepoch.ErrEpochMismatch) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": stepup.ErrMsgSessionNoLongerValid})
			return
		}
		h.log.Error("Failed epoch guard on TOTP rename", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateSettings})
		return
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE user_mfa_totp SET authenticator_name = $1, updated_at = NOW() WHERE user_id = $2 AND enabled = TRUE AND confirmed = TRUE`,
		authName, userID,
	)
	if err != nil {
		h.log.Error("Failed to rename TOTP authenticator", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateSettings})
		return
	}
	n, err := res.RowsAffected()
	if err != nil {
		h.log.Error("Failed to count TOTP rename rows", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateSettings})
		return
	}
	if n == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgTOTPNotEnabled})
		return
	}
	if err := tx.Commit(); err != nil {
		h.log.Error("Failed to commit TOTP rename", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateSettings})
		return
	}

	c.JSON(http.StatusOK, gin.H{"authenticator_name": authName})
}

// TOTPReveal decrypts and returns the caller's live TOTP secret and otpauth URL
// ONLY after verifying Password + exact current TOTP code. Deliberately has no
// stepup.Purpose constant so no WebAuthn inline token can ever unlock it.
// POST /api/v1/mfa/totp/reveal
func (h *Handler) TOTPReveal(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	var req struct {
		Password string `json:"password"` //nolint:gosec // request field, not a secret
		Code     string `json:"code"`     //nolint:gosec // request field, not a secret
		MFACode  string `json:"mfa_code"` //nolint:gosec // request alias for StepUpCredentials
	}
	if err := bindOptionalJSON(c, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	code := strings.TrimSpace(req.Code)
	if code == "" {
		code = strings.TrimSpace(req.MFACode)
	}

	creds := mfaStepUpCredentials{Password: req.Password, MFACode: code}
	tx, subj, attempt, _, ok := h.openMFASettingsTx(c, userID, creds, lockForShare)
	if !ok {
		return
	}
	defer h.endMFASettingsTx(tx, attempt)

	if pwErr := stepup.VerifyPasswordFactor(attempt, subj, req.Password, totpRevealWording); pwErr != nil {
		stage := stagePasswordInvalid
		if req.Password == "" {
			stage = stagePasswordMissing
		}
		h.refuseMFASettingsStepUp(c, pwErr, stage)
		return
	}
	if code == "" {
		c.JSON(http.StatusForbidden, gin.H{
			"error":         "Enter a current 6-digit code from your authenticator app.",
			"totp_required": true,
			"mfa_required":  true,
			"methods":       []string{"totp"},
		})
		return
	}

	var rawEmail sql.NullString
	var username string
	if err := tx.QueryRowContext(ctx, `SELECT email, username FROM users WHERE id = $1`, userID).Scan(&rawEmail, &username); err != nil {
		h.log.Error("Failed to read user email for TOTP reveal", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRevealTOTP})
		return
	}
	userEmail := rawEmail.String
	if !rawEmail.Valid || userEmail == "" {
		userEmail = username
	}

	secretPlain, _, authName, matched, err := h.verifyExactTOTPTx(ctx, tx, userID, code)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPNotEnabled})
		return
	}
	if err != nil {
		h.log.Error("Failed TOTP reveal verification", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRevealTOTP})
		return
	}
	if !matched {
		h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityMedium, ReasonCode: securityevent.ReasonChallengeInvalid, AuthMethod: securityevent.AuthTOTP})
		c.JSON(http.StatusForbidden, gin.H{"error": "Invalid TOTP code"})
		return
	}

	otpauthURL, err := buildOTPAuthURL(userEmail, string(secretPlain))
	if err != nil {
		h.log.Error("Failed to build otpauth URL for TOTP reveal", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRevealTOTP})
		return
	}
	if err := tx.Commit(); err != nil {
		h.log.Error("Failed to commit TOTP reveal", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRevealTOTP})
		return
	}
	h.clearTxStepUpAfterCommit(c, userID)
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityMedium, ReasonCode: securityevent.ReasonChallengeVerified, AuthMethod: securityevent.AuthTOTP})

	alertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitTimeout)
	defer cancel()
	h.sendTOTPSecurityAlert(alertCtx, userID,
		"Your Concord authenticator key was viewed",
		"Someone verified your password and authenticator code to view your Concord Voice TOTP setup key. If this wasn't you, rotate your password and authenticator app immediately.",
	)

	setNoStoreHeaders(c)
	c.JSON(http.StatusOK, gin.H{
		"secret":             string(secretPlain),
		"otpauth_url":        otpauthURL,
		"authenticator_name": authName,
	})
}

func buildOTPAuthURL(email, secret string) (string, error) {
	if secret == "" {
		return "", errors.New("empty TOTP secret")
	}
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", totpIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(int(totpDigits)))
	q.Set("period", strconv.Itoa(totpPeriod))
	u := url.URL{
		Scheme:   "otpauth",
		Host:     "totp",
		Path:     "/" + totpIssuer + ":" + email,
		RawQuery: q.Encode(),
	}
	return u.String(), nil
}

// TOTPRotateSendCode sends an Email or Phone verification code for sole-TOTP
// rotation recovery when the account has no usable WebAuthn credentials.
// POST /api/v1/mfa/totp/rotate/send-code
func (h *Handler) TOTPRotateSendCode(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	var req struct {
		Method string `json:"method"` // "email" or "phone"
		Route  string `json:"route"`  // optional phone route ("text" or "whatsapp")
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method != "email" && method != "phone" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Method must be 'email' or 'phone'"})
		return
	}

	// Verify confirmed TOTP and 0 usable WebAuthn credentials.
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.log.Error("Failed to begin TOTP rotate send-code tx", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	defer h.rollbackQuietly(tx)

	if err := loginfamily.EnsureWriterBarrierTx(ctx, tx); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	if err := credepoch.GuardFamilyTx(ctx, tx, userID, middleware.TokenCredentialEpoch(c)); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": stepup.ErrMsgSessionNoLongerValid})
		return
	}
	var confirmed bool
	if err := tx.QueryRowContext(ctx, `SELECT (enabled AND confirmed) FROM user_mfa_totp WHERE user_id = $1`, userID).Scan(&confirmed); err != nil || !confirmed {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPNotEnabled})
		return
	}
	waCount, err := countUsableWebAuthnTx(ctx, tx, userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	if waCount > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateNeedWebAuthn})
		return
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}

	sessionID := middleware.TokenSessionID(c)
	credEpoch := middleware.TokenCredentialEpoch(c)
	challengeID := uuid.NewString()

	if method == "email" {
		h.sendTOTPRotateEmailCode(ctx, c, userID, challengeID, sessionID, credEpoch)
		return
	}
	h.sendTOTPRotatePhoneCode(ctx, c, userID, challengeID, sessionID, credEpoch, req.Route)
}

func (h *Handler) sendTOTPRotateEmailCode(ctx context.Context, c *gin.Context, userID, challengeID, sessionID, credEpoch string) {
	emailEnabled, err := h.isEmailMFAEnabledForUser(ctx, userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	if !emailEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Email verification is not enabled on this account"})
		return
	}
	if h.emailSvc == nil || h.redis == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Email verification is temporarily unavailable"})
		return
	}
	targetEmail, targetErr := h.resolveEmailMFATargetForUser(ctx, userID)
	if targetErr != nil || targetEmail == "" {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	code, err := generateNumericCode(6)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	payload, err := json.Marshal(totpRotateEmailCode{
		ChallengeID: challengeID,
		CodeHash:    sha256Hex(code),
		SessionID:   sessionID,
		CredEpoch:   credEpoch,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	if err := h.redis.Set(ctx, fmt.Sprintf(redisKeyTOTPRotateEmailCode, userID), payload, totpRotateEmailCodeTTL).Err(); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	if err := h.emailSvc.SendVerificationCode(targetEmail, code); err != nil {
		_ = h.redis.Del(ctx, fmt.Sprintf(redisKeyTOTPRotateEmailCode, userID)).Err()
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to send verification email"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challengeID,
		"method":       "email",
		"expires_in":   int(totpRotateEmailCodeTTL.Seconds()),
	})
}

func (h *Handler) sendTOTPRotatePhoneCode(ctx context.Context, c *gin.Context, userID, challengeID, sessionID, credEpoch, rawRoute string) {
	if h.phone == nil || !h.phone.PhoneAvailable() || h.redis == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Phone verification is not available"})
		return
	}
	route := config.PhoneMFARoute(strings.ToLower(strings.TrimSpace(rawRoute)))
	if route == "" {
		route = config.PhoneMFARouteText
	}
	op, err := h.phone.StartTOTPRotate(ctx, PhoneTOTPRotateStart{
		UserID:          userID,
		SessionID:       sessionID,
		ChallengeJTI:    challengeID,
		CredentialEpoch: credEpoch,
		Route:           route,
	})
	if err != nil {
		if errors.Is(err, ErrPhoneMFACooldown) {
			setPhoneRetryAfter(c, err)
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "Please wait before requesting another phone code"})
			return
		}
		if errors.Is(err, ErrPhoneMFAInvalid) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Phone verification is not enabled for this delivery route"})
			return
		}
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to send phone verification code"})
		return
	}
	payload, err := json.Marshal(totpRotatePhoneChallenge{
		ChallengeID: challengeID,
		OperationID: op.ID,
		SessionID:   sessionID,
		CredEpoch:   credEpoch,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	if err := h.redis.Set(ctx, fmt.Sprintf(redisKeyTOTPRotatePhoneChal, userID), payload, totpRotatePhoneChallengeTTL).Err(); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challengeID,
		"operation_id": op.ID,
		"method":       "phone",
		"route":        op.Route,
		"masked_phone": op.MaskedPhone,
		"expires_in":   int(totpRotatePhoneChallengeTTL.Seconds()),
	})
}

func (h *Handler) isEmailMFAEnabledForUser(ctx context.Context, userID string) (bool, error) {
	var pgEnabled bool
	if err := h.db.QueryRowContext(ctx, `SELECT email_mfa_enabled FROM users WHERE id = $1`, userID).Scan(&pgEnabled); err != nil {
		return false, err
	}
	if pgEnabled {
		return true, nil
	}
	emailEnabled, _, err := h.readEmailSmsEnabled(ctx, userID)
	return emailEnabled, err
}

func (h *Handler) resolveEmailMFATargetForUser(ctx context.Context, userID string) (string, error) {
	var targetID, rawUserEmail sql.NullString
	if err := h.db.QueryRowContext(ctx,
		`SELECT email_mfa_target_id::text, email FROM users WHERE id = $1`, userID,
	).Scan(&targetID, &rawUserEmail); err != nil {
		return "", err
	}
	if targetID.Valid && targetID.String != "" {
		var backupEmail string
		err := h.db.QueryRowContext(ctx, `
			SELECT email FROM user_backup_emails
			WHERE id = $1 AND user_id = $2
			  AND verified_at IS NOT NULL
			  AND maturity_contested_at IS NULL
			  AND matures_at <= NOW()
		`, targetID.String, userID).Scan(&backupEmail)
		if err == nil && backupEmail != "" {
			return backupEmail, nil
		}
	}
	return rawUserEmail.String, nil
}

// TOTPRotateBegin starts an atomic TOTP rotation without modifying the active
// user_mfa_totp row. If any usable WebAuthn key exists, strictly requires
// Password + WebAuthn (PurposeTOTPRotate). When TOTP is the sole real MFA
// factor, allows Password + exact current TOTP (never backup codes), or
// Password + Email/Phone recovery code when enabled.
// POST /api/v1/mfa/totp/rotate/begin
func (h *Handler) TOTPRotateBegin(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	var req struct {
		Password          string `json:"password"` //nolint:gosec // request field, not a secret
		MFACode           string `json:"mfa_code"` //nolint:gosec // request field, not a secret
		Code              string `json:"code"`     //nolint:gosec // optional alias
		Method            string `json:"method"`   // "webauthn" | "totp" | "email" | "phone"
		ChallengeID       string `json:"challenge_id"`
		AuthenticatorName string `json:"authenticator_name"`
	}
	if err := bindOptionalJSON(c, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return
	}
	mfaCode := strings.TrimSpace(req.MFACode)
	if mfaCode == "" {
		mfaCode = strings.TrimSpace(req.Code)
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	requestedName := strings.TrimSpace(req.AuthenticatorName)
	if requestedName != "" {
		var nameErr error
		requestedName, nameErr = normalizeAuthenticatorName(requestedName, false)
		if nameErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": nameErr.Error()})
			return
		}
	}

	sessionID := middleware.TokenSessionID(c)
	credEpoch := middleware.TokenCredentialEpoch(c)

	preflight, ok := h.loadTOTPRotatePreflight(ctx, c, userID, method)
	if !ok {
		return
	}
	phoneProof, phoneProofOK, ok := h.verifyPhoneRotatePrecheck(ctx, c, userID, sessionID, credEpoch, method, req.Password, mfaCode, req.ChallengeID, preflight.phoneChalRaw)
	if !ok {
		return
	}

	creds := mfaStepUpCredentials{Password: req.Password, MFACode: mfaCode}
	tx, subj, attempt, _, ok := h.openMFASettingsTx(c, userID, creds, lockForShare)
	if !ok {
		return
	}
	defer h.endMFASettingsTx(tx, attempt)

	if pwErr := stepup.VerifyPasswordFactor(attempt, subj, req.Password, totpRotateWording); pwErr != nil {
		stage := stagePasswordInvalid
		if req.Password == "" {
			stage = stagePasswordMissing
		}
		h.refuseMFASettingsStepUp(c, pwErr, stage)
		return
	}

	var currentNonce []byte
	var currentName string
	var enabled, confirmed bool
	if err := tx.QueryRowContext(ctx,
		`SELECT totp_secret_nonce, authenticator_name, enabled, confirmed FROM user_mfa_totp WHERE user_id = $1 FOR UPDATE`,
		userID,
	).Scan(&currentNonce, &currentName, &enabled, &confirmed); err != nil || !enabled || !confirmed {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPNotEnabled})
		return
	}
	waCount, err := countUsableWebAuthnTx(ctx, tx, userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}

	verifiedWithWebAuthn, consumeEmailChallenge, ok := h.verifyTOTPRotateFactorTx(ctx, c, tx, userID, sessionID, credEpoch, waCount, method, mfaCode, req.ChallengeID, preflight, phoneProof, phoneProofOK)
	if !ok {
		return
	}

	var rawEmail sql.NullString
	var username string
	if err := tx.QueryRowContext(ctx, `SELECT email, username FROM users WHERE id = $1`, userID).Scan(&rawEmail, &username); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	userEmail := rawEmail.String
	if !rawEmail.Valid || userEmail == "" {
		userEmail = username
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	h.clearTxStepUpAfterCommit(c, userID)
	if consumeEmailChallenge && h.redis != nil {
		_ = releaseTOTPRotateScript.Run(ctx, h.redis, []string{fmt.Sprintf(redisKeyTOTPRotateEmailCode, userID)}, "challenge_id", req.ChallengeID).Err()
	}
	if method == "phone" && phoneProofOK && h.redis != nil {
		_ = releaseTOTPRotateScript.Run(ctx, h.redis, []string{fmt.Sprintf(redisKeyTOTPRotatePhoneChal, userID)}, "challenge_id", req.ChallengeID).Err()
	}

	h.storeAndRespondTOTPRotateBegin(ctx, c, userID, userEmail, currentName, requestedName, currentNonce, sessionID, credEpoch, verifiedWithWebAuthn)
}

type totpRotatePreflight struct {
	emailEnabled bool
	phoneEnabled bool
	emailChalRaw []byte
	phoneChalRaw []byte
}

func (h *Handler) loadTOTPRotatePreflight(ctx context.Context, c *gin.Context, userID, method string) (totpRotatePreflight, bool) {
	var pf totpRotatePreflight
	var err error
	pf.emailEnabled, err = h.isEmailMFAEnabledForUser(ctx, userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return pf, false
	}
	if h.phone != nil {
		pf.phoneEnabled, err = h.phone.HasEnabledRecoveryPhone(ctx, userID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
			return pf, false
		}
	}
	if method == "email" && h.redis != nil {
		pf.emailChalRaw, _ = h.redis.Get(ctx, fmt.Sprintf(redisKeyTOTPRotateEmailCode, userID)).Bytes()
	}
	if method == "phone" && h.redis != nil {
		pf.phoneChalRaw, _ = h.redis.Get(ctx, fmt.Sprintf(redisKeyTOTPRotatePhoneChal, userID)).Bytes()
	}
	return pf, true
}

// verifyPhoneRotatePrecheck verifies the password in a short pre-check BEFORE
// calling ApproveTOTPRotate so wrong passwords never trigger provider I/O or
// wedge an in-flight phone challenge, and no SQL lock spans provider I/O.
func (h *Handler) verifyPhoneRotatePrecheck(ctx context.Context, c *gin.Context, userID, sessionID, credEpoch, method, password, mfaCode, challengeID string, phoneChalRaw []byte) (PhoneProof, bool, bool) {
	if method != "phone" || password == "" || mfaCode == "" || challengeID == "" || len(phoneChalRaw) == 0 || h.phone == nil {
		return PhoneProof{}, false, true
	}
	var pc totpRotatePhoneChallenge
	if json.Unmarshal(phoneChalRaw, &pc) != nil ||
		subtle.ConstantTimeCompare([]byte(pc.ChallengeID), []byte(challengeID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(pc.SessionID), []byte(sessionID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(pc.CredEpoch), []byte(credEpoch)) != 1 {
		return PhoneProof{}, false, true
	}
	if !h.checkPhoneRotatePasswordTx(ctx, c, userID, credEpoch, password) {
		return PhoneProof{}, false, false
	}
	approved, chkErr := h.phone.ApproveTOTPRotate(ctx, PhoneTOTPRotateCheck{
		UserID:          userID,
		SessionID:       sessionID,
		ChallengeJTI:    challengeID,
		CredentialEpoch: credEpoch,
		Code:            mfaCode,
	})
	if chkErr != nil {
		return PhoneProof{}, false, true
	}
	return approved, true, true
}

func (h *Handler) checkPhoneRotatePasswordTx(ctx context.Context, c *gin.Context, userID, credEpoch, password string) bool {
	preAttempt, preOK := h.reserveStepUpPassword(c, userID, password)
	if !preOK {
		return false
	}
	preTx, preErr := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if preErr != nil {
		h.settleStepUpPassword(preAttempt)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return false
	}
	defer h.settleStepUpPassword(preAttempt)
	defer func() { _ = preTx.Rollback() }()
	preSubj, preSubjErr := stepup.LockSubjectTx(ctx, preTx, userID, lockForShare, credEpoch)
	if preSubjErr != nil {
		h.refuseMFASettingsStepUp(c, preSubjErr, subjectStage(preSubjErr))
		return false
	}
	if pwErr := stepup.VerifyPasswordFactor(preAttempt, preSubj, password, totpRotateWording); pwErr != nil {
		h.refuseMFASettingsStepUp(c, pwErr, stagePasswordInvalid)
		return false
	}
	return true
}

func (h *Handler) verifyTOTPRotateFactorTx(ctx context.Context, c *gin.Context, tx *sql.Tx, userID, sessionID, credEpoch string, waCount int, method, mfaCode, challengeID string, pf totpRotatePreflight, phoneProof PhoneProof, phoneProofOK bool) (bool, bool, bool) {
	if waCount > 0 {
		if mfaCode == "" {
			c.JSON(http.StatusForbidden, gin.H{
				"error":        errMsgTOTPRotateNeedWebAuthn,
				"mfa_required": true,
				"methods":      []string{"webauthn"},
			})
			return false, false, false
		}
		spent, spendErr := h.consumeWebAuthnInlineToken(ctx, tx, userID, stepup.PurposeTOTPRotate, mfaCode)
		if spendErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
			return false, false, false
		}
		if !spent {
			c.JSON(http.StatusForbidden, gin.H{
				"error":        stepup.ErrMsgInvalidMFACode,
				"mfa_required": true,
				"methods":      []string{"webauthn"},
			})
			return false, false, false
		}
		return true, false, true
	}
	// Sole-TOTP branch: exact current TOTP (never backup codes), or enabled
	// Email/Phone recovery code.
	availMethods := []string{"totp"}
	if pf.emailEnabled {
		availMethods = append(availMethods, "email")
	}
	if pf.phoneEnabled {
		availMethods = append(availMethods, "phone")
	}
	if mfaCode == "" {
		c.JSON(http.StatusForbidden, gin.H{
			"error":        "Verify your identity to rotate your authenticator app.",
			"mfa_required": true,
			"methods":      availMethods,
		})
		return false, false, false
	}
	consumeEmail, ok := h.verifySoleTOTPRotateMethodTx(ctx, c, tx, userID, sessionID, credEpoch, method, mfaCode, challengeID, pf, phoneProof, phoneProofOK)
	return false, consumeEmail, ok
}

func (h *Handler) verifySoleTOTPRotateMethodTx(ctx context.Context, c *gin.Context, tx *sql.Tx, userID, sessionID, credEpoch, method, mfaCode, challengeID string, pf totpRotatePreflight, phoneProof PhoneProof, phoneProofOK bool) (bool, bool) {
	switch method {
	case "", "totp":
		_, _, _, matched, tErr := h.verifyExactTOTPTx(ctx, tx, userID, mfaCode)
		if tErr != nil && !errors.Is(tErr, sql.ErrNoRows) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
			return false, false
		}
		if !matched {
			c.JSON(http.StatusForbidden, gin.H{"error": "Invalid TOTP code"})
			return false, false
		}
		return false, true
	case "email":
		if !verifyTOTPRotateEmailChallenge(pf.emailEnabled, pf.emailChalRaw, challengeID, sessionID, credEpoch, mfaCode) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInvalidEmailCode})
			return false, false
		}
		return true, true
	case "phone":
		if !pf.phoneEnabled || !phoneProofOK {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInvalidPhoneCode})
			return false, false
		}
		if cErr := h.phone.ConsumeTOTPRotateTx(ctx, tx, phoneProof, sessionID); cErr != nil {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInvalidPhoneCode})
			return false, false
		}
		return false, true
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "Unsupported verification method"})
		return false, false
	}
}

func verifyTOTPRotateEmailChallenge(emailEnabled bool, emailChalRaw []byte, challengeID, sessionID, credEpoch, mfaCode string) bool {
	if !emailEnabled || len(emailChalRaw) == 0 || challengeID == "" {
		return false
	}
	var ec totpRotateEmailCode
	if json.Unmarshal(emailChalRaw, &ec) != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(ec.ChallengeID), []byte(challengeID)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ec.SessionID), []byte(sessionID)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ec.CredEpoch), []byte(credEpoch)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ec.CodeHash), []byte(sha256Hex(mfaCode))) == 1
}

func (h *Handler) storeAndRespondTOTPRotateBegin(ctx context.Context, c *gin.Context, userID, userEmail, currentName, requestedName string, currentNonce []byte, sessionID, credEpoch string, verifiedWithWebAuthn bool) {
	key, err := GenerateSecret(userEmail)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	enc, nonce, keyVer, err := h.keyring.Seal([]byte(key.Secret()))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	nextName := currentName
	if requestedName != "" {
		nextName = requestedName
	}
	rotationID := uuid.NewString()
	pendingJSON, err := json.Marshal(totpRotatePending{
		RotationID:           rotationID,
		SecretEnc:            enc,
		SecretNonce:          nonce,
		KeyVersion:           keyVer,
		AuthenticatorName:    nextName,
		PriorSecretNonce:     currentNonce,
		SessionID:            sessionID,
		CredEpoch:            credEpoch,
		VerifiedWithWebAuthn: verifiedWithWebAuthn,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	if err := h.redis.Set(ctx, fmt.Sprintf(redisKeyTOTPRotate, userID), pendingJSON, totpRotateSessionTTL).Err(); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	_ = h.redis.Del(ctx, fmt.Sprintf(redisKeyTOTPRotateAttempts, userID)).Err()

	setNoStoreHeaders(c)
	c.JSON(http.StatusOK, gin.H{
		"rotation_id":        rotationID,
		"otpauth_url":        key.URL(),
		"secret":             key.Secret(),
		"authenticator_name": nextName,
		"expires_in":         int(totpRotateSessionTTL.Seconds()),
	})
}

// TOTPRotateFinish verifies the new 6-digit code and atomically swaps the
// active TOTP secret while preserving existing backup codes.
// POST /api/v1/mfa/totp/rotate/finish
func (h *Handler) TOTPRotateFinish(c *gin.Context) {
	userID := c.GetString("user_id")
	ctx := c.Request.Context()

	var req struct {
		RotationID        string `json:"rotation_id"`
		Code              string `json:"code"`
		AuthenticatorName string `json:"authenticator_name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.RotationID == "" || strings.TrimSpace(req.Code) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Rotation ID and 6-digit code are required"})
		return
	}

	lockoutKey := fmt.Sprintf(redisKeyMFASetupLockout, userID)
	if !h.checkSetupLockout(ctx, c, userID, lockoutKey) {
		return
	}
	attemptsKey := fmt.Sprintf(redisKeyTOTPRotateAttempts, userID)
	attempt, _, ok := h.reserveSetupAttempt(ctx, c, userID, attemptsKey, lockoutKey)
	if !ok {
		return
	}

	pending, nextName, ok := h.loadTOTPRotatePending(ctx, c, userID, req.RotationID, req.AuthenticatorName)
	if !ok {
		return
	}

	secretPlain, err := h.keyring.Open(pending.SecretEnc, pending.SecretNonce, pending.KeyVersion)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	newStep, matched := MatchCodeStep(string(secretPlain), req.Code)
	if !matched {
		h.refuseWrongSetupCode(ctx, c, userID, lockoutKey, attempt)
		return
	}

	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	defer h.rollbackQuietly(tx)

	if err := loginfamily.EnsureWriterBarrierTx(ctx, tx); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	var currentEpoch string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1 FOR NO KEY UPDATE`, userID).Scan(&currentEpoch); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	if err := credepoch.GuardFamilyTx(ctx, tx, userID, middleware.TokenCredentialEpoch(c)); err != nil || currentEpoch != pending.CredEpoch {
		c.JSON(http.StatusUnauthorized, gin.H{"error": stepup.ErrMsgSessionNoLongerValid})
		return
	}

	// Close the WebAuthn-added-mid-rotation race.
	if !pending.VerifiedWithWebAuthn {
		waCount, wErr := countUsableWebAuthnTx(ctx, tx, userID)
		if wErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
			return
		}
		if waCount > 0 {
			c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateKeyAdded})
			return
		}
	}

	// CAS atomic swap: preserves backup_codes_hash & backup_codes_used.
	// accountguard_material_user_mfa_totp resets 72h maturity automatically.
	res, err := tx.ExecContext(ctx, `
		UPDATE user_mfa_totp
		   SET totp_secret_enc    = $1,
		       totp_secret_nonce  = $2,
		       key_version        = $3,
		       authenticator_name = $4,
		       last_used_step     = $5,
		       last_used_at       = NOW(),
		       verified_at        = NOW(),
		       confirmed_at       = NOW(),
		       updated_at         = NOW()
		 WHERE user_id = $6
		   AND enabled = TRUE
		   AND confirmed = TRUE
		   AND totp_secret_nonce = $7
	`, pending.SecretEnc, pending.SecretNonce, pending.KeyVersion, nextName, newStep, userID, pending.PriorSecretNonce)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	n, err := res.RowsAffected()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}
	if n != 1 {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateStateChanged})
		return
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return
	}

	h.invalidatePermissionState(ctx, userID)
	_ = releaseTOTPRotateScript.Run(ctx, h.redis, []string{fmt.Sprintf(redisKeyTOTPRotate, userID)}, "rotation_id", pending.RotationID).Err()
	_ = h.redis.Del(ctx, attemptsKey).Err()
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonFactorEnabled, AuthMethod: securityevent.AuthTOTP})

	alertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitTimeout)
	defer cancel()
	h.sendTOTPSecurityAlert(alertCtx, userID,
		"Your Concord authenticator app was rotated",
		"Your Concord Voice TOTP authenticator app was rotated to a new key. Existing backup codes remain valid. If this wasn't you, secure your account immediately.",
	)

	c.JSON(http.StatusOK, gin.H{
		"message":                "Authenticator app rotated successfully",
		"authenticator_name":     nextName,
		"backup_codes_preserved": true,
	})
}

func (h *Handler) loadTOTPRotatePending(ctx context.Context, c *gin.Context, userID, rotationID, requestedName string) (totpRotatePending, string, bool) {
	var pending totpRotatePending
	rawPending, err := h.redis.Get(ctx, fmt.Sprintf(redisKeyTOTPRotate, userID)).Bytes()
	if errors.Is(err, redis.Nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPRotateExpired})
		return pending, "", false
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return pending, "", false
	}
	if err := json.Unmarshal(rawPending, &pending); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateTOTP})
		return pending, "", false
	}
	if subtle.ConstantTimeCompare([]byte(pending.RotationID), []byte(rotationID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(pending.SessionID), []byte(middleware.TokenSessionID(c))) != 1 ||
		subtle.ConstantTimeCompare([]byte(pending.CredEpoch), []byte(middleware.TokenCredentialEpoch(c))) != 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPRotateExpired})
		return pending, "", false
	}
	nextName := pending.AuthenticatorName
	if strings.TrimSpace(requestedName) != "" {
		var nameErr error
		nextName, nameErr = normalizeAuthenticatorName(requestedName, false)
		if nameErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": nameErr.Error()})
			return pending, "", false
		}
	}
	return pending, nextName, true
}
