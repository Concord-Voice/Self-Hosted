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
	totpRotateCodeTTL              = 10 * time.Minute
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
	errMsgInvalidBackupCode        = "Invalid backup code"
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

// releaseTOTPRotateScript deletes key only when its JSON field matches expected.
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

// totpRotateChallenge is one sent code. CodeHash is set for email; the phone
// provider holds its own code, so phone stores OperationID instead.
type totpRotateChallenge struct {
	ChallengeID string `json:"challenge_id"`
	CodeHash    string `json:"code_hash,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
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

// failTOTPRotate logs a rotation fault and answers it. The body never names
// the cause.
func (h *Handler) failTOTPRotate(c *gin.Context, status int, step string, err error) {
	h.log.Error("TOTP rotation failed", "user_id", c.GetString("user_id"), "step", step, "error", err)
	c.JSON(status, gin.H{"error": errMsgFailedRotateTOTP})
}

// guardTOTPRotateSessionTx re-checks the caller's session on tx. On refusal it
// has written the response and returns false.
func (h *Handler) guardTOTPRotateSessionTx(c *gin.Context, tx *sql.Tx, userID string) bool {
	err := credepoch.GuardFamilyTx(c.Request.Context(), tx, userID, middleware.TokenCredentialEpoch(c))
	if err == nil {
		return true
	}
	if errors.Is(err, credepoch.ErrEpochMismatch) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": stepup.ErrMsgSessionNoLongerValid})
		return false
	}
	h.failTOTPRotate(c, http.StatusInternalServerError, "guard session", err)
	return false
}

// TOTPRotateSendCode sends an Email or Phone verification code for sole-TOTP
// rotation recovery when the account has no usable WebAuthn credentials.
// POST /api/v1/mfa/totp/rotate/send-code
func (h *Handler) TOTPRotateSendCode(c *gin.Context) {
	userID := c.GetString("user_id")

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
	if !h.checkSoleTOTP(c, userID) {
		return
	}

	challenge := totpRotateChallenge{
		ChallengeID: uuid.NewString(),
		SessionID:   middleware.TokenSessionID(c),
		CredEpoch:   middleware.TokenCredentialEpoch(c),
	}
	if method == "email" {
		h.sendTOTPRotateEmailCode(c, userID, challenge)
		return
	}
	h.sendTOTPRotatePhoneCode(c, userID, challenge, req.Route)
}

// checkSoleTOTP reports whether the live session's account has a confirmed
// authenticator app and no usable security key. On refusal it has written the
// response and returns false.
func (h *Handler) checkSoleTOTP(c *gin.Context, userID string) bool {
	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "begin send-code transaction", err)
		return false
	}
	defer h.rollbackQuietly(tx)

	if err := loginfamily.EnsureWriterBarrierTx(ctx, tx); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "take writer barrier", err)
		return false
	}
	if !h.guardTOTPRotateSessionTx(c, tx, userID) {
		return false
	}
	var confirmed bool
	err = tx.QueryRowContext(ctx, `SELECT (enabled AND confirmed) FROM user_mfa_totp WHERE user_id = $1`, userID).Scan(&confirmed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		h.failTOTPRotate(c, http.StatusInternalServerError, "read TOTP state", err)
		return false
	}
	if !confirmed {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPNotEnabled})
		return false
	}
	waCount, err := countUsableWebAuthnTx(ctx, tx, userID)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "count security keys", err)
		return false
	}
	if waCount > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateNeedWebAuthn})
		return false
	}
	if err := tx.Commit(); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "commit send-code transaction", err)
		return false
	}
	return true
}

func (h *Handler) sendTOTPRotateEmailCode(c *gin.Context, userID string, challenge totpRotateChallenge) {
	ctx := c.Request.Context()
	emailEnabled, err := h.isEmailMFAEnabledForUser(ctx, userID)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "read email MFA state", err)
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
	targetEmail, err := h.resolveEmailMFATargetForUser(ctx, userID)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "resolve email target", err)
		return
	}
	code, err := generateNumericCode(6)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "generate email code", err)
		return
	}
	challenge.CodeHash = sha256Hex(code)
	key := fmt.Sprintf(redisKeyTOTPRotateEmailCode, userID)
	if err := h.storeTOTPRotateJSON(ctx, key, challenge, totpRotateCodeTTL); err != nil {
		h.failTOTPRotate(c, http.StatusServiceUnavailable, "store email challenge", err)
		return
	}
	if err := h.emailSvc.SendVerificationCode(targetEmail, code); err != nil {
		h.log.Error("Failed to send TOTP rotation email code", "user_id", userID, "error", err)
		h.releaseTOTPRotateKey(ctx, key, "challenge_id", challenge.ChallengeID)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to send verification email"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challenge.ChallengeID,
		"method":       "email",
		"expires_in":   int(totpRotateCodeTTL.Seconds()),
	})
}

func (h *Handler) sendTOTPRotatePhoneCode(c *gin.Context, userID string, challenge totpRotateChallenge, rawRoute string) {
	ctx := c.Request.Context()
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
		SessionID:       challenge.SessionID,
		ChallengeJTI:    challenge.ChallengeID,
		CredentialEpoch: challenge.CredEpoch,
		Route:           route,
	})
	switch {
	case errors.Is(err, ErrPhoneMFACooldown):
		setPhoneRetryAfter(c, err)
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "Please wait before requesting another phone code"})
		return
	case errors.Is(err, ErrPhoneMFAInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": "Phone verification is not enabled for this delivery route"})
		return
	case err != nil:
		h.log.Error("Failed to send TOTP rotation phone code", "user_id", userID, "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Failed to send phone verification code"})
		return
	}
	challenge.OperationID = op.ID
	if err := h.storeTOTPRotateJSON(ctx, fmt.Sprintf(redisKeyTOTPRotatePhoneChal, userID), challenge, totpRotateCodeTTL); err != nil {
		h.failTOTPRotate(c, http.StatusServiceUnavailable, "store phone challenge", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challenge.ChallengeID,
		"operation_id": op.ID,
		"method":       "phone",
		"route":        op.Route,
		"masked_phone": op.MaskedPhone,
		"expires_in":   int(totpRotateCodeTTL.Seconds()),
	})
}

func (h *Handler) storeTOTPRotateJSON(ctx context.Context, key string, value any, ttl time.Duration) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode TOTP rotation state: %w", err)
	}
	if err := h.redis.Set(ctx, key, payload, ttl).Err(); err != nil {
		return fmt.Errorf("store TOTP rotation state: %w", err)
	}
	return nil
}

// releaseTOTPRotateKey deletes key while its JSON field still equals want. A
// failure only leaves the key to its TTL, so it is logged and not returned.
func (h *Handler) releaseTOTPRotateKey(ctx context.Context, key, field, want string) {
	if err := releaseTOTPRotateScript.Run(ctx, h.redis, []string{key}, field, want).Err(); err != nil {
		h.log.Warn("Could not release TOTP rotation state", "field", field, "error", err)
	}
}

func (h *Handler) isEmailMFAEnabledForUser(ctx context.Context, userID string) (bool, error) {
	var pgEnabled bool
	if err := h.db.QueryRowContext(ctx, `SELECT email_mfa_enabled FROM users WHERE id = $1`, userID).Scan(&pgEnabled); err != nil {
		return false, fmt.Errorf("read email MFA flag: %w", err)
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
		return "", fmt.Errorf("read email MFA target: %w", err)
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
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("read backup email target: %w", err)
		}
		if backupEmail != "" {
			return backupEmail, nil
		}
	}
	if rawUserEmail.String == "" {
		return "", errors.New("account has no email address")
	}
	return rawUserEmail.String, nil
}

// totpRotateBegin is one TOTPRotateBegin request and what its steps learn.
type totpRotateBegin struct {
	userID, sessionID, credEpoch      string
	password, mfaCode                 string
	method, challengeID               string
	requestedName, currentName        string
	accountLabel                      string
	currentNonce                      []byte
	emailEnabled, phoneEnabled        bool
	hasBackupCode                     bool
	challengeRaw                      []byte
	phoneProof                        *PhoneProof
	charged                           stepup.Charged
	verifiedWithWebAuthn, spentStored bool
}

// challengeKey is the Redis key of the emailed or phoned code, "" for the
// other methods.
func (r *totpRotateBegin) challengeKey() string {
	switch r.method {
	case "email":
		return fmt.Sprintf(redisKeyTOTPRotateEmailCode, r.userID)
	case "phone":
		return fmt.Sprintf(redisKeyTOTPRotatePhoneChal, r.userID)
	}
	return ""
}

// challenge returns the stored challenge when it is the one this request
// names, sent to this session under this credential epoch.
func (r *totpRotateBegin) challenge() (totpRotateChallenge, bool) {
	var ch totpRotateChallenge
	if r.challengeID == "" || len(r.challengeRaw) == 0 || json.Unmarshal(r.challengeRaw, &ch) != nil {
		return ch, false
	}
	return ch, subtle.ConstantTimeCompare([]byte(ch.ChallengeID), []byte(r.challengeID)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ch.SessionID), []byte(r.sessionID)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ch.CredEpoch), []byte(r.credEpoch)) == 1
}

// TOTPRotateBegin starts an atomic TOTP rotation without replacing the active
// secret. If any usable WebAuthn key exists, strictly requires Password +
// WebAuthn (PurposeTOTPRotate). When TOTP is the sole real MFA factor, allows
// Password plus one of: the exact current TOTP code, one backup code, or an
// Email/Phone recovery code when that method is enabled. The backup code is
// the way back for a lost phone on an account with nothing else. It opens
// nothing new: the same two proofs can already register a security key.
// POST /api/v1/mfa/totp/rotate/begin
func (h *Handler) TOTPRotateBegin(c *gin.Context) {
	ctx := c.Request.Context()
	r, ok := bindTOTPRotateBegin(c)
	if !ok || !h.loadTOTPRotateMethods(c, r) || !h.approvePhoneRotateCode(c, r) {
		return
	}

	tx, subj, attempt, charged, ok := h.openMFASettingsTx(c, r.userID, mfaStepUpCredentials{Password: r.password, MFACode: r.mfaCode}, lockForShare)
	if !ok {
		return
	}
	defer h.endMFASettingsTx(tx, attempt)
	r.charged = charged

	if !h.checkTOTPRotatePassword(c, attempt, subj, r.password) ||
		!h.loadRotatingTOTPTx(c, tx, r) ||
		!h.verifyTOTPRotateFactorTx(c, tx, r) {
		return
	}
	if err := tx.Commit(); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "commit begin transaction", err)
		return
	}
	h.clearTxStepUpAfterCommit(c, r.userID)
	if r.spentStored {
		h.releaseTOTPRotateKey(ctx, r.challengeKey(), "challenge_id", r.challengeID)
	}
	h.storeAndRespondTOTPRotateBegin(c, r)
}

func bindTOTPRotateBegin(c *gin.Context) (*totpRotateBegin, bool) {
	var req struct {
		Password          string `json:"password"` //nolint:gosec // request field, not a secret
		MFACode           string `json:"mfa_code"` //nolint:gosec // request field, not a secret
		Code              string `json:"code"`     //nolint:gosec // optional alias
		Method            string `json:"method"`   // "webauthn" | "totp" | "backup_code" | "email" | "phone"
		ChallengeID       string `json:"challenge_id"`
		AuthenticatorName string `json:"authenticator_name"`
	}
	if err := bindOptionalJSON(c, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequest})
		return nil, false
	}
	r := &totpRotateBegin{
		userID:        c.GetString("user_id"),
		sessionID:     middleware.TokenSessionID(c),
		credEpoch:     middleware.TokenCredentialEpoch(c),
		password:      req.Password,
		mfaCode:       strings.TrimSpace(req.MFACode),
		method:        strings.ToLower(strings.TrimSpace(req.Method)),
		challengeID:   req.ChallengeID,
		requestedName: strings.TrimSpace(req.AuthenticatorName),
	}
	if r.mfaCode == "" {
		r.mfaCode = strings.TrimSpace(req.Code)
	}
	if r.requestedName != "" {
		if _, err := normalizeAuthenticatorName(r.requestedName, false); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return nil, false
		}
	}
	return r, true
}

// loadTOTPRotateMethods reads, before any transaction opens, which recovery
// methods the account has on and the stored challenge of the one in use.
func (h *Handler) loadTOTPRotateMethods(c *gin.Context, r *totpRotateBegin) bool {
	ctx := c.Request.Context()
	var err error
	if r.emailEnabled, err = h.isEmailMFAEnabledForUser(ctx, r.userID); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "read email MFA state", err)
		return false
	}
	if h.phone != nil {
		if r.phoneEnabled, err = h.phone.HasEnabledRecoveryPhone(ctx, r.userID); err != nil {
			h.failTOTPRotate(c, http.StatusInternalServerError, "read phone MFA state", err)
			return false
		}
	}
	if key := r.challengeKey(); key != "" && h.redis != nil {
		r.challengeRaw, err = h.redis.Get(ctx, key).Bytes()
		if err != nil && !errors.Is(err, redis.Nil) {
			h.failTOTPRotate(c, http.StatusServiceUnavailable, "read stored challenge", err)
			return false
		}
	}
	return true
}

// approvePhoneRotateCode asks the provider about a phoned code. It verifies
// the password in a short transaction of its own first, so a wrong password
// never triggers provider I/O or wedges an in-flight challenge, and no SQL
// lock spans that I/O. A wrong code leaves phoneProof nil and is refused, and
// charged, in the main transaction.
func (h *Handler) approvePhoneRotateCode(c *gin.Context, r *totpRotateBegin) bool {
	if r.method != "phone" || r.password == "" || r.mfaCode == "" || h.phone == nil {
		return true
	}
	if _, ok := r.challenge(); !ok {
		return true
	}
	if !h.checkPhoneRotatePasswordTx(c, r) {
		return false
	}
	proof, err := h.phone.ApproveTOTPRotate(c.Request.Context(), PhoneTOTPRotateCheck{
		UserID:          r.userID,
		SessionID:       r.sessionID,
		ChallengeJTI:    r.challengeID,
		CredentialEpoch: r.credEpoch,
		Code:            r.mfaCode,
	})
	if errors.Is(err, ErrPhoneMFAInvalid) {
		return true
	}
	if h.writePhoneOperationError(c, err) {
		return false
	}
	r.phoneProof = &proof
	return true
}

func (h *Handler) checkPhoneRotatePasswordTx(c *gin.Context, r *totpRotateBegin) bool {
	ctx := c.Request.Context()
	attempt, ok := h.reserveStepUpPassword(c, r.userID, r.password)
	if !ok {
		return false
	}
	defer h.settleStepUpPassword(attempt)
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "begin phone password check", err)
		return false
	}
	defer h.rollbackQuietly(tx)
	subj, subjErr := stepup.LockSubjectTx(ctx, tx, r.userID, lockForShare, r.credEpoch)
	if subjErr != nil {
		h.refuseMFASettingsStepUp(c, subjErr, subjectStage(subjErr))
		return false
	}
	return h.checkTOTPRotatePassword(c, attempt, subj, r.password)
}

func (h *Handler) checkTOTPRotatePassword(c *gin.Context, attempt *stepup.PasswordAttempt, subj stepup.Subject, password string) bool {
	pwErr := stepup.VerifyPasswordFactor(attempt, subj, password, totpRotateWording)
	if pwErr == nil {
		return true
	}
	stage := stagePasswordInvalid
	if password == "" {
		stage = stagePasswordMissing
	}
	h.refuseMFASettingsStepUp(c, pwErr, stage)
	return false
}

// loadRotatingTOTPTx locks the authenticator app being replaced and reads what
// the rest of the request needs from it.
func (h *Handler) loadRotatingTOTPTx(c *gin.Context, tx *sql.Tx, r *totpRotateBegin) bool {
	var active bool
	err := tx.QueryRowContext(c.Request.Context(), `
		SELECT t.totp_secret_nonce, t.authenticator_name, t.enabled AND t.confirmed,
		       COALESCE(FALSE = ANY(t.backup_codes_used), FALSE),
		       COALESCE(NULLIF(u.email, ''), u.username)
		  FROM user_mfa_totp t
		  JOIN users u ON u.id = t.user_id
		 WHERE t.user_id = $1
		   FOR UPDATE OF t`, r.userID,
	).Scan(&r.currentNonce, &r.currentName, &active, &r.hasBackupCode, &r.accountLabel)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		h.failTOTPRotate(c, http.StatusInternalServerError, "read TOTP state", err)
		return false
	}
	if !active {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPNotEnabled})
		return false
	}
	return true
}

// verifyTOTPRotateFactorTx verifies the factor beside the password. A usable
// security key is the only one accepted while the account has one.
func (h *Handler) verifyTOTPRotateFactorTx(c *gin.Context, tx *sql.Tx, r *totpRotateBegin) bool {
	ctx := c.Request.Context()
	waCount, err := countUsableWebAuthnTx(ctx, tx, r.userID)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "count security keys", err)
		return false
	}
	if waCount == 0 {
		return h.verifySoleTOTPRotateMethodTx(c, tx, r)
	}
	refusal := errMsgTOTPRotateNeedWebAuthn
	if r.mfaCode != "" {
		spent, err := h.consumeWebAuthnInlineToken(ctx, tx, r.userID, stepup.PurposeTOTPRotate, r.mfaCode)
		if err != nil {
			h.failTOTPRotate(c, http.StatusInternalServerError, "spend security-key proof", err)
			return false
		}
		if spent {
			r.verifiedWithWebAuthn = true
			return true
		}
		refusal = stepup.ErrMsgInvalidMFACode
		h.emitTOTPRotateRefused(c)
	}
	c.JSON(http.StatusForbidden, gin.H{"error": refusal, "mfa_required": true, "methods": []string{"webauthn"}})
	return false
}

func (h *Handler) verifySoleTOTPRotateMethodTx(c *gin.Context, tx *sql.Tx, r *totpRotateBegin) bool {
	if r.mfaCode == "" {
		c.JSON(http.StatusForbidden, gin.H{
			"error":        "Verify your identity to rotate your authenticator app.",
			"mfa_required": true,
			"methods":      r.soleTOTPMethods(),
		})
		return false
	}
	ctx := c.Request.Context()
	var matched bool
	var err error
	var refusal string
	switch r.method {
	case "", "totp":
		refusal = errMsgInvalidTOTPCode
		_, _, _, matched, err = h.verifyExactTOTPTx(ctx, tx, r.userID, r.mfaCode)
	case "backup_code":
		refusal = errMsgInvalidBackupCode
		matched, err = consumeBackupCode(ctx, tx, r.userID, r.mfaCode)
	case "email":
		refusal = errMsgInvalidEmailCode
		ch, ok := r.challenge()
		matched = ok && r.emailEnabled && subtle.ConstantTimeCompare([]byte(ch.CodeHash), []byte(sha256Hex(r.mfaCode))) == 1
		r.spentStored = matched
	case "phone":
		refusal = errMsgInvalidPhoneCode
		if r.phoneEnabled && r.phoneProof != nil {
			err = h.phone.ConsumeTOTPRotateTx(ctx, tx, *r.phoneProof, r.sessionID)
			matched = err == nil
		}
		if errors.Is(err, ErrPhoneMFAInvalid) {
			err = nil
		}
		r.spentStored = matched
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "Unsupported verification method"})
		return false
	}
	return h.settleTOTPRotateMethod(c, tx, r, matched, refusal, err)
}

// settleTOTPRotateMethod answers an error or a refusal of
// verifySoleTOTPRotateMethodTx and reports whether the factor matched.
func (h *Handler) settleTOTPRotateMethod(c *gin.Context, tx *sql.Tx, r *totpRotateBegin, matched bool, refusal string, err error) bool {
	switch {
	case stepup.IsBusy(err):
		// The backup code was never judged, so it costs no attempt. The
		// transaction ends first, so no Redis call runs under its locks.
		h.rollbackQuietly(tx)
		h.refundBusyStepUp(c.Request.Context(), r.charged, err)
		h.refuseMFASettingsStepUp(c, stepup.BusyError(err), stageInternal)
		return false
	case err != nil:
		h.failTOTPRotate(c, http.StatusInternalServerError, "verify factor", err)
		return false
	case !matched:
		h.emitTOTPRotateRefused(c)
		c.JSON(http.StatusForbidden, gin.H{"error": refusal})
		return false
	}
	return true
}

func (h *Handler) emitTOTPRotateRefused(c *gin.Context) {
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityMedium, ReasonCode: securityevent.ReasonChallengeInvalid})
}

// soleTOTPMethods lists what can stand beside the password on an account whose
// only inline factor is the authenticator app.
func (r *totpRotateBegin) soleTOTPMethods() []string {
	methods := []string{"totp"}
	if r.hasBackupCode {
		methods = append(methods, "backup_code")
	}
	if r.emailEnabled {
		methods = append(methods, "email")
	}
	if r.phoneEnabled {
		methods = append(methods, "phone")
	}
	return methods
}

func (h *Handler) storeAndRespondTOTPRotateBegin(c *gin.Context, r *totpRotateBegin) {
	ctx := c.Request.Context()
	key, err := GenerateSecret(r.accountLabel)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "generate secret", err)
		return
	}
	enc, nonce, keyVer, err := h.keyring.Seal([]byte(key.Secret()))
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "seal secret", err)
		return
	}
	nextName := r.currentName
	if r.requestedName != "" {
		nextName = r.requestedName
	}
	rotationID := uuid.NewString()
	err = h.storeTOTPRotateJSON(ctx, fmt.Sprintf(redisKeyTOTPRotate, r.userID), totpRotatePending{
		RotationID:           rotationID,
		SecretEnc:            enc,
		SecretNonce:          nonce,
		KeyVersion:           keyVer,
		AuthenticatorName:    nextName,
		PriorSecretNonce:     r.currentNonce,
		SessionID:            r.sessionID,
		CredEpoch:            r.credEpoch,
		VerifiedWithWebAuthn: r.verifiedWithWebAuthn,
	}, totpRotateSessionTTL)
	if err != nil {
		h.failTOTPRotate(c, http.StatusServiceUnavailable, "store pending rotation", err)
		return
	}
	if err := h.redis.Del(ctx, fmt.Sprintf(redisKeyTOTPRotateAttempts, r.userID)).Err(); err != nil {
		h.log.Warn("Could not reset TOTP rotation attempts", "user_id", r.userID, "error", err)
	}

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

	pending, ok := h.loadTOTPRotatePending(c, userID, req.RotationID, req.AuthenticatorName)
	if !ok {
		return
	}
	secretPlain, err := h.keyring.Open(pending.SecretEnc, pending.SecretNonce, pending.KeyVersion)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "open pending secret", err)
		return
	}
	newStep, matched := MatchCodeStep(string(secretPlain), req.Code)
	if !matched {
		h.refuseWrongSetupCode(ctx, c, userID, lockoutKey, attempt)
		return
	}
	if !h.commitTOTPRotation(c, userID, pending, newStep) {
		return
	}

	h.invalidatePermissionState(ctx, userID)
	h.releaseTOTPRotateKey(ctx, fmt.Sprintf(redisKeyTOTPRotate, userID), "rotation_id", pending.RotationID)
	if err := h.redis.Del(ctx, attemptsKey).Err(); err != nil {
		h.log.Warn("Could not reset TOTP rotation attempts", "user_id", userID, "error", err)
	}
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityInformational, ReasonCode: securityevent.ReasonFactorEnabled, AuthMethod: securityevent.AuthTOTP})

	alertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitTimeout)
	defer cancel()
	h.sendTOTPSecurityAlert(alertCtx, userID,
		"Your Concord authenticator app was rotated",
		"Your Concord Voice TOTP authenticator app was rotated to a new key. Unused backup codes remain valid. If this wasn't you, secure your account immediately.",
	)

	c.JSON(http.StatusOK, gin.H{
		"message":                "Authenticator app rotated successfully",
		"authenticator_name":     pending.AuthenticatorName,
		"backup_codes_preserved": true,
	})
}

// commitTOTPRotation swaps the active secret for the pending one in one
// transaction. On refusal it has written the response and returns false.
func (h *Handler) commitTOTPRotation(c *gin.Context, userID string, pending totpRotatePending, newStep int64) bool {
	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "begin finish transaction", err)
		return false
	}
	defer h.rollbackQuietly(tx)

	if !h.guardTOTPRotateFinishTx(c, tx, userID, pending) {
		return false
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
	`, pending.SecretEnc, pending.SecretNonce, pending.KeyVersion, pending.AuthenticatorName, newStep, userID, pending.PriorSecretNonce)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "swap secret", err)
		return false
	}
	n, err := res.RowsAffected()
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "count swapped secrets", err)
		return false
	}
	if n != 1 {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateStateChanged})
		return false
	}
	if err := tx.Commit(); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "commit rotation", err)
		return false
	}
	return true
}

// guardTOTPRotateFinishTx re-checks, under the users lock, what begin relied
// on: the session and epoch, and that no usable security key was added since a
// rotation that no security key approved.
func (h *Handler) guardTOTPRotateFinishTx(c *gin.Context, tx *sql.Tx, userID string, pending totpRotatePending) bool {
	ctx := c.Request.Context()
	if err := loginfamily.EnsureWriterBarrierTx(ctx, tx); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "take writer barrier", err)
		return false
	}
	var currentEpoch string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1 FOR NO KEY UPDATE`, userID).Scan(&currentEpoch); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "lock account", err)
		return false
	}
	if !h.guardTOTPRotateSessionTx(c, tx, userID) {
		return false
	}
	if currentEpoch != pending.CredEpoch {
		c.JSON(http.StatusUnauthorized, gin.H{"error": stepup.ErrMsgSessionNoLongerValid})
		return false
	}
	if pending.VerifiedWithWebAuthn {
		return true
	}
	waCount, err := countUsableWebAuthnTx(ctx, tx, userID)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "count security keys", err)
		return false
	}
	if waCount > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateKeyAdded})
		return false
	}
	return true
}

// loadTOTPRotatePending reads the pending rotation this session began, with
// requestedName in place of its name when one was sent.
func (h *Handler) loadTOTPRotatePending(c *gin.Context, userID, rotationID, requestedName string) (totpRotatePending, bool) {
	var pending totpRotatePending
	rawPending, err := h.redis.Get(c.Request.Context(), fmt.Sprintf(redisKeyTOTPRotate, userID)).Bytes()
	if errors.Is(err, redis.Nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPRotateExpired})
		return pending, false
	}
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "read pending rotation", err)
		return pending, false
	}
	if err := json.Unmarshal(rawPending, &pending); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "decode pending rotation", err)
		return pending, false
	}
	if subtle.ConstantTimeCompare([]byte(pending.RotationID), []byte(rotationID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(pending.SessionID), []byte(middleware.TokenSessionID(c))) != 1 ||
		subtle.ConstantTimeCompare([]byte(pending.CredEpoch), []byte(middleware.TokenCredentialEpoch(c))) != 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPRotateExpired})
		return pending, false
	}
	if strings.TrimSpace(requestedName) != "" {
		name, err := normalizeAuthenticatorName(requestedName, false)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return pending, false
		}
		pending.AuthenticatorName = name
	}
	return pending, true
}
