package mfa

import (
	"bytes"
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
	"github.com/pquerna/otp"
	"github.com/redis/go-redis/v9"
)

const (
	defaultAuthenticatorName       = "Authenticator App"
	maxAuthenticatorNameRunes      = 64
	totpRotateSessionTTL           = 10 * time.Minute
	totpRotateCodeTTL              = 10 * time.Minute
	redisKeyTOTPRotate             = "mfa_totp_rotate:%s:%s" // user, rotation
	redisKeyTOTPRotateAttempts     = "mfa_totp_rotate_attempts:%s"
	redisKeyTOTPRotateEmailCode    = "mfa_totp_rotate_email_code:%s"
	redisKeyTOTPRotatePhoneChal    = "mfa_totp_rotate_phone_challenge:%s"
	errMsgTOTPNotEnabled           = "TOTP is not enabled"
	errMsgFailedRotateTOTP         = "Failed to rotate authenticator app"
	errMsgFailedRevealTOTP         = "Failed to reveal authenticator key"
	errMsgTOTPRotateExpired        = "Rotation session expired or not found. Start rotation again."
	errMsgTOTPRotateStateChanged   = "Your authenticator settings changed during rotation. Start rotation again."
	errMsgTOTPRotateKeyAdded       = "A passkey or security key was added during rotation. Start rotation again using that key."
	errMsgTOTPRotateProofRemoved   = "The method that approved this rotation is no longer active. Start rotation again."
	errMsgTOTPRotateNeedWebAuthn   = "Verify with a passkey or security key to rotate your authenticator app."
	errMsgTOTPRotatePaired         = "Email and phone codes cannot replace an authenticator app while Email + phone Hardened Mode is on. Use the current app or a backup code."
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

// totpRotatePending is a rotation that begin opened and finish may commit.
// PriorSecretNonce names the secret it replaces, so a second pending rotation
// can never commit over the first. An empty name keeps the current one.
type totpRotatePending struct {
	SecretEnc         []byte `json:"secret_enc"`
	SecretNonce       []byte `json:"secret_nonce"`
	KeyVersion        int    `json:"key_version"`
	AuthenticatorName string `json:"authenticator_name,omitempty"`
	PriorSecretNonce  []byte `json:"prior_secret_nonce"`
	LoginFamily       string `json:"login_family"`
	CredEpoch         string `json:"cred_epoch"`
	Proof             string `json:"proof"`
	SecurityKeys      string `json:"security_keys,omitempty"`
}

// totpRotateChallenge is one sent code.
type totpRotateChallenge struct {
	ChallengeID string `json:"challenge_id"`
	// CodeHash is of the emailed code, or of the phoned code that the provider
	// approved.
	CodeHash    string `json:"code_hash,omitempty"`
	LoginFamily string `json:"login_family"`
	CredEpoch   string `json:"cred_epoch"`
}

// ownedBy reports whether the code was sent to this login family under this
// credential epoch.
func (ch totpRotateChallenge) ownedBy(family, epoch string) bool {
	return subtle.ConstantTimeCompare([]byte(ch.LoginFamily), []byte(family)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ch.CredEpoch), []byte(epoch)) == 1
}

// loginFamilyID names the login a multi-step ceremony belongs to. A token
// refresh between two steps replaces the sid and keeps the family. Every route
// behind AuthRequired has a family; without one the ceremony is bound to the
// sid, which is stricter.
func loginFamilyID(c *gin.Context) string {
	if _, grant, ok := middleware.VerifiedAccessFromContext(c); ok {
		return grant.FamilyID.String()
	}
	return middleware.TokenSessionID(c)
}

// normalizeAuthenticatorName trims raw and checks length (1..64 runes) and
// absence of control characters (C0, DEL, C1). When allowEmpty is true, an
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

// sendSecurityAlert sends a best-effort out-of-band notice when a user reveals
// or rotates their TOTP seed, or removes a passkey or security key. Never
// includes secret or code material.
// It runs in the background: the change has committed, and a slow mail server
// must not make the client believe that it failed.
func (h *Handler) sendSecurityAlert(ctx context.Context, userID, subject, bodyText string) {
	if h.emailSvc == nil {
		return
	}
	alertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitTimeout)
	go func() {
		defer cancel()
		var emailAddr sql.NullString
		if err := h.db.QueryRowContext(alertCtx, `SELECT email FROM public.users WHERE id = $1`, userID).Scan(&emailAddr); err != nil || emailAddr.String == "" {
			h.log.Warn("Could not look up email for a security alert", "user_id", userID, "error", err)
			return
		}
		if err := h.emailSvc.SendSecurityNotice(emailAddr.String, subject, bodyText); err != nil {
			h.log.Warn("Could not send a security alert email", "user_id", userID, "error", err)
		}
	}()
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
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityMedium, ReasonCode: securityevent.ReasonFactorSecretRevealed, AuthMethod: securityevent.AuthTOTP})

	h.sendSecurityAlert(ctx, userID,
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
// rotation recovery when the account has no usable WebAuthn credentials. It
// checks the password before it sends anything.
// POST /api/v1/mfa/totp/rotate/send-code
func (h *Handler) TOTPRotateSendCode(c *gin.Context) {
	userID := c.GetString("user_id")

	var req struct {
		Password string `json:"password"` //nolint:gosec // request field, not a secret
		Method   string `json:"method"`   // "email" or "phone"
		Route    string `json:"route"`    // optional phone route ("text" or "whatsapp")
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
	if !h.checkSoleTOTP(c, userID) || !h.checkTOTPRotatePasswordAlone(c, userID, req.Password) {
		return
	}

	challenge := totpRotateChallenge{
		ChallengeID: uuid.NewString(),
		LoginFamily: loginFamilyID(c),
		CredEpoch:   middleware.TokenCredentialEpoch(c),
	}
	if method == "email" {
		h.sendTOTPRotateEmailCode(c, userID, challenge)
		return
	}
	h.sendTOTPRotatePhoneCode(c, userID, challenge, req.Route)
}

// checkSoleTOTP reports whether the live session's account has a confirmed
// authenticator app, no usable security key, and no rule that an emailed or
// phoned code alone is not enough. On refusal it has written the response and
// returns false.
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
	state, err := readTOTPRotateState(ctx, tx, userID, "")
	switch {
	case err != nil:
		h.failTOTPRotate(c, http.StatusInternalServerError, "read TOTP state", err)
		return false
	case !state.active:
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPNotEnabled})
		return false
	case state.securityKeys != "":
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateNeedWebAuthn})
		return false
	case state.paired:
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotatePaired})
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
	payload, err := h.storeTOTPRotateJSON(ctx, key, challenge, totpRotateCodeTTL)
	if err != nil {
		h.failTOTPRotate(c, http.StatusServiceUnavailable, "store email challenge", err)
		return
	}
	if err := h.emailSvc.SendVerificationCode(targetEmail, code); err != nil {
		h.log.Error("Failed to send TOTP rotation email code", "user_id", userID, "error", err)
		h.releaseTOTPRotateChallenge(ctx, key, payload)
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
	challenge, ok := h.claimTOTPRotatePhoneChallenge(c, userID, challenge)
	if !ok {
		return
	}
	op, err := h.phone.StartTOTPRotate(ctx, PhoneTOTPRotateStart{
		UserID:          userID,
		LoginFamily:     challenge.LoginFamily,
		ChallengeJTI:    challenge.ChallengeID,
		CredentialEpoch: challenge.CredEpoch,
		Route:           route,
	})
	if errors.Is(err, ErrPhoneMFAInvalid) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Phone verification is not available for this account or delivery route"})
		return
	}
	if h.writePhoneOperationError(c, err) {
		return
	}
	// A refused send leaves the challenge older than the operation a later send
	// creates, so the two get the same end. Only the expiry: a begin can have
	// spent the challenge, or saved an approval in it, while the code went out.
	// The code is already out: a failure here only shortens it.
	keepCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitTimeout)
	defer cancel()
	if err := h.redis.PExpire(keepCtx, fmt.Sprintf(redisKeyTOTPRotatePhoneChal, userID), max(time.Second, time.Until(op.ExpiresAt))).Err(); err != nil {
		h.log.Warn("Could not extend a TOTP rotation phone challenge", "user_id", userID, "error", err)
	}
	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challenge.ChallengeID,
		"operation_id": op.ID,
		"method":       "phone",
		"route":        op.Route,
		"masked_phone": op.MaskedPhone,
		"expires_in":   max(0, int(time.Until(op.ExpiresAt).Seconds())),
	})
}

// claimTOTPRotatePhoneChallenge returns the live challenge of this login, or
// stores fresh as a new one. A resend has to name the challenge of the first
// send: the phone operation, its cooldown and its hold on the number are all
// keyed to it. The challenge is stored before the send, and a send that works
// gives it the operation's expiry. On refusal it has written the response.
func (h *Handler) claimTOTPRotatePhoneChallenge(c *gin.Context, userID string, fresh totpRotateChallenge) (totpRotateChallenge, bool) {
	ctx := c.Request.Context()
	key := fmt.Sprintf(redisKeyTOTPRotatePhoneChal, userID)
	payload, err := json.Marshal(fresh)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "encode phone challenge", err)
		return fresh, false
	}
	stored, err := h.redis.SetNX(ctx, key, payload, phoneOperationTTL).Result()
	if err != nil {
		h.failTOTPRotate(c, http.StatusServiceUnavailable, "store phone challenge", err)
		return fresh, false
	}
	if stored {
		return fresh, true
	}
	var live totpRotateChallenge
	raw, err := h.redis.Get(ctx, key).Bytes()
	if err == nil {
		err = json.Unmarshal(raw, &live)
	}
	if err != nil {
		h.failTOTPRotate(c, http.StatusServiceUnavailable, "read phone challenge", err)
		return fresh, false
	}
	if !live.ownedBy(fresh.LoginFamily, fresh.CredEpoch) {
		h.writePhoneOperationError(c, ErrPhoneMFAConflict)
		return fresh, false
	}
	return live, true
}

// storeTOTPRotateJSON stores value and returns the exact bytes it stored.
func (h *Handler) storeTOTPRotateJSON(ctx context.Context, key string, value any, ttl time.Duration) ([]byte, error) {
	if h.redis == nil {
		return nil, errors.New("store TOTP rotation state: no Redis client")
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode TOTP rotation state: %w", err)
	}
	if err := h.redis.Set(ctx, key, payload, ttl).Err(); err != nil {
		return nil, fmt.Errorf("store TOTP rotation state: %w", err)
	}
	return payload, nil
}

// releaseTOTPRotateChallenge deletes key while it still holds payload. A
// failure only leaves the key to its TTL, so it is logged and not returned.
func (h *Handler) releaseTOTPRotateChallenge(ctx context.Context, key string, payload []byte) {
	if err := releaseOwnedScript.Run(ctx, h.redis, []string{key}, payload).Err(); err != nil {
		h.log.Warn("Could not release a TOTP rotation challenge", "error", err)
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

// totpRotateState is what a rotation needs to know about the account.
type totpRotateState struct {
	active, hasBackupCode bool
	// paired is email_phone_hardened: the account asked that an email code and
	// a phone code count only together, so neither replaces the app alone.
	paired bool
	// securityKeys names the usable passkeys and security keys, "" for none.
	securityKeys string
	nonce        []byte
	name         string
	accountLabel string
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const totpRotateStateQuery = `
		SELECT t.totp_secret_nonce, t.authenticator_name, t.enabled AND t.confirmed,
		       COALESCE(FALSE = ANY(t.backup_codes_used), FALSE),
		       COALESCE(NULLIF(u.email, ''), u.username), u.email_phone_hardened,
		       COALESCE((SELECT string_agg(w.id::text, ',' ORDER BY w.id) FROM public.user_mfa_webauthn w
		         WHERE w.user_id = t.user_id AND w.maturity_contested_at IS NULL), '')
		  FROM public.user_mfa_totp t
		  JOIN public.users u ON u.id = t.user_id
		 WHERE t.user_id = $1`

// readTOTPRotateState reads the account; lock is "" or a locking clause. An
// account without an authenticator app reads as inactive.
func readTOTPRotateState(ctx context.Context, q rowQuerier, userID, lock string) (totpRotateState, error) {
	var s totpRotateState
	err := q.QueryRowContext(ctx, totpRotateStateQuery+lock, userID).
		Scan(&s.nonce, &s.name, &s.active, &s.hasBackupCode, &s.accountLabel, &s.paired, &s.securityKeys)
	if errors.Is(err, sql.ErrNoRows) {
		return totpRotateState{}, nil
	}
	if err != nil {
		return totpRotateState{}, fmt.Errorf("read TOTP rotation state: %w", err)
	}
	return s, nil
}

// totpRotateBegin is one TOTPRotateBegin request and what its steps learn.
type totpRotateBegin struct {
	userID, loginFamily, credEpoch string
	password, mfaCode              string
	method, challengeID            string
	requestedName                  string
	state                          totpRotateState
	emailEnabled, phoneEnabled     bool
	challengeRaw                   []byte
	phoneProof                     *PhoneProof
	charged                        stepup.Charged
	rotationID                     string // set once the pending rotation is stored
	newKey                         *otp.Key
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
// names, sent to this login under this credential epoch.
func (r *totpRotateBegin) challenge() (totpRotateChallenge, bool) {
	var ch totpRotateChallenge
	if r.challengeID == "" || len(r.challengeRaw) == 0 || json.Unmarshal(r.challengeRaw, &ch) != nil {
		return ch, false
	}
	return ch, subtle.ConstantTimeCompare([]byte(ch.ChallengeID), []byte(r.challengeID)) == 1 &&
		ch.ownedBy(r.loginFamily, r.credEpoch)
}

// proof names the factor this request has to prove beside the password.
func (r *totpRotateBegin) proof() string {
	switch {
	case r.state.securityKeys != "":
		return "webauthn"
	case r.method == "":
		return "totp"
	}
	return r.method
}

// TOTPRotateBegin starts an atomic TOTP rotation without replacing the active
// secret. If any usable WebAuthn key exists, strictly requires Password +
// WebAuthn (PurposeTOTPRotate). When TOTP is the sole real MFA factor, allows
// Password plus one of: the exact current TOTP code, one backup code, or an
// Email/Phone recovery code when that method is enabled and the account does
// not require the two together. The backup code is the way back for a lost
// phone on an account with nothing else. It opens nothing new: the same two
// proofs can already register a security key.
//
// The pending rotation is stored before the transaction that spends the
// factor, and removed again when that transaction refuses. A Redis failure
// can therefore not cost the user a backup code.
// POST /api/v1/mfa/totp/rotate/begin
func (h *Handler) TOTPRotateBegin(c *gin.Context) {
	ctx := c.Request.Context()
	r, ok := bindTOTPRotateBegin(c)
	if !ok || !h.loadTOTPRotateMethods(c, r) || !h.stageTOTPRotation(c, r) {
		return
	}
	begun := false
	defer func() {
		if !begun {
			h.dropStagedTOTPRotation(ctx, r)
		}
	}()
	if !h.approvePhoneRotateCode(c, r) {
		return
	}

	tx, subj, attempt, charged, ok := h.openMFASettingsTx(c, r.userID, mfaStepUpCredentials{Password: r.password, MFACode: r.mfaCode}, lockForShare)
	if !ok {
		return
	}
	defer h.endMFASettingsTx(tx, attempt)
	r.charged = charged

	if !h.checkTOTPRotatePassword(c, attempt, subj, r.password) ||
		!h.verifyTOTPRotateFactorTx(c, tx, r) {
		return
	}
	if err := tx.Commit(); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "commit begin transaction", err)
		return
	}
	if !h.spendTOTPRotateChallenge(c, r) {
		return
	}
	begun = true
	h.clearTxStepUpAfterCommit(c, r.userID)
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: securityevent.SeverityMedium, ReasonCode: securityevent.ReasonChallengeVerified, AuthMethod: totpRotateAuthMethod(r.proof())})
	h.respondTOTPRotateBegun(c, r)
}

// totpRotateAuthMethod maps a rotation's proof to the audit vocabulary, which
// has one value for an emailed or phoned recovery code.
func totpRotateAuthMethod(proof string) securityevent.AuthMethod {
	switch proof {
	case "webauthn":
		return securityevent.AuthWebAuthn
	case "backup_code":
		return securityevent.AuthBackupCode
	case "email", "phone":
		return securityevent.AuthRecovery
	}
	return securityevent.AuthTOTP
}

// totpRotateSeverity is medium for a replacement approved by a backup, email or
// phone code, and informational otherwise.
func totpRotateSeverity(proof string) securityevent.Severity {
	switch proof {
	case "email", "phone", "backup_code":
		return securityevent.SeverityMedium
	}
	return securityevent.SeverityInformational
}

// spendTOTPRotateChallenge deletes the code that approved this request. The
// phone operation was consumed by the transaction, so its key only needs
// tidying. The emailed code lives in Redis alone: of two requests that carry
// it, the one whose delete finds it has spent it, and the other is refused.
func (h *Handler) spendTOTPRotateChallenge(c *gin.Context, r *totpRotateBegin) bool {
	ctx := c.Request.Context()
	switch r.proof() {
	case "phone":
		// The operation is spent, so the key must go even when the client left:
		// a resend that reused it would be refused until it expires.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitTimeout)
		defer cancel()
		h.releaseTOTPRotateChallenge(cleanupCtx, r.challengeKey(), r.challengeRaw)
	case "email":
		spent, err := releaseOwnedScript.Run(ctx, h.redis, []string{r.challengeKey()}, r.challengeRaw).Int()
		if err != nil {
			h.failTOTPRotate(c, http.StatusServiceUnavailable, "spend email code", err)
			return false
		}
		if spent != 1 {
			h.emitTOTPRotateRefused(c)
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInvalidEmailCode})
			return false
		}
	}
	return true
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
		loginFamily:   loginFamilyID(c),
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

// loadTOTPRotateMethods reads, before any transaction opens, the account, the
// recovery methods it has on and the stored challenge of the one in use. The
// transaction reads the account again under its locks.
func (h *Handler) loadTOTPRotateMethods(c *gin.Context, r *totpRotateBegin) bool {
	ctx := c.Request.Context()
	var err error
	if r.state, err = readTOTPRotateState(ctx, h.db, r.userID, ""); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "read TOTP state", err)
		return false
	}
	if r.emailEnabled, err = h.isEmailMFAEnabledForUser(ctx, r.userID); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "read email MFA state", err)
		return false
	}
	if h.phone != nil && h.phone.PhoneAvailable() {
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

// stageTOTPRotation generates the new secret and stores the pending rotation.
// Its ID is told to nobody until the request succeeds. A request that has to be
// refused anyway, one without a code or an authenticator app, stages nothing.
func (h *Handler) stageTOTPRotation(c *gin.Context, r *totpRotateBegin) bool {
	if r.mfaCode == "" || !r.state.active {
		return true
	}
	key, err := GenerateSecret(r.state.accountLabel)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "generate secret", err)
		return false
	}
	enc, nonce, keyVer, err := h.keyring.Seal([]byte(key.Secret()))
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "seal secret", err)
		return false
	}
	rotationID := uuid.NewString()
	if _, err := h.storeTOTPRotateJSON(c.Request.Context(), fmt.Sprintf(redisKeyTOTPRotate, r.userID, rotationID), totpRotatePending{
		SecretEnc:         enc,
		SecretNonce:       nonce,
		KeyVersion:        keyVer,
		AuthenticatorName: r.requestedName,
		PriorSecretNonce:  r.state.nonce,
		LoginFamily:       r.loginFamily,
		CredEpoch:         r.credEpoch,
		Proof:             r.proof(),
		SecurityKeys:      r.state.securityKeys,
	}, totpRotateSessionTTL); err != nil {
		h.failTOTPRotate(c, http.StatusServiceUnavailable, "store pending rotation", err)
		return false
	}
	r.rotationID, r.newKey = rotationID, key
	return true
}

// dropStagedTOTPRotation removes the pending rotation of a refused request,
// also when the client is gone.
func (h *Handler) dropStagedTOTPRotation(ctx context.Context, r *totpRotateBegin) {
	if r.rotationID == "" {
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitTimeout)
	defer cancel()
	h.delBestEffort(cleanupCtx, "Could not drop a refused TOTP rotation", r.userID, fmt.Sprintf(redisKeyTOTPRotate, r.userID, r.rotationID))
}

// approvePhoneRotateCode asks the provider about a phoned code. It verifies
// the password in a short transaction of its own first, so a wrong password
// never triggers provider I/O or wedges an in-flight challenge, and no SQL
// lock spans that I/O. A wrong code leaves phoneProof nil and is refused, and
// charged, in the main transaction.
func (h *Handler) approvePhoneRotateCode(c *gin.Context, r *totpRotateBegin) bool {
	if r.proof() != "phone" || r.password == "" || r.mfaCode == "" || !r.phoneEnabled || r.state.paired {
		return true
	}
	ch, ok := r.challenge()
	if !ok {
		return true
	}
	if !h.checkTOTPRotatePasswordAlone(c, r.userID, r.password) {
		return false
	}
	proof, err := h.phone.ApproveTOTPRotate(c.Request.Context(), PhoneTOTPRotateCheck{
		UserID:          r.userID,
		LoginFamily:     r.loginFamily,
		ChallengeJTI:    r.challengeID,
		CredentialEpoch: r.credEpoch,
		Code:            r.mfaCode,

		ApprovedCodeHash: ch.CodeHash,
	})
	if errors.Is(err, ErrPhoneMFAInvalid) {
		return true
	}
	if h.writePhoneOperationError(c, err) {
		return false
	}
	r.phoneProof = &proof
	h.rememberApprovedPhoneCode(c.Request.Context(), r, ch)
	return true
}

// rememberApprovedPhoneCode keeps the hash of the code the provider approved,
// so that a request refused after this point can be repeated with that code and
// no other. When it cannot be kept, a repeat is refused.
func (h *Handler) rememberApprovedPhoneCode(ctx context.Context, r *totpRotateBegin, ch totpRotateChallenge) {
	hash := sha256Hex(r.mfaCode)
	if ch.CodeHash == hash {
		return
	}
	// The approval is recorded even when the client left, so its code is too.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitTimeout)
	defer cancel()
	ch.CodeHash = hash
	next, err := json.Marshal(ch)
	if err != nil {
		h.log.Warn("Could not encode an approved TOTP rotation phone code", "user_id", r.userID, "error", err)
		return
	}
	ttl, err := h.redis.PTTL(ctx, r.challengeKey()).Result()
	if err == nil && ttl > 0 {
		var swapped int
		swapped, err = swapOwnedScript.Run(ctx, h.redis, []string{r.challengeKey()}, r.challengeRaw, next, max(1, ttl.Milliseconds())).Int()
		if err == nil && swapped == 1 {
			r.challengeRaw = next
		}
	}
	if err != nil {
		h.log.Warn("Could not keep an approved TOTP rotation phone code", "user_id", r.userID, "error", err)
	}
}

// checkTOTPRotatePasswordAlone verifies the password in a short transaction of
// its own, for a step that then sends a code or asks the provider about one.
func (h *Handler) checkTOTPRotatePasswordAlone(c *gin.Context, userID, password string) bool {
	ctx := c.Request.Context()
	attempt, ok := h.reserveStepUpPassword(c, userID, password)
	if !ok {
		return false
	}
	defer h.settleStepUpPassword(attempt)
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "begin password check", err)
		return false
	}
	defer h.rollbackQuietly(tx)
	subj, subjErr := stepup.LockSubjectTx(ctx, tx, userID, lockForShare, middleware.TokenCredentialEpoch(c))
	if subjErr != nil {
		h.refuseMFASettingsStepUp(c, subjErr, subjectStage(subjErr))
		return false
	}
	return h.checkTOTPRotatePassword(c, attempt, subj, password)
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

// verifyTOTPRotateFactorTx locks the authenticator app being replaced and
// verifies the factor beside the password. A usable security key is the only
// one accepted while the account has one. An account that changed since
// loadTOTPRotateMethods read it is refused before any factor is spent.
func (h *Handler) verifyTOTPRotateFactorTx(c *gin.Context, tx *sql.Tx, r *totpRotateBegin) bool {
	before := r.state
	var err error
	if r.state, err = readTOTPRotateState(c.Request.Context(), tx, r.userID, " FOR UPDATE OF t"); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "lock TOTP state", err)
		return false
	}
	if !r.state.active {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPNotEnabled})
		return false
	}
	if r.mfaCode == "" {
		h.refuseTOTPRotateMethods(c, r, "Verify your identity to rotate your authenticator app.")
		return false
	}
	if r.rotationID == "" || !bytes.Equal(before.nonce, r.state.nonce) || before.securityKeys != r.state.securityKeys {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateStateChanged})
		return false
	}
	if r.state.securityKeys != "" {
		return h.verifyKeyedTOTPRotateTx(c, tx, r)
	}
	return h.verifySoleTOTPRotateMethodTx(c, tx, r)
}

func (h *Handler) verifyKeyedTOTPRotateTx(c *gin.Context, tx *sql.Tx, r *totpRotateBegin) bool {
	spent, err := h.consumeWebAuthnInlineToken(c.Request.Context(), tx, r.userID, stepup.PurposeTOTPRotate, r.mfaCode)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "spend security-key proof", err)
		return false
	}
	if !spent {
		h.emitTOTPRotateRefused(c)
		h.refuseTOTPRotateMethods(c, r, stepup.ErrMsgInvalidMFACode)
	}
	return spent
}

// refuseTOTPRotateMethods answers 403 with the methods that would be accepted.
func (h *Handler) refuseTOTPRotateMethods(c *gin.Context, r *totpRotateBegin, msg string) {
	methods := r.soleTOTPMethods()
	if r.state.securityKeys != "" {
		methods = []string{"webauthn"}
		if r.mfaCode == "" {
			msg = errMsgTOTPRotateNeedWebAuthn
		}
	}
	c.JSON(http.StatusForbidden, gin.H{"error": msg, "mfa_required": true, "methods": methods})
}

func (h *Handler) verifySoleTOTPRotateMethodTx(c *gin.Context, tx *sql.Tx, r *totpRotateBegin) bool {
	if r.state.paired && r.challengeKey() != "" {
		h.emitTOTPRotateRefused(c)
		h.refuseTOTPRotateMethods(c, r, errMsgTOTPRotatePaired)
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
	case "phone":
		refusal = errMsgInvalidPhoneCode
		if r.phoneProof != nil {
			err = h.phone.ConsumeTOTPRotateTx(ctx, tx, *r.phoneProof, r.loginFamily)
			matched = err == nil
		}
		if errors.Is(err, ErrPhoneMFAInvalid) {
			err = nil
		}
		if errors.Is(err, ErrPhoneMFAUnavailable) {
			h.writePhoneOperationError(c, err)
			return false
		}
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
	if r.state.hasBackupCode {
		methods = append(methods, "backup_code")
	}
	if r.emailEnabled && !r.state.paired {
		methods = append(methods, "email")
	}
	if r.phoneEnabled && !r.state.paired {
		methods = append(methods, "phone")
	}
	return methods
}

func (h *Handler) respondTOTPRotateBegun(c *gin.Context, r *totpRotateBegin) {
	h.delBestEffort(c.Request.Context(), "Could not reset TOTP rotation attempts", r.userID, fmt.Sprintf(redisKeyTOTPRotateAttempts, r.userID))
	name := r.state.name
	if r.requestedName != "" {
		name = r.requestedName
	}
	setNoStoreHeaders(c)
	c.JSON(http.StatusOK, gin.H{
		"rotation_id":        r.rotationID,
		"otpauth_url":        r.newKey.URL(),
		"secret":             r.newKey.Secret(),
		"authenticator_name": name,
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
	pending, ok := h.loadTOTPRotatePending(c, userID, req.RotationID, req.AuthenticatorName)
	if !ok {
		return
	}
	attemptsKey := fmt.Sprintf(redisKeyTOTPRotateAttempts, userID)
	attempt, _, ok := h.reserveSetupAttempt(ctx, c, userID, attemptsKey, lockoutKey)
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
	authName, ok := h.commitTOTPRotation(c, userID, pending, newStep)
	if !ok {
		return
	}

	h.delBestEffort(ctx, "Could not clear a finished TOTP rotation", userID, fmt.Sprintf(redisKeyTOTPRotate, userID, req.RotationID), attemptsKey)
	h.emitHTTPEvent(c, securityevent.Event{EventType: securityevent.EventMFA, Outcome: securityevent.OutcomeSuccess, Severity: totpRotateSeverity(pending.Proof), ReasonCode: securityevent.ReasonFactorRotated, AuthMethod: totpRotateAuthMethod(pending.Proof)})

	h.sendSecurityAlert(ctx, userID,
		"Your Concord authenticator app was rotated",
		"Your Concord Voice TOTP authenticator app was rotated to a new key, approved with your password and "+totpRotateProofText(pending.Proof)+". Unused backup codes remain valid. If this wasn't you, secure your account immediately.",
	)

	c.JSON(http.StatusOK, gin.H{
		"message":                "Authenticator app rotated successfully",
		"authenticator_name":     authName,
		"backup_codes_preserved": true,
	})
}

// totpRotateProofText names a rotation's proof in the notice email.
func totpRotateProofText(proof string) string {
	switch proof {
	case "webauthn":
		return "a passkey or security key"
	case "backup_code":
		return "a backup code"
	case "email":
		return "a code sent by email"
	case "phone":
		return "a code sent to your phone"
	}
	return "a code from the previous app"
}

// totpRotateProofEnabled reports whether the email or phone method that
// approved a rotation is still on. The other proofs are re-checked under lock.
func (h *Handler) totpRotateProofEnabled(ctx context.Context, userID, proof string) (bool, error) {
	switch proof {
	case "email":
		return h.isEmailMFAEnabledForUser(ctx, userID)
	case "phone":
		if h.phone == nil || !h.phone.PhoneAvailable() {
			return false, nil
		}
		return h.phone.HasEnabledRecoveryPhone(ctx, userID)
	}
	return true, nil
}

// commitTOTPRotation swaps the active secret for the pending one in one
// transaction and returns the authenticator's name. On refusal it has written
// the response and returns false.
func (h *Handler) commitTOTPRotation(c *gin.Context, userID string, pending totpRotatePending, newStep int64) (string, bool) {
	ctx := c.Request.Context()
	enabled, err := h.totpRotateProofEnabled(ctx, userID, pending.Proof)
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "read proof method", err)
		return "", false
	}
	if !enabled {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateProofRemoved})
		return "", false
	}
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "begin finish transaction", err)
		return "", false
	}
	defer h.rollbackQuietly(tx)

	if !h.guardTOTPRotateFinishTx(c, tx, userID, pending) {
		return "", false
	}
	// CAS atomic swap: preserves backup_codes_hash & backup_codes_used, and a
	// name set since begin when the rotation did not ask for one.
	// accountguard_material_user_mfa_totp resets 72h maturity automatically.
	var authName string
	err = tx.QueryRowContext(ctx, `
		UPDATE public.user_mfa_totp
		   SET totp_secret_enc    = $1,
		       totp_secret_nonce  = $2,
		       key_version        = $3,
		       authenticator_name = COALESCE(NULLIF($4, ''), authenticator_name),
		       last_used_step     = $5,
		       last_used_at       = NOW(),
		       verified_at        = NOW(),
		       confirmed_at       = NOW(),
		       updated_at         = NOW()
		 WHERE user_id = $6
		   AND enabled = TRUE
		   AND confirmed = TRUE
		   AND totp_secret_nonce = $7
		RETURNING authenticator_name
	`, pending.SecretEnc, pending.SecretNonce, pending.KeyVersion, pending.AuthenticatorName, newStep, userID, pending.PriorSecretNonce).Scan(&authName)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateStateChanged})
		return "", false
	}
	if err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "swap secret", err)
		return "", false
	}
	err = tx.Commit()
	// Whatever Commit returned, as in withMFAFactorWriteTx: an error does not
	// prove a rollback.
	h.invalidatePermissionState(ctx, userID)
	if err != nil && !h.rotationApplied(ctx, userID, pending.SecretNonce) {
		h.failTOTPRotate(c, http.StatusInternalServerError, "commit rotation", err)
		return "", false
	}
	return authName, true
}

// rotationApplied reports whether a commit that returned an error took effect:
// the answer can be lost after the server has committed.
func (h *Handler) rotationApplied(ctx context.Context, userID string, nonce []byte) bool {
	var applied bool
	err := readAfterLostCommit(ctx, h.db, &applied, `SELECT totp_secret_nonce = $2 FROM public.user_mfa_totp WHERE user_id = $1 FOR SHARE`, userID, nonce)
	return err == nil && applied
}

// readAfterLostCommit runs a FOR SHARE read, which waits for a commit that is
// still running. It has its own time limit, so it works when the commit used
// up the caller's. The lock is held in a transaction that is rolled back.
func readAfterLostCommit(ctx context.Context, db *sql.DB, found *bool, query string, args ...any) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitTimeout)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin read after lost commit: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // read only
	if err := tx.QueryRowContext(ctx, query, args...).Scan(found); err != nil {
		return fmt.Errorf("read after lost commit: %w", err)
	}
	return nil
}

// guardTOTPRotateFinishTx re-checks, under the users lock, what begin relied
// on: the session and epoch, that Hardened Mode has not since been turned on
// for a rotation that one emailed or phoned code approved, and that the usable
// security keys are the same ones. A key the owner removes takes the rotations
// it approved with it.
func (h *Handler) guardTOTPRotateFinishTx(c *gin.Context, tx *sql.Tx, userID string, pending totpRotatePending) bool {
	ctx := c.Request.Context()
	if err := loginfamily.EnsureWriterBarrierTx(ctx, tx); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "take writer barrier", err)
		return false
	}
	var currentEpoch string
	var paired bool
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(credential_epoch, ''), email_phone_hardened FROM users WHERE id = $1 FOR NO KEY UPDATE`, userID).Scan(&currentEpoch, &paired); err != nil {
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
	if paired && (pending.Proof == "email" || pending.Proof == "phone") {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotatePaired})
		return false
	}
	state, err := readTOTPRotateState(ctx, tx, userID, "")
	switch {
	case err != nil:
		h.failTOTPRotate(c, http.StatusInternalServerError, "read security keys", err)
		return false
	case state.securityKeys == pending.SecurityKeys:
		return true
	case pending.SecurityKeys == "":
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateKeyAdded})
	default:
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTOTPRotateStateChanged})
	}
	return false
}

// loadTOTPRotatePending reads the pending rotation this login began, with
// requestedName in place of its name when one was sent.
func (h *Handler) loadTOTPRotatePending(c *gin.Context, userID, rotationID, requestedName string) (totpRotatePending, bool) {
	var pending totpRotatePending
	rawPending, err := h.redis.Get(c.Request.Context(), fmt.Sprintf(redisKeyTOTPRotate, userID, rotationID)).Bytes()
	if errors.Is(err, redis.Nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTOTPRotateExpired})
		return pending, false
	}
	if err != nil {
		h.failTOTPRotate(c, http.StatusServiceUnavailable, "read pending rotation", err)
		return pending, false
	}
	if err := json.Unmarshal(rawPending, &pending); err != nil {
		h.failTOTPRotate(c, http.StatusInternalServerError, "decode pending rotation", err)
		return pending, false
	}
	if subtle.ConstantTimeCompare([]byte(pending.LoginFamily), []byte(loginFamilyID(c))) != 1 ||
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
