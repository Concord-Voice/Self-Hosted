package mfa

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
)

// RecoveryCompleter issues final recovery authority after the challenge is claimed.
type RecoveryCompleter interface {
	CompleteRecovery(c *gin.Context, userID, verifiedFactor string) bool
}

// RecoveryChallengeCompleter accepts a completed recovery challenge together
// with its signed JTI. Compound phone recovery needs that JTI to bind the
// verified email and phone evidence before final authority is minted.
type RecoveryChallengeCompleter interface {
	CompleteRecoveryChallenge(c *gin.Context, userID, verifiedFactor, recoveryJTI string) bool
}

// SetRecoveryCompleter wires final recovery issuance after factor verification.
func (h *Handler) SetRecoveryCompleter(completer RecoveryCompleter) {
	h.recoveryCompleter = completer
}

// GetRecoveryMethods reads the actual factors rather than the denormalized MFA
// flags. Sign-in's effectiveRecoveryOnly lapse must not weaken recovery policy.
// The caller has already proved email ownership; one reserved inline factor is
// additionally required when configured. Backup codes belong to TOTP.
func (h *Handler) GetRecoveryMethods(ctx context.Context, userID string) ([]string, error) {
	methods, _, err := h.readRecoveryPolicy(ctx, userID)
	return methods, err
}

// readRecoveryPolicy is the unlocked policy read. It also returns the
// credential epoch (empty when never rotated) from the same statement, so the
// recovery token pre-check costs no extra round trip.
func (h *Handler) readRecoveryPolicy(ctx context.Context, userID string) ([]string, string, error) {
	var reserved, flags []string
	var hardened, totpEnabled, webauthnEnabled bool
	var credEpoch string
	if err := h.db.QueryRowContext(ctx, `
		SELECT recovery_only_methods, (recovery_hardened OR email_phone_hardened), mfa_methods,
		 EXISTS (SELECT 1 FROM user_mfa_totp WHERE user_id = users.id AND enabled AND confirmed),
		 EXISTS (SELECT 1 FROM user_mfa_webauthn WHERE user_id = users.id),
		 COALESCE(credential_epoch, '')
		FROM users WHERE id = $1`, userID,
	).Scan(pq.Array(&reserved), &hardened, pq.Array(&flags), &totpEnabled, &webauthnEnabled, &credEpoch); err != nil {
		return nil, "", fmt.Errorf("read recovery policy: %w", err)
	}
	_, smsEnabled, err := h.readEmailSmsEnabled(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	phoneEnabled, err := h.hasEnabledRecoveryPhone(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	methods, err := recoveryMethods(reserved, flags, hardened, totpEnabled, webauthnEnabled, smsEnabled, phoneEnabled)
	if err != nil {
		return nil, "", err
	}
	return methods, credEpoch, nil
}

func recoveryMethods(reserved, flags []string, hardened, totpEnabled, webauthnEnabled, smsEnabled, phoneEnabled bool) ([]string, error) {
	legacySMSRequired := smsEnabled || containsStr(flags, "sms") || containsStr(reserved, "sms")
	// A legacy SMS marker cannot be upgraded into a verified factor. It remains
	// fail closed until an authenticated owner removes it or replaces it through
	// the phone factor lifecycle.
	if legacySMSRequired && !phoneEnabled {
		return nil, fmt.Errorf("SMS recovery verification is unavailable")
	}
	methods := make([]string, 0, 3)
	// recovery_hardened stays dormant for email-only accounts. Once a verified
	// phone factor exists it requires the email proof that opened this ceremony
	// and an SMS proof bound to this recovery JTI.
	if hardened && phoneEnabled {
		methods = append(methods, "sms")
	}
	return appendReservedRecoveryMethods(methods, reserved, totpEnabled, webauthnEnabled)
}

func appendReservedRecoveryMethods(methods, reserved []string, totpEnabled, webauthnEnabled bool) ([]string, error) {
	for _, method := range reserved {
		enabled := true
		switch method {
		case "totp":
			enabled = totpEnabled
		case "webauthn":
			enabled = webauthnEnabled
		case "email": // The recovery email code already proved this factor.
			continue
		case "sms": // recoveryMethods already required a verified phone for reserved SMS.
		default:
			return nil, fmt.Errorf("unknown recovery factor")
		}
		if enabled && !containsStr(methods, method) {
			methods = append(methods, method)
		}
	}
	return methods, nil
}

// lockRecoveryPolicyTx takes the users row lock every recovery consumer and
// every credential writer shares, then reads current policy and the credential
// epoch in one fresh statement snapshot, after waiting for any factor writer.
func (h *Handler) lockRecoveryPolicyTx(ctx context.Context, tx *sql.Tx, userID string) ([]string, string, error) {
	if err := lockUserForMFAWriteTx(ctx, tx, userID); err != nil {
		return nil, "", fmt.Errorf("%w: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	var reserved, flags []string
	var hardened, totpEnabled, webauthnEnabled bool
	var credEpoch string
	if err := tx.QueryRowContext(ctx, `
  SELECT recovery_only_methods, (recovery_hardened OR email_phone_hardened), mfa_methods,
   EXISTS (SELECT 1 FROM user_mfa_totp WHERE user_id = users.id AND enabled AND confirmed),
   EXISTS (SELECT 1 FROM user_mfa_webauthn WHERE user_id = users.id),
   COALESCE(credential_epoch, '')
  FROM users WHERE id=$1`, userID).Scan(pq.Array(&reserved), &hardened, pq.Array(&flags), &totpEnabled, &webauthnEnabled, &credEpoch); err != nil {
		return nil, "", fmt.Errorf("%w: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	// Legacy email/SMS enrollment state remains Redis-backed while old accounts
	// exist. Do not silently erase its SMS obligation on the locked authority
	// path: an unavailable state store is a policy failure, not an email-only
	// recovery fallback.
	_, smsEnabled, err := h.readEmailSmsEnabled(ctx, userID)
	if err != nil {
		return nil, "", fmt.Errorf("%w: read legacy recovery SMS marker: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	phoneEnabled, err := h.hasEnabledRecoveryPhoneTx(ctx, tx, userID)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	methods, err := recoveryMethods(reserved, flags, hardened, totpEnabled, webauthnEnabled, smsEnabled, phoneEnabled)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	return methods, credEpoch, nil
}

// RecoveryPolicyTx returns the factors public recovery demands after the mailbox
// code, or an error when it refuses the account.
func (h *Handler) RecoveryPolicyTx(ctx context.Context, tx *sql.Tx, userID string) ([]string, error) {
	methods, _, err := h.lockRecoveryPolicyTx(ctx, tx, userID)
	return methods, err
}

// IssueRecoveryTokenTx mints final recovery authority under the users row lock
// that also evaluated current policy, stamping the credential epoch read in the
// same statement. The caller never handles the epoch, so it cannot be omitted
// or confused with another string. Implements auth.MFAChecker.
func (h *Handler) IssueRecoveryTokenTx(ctx context.Context, tx *sql.Tx, userID, verifiedFactor string) (string, string, error) {
	if tx == nil || !isRecoveryFactor(verifiedFactor) {
		return "", "", auth.ErrRecoveryProofInvalid
	}
	methods, credEpoch, err := h.lockRecoveryPolicyTx(ctx, tx, userID)
	if err != nil {
		return "", "", err
	}
	if len(methods) > 0 && !containsStr(methods, verifiedFactor) {
		return "", "", auth.ErrRecoveryProofInvalid
	}
	if containsStr(methods, "sms") {
		return "", "", auth.ErrRecoveryProofInvalid
	}
	if !recoveryInlineRequirementsSatisfied(methods, verifiedFactor) {
		return "", "", auth.ErrRecoveryProofInvalid
	}
	return GenerateRecoveryToken(userID, verifiedFactor, JWTSecret(h.jwtSecret), CredEpoch(credEpoch))
}

// IssueRecoveryChallengeTokenTx mints final recovery authority after the
// signed recovery challenge has accumulated every required durable proof. A
// phone-dependent policy never falls back to the established single-factor
// issuance path.
func (h *Handler) IssueRecoveryChallengeTokenTx(ctx context.Context, tx *sql.Tx, userID, recoveryJTI, verifiedFactor string) (string, string, error) {
	if tx == nil || recoveryJTI == "" || !isRecoveryFactor(verifiedFactor) {
		return "", "", auth.ErrRecoveryProofInvalid
	}
	methods, credEpoch, err := h.lockRecoveryPolicyTx(ctx, tx, userID)
	if err != nil {
		return "", "", err
	}
	if len(methods) > 0 && !containsStr(methods, verifiedFactor) {
		return "", "", auth.ErrRecoveryProofInvalid
	}
	compound, err := h.recoveryPhoneProofPresentTx(ctx, tx, userID, recoveryJTI, credEpoch)
	if err != nil {
		return "", "", err
	}
	if !compound {
		if containsStr(methods, "sms") {
			return "", "", auth.ErrRecoveryProofInvalid
		}
		if !recoveryInlineRequirementsSatisfied(methods, verifiedFactor) {
			return "", "", auth.ErrRecoveryProofInvalid
		}
		return GenerateRecoveryToken(userID, verifiedFactor, JWTSecret(h.jwtSecret), CredEpoch(credEpoch))
	}
	if h.phone == nil {
		return "", "", auth.ErrRecoveryPolicyUnavailable
	}
	return h.phone.issueRecoveryTokenWithProofTx(ctx, tx, recoveryTokenIssueRequest{
		userID:          userID,
		recoveryJTI:     recoveryJTI,
		credentialEpoch: credEpoch,
		currentInline:   recoveryInlineMethods(methods),
		verifiedFactor:  verifiedFactor,
	}, JWTSecret(h.jwtSecret))
}

// recoveryPhoneProofPresentTx preserves a recovery challenge's original proof
// type. A JTI that opened a durable email-and-phone ceremony never downgrades
// into the legacy inline path merely because current policy later relaxes.
// The caller holds the users row before locking this proof row.
func (h *Handler) recoveryPhoneProofPresentTx(ctx context.Context, tx *sql.Tx, userID, recoveryJTI, credentialEpoch string) (bool, error) {
	var storedEpoch string
	err := tx.QueryRowContext(ctx, `SELECT credential_epoch
		FROM mfa_recovery_phone_proofs
		WHERE recovery_jti = $1 AND user_id = $2
		FOR UPDATE`, recoveryJTI, userID).Scan(&storedEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: lock recovery proof type: %w", auth.ErrRecoveryPolicyUnavailable, err)
	}
	if !sameRecoveryEpoch(storedEpoch, credentialEpoch) {
		return true, auth.ErrRecoveryProofInvalid
	}
	return true, nil
}

// ValidateRecoveryClaimsTx linearizes recovery authority with policy, factor
// and credential writers. It is the authority every consumer reaches: the
// token must have been verified as epoch-bound and must name the epoch stored
// now, under the lock every epoch rotation takes. Strict equality, not
// credepoch.MatchEpoch, which admits any claim while the stored epoch is NULL.
func (h *Handler) ValidateRecoveryClaimsTx(ctx context.Context, tx *sql.Tx, claims *auth.RecoveryClaims) error {
	if tx == nil || claims == nil || !claims.EpochBound || !isRecoveryFactor(claims.RecoveryFactor) {
		return auth.ErrRecoveryProofInvalid
	}
	methods, credEpoch, err := h.lockRecoveryPolicyTx(ctx, tx, claims.UserID)
	if err != nil {
		return err
	}
	if !sameRecoveryEpoch(claims.CredentialEpoch, credEpoch) {
		return auth.ErrRecoveryProofInvalid
	}
	if len(methods) > 0 && !containsStr(methods, claims.RecoveryFactor) {
		return auth.ErrRecoveryProofInvalid
	}
	if claims.RecoveryProofID == "" {
		if containsStr(methods, "sms") {
			return auth.ErrRecoveryProofInvalid
		}
		if !recoveryInlineRequirementsSatisfied(methods, claims.RecoveryFactor) {
			return auth.ErrRecoveryProofInvalid
		}
		return nil
	}
	if h.phone == nil || claims.RecoveryPhoneFactorID == "" || claims.RecoveryPhoneFactorRevision == "" {
		return auth.ErrRecoveryProofInvalid
	}
	if err := h.phone.ValidateConsumedRecoveryPhoneProofTx(ctx, tx, claims.UserID, claims.RecoveryProofID, credEpoch, PhoneRecoveryProof{
		FactorID:       claims.RecoveryPhoneFactorID,
		FactorRevision: claims.RecoveryPhoneFactorRevision,
	}, recoveryInlineMethods(methods)); err != nil {
		return err
	}
	return nil
}

// sameRecoveryEpoch compares a token's epoch with the stored one. Both empty
// means a never-rotated account; any other difference is a stale token.
func sameRecoveryEpoch(claimed, stored string) bool {
	return subtle.ConstantTimeCompare([]byte(claimed), []byte(stored)) == 1
}

// GenerateRecoveryChallenge is called only after the single-use email proof.
// Its distinct purpose cannot authorize any reset, device or social operation.
// A phone-dependent policy also receives a durable, JTI-bound email proof row;
// the row is never created for historical email-only recovery.
func (h *Handler) GenerateRecoveryChallenge(ctx context.Context, userID, verifiedEmail string) (string, string, error) {
	methods, credentialEpoch, err := h.readRecoveryPolicy(ctx, userID)
	if err != nil {
		return "", "", fmt.Errorf("read recovery challenge policy: %w", err)
	}
	token, jti, err := GenerateChallengeToken(userID, PurposeRecoveryChallenge, JWTSecret(h.jwtSecret), CredEpoch(credentialEpoch))
	if err != nil || !containsStr(methods, "sms") {
		return token, jti, err
	}
	if h.phone == nil {
		return "", "", auth.ErrRecoveryPolicyUnavailable
	}
	if err := h.phone.BeginRecoveryPhoneProof(ctx, userID, jti, verifiedEmail, credentialEpoch, time.Now().Add(challengeTTL), recoveryInlineMethods(methods)); err != nil {
		return "", "", err
	}
	return token, jti, nil
}

// recoveryInlineMethods selects reserved factors that must accompany the
// email-and-phone proof. sms is represented by the durable phone operation,
// not as an inline verifier response.
func recoveryInlineMethods(methods []string) []string {
	inline := make([]string, 0, len(methods))
	for _, method := range methods {
		if method != "sms" {
			inline = append(inline, method)
		}
	}
	return inline
}

// recoveryInlineRequirementsSatisfied treats TOTP and WebAuthn as the one
// configured inline alternative group. A proof of either current member
// satisfies that group; email and phone remain independent required legs.
func recoveryInlineRequirementsSatisfied(methods []string, verifiedFactor string) bool {
	inline := recoveryInlineMethods(methods)
	for _, method := range inline {
		if subtle.ConstantTimeCompare([]byte(method), []byte(verifiedFactor)) == 1 {
			return true
		}
	}
	return len(inline) == 0
}

func recoveryFactor(method string) string {
	if method == "backup_code" {
		return "totp"
	}
	return method
}
