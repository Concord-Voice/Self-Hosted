package mfa

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
)

// A policy change invalidates outstanding delivery challenges, even when
// the account returns to its original setting before the token expires.
func (h *Handler) signLoginChallenge(ctx context.Context, claims ChallengeClaims) (string, string, error) {
	if h.db != nil {
		if err := h.db.QueryRowContext(ctx, `SELECT email_phone_hardened, email_phone_revision FROM users WHERE id=$1`, claims.UserID).Scan(&claims.EmailPhoneHardened, &claims.EmailPhoneRevision); err != nil {
			return "", "", fmt.Errorf("read MFA delivery policy: %w", err)
		}
	}
	return generateChallengeTokenWithTTL(claims, JWTSecret(h.jwtSecret), challengeTTL)
}

// The signed JTI binds this short-lived progress to one subject, credential
// epoch, purpose and completion kind. The value pins the verified phone
// revision so replacing a phone also requires a fresh email proof.
func emailProofKey(claims *ChallengeClaims) string {
	return "mfa_email_proof:" + claims.ID
}

func (h *Handler) deliveryRevision(ctx context.Context, q stepup.RowQuerier, claims *ChallengeClaims, paired bool) (string, error) {
	if paired != claims.EmailPhoneHardened || (paired && (claims.Purpose != PurposeLogin || claims.PrimaryAuthMethod == securityevent.AuthSession || !validLoginCompletionKind(claims.CompletionKind))) {
		return "", auth.ErrMFAProofInvalid
	}
	var active, hasEmail, phoneRestricted, emailRestricted bool
	var revision int64
	var factor string
	err := q.QueryRowContext(ctx, `SELECT u.email_phone_hardened,u.email_phone_revision,
        'email'=ANY(COALESCE(u.mfa_methods,'{}')),
        'sms'=ANY(COALESCE(u.recovery_only_methods,'{}')),
        'email'=ANY(COALESCE(u.recovery_only_methods,'{}')),
        COALESCE(f.factor_revision::text,'')
        FROM users u LEFT JOIN user_mfa_phone_factors f ON f.user_id=u.id AND f.enabled
        WHERE u.id=$1`, claims.UserID).Scan(&active, &revision, &hasEmail, &phoneRestricted, &emailRestricted, &factor)
	if err != nil {
		return "", fmt.Errorf("%w: %w", auth.ErrMFAProofUnavailable, err)
	}
	if active != paired || claims.EmailPhoneRevision != revision {
		return "", auth.ErrMFAProofInvalid
	}
	if !paired {
		return factor, nil
	}
	if !h.signInEmailAvailable() {
		return "", auth.ErrMFAProofUnavailable
	}
	if !hasEmail || emailRestricted || phoneRestricted || factor == "" || h.phone == nil {
		return "", auth.ErrMFAProofInvalid
	}
	enabled, err := h.redis.Exists(ctx, fmt.Sprintf(redisKeyEmailSmsEnabledEmail, claims.UserID)).Result()
	if err != nil {
		return "", fmt.Errorf("%w: %w", auth.ErrMFAProofUnavailable, err)
	}
	if enabled == 0 {
		return "", auth.ErrMFAProofInvalid
	}
	return factor, nil
}

func (h *Handler) validateDelivery(ctx context.Context, q stepup.RowQuerier, claims *ChallengeClaims, paired, phone bool) error {
	factor, err := h.deliveryRevision(ctx, q, claims, paired)
	if err != nil || !paired || !phone {
		return err
	}
	proof, err := h.redis.Get(ctx, emailProofKey(claims)).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("%w: %w", auth.ErrMFAProofUnavailable, err)
	}
	if proof != factor {
		return auth.ErrMFAProofInvalid
	}
	return nil
}

func (h *Handler) allowDelivery(c *gin.Context, claims *ChallengeClaims, paired, phone bool) bool {
	if err := h.validateDelivery(c.Request.Context(), h.db, claims, paired, phone); err != nil {
		h.refuseDelivery(c, err)
		return false
	}
	return true
}

func (h *Handler) refuseDelivery(c *gin.Context, err error) {
	if errors.Is(err, auth.ErrMFAProofInvalid) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgInvalidMFAChallenge})
		return
	}
	h.verifyDependencyFailed(c, err)
}

func (h *Handler) verifyPairedEmail(ctx context.Context, c *gin.Context, req verifyRequest, state verifyChallengeState) {
	claims := state.claims
	factor, err := h.deliveryRevision(ctx, h.db, claims, true)
	if err != nil {
		h.refuseDelivery(c, err)
		return
	}
	verified, responded := h.verifyEmailCode(ctx, c, req.Code, claims)
	if responded {
		return
	}
	if !verified {
		h.refuseWrongCode(ctx, c, req.Method, state.lockoutKey, state.attempt)
		return
	}
	var ttl time.Duration
	if claims.ExpiresAt != nil {
		ttl = time.Until(claims.ExpiresAt.Time)
	}
	if ttl <= 0 {
		h.refuseDelivery(c, auth.ErrMFAProofInvalid)
		return
	}
	// Never clear attempts, claim terminal use or mint a session at step one.
	// Another offered factor can still consume this same continuation.
	recorded, err := h.redis.SetNX(ctx, emailProofKey(claims), factor, ttl).Result()
	if err != nil {
		h.verifyDependencyFailed(c, err)
		return
	}
	if !recorded {
		h.refuseDelivery(c, auth.ErrMFAProofInvalid)
		return
	}
	c.JSON(http.StatusOK, gin.H{"mfa_required": true, "next_method": "sms"})
}

func (h *Handler) rememberLoginMethod(ctx context.Context, claims *ChallengeClaims, method string) {
	if claims.Purpose != PurposeLogin || claims.PrimaryAuthMethod == securityevent.AuthSession || h.db == nil {
		return
	}
	switch method {
	case "totp", "webauthn", "email", "sms", "email_phone":
	default:
		return
	}
	// This advisory preference can never grant authority or fail a completed login.
	if _, err := h.db.ExecContext(ctx, `UPDATE users SET last_login_mfa_method=$2 WHERE id=$1 AND last_login_mfa_method IS DISTINCT FROM $2`, claims.UserID, method); err != nil {
		h.emitSecurityEvent(ctx, securityevent.Event{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeDegraded, Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonDependencyUnavailable})
	}
}

// Re-evaluate eligibility under the mint transaction's account lock. An
// enrollment change can occur after the email code was delivered or checked.
func (h *Handler) validateStandaloneEmailTx(ctx context.Context, tx *sql.Tx, claims *ChallengeClaims) error {
	var methods, restricted []string
	var paired bool
	var revision int64
	err := tx.QueryRowContext(ctx, `SELECT mfa_methods,recovery_only_methods,email_phone_hardened,email_phone_revision
        FROM users WHERE id=$1`, claims.UserID).Scan(pq.Array(&methods), pq.Array(&restricted), &paired, &revision)
	if err != nil {
		return fmt.Errorf("%w: %w", auth.ErrMFAProofUnavailable, err)
	}
	if paired || claims.EmailPhoneHardened || revision != claims.EmailPhoneRevision || !containsStr(methods, "email") ||
		containsStr(effectiveRecoveryOnly(methods, restricted), "email") {
		return auth.ErrMFAProofInvalid
	}
	enabled, err := h.redis.Exists(ctx, fmt.Sprintf(redisKeyEmailSmsEnabledEmail, claims.UserID)).Result()
	if err != nil {
		return auth.ErrMFAProofUnavailable
	}
	if enabled == 0 {
		return auth.ErrMFAProofInvalid
	}
	if !h.signInEmailAvailable() {
		return auth.ErrMFAProofUnavailable
	}
	return nil
}
