package mfa

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

// emailPhoneHardenedTx reads the explicit paired sign-in policy while the
// caller holds the users-row lock. It is intentionally separate from the
// legacy recovery_hardened policy: that historical default controls recovery,
// not whether every sign-in requires an email-and-phone pair.
func emailPhoneHardenedTx(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	var hardened bool
	if err := tx.QueryRowContext(ctx, `SELECT email_phone_hardened FROM users WHERE id = $1`, userID).Scan(&hardened); err != nil {
		return false, fmt.Errorf("read email/phone hardened policy: %w", err)
	}
	return hardened, nil
}

// phoneAvailable reports whether phone verification is currently enabled on
// this server process.
func (h *Handler) phoneAvailable() bool {
	return h.phone != nil && h.phone.PhoneAvailable()
}

// refuseEmailPhonePairedMutationTx prevents a removal or recovery-only
// mutation from weakening an active paired sign-in factor while phone
// verification is enabled. The policy must be explicitly disabled first, which
// also bumps its challenge revision. When phone verification is disabled on the
// server, Hardened Mode stays off in status and cannot be toggled off first, so
// the mutation clears any stale pairing flag inside the caller's locked tx.
func (h *Handler) refuseEmailPhonePairedMutationTx(c *gin.Context, tx *sql.Tx, userID string) bool {
	hardened, err := emailPhoneHardenedTx(c.Request.Context(), tx, userID)
	if err != nil {
		h.log.Error("Failed to read email/phone hardened policy", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateSettings})
		return true
	}
	if !hardened {
		return false
	}
	if !h.phoneAvailable() {
		if _, err := tx.ExecContext(c.Request.Context(), `UPDATE users
			SET email_phone_hardened = FALSE,
				email_phone_revision = email_phone_revision + 1
			WHERE id = $1 AND email_phone_hardened`, userID); err != nil {
			h.log.Error("Failed to clear email/phone hardened policy while phone is disabled", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateSettings})
			return true
		}
		return false
	}
	c.JSON(http.StatusConflict, gin.H{"error": "Disable Email + phone Hardened Mode before changing these MFA settings"})
	return true
}

// pairStrandsSignInTx reports whether a paired account would depend on the
// phone for every sign-in. Paired email also needs the phone, so when phone
// delivery stops, only an authenticator app or a security key that is not in
// restricted can still sign the user in.
func pairStrandsSignInTx(ctx context.Context, tx *sql.Tx, userID string, restricted []string) (bool, error) {
	inline, err := stepup.InlineMFAMethods(ctx, tx, userID)
	if err != nil {
		return false, err
	}
	for _, m := range inline {
		if !containsStr(restricted, m) {
			return false, nil
		}
	}
	return true, nil
}

// pairedFactorRemovalStrandsTx is pairStrandsSignInTx after a factor removal:
// it applies only to a paired account and uses the stored restrictions.
func pairedFactorRemovalStrandsTx(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	var paired bool
	var restricted []string
	if err := tx.QueryRowContext(ctx, `SELECT email_phone_hardened, COALESCE(recovery_only_methods, '{}') FROM users WHERE id = $1`, userID).
		Scan(&paired, pq.Array(&restricted)); err != nil {
		return false, fmt.Errorf("read paired sign-in policy after factor removal: %w", err)
	}
	if !paired {
		return false, nil
	}
	return pairStrandsSignInTx(ctx, tx, userID, restricted)
}

// emailPhonePairReadyTx checks the durable side of the policy after the users
// row is locked. Email's enabled flag is read before opening the transaction,
// matching the existing email/phone settings flows; the phone eligibility and
// recovery-only state are rechecked under the lock.
func (h *Handler) emailPhonePairReadyTx(ctx context.Context, tx *sql.Tx, userID string, emailEnabled bool) (bool, error) {
	if !emailEnabled || !h.signInEmailAvailable() || !h.phoneAvailable() {
		return false, nil
	}
	phoneEligible, err := h.phone.FactorEligibleTx(ctx, tx, userID)
	if err != nil {
		return false, fmt.Errorf("read phone MFA eligibility for email/phone policy: %w", err)
	}
	if !phoneEligible {
		return false, nil
	}
	var emailMethod bool
	var restricted []string
	if err := tx.QueryRowContext(ctx, `SELECT
		'email' = ANY(COALESCE(mfa_methods, '{}')),
		COALESCE(recovery_only_methods, '{}')
		FROM users WHERE id = $1`, userID).Scan(&emailMethod, pq.Array(&restricted)); err != nil {
		return false, fmt.Errorf("read durable email and recovery-only state for email/phone policy: %w", err)
	}
	if !emailMethod || hasEmailOrSms(restricted) {
		return false, nil
	}
	strands, err := pairStrandsSignInTx(ctx, tx, userID, restricted)
	if err != nil {
		return false, err
	}
	return !strands, nil
}

// Pairing adds a recovery requirement without overwriting the user's
// independent recovery preference. Report the effective policy after the write.
func (h *Handler) setEmailPhonePolicy(c *gin.Context, userID string, enabled bool, credentials mfaStepUpCredentials) {
	ctx := c.Request.Context()
	var emailEnabled bool
	if enabled {
		var err error
		emailEnabled, _, err = h.readEmailSmsEnabled(ctx, userID)
		if err != nil {
			h.failMFAFactorWrite(c, "Failed to read email MFA state for email/phone hardened policy", errMsgFailedUpdateSettings, err)
			return
		}
	}
	tx, subj, attempt, charged, ok := h.openMFASettingsTx(c, userID, credentials, lockForNoKeyUpdate)
	if !ok {
		return
	}
	defer h.endMFASettingsTx(tx, attempt)
	if e, stage := h.verifyMFASettingsStepUpTx(ctx, tx, userID, subj, credentials, recoveryHardenedStepUp, stepUpCharge{attempt, charged}); e != nil {
		h.refuseMFASettingsStepUp(c, e, stage)
		return
	}
	if enabled {
		ready, err := h.emailPhonePairReadyTx(ctx, tx, userID, emailEnabled)
		if err != nil {
			h.failMFAFactorWrite(c, "Failed to check email/phone hardened policy", errMsgFailedUpdateSettings, err)
			return
		}
		if !ready {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Email, a usable phone and an authenticator app or security key must all be enabled and available for sign-in"})
			return
		}
	}
	var emailPhoneHardened, recoveryHardened bool
	if err := tx.QueryRowContext(ctx, `UPDATE users
			SET email_phone_hardened = $1,
				email_phone_revision = email_phone_revision + CASE WHEN email_phone_hardened IS DISTINCT FROM $1 THEN 1 ELSE 0 END
			WHERE id = $2
			RETURNING email_phone_hardened, (recovery_hardened OR email_phone_hardened)`, enabled, userID).Scan(&emailPhoneHardened, &recoveryHardened); err != nil {
		h.failMFAFactorWrite(c, "Failed to update email/phone hardened policy", errMsgFailedUpdateSettings, err)
		return
	}
	if err := tx.Commit(); err != nil {
		h.failMFAFactorWrite(c, "Failed to commit email/phone hardened policy", errMsgFailedUpdateSettings, err)
		return
	}
	h.clearTxStepUpAfterCommit(c, userID)
	c.JSON(http.StatusOK, gin.H{"email_phone_hardened": emailPhoneHardened, "recovery_hardened": recoveryHardened})
}
