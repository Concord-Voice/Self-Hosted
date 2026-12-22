package mfa

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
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

// refuseEmailPhonePairedMutationTx prevents a removal or recovery-only
// mutation from weakening an active paired sign-in factor. The policy must be
// explicitly disabled first, which also bumps its challenge revision.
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
	c.JSON(http.StatusConflict, gin.H{"error": "Disable Email + phone Hardened Mode before changing these MFA settings"})
	return true
}

// emailPhonePairReadyTx checks the durable side of the policy after the users
// row is locked. Email's enabled flag is read before opening the transaction,
// matching the existing email/phone settings flows; the phone eligibility and
// recovery-only state are rechecked under the lock.
func (h *Handler) emailPhonePairReadyTx(ctx context.Context, tx *sql.Tx, userID string, emailEnabled bool) (bool, error) {
	if !emailEnabled || !h.emailCodesAllowed() || h.phone == nil || !h.phone.PhoneAvailable() {
		return false, nil
	}
	phoneEligible, err := h.phone.FactorEligibleTx(ctx, tx, userID)
	if err != nil {
		return false, fmt.Errorf("read phone MFA eligibility for email/phone policy: %w", err)
	}
	if !phoneEligible {
		return false, nil
	}
	var emailMethod, emailRestricted, phoneRestricted bool
	if err := tx.QueryRowContext(ctx, `SELECT
		'email' = ANY(COALESCE(mfa_methods, '{}')),
		'email' = ANY(COALESCE(recovery_only_methods, '{}')),
		'sms' = ANY(COALESCE(recovery_only_methods, '{}'))
		FROM users WHERE id = $1`, userID).Scan(&emailMethod, &emailRestricted, &phoneRestricted); err != nil {
		return false, fmt.Errorf("read durable email and recovery-only state for email/phone policy: %w", err)
	}
	return emailMethod && !emailRestricted && !phoneRestricted, nil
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
			c.JSON(http.StatusBadRequest, gin.H{"error": "Email and a usable phone MFA method must both be enabled and available for sign-in"})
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
