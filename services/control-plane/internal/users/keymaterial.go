package users

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
)

// ResetKeyMaterialForRecoveryTx atomically resets a user's E2EE identity inside
// an open transaction for Step 4b recovery remediation. It enforces
// keystatus.RefuseIfBoundTx under the caller's existing users row lock and
// delegates the actual public_keys/user_keys rotation and wrapped-key purge to
// replaceKeyMaterialTx, preserving the single-writer invariant.
//
// Callers MUST hold the users row lock (FOR NO KEY UPDATE) in tx and
// commit/rollback around this call.
func ResetKeyMaterialForRecoveryTx(ctx context.Context, tx *sql.Tx, userID string, wrappedPriv, salt []byte, alg string, publicKey []byte) error {
	if tx == nil || userID == "" {
		return fmt.Errorf("reset key material for recovery: missing transaction or user id")
	}
	if err := keystatus.RefuseIfBoundTx(ctx, tx, userID); err != nil {
		return err
	}
	return replaceKeyMaterialTx(tx, userID, wrappedPriv, salt, alg, publicKey)
}

// replaceKeyMaterialTx atomically rotates a user's E2EE key material to a new
// keypair and purges wrapped keys that were encrypted to the prior public key.
// This is the SOLE place the #1293 consistency invariant is enforced for the
// authenticated key-replacement path: user_keys + public_keys rotate together
// (matching key_version bump); stale channel_keys / dm_channel_keys / user_recovery_keys are cleared.
//
// The public_keys UPDATE MUST affect exactly one row, else the transaction is
// rolled back: the table has no UNIQUE(user_id) constraint (migration 000004),
// so a 0-row UPDATE would silently re-create the orphaned-public-key bug this
// helper exists to prevent. A new password-derived preferences key cannot
// decrypt the prior Custom Status exception document, so destructive key
// replacement also removes that ciphertext and its cascaded materialized
// recipients. The caller's shared forced-security-clear helper separately
// archives and erases Custom Status in the same transaction.
//
// Callers MUST pass an open *sql.Tx and commit/rollback around this call.
func replaceKeyMaterialTx(tx *sql.Tx, userID any, wrappedPriv, salt []byte, alg string, publicKey []byte) error {
	if _, err := tx.Exec(
		`UPDATE user_keys SET wrapped_private_key = $1, key_derivation_salt = $2,
		 key_version = key_version + 1, key_derivation_alg = $3, updated_at = NOW()
		 WHERE user_id = $4`,
		wrappedPriv, salt, alg, userID,
	); err != nil {
		return fmt.Errorf("update user_keys: %w", err)
	}

	// NB: this UPDATEs created_at = NOW() (not updated_at) to mirror the audited
	// RecoveryResetAccount column set exactly (the de-facto one-row-per-user,
	// mutated-in-place model). public_keys has no updated_at column.
	res, err := tx.Exec(
		`UPDATE public_keys SET public_key = $1, key_version = key_version + 1, created_at = NOW()
		 WHERE user_id = $2`,
		publicKey, userID,
	)
	if err != nil {
		return fmt.Errorf("update public_keys: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("public_keys rows affected: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("expected exactly 1 public_keys row for user, got %d", n)
	}

	// An identity reset removes the creator's only CSK. Release any incomplete
	// distribution fence so a remaining holder can drain its durable queue.
	if _, err := tx.Exec(`DELETE FROM channel_initial_key_distributions WHERE creator_id = $1`, userID); err != nil {
		return fmt.Errorf("clear initial key distributions: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM channel_keys WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("clear channel_keys: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM dm_channel_keys WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("clear dm_channel_keys: %w", err)
	}
	// The recovery key wraps the old private key. A later recovery with it would
	// store that key beside the new public key and lose the new one.
	if _, err := tx.Exec(`DELETE FROM user_recovery_keys WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("clear user_recovery_keys: %w", err)
	}
	if _, err := tx.Exec(
		`DELETE FROM presence_override_preferences WHERE user_id = $1`,
		userID,
	); err != nil {
		return fmt.Errorf("clear presence override preferences: %w", err)
	}
	if _, err := tx.Exec(
		`DELETE FROM connection_vaults WHERE user_id = $1`,
		userID,
	); err != nil {
		return fmt.Errorf("clear connection vault: %w", err)
	}
	return nil
}
