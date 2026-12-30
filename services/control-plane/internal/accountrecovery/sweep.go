package accountrecovery

import (
	"context"
	"database/sql"
	"fmt"
)

// SweepBatchSize bounds the rows removed or reset per table in a single sweep pass.
const SweepBatchSize = 500

// SweepExpired cleans up expired snapshots, challenges, SSO re-auth proofs, and
// resets expired recovery_eligible / post_recovery state rows in bounded batches.
func SweepExpired(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return ErrInvalidInput
	}

	if _, err := db.ExecContext(ctx, `
		DELETE FROM account_recovery_snapshots
		WHERE id IN (
			SELECT id
			FROM account_recovery_snapshots
			WHERE expires_at <= NOW()
			ORDER BY expires_at ASC
			LIMIT $1
		)`, SweepBatchSize); err != nil {
		return fmt.Errorf("accountrecovery: sweep expired snapshots: %w", err)
	}

	if _, err := db.ExecContext(ctx, `
		DELETE FROM account_change_challenges
		WHERE id IN (
			SELECT id
			FROM account_change_challenges
			WHERE expires_at <= NOW()
			ORDER BY expires_at ASC
			LIMIT $1
		)`, SweepBatchSize); err != nil {
		return fmt.Errorf("accountrecovery: sweep expired challenges: %w", err)
	}

	if _, err := db.ExecContext(ctx, `
		DELETE FROM sso_reauth_proofs
		WHERE token_hash IN (
			SELECT token_hash
			FROM sso_reauth_proofs
			WHERE expires_at <= NOW()
			ORDER BY expires_at ASC
			LIMIT $1
		)`, SweepBatchSize); err != nil {
		return fmt.Errorf("accountrecovery: sweep expired sso reauth proofs: %w", err)
	}

	if _, err := db.ExecContext(ctx, `
		UPDATE account_recovery_states
		SET state = 'none',
		    eligible_opened_at = NULL,
		    eligible_expires_at = NULL,
		    active_snapshot_id = NULL,
		    updated_at = NOW()
		WHERE user_id IN (
			SELECT user_id
			FROM account_recovery_states
			WHERE state = 'recovery_eligible'
			  AND eligible_expires_at <= NOW()
			ORDER BY eligible_expires_at ASC
			LIMIT $1
		)`, SweepBatchSize); err != nil {
		return fmt.Errorf("accountrecovery: sweep expired recovery_eligible states: %w", err)
	}

	if _, err := db.ExecContext(ctx, `
		UPDATE account_recovery_states
		SET state = 'none',
		    post_recovery_until = NULL,
		    updated_at = NOW()
		WHERE user_id IN (
			SELECT user_id
			FROM account_recovery_states
			WHERE state = 'post_recovery'
			  AND post_recovery_until <= NOW()
			ORDER BY post_recovery_until ASC
			LIMIT $1
		)`, SweepBatchSize); err != nil {
		return fmt.Errorf("accountrecovery: sweep expired post_recovery states: %w", err)
	}

	return nil
}
