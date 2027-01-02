package accountrecovery

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// SweepBatchSize bounds the rows removed or reset by one statement.
const SweepBatchSize = 500

// expiredSweeps are the statements SweepExpired repeats until a short batch.
// Each picks its rows with SKIP LOCKED, so a row that a request holds waits for
// the next pass and the row lock rechecks the expiry. Snapshots skip an account
// being erased and keep unconsumed snapshots while the account is in
// in_recovery. PostgreSQL's runtime lock order across multiple FOR ... OF
// clauses follows the join plan; SKIP LOCKED on every lock clause prevents
// deadlocks regardless of that order. FOR SHARE OF ars forces PostgreSQL READ
// COMMITTED EPQ to re-evaluate state against the latest committed row so a
// concurrent EnterInRecoveryTx cannot lose its snapshot. Orphan snapshots
// without a state row are swept separately because FOR SHARE cannot lock the
// nullable side of a LEFT JOIN and EnterInRecoveryTx requires an existing state
// row.
var expiredSweeps = []struct{ name, query string }{
	{"snapshots", `
		DELETE FROM account_recovery_snapshots
		WHERE id IN (
			SELECT s.id
			FROM account_recovery_snapshots s
			JOIN users u ON u.id = s.user_id
			JOIN account_recovery_states ars ON ars.user_id = s.user_id
			WHERE s.expires_at <= clock_timestamp()
			  AND (
				s.consumed_at IS NOT NULL
				OR ars.state <> 'in_recovery'
				OR (
					s.expires_at <= ars.recovery_started_at
					AND s.id IS DISTINCT FROM ars.containment_snapshot_id
				)
			  )
			ORDER BY s.expires_at
			LIMIT $1
			FOR NO KEY UPDATE OF u SKIP LOCKED
			FOR SHARE OF ars SKIP LOCKED
			FOR UPDATE OF s SKIP LOCKED
		)`},
	{"orphan snapshots", `
		DELETE FROM account_recovery_snapshots
		WHERE id IN (
			SELECT s.id
			FROM account_recovery_snapshots s
			JOIN users u ON u.id = s.user_id
			WHERE s.expires_at <= clock_timestamp()
			  AND NOT EXISTS (
				SELECT 1 FROM account_recovery_states ars
				WHERE ars.user_id = s.user_id
			  )
			ORDER BY s.expires_at
			LIMIT $1
			FOR NO KEY UPDATE OF u SKIP LOCKED
			FOR UPDATE OF s SKIP LOCKED
		)`},
	{"challenges", `
		DELETE FROM account_change_challenges
		WHERE id IN (
			SELECT id
			FROM account_change_challenges
			WHERE expires_at <= clock_timestamp()
			ORDER BY expires_at
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)`},
	{"sso reauth proofs", `
		DELETE FROM sso_reauth_proofs
		WHERE token_hash IN (
			SELECT token_hash
			FROM sso_reauth_proofs
			WHERE expires_at <= clock_timestamp()
			ORDER BY expires_at
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)`},
	{"factor removals", `
		DELETE FROM account_factor_removals
		WHERE user_id IN (
			SELECT user_id
			FROM account_factor_removals
			WHERE removed_at + (accountguard_maturity_stamp() - now()) <= clock_timestamp()
			ORDER BY removed_at
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)`},
	{"recovery_eligible states", `
		UPDATE account_recovery_states
		SET state = 'none',
		    eligible_opened_at = NULL,
		    eligible_expires_at = NULL,
		    active_snapshot_id = NULL,
		    updated_at = clock_timestamp()
		WHERE user_id IN (
			SELECT user_id
			FROM account_recovery_states
			WHERE state = 'recovery_eligible'
			  AND eligible_expires_at <= clock_timestamp()
			ORDER BY eligible_expires_at
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)`},
	{"post_recovery states", `
		UPDATE account_recovery_states
		SET state = 'none',
		    post_recovery_until = NULL,
		    updated_at = clock_timestamp()
		WHERE user_id IN (
			SELECT user_id
			FROM account_recovery_states
			WHERE state = 'post_recovery'
			  AND post_recovery_until <= clock_timestamp()
			ORDER BY post_recovery_until
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)`},
	{"attempt budgets", `
		DELETE FROM account_recovery_attempt_budgets
		WHERE (identifier_hmac, device_credential, scope) IN (
			SELECT identifier_hmac, device_credential, scope
			FROM account_recovery_attempt_budgets
			WHERE window_expires_at <= clock_timestamp()
			  AND (locked_until IS NULL OR locked_until <= clock_timestamp())
			ORDER BY window_expires_at
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)`},
}

// SweepExpired cleans up expired snapshots, challenges, SSO re-auth proofs,
// factor removals, and attempt budgets, and resets expired recovery_eligible
// and post_recovery states. SweepExpiredIOCs ends the reports. It works in
// batches that each commit, until nothing is left or ctx ends. One failed table
// does not stop the others.
func SweepExpired(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return ErrInvalidInput
	}
	var errs []error
	for _, s := range expiredSweeps {
		if err := sweepInBatches(ctx, db, s.query); err != nil {
			errs = append(errs, fmt.Errorf("accountrecovery: sweep expired %s: %w", s.name, err))
		}
	}
	return errors.Join(errs...)
}

func sweepInBatches(ctx context.Context, db *sql.DB, query string) error {
	for {
		res, err := db.ExecContext(ctx, query, SweepBatchSize)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n < SweepBatchSize {
			return nil
		}
	}
}
