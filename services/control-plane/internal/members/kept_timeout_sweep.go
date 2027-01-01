package members

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// keptTimeoutSweepBatchSize bounds one sweep batch, and so what a context that
// ends mid-sweep can roll back.
const keptTimeoutSweepBatchSize = 1000

const (
	// deleteLapsedTimeoutOnlySQL deletes at most $1 kept rows whose only
	// content is a timeout that has passed. Restore drops such a timeout, so
	// the row keeps nothing.
	deleteLapsedTimeoutOnlySQL = `
		DELETE FROM departed_server_member_sanctions WHERE (server_id, user_id) IN (
			SELECT server_id, user_id FROM departed_server_member_sanctions
			WHERE NOT server_muted AND NOT server_deafened AND timed_out_until <= now()
			LIMIT $1
			FOR UPDATE SKIP LOCKED)`

	// clearLapsedFlaggedTimeoutSQL sets a passed timeout to NULL on at most $1
	// kept rows that still hold a flag. Keep the flag guard: without it the
	// statement reaches a timeout-only row and fails the
	// departed_server_member_sanctions_set CHECK.
	clearLapsedFlaggedTimeoutSQL = `
		UPDATE departed_server_member_sanctions SET timed_out_until = NULL
		WHERE (server_id, user_id) IN (
			SELECT server_id, user_id FROM departed_server_member_sanctions
			WHERE (server_muted OR server_deafened) AND timed_out_until <= now()
			LIMIT $1
			FOR UPDATE SKIP LOCKED)`

	// clearLapsedMemberTimeoutSQL sets a passed timeout to NULL on at most $1
	// current members. Every check already compares the time, so this changes no
	// permission.
	clearLapsedMemberTimeoutSQL = `
		UPDATE server_members SET timed_out_until = NULL
		WHERE (server_id, user_id) IN (
			SELECT server_id, user_id FROM server_members
			WHERE timed_out_until <= now()
			LIMIT $1
			FOR UPDATE SKIP LOCKED) AND timed_out_until <= now()`
)

// SweepLapsedKeptTimeouts removes kept server timeouts that have passed
// (migration 000213). A member who never rejoins never reaches restore, which
// is the only other place that drops one. It first deletes kept rows that hold
// only a passed timeout, then sets a passed timeout to NULL on kept rows that
// still hold a flag. It reports how many rows it deleted or changed, on an
// error too.
//
// Each statement runs in batches of keptTimeoutSweepBatchSize, each batch one
// statement on the pool and so its own commit, until a batch comes up short or
// ctx ends. It locks only kept rows and skips a row another transaction holds,
// so it never waits on, or deadlocks with, a removal, a restore or a parent
// cascade. The next pass takes a skipped row. A child-side DELETE, and an
// UPDATE that leaves the FK columns unchanged, run no FK check.
func SweepLapsedKeptTimeouts(ctx context.Context, db *sql.DB) (int64, error) {
	deleted, err := sweepKeptTimeoutBatches(ctx, db, deleteLapsedTimeoutOnlySQL)
	if err != nil {
		return deleted, fmt.Errorf("sweep lapsed kept timeouts: delete timeout-only rows: %w", err)
	}
	cleared, err := sweepKeptTimeoutBatches(ctx, db, clearLapsedFlaggedTimeoutSQL)
	if err != nil {
		return deleted + cleared, fmt.Errorf("sweep lapsed kept timeouts: clear flagged rows: %w", err)
	}
	return deleted + cleared, nil
}

// SweepLapsedTimeouts is SweepLapsedKeptTimeouts plus the passed timeouts of
// current members.
func SweepLapsedTimeouts(ctx context.Context, db *sql.DB) (int64, error) {
	kept, err := SweepLapsedKeptTimeouts(ctx, db)
	if err != nil {
		return kept, err
	}
	members, err := sweepKeptTimeoutBatches(ctx, db, clearLapsedMemberTimeoutSQL)
	if err != nil {
		return kept + members, fmt.Errorf("sweep lapsed member timeouts: %w", err)
	}
	return kept + members, nil
}

// OverdueTimeouts counts the timeouts SweepLapsedTimeouts should have removed,
// and how long ago the oldest passed.
func OverdueTimeouts(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	if err := db.QueryRowContext(ctx, `
		SELECT count(*), COALESCE(extract(epoch FROM now() - min(timed_out_until)), 0) FROM (
			SELECT timed_out_until FROM server_members WHERE timed_out_until <= now()
			UNION ALL
			SELECT timed_out_until FROM departed_server_member_sanctions WHERE timed_out_until <= now()
		) lapsed`).Scan(&count, &seconds); err != nil {
		return 0, 0, fmt.Errorf("count lapsed timeouts: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}

// sweepKeptTimeoutBatches runs batchSQL until a batch comes up short or ctx
// ends, and reports how many rows the committed batches touched.
func sweepKeptTimeoutBatches(ctx context.Context, db *sql.DB, batchSQL string) (int64, error) {
	var drained int64
	for {
		if err := ctx.Err(); err != nil {
			return drained, fmt.Errorf("context: %w", err)
		}
		res, err := db.ExecContext(ctx, batchSQL, keptTimeoutSweepBatchSize)
		if err != nil {
			return drained, fmt.Errorf("batch: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return drained, fmt.Errorf("rows affected: %w", err)
		}
		drained += n
		if n < keptTimeoutSweepBatchSize {
			return drained, nil
		}
	}
}
