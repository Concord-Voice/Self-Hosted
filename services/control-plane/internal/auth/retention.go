package auth

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const (
	// spentProofLag is how long a recovery request stays after its deadline, so
	// that a client that is still polling reads "expired" and not "not found".
	// expire_local_recovery_tokens (migration 000302) uses the same hour.
	spentProofLag = time.Hour

	proofBatch = 1000
)

// proofSweeps are the recovery stores that only their own deadline ended.
// Deleting a circle request deletes the shares that contacts sent for it.
var proofSweeps = []struct{ name, query string }{
	{"device recovery requests", `
		DELETE FROM recovery_requests WHERE id IN (
			SELECT id FROM recovery_requests
			WHERE expires_at <= now() - make_interval(secs => $2)
			LIMIT $1 FOR UPDATE SKIP LOCKED)`},
	{"recovery circle requests", `
		DELETE FROM recovery_circle_requests WHERE id IN (
			SELECT id FROM recovery_circle_requests
			WHERE expires_at <= now() - make_interval(secs => $2)
			LIMIT $1 FOR UPDATE SKIP LOCKED)`},
}

const overdueProofsSQL = `
	SELECT count(*), COALESCE(extract(epoch FROM now() - min(expires_at)) - $1, 0) FROM (
		SELECT expires_at FROM recovery_requests
		UNION ALL SELECT expires_at FROM recovery_circle_requests
		UNION ALL SELECT expires_at FROM local_recovery_tokens
		UNION ALL SELECT expires_at FROM pending_registrations
		UNION ALL SELECT expires_at FROM step_up_tokens) proofs
	WHERE expires_at <= now() - make_interval(secs => $1)`

// SweepSpentProofs deletes recovery proofs one hour after their own deadline,
// used or not. None of them authorizes anything after that deadline. The
// runtime cannot delete operator-issued tokens itself, so the database decides
// which of those have ended.
func SweepSpentProofs(ctx context.Context, db *sql.DB) (changed int64, err error) {
	for _, sweep := range proofSweeps {
		for n := int64(proofBatch); n == proofBatch; changed += n {
			res, err := db.ExecContext(ctx, sweep.query, proofBatch, spentProofLag.Seconds())
			if err != nil {
				return changed, fmt.Errorf("delete %s: %w", sweep.name, err)
			}
			if n, err = res.RowsAffected(); err != nil {
				return changed, fmt.Errorf("delete %s: rows affected: %w", sweep.name, err)
			}
		}
	}
	for n := int64(proofBatch); n == proofBatch; changed += n {
		if err := db.QueryRowContext(ctx, `SELECT public.expire_local_recovery_tokens()`).Scan(&n); err != nil {
			return changed, fmt.Errorf("delete operator recovery tokens: %w", err)
		}
	}
	return changed, nil
}

// OverdueProofs counts temporary proofs that storage still holds an hour after
// their deadline, and how late the oldest is. It includes pending registrations
// and step-up tokens, which other workers delete.
func OverdueProofs(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	if err := db.QueryRowContext(ctx, overdueProofsSQL, spentProofLag.Seconds()).Scan(&count, &seconds); err != nil {
		return 0, 0, fmt.Errorf("count overdue proofs: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}
