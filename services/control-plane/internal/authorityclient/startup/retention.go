package startup

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// answeredLimit is how long an answered request stays. expire_authority_requests
// (migration 000308) applies the same 30 days.
const answeredLimit = 30 * 24 * time.Hour

// answeredBatch is how many rows one call of that function deletes at most.
const answeredBatch = 1000

// SweepAnswered deletes requests that the authority answered 30 days ago. The
// runtime cannot delete a row itself, so the database decides which have ended.
func SweepAnswered(ctx context.Context, db *sql.DB) (changed int64, err error) {
	for n := int64(answeredBatch); n == answeredBatch; changed += n {
		if err := db.QueryRowContext(ctx, `SELECT public.expire_authority_requests()`).Scan(&n); err != nil {
			return changed, fmt.Errorf("authority: delete answered requests: %w", err)
		}
	}
	return changed, nil
}

// OverdueRequests counts requests older than the limit, and how late the oldest
// is. It includes what the sweep must keep: a request the authority never
// answered, and an answer that its enrollment still waits for.
func OverdueRequests(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	if err := db.QueryRowContext(ctx, `
		SELECT count(*), COALESCE(extract(epoch FROM now() - min(GREATEST(created_at, resolved_at))) - $1, 0)
		FROM authority_outbox
		WHERE GREATEST(created_at, resolved_at) <= now() - make_interval(secs => $1)`,
		answeredLimit.Seconds()).Scan(&count, &seconds); err != nil {
		return 0, 0, fmt.Errorf("authority: count overdue requests: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}
