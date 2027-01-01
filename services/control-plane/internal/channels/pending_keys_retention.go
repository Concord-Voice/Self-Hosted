package channels

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const (
	// departedRequestLag keeps the sweep away from a join that is still running.
	departedRequestLag = time.Hour

	departedRequestBatch = 1000
)

// departedRequests finds key requests of accounts that are no longer in the
// server or the conversation. Leaving already deletes them, so this finds what
// an older release or a lost race left. A member's open request stays, however
// old: another member's device answers it when it is next online. The statements
// are written out, so that no SQL text is joined at run time.
var departedRequests = []struct{ table, sweep, late string }{
	{
		"pending_key_requests",
		`DELETE FROM pending_key_requests r WHERE r.id IN (
			SELECT r.id FROM pending_key_requests r
			WHERE r.created_at <= now() - make_interval(secs => $2) AND NOT EXISTS (
				SELECT 1 FROM channels c JOIN server_members m ON m.server_id = c.server_id
				WHERE c.id = r.channel_id AND m.user_id = r.user_id)
			LIMIT $1 FOR UPDATE OF r SKIP LOCKED) AND NOT EXISTS (
				SELECT 1 FROM channels c JOIN server_members m ON m.server_id = c.server_id
				WHERE c.id = r.channel_id AND m.user_id = r.user_id)`,
		`SELECT count(*), COALESCE(extract(epoch FROM now() - min(r.created_at)) - $1, 0) FROM pending_key_requests r
		WHERE r.created_at <= now() - make_interval(secs => $1) AND NOT EXISTS (
			SELECT 1 FROM channels c JOIN server_members m ON m.server_id = c.server_id
			WHERE c.id = r.channel_id AND m.user_id = r.user_id)`,
	},
	{
		"dm_pending_key_requests",
		`DELETE FROM dm_pending_key_requests r WHERE r.id IN (
			SELECT r.id FROM dm_pending_key_requests r
			WHERE r.created_at <= now() - make_interval(secs => $2) AND NOT EXISTS (
				SELECT 1 FROM dm_participants p
				WHERE p.conversation_id = r.conversation_id AND p.user_id = r.user_id)
			LIMIT $1 FOR UPDATE OF r SKIP LOCKED) AND NOT EXISTS (
				SELECT 1 FROM dm_participants p
				WHERE p.conversation_id = r.conversation_id AND p.user_id = r.user_id)`,
		`SELECT count(*), COALESCE(extract(epoch FROM now() - min(r.created_at)) - $1, 0) FROM dm_pending_key_requests r
		WHERE r.created_at <= now() - make_interval(secs => $1) AND NOT EXISTS (
			SELECT 1 FROM dm_participants p
			WHERE p.conversation_id = r.conversation_id AND p.user_id = r.user_id)`,
	},
}

// SweepDepartedKeyRequests deletes key requests of accounts that left. It never
// touches a wrapped key.
func SweepDepartedKeyRequests(ctx context.Context, db *sql.DB) (changed int64, err error) {
	for _, d := range departedRequests {
		for n := int64(departedRequestBatch); n == departedRequestBatch; changed += n {
			res, err := db.ExecContext(ctx, d.sweep, departedRequestBatch, departedRequestLag.Seconds())
			if err != nil {
				return changed, fmt.Errorf("delete departed %s: %w", d.table, err)
			}
			if n, err = res.RowsAffected(); err != nil {
				return changed, fmt.Errorf("delete departed %s: rows affected: %w", d.table, err)
			}
		}
	}
	return changed, nil
}

// OverdueDepartedKeyRequests counts what SweepDepartedKeyRequests should have
// deleted, and the age of the oldest beyond the lag.
func OverdueDepartedKeyRequests(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	for _, d := range departedRequests {
		var n int64
		var seconds float64
		if err := db.QueryRowContext(ctx, d.late, departedRequestLag.Seconds()).Scan(&n, &seconds); err != nil {
			return 0, 0, fmt.Errorf("count departed %s: %w", d.table, err)
		}
		count += n
		oldest = max(oldest, time.Duration(seconds*float64(time.Second)))
	}
	return count, oldest, nil
}
