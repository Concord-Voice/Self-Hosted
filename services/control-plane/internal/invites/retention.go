package invites

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const endedBatch = 1000

// ended lists community records that serve nothing after their own end. until
// is the end, where the row holds one. ended is the full test: a revoked or
// used-up code has no end time and goes at the next pass.
//
// The server audit log keeps its own record of a transfer.
var ended = []struct{ table, key, until, ended, also string }{
	{"server_invites", "id", "expires_at", codeEnded, holdEndedCode},
	{"friend_codes", "id", "expires_at", codeEnded, ""},
	// 24 hours is ownership.reversalWindowDuration.
	{
		"ownership_transfers", "id",
		"COALESCE(reversed_at, cancelled_at, completed_at + interval '24 hours')",
		"status <> 'pending' AND COALESCE(reversed_at, cancelled_at, completed_at + interval '24 hours') <= now()",
		"",
	},
	{"server_vanity_invite_holdbacks", "slug", "held_until", "held_until <= now()", ""},
	{
		"server_vanity_invites", "server_id",
		"GREATEST(updated_at, cooldown_until)",
		"slug IS NULL AND GREATEST(updated_at, cooldown_until) <= now()",
		"",
	},
}

// codeEnded is the opposite of inviteUsable.
const codeEnded = "(is_revoked OR expires_at <= now() OR (max_uses <> 0 AND use_count >= max_uses))"

// holdEndedCode reserves the code of a deleted invite for 45 days. A dead code
// used to stay taken for good. Without a reservation, another server could take
// the lower-cased code at once and receive everyone who still follows the old
// link. It names no server: a foreign key check on a server that is being
// deleted could deadlock.
const holdEndedCode = `, held AS (
			INSERT INTO server_vanity_invite_holdbacks (slug, held_until, reason)
			SELECT DISTINCT lower(code), now() + interval '1080 hours', 'deleted' FROM gone
			WHERE lower(code) ~ '^[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])$' AND code !~ '--'
			ON CONFLICT (slug) DO UPDATE SET
				held_until = GREATEST(server_vanity_invite_holdbacks.held_until, EXCLUDED.held_until))`

// SweepEnded deletes ended invites, friend codes, ownership transfers and
// vanity reservations. A row that another transaction holds waits for the next
// pass.
func SweepEnded(ctx context.Context, db *sql.DB) (changed int64, err error) {
	for _, e := range ended {
		// #nosec G202 -- every part is a constant above.
		query := `WITH gone AS (
			SELECT * FROM ` + e.table + ` WHERE ` + e.ended + `
			LIMIT $1 FOR UPDATE SKIP LOCKED)` + e.also + `
			DELETE FROM ` + e.table + ` WHERE ` + e.key + ` IN (SELECT ` + e.key + ` FROM gone)`
		for n := int64(endedBatch); n == endedBatch; changed += n {
			res, err := db.ExecContext(ctx, query, endedBatch)
			if err != nil {
				return changed, fmt.Errorf("delete ended %s: %w", e.table, err)
			}
			if n, err = res.RowsAffected(); err != nil {
				return changed, fmt.Errorf("delete ended %s: rows affected: %w", e.table, err)
			}
		}
	}
	return changed, nil
}

// OverdueEnded counts what SweepEnded should have deleted, and how long ago the
// oldest ended. A code without an end time counts but adds no age.
func OverdueEnded(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	for _, e := range ended {
		var n int64
		var seconds float64
		// #nosec G202 -- every part is a constant above.
		if err := db.QueryRowContext(ctx, `
			SELECT count(*), COALESCE(extract(epoch FROM now() - min(`+e.until+`)), 0)
			FROM `+e.table+` WHERE `+e.ended).Scan(&n, &seconds); err != nil {
			return 0, 0, fmt.Errorf("count ended %s: %w", e.table, err)
		}
		count += n
		oldest = max(oldest, time.Duration(seconds*float64(time.Second)))
	}
	return count, oldest, nil
}

// OverdueTransfers counts transfers whose waiting time passed but that did not
// complete, for example because the recipient left. Only the owner may cancel
// one, so nothing sweeps it.
func OverdueTransfers(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	if err := db.QueryRowContext(ctx, `
		SELECT count(*), COALESCE(extract(epoch FROM now() - min(expires_at)), 0)
		FROM ownership_transfers WHERE status = 'pending' AND expires_at <= now()`).Scan(&count, &seconds); err != nil {
		return 0, 0, fmt.Errorf("count overdue transfers: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}
