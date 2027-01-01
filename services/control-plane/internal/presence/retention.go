package presence

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const (
	// offlineFenceLife is how long an offline fence stays after the disconnect it
	// records. It only has to outlive a visible status that Redis kept because the
	// disconnect write failed. That status expires after StatusTTL, and only a
	// connected user's hub renews it. The hub itself hides a user who stays
	// connected but is held offline, with or without the fence.
	offlineFenceLife = time.Hour
	// clearLag is how long a pending clear may wait before it counts as overdue.
	clearLag = time.Hour
	// historyLag covers the daily history cleanup and its retry.
	historyLag = 25 * time.Hour

	fenceBatch = 1000
)

const (
	dropFencesSQL = `
		DELETE FROM presence_offline_fences WHERE user_id IN (
			SELECT user_id FROM presence_offline_fences
			WHERE offline_at <= now() - make_interval(secs => $2)
			LIMIT $1 FOR UPDATE SKIP LOCKED)`

	overdueFencesSQL = `
		SELECT count(*), COALESCE(extract(epoch FROM now() - min(offline_at)) - $1, 0)
		FROM presence_offline_fences WHERE offline_at <= now() - make_interval(secs => $1)`

	overdueClearsSQL = `
		SELECT count(*), COALESCE(extract(epoch FROM now() - min(created_at)) - $1, 0) FROM (
			SELECT created_at FROM presence_active_pending_plans
			UNION ALL
			SELECT created_at FROM presence_settings_pending_operations) pending
		WHERE created_at <= now() - make_interval(secs => $1)`

	overdueHistorySQL = `
		SELECT count(*), COALESCE(extract(epoch FROM now() - min(expires_at)) - $1, 0)
		FROM presence_history WHERE expires_at <= now() - make_interval(secs => $1)`
)

// SweepOfflineFences deletes the offline fence of a user who disconnected more
// than offlineFenceLife ago. Without it the row says when an account was last
// connected, for as long as the account stays away.
func SweepOfflineFences(ctx context.Context, db *sql.DB) (changed int64, err error) {
	for n := int64(fenceBatch); n == fenceBatch; changed += n {
		res, err := db.ExecContext(ctx, dropFencesSQL, fenceBatch, offlineFenceLife.Seconds())
		if err != nil {
			return changed, fmt.Errorf("drop offline fences: %w", err)
		}
		if n, err = res.RowsAffected(); err != nil {
			return changed, fmt.Errorf("drop offline fences: rows affected: %w", err)
		}
	}
	return changed, nil
}

// OverdueOfflineFences counts fences past their limit, and how late the oldest is.
func OverdueOfflineFences(ctx context.Context, db *sql.DB) (int64, time.Duration, error) {
	return overdue(ctx, db, overdueFencesSQL, offlineFenceLife)
}

// OverdueClears counts pending clears that no reconciler has settled. It never
// deletes one: the row is the proof that a viewer may still see old activity.
func OverdueClears(ctx context.Context, db *sql.DB) (int64, time.Duration, error) {
	return overdue(ctx, db, overdueClearsSQL, clearLag)
}

// OverdueHistory counts expired activity history that the daily cleanup missed.
func OverdueHistory(ctx context.Context, db *sql.DB) (int64, time.Duration, error) {
	return overdue(ctx, db, overdueHistorySQL, historyLag)
}

func overdue(ctx context.Context, db *sql.DB, query string, limit time.Duration) (count int64, oldest time.Duration, err error) {
	var seconds float64
	if err := db.QueryRowContext(ctx, query, limit.Seconds()).Scan(&count, &seconds); err != nil {
		return 0, 0, fmt.Errorf("count overdue presence records: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}
