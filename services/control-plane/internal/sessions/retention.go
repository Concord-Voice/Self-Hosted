package sessions

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const (
	// exactSignalLimit is how long after revocation a session keeps its machine
	// ID and full address. The last comparison that reads them on a revoked
	// session is the recovery-responder check in internal/devicerecovery, for as
	// long as an access token can name the session (auth.AccessTokenTTL, 15
	// minutes). Grace recovery in internal/auth needs them for 30 seconds.
	exactSignalLimit = time.Hour
	// pastSessionView is how long after revocation a session stays in the
	// account holder's list, and so keeps what only that list shows.
	pastSessionView = 30 * 24 * time.Hour
	// reuseEvidenceLimit is how long after revocation the hourly cleanup deletes
	// the row. Until then it holds the token hash, the lineage and its dates.
	reuseEvidenceLimit = 90 * 24 * time.Hour

	retentionBatchSize = 1000
)

const (
	// reduceSignalsSQL keeps the network that maskIPAddress shows, so the list
	// reads the same before and after.
	reduceSignalsSQL = `
		UPDATE refresh_tokens SET machine_id = NULL,
			ip_address = network(set_masklen(ip_address, CASE family(ip_address) WHEN 4 THEN 24 ELSE 48 END))::inet
		WHERE id IN (
			SELECT id FROM refresh_tokens
			WHERE revoked_at <= now() - make_interval(secs => $2)
			  AND (machine_id IS NOT NULL OR masklen(ip_address) > CASE family(ip_address) WHEN 4 THEN 24 ELSE 48 END)
			LIMIT $1
			FOR UPDATE SKIP LOCKED)`

	endPastViewSQL = `
		UPDATE refresh_tokens SET device_name = NULL, ip_address = NULL, user_agent = NULL,
			machine_id = NULL, created_at = NULL, last_used_at = NULL
		WHERE id IN (
			SELECT id FROM refresh_tokens
			WHERE revoked_at <= now() - make_interval(secs => $2)
			  AND num_nonnulls(device_name, ip_address, user_agent, machine_id, created_at, last_used_at) > 0
			LIMIT $1
			FOR UPDATE SKIP LOCKED)`

	overdueSQL = `
		SELECT count(*), COALESCE(max(overdue), 0) FROM (
			SELECT extract(epoch FROM now() - revoked_at) - CASE
				WHEN revoked_at <= now() - make_interval(secs => $1)
				 AND (machine_id IS NOT NULL OR masklen(ip_address) > CASE family(ip_address) WHEN 4 THEN 24 ELSE 48 END) THEN $1
				WHEN revoked_at <= now() - make_interval(secs => $2)
				 AND num_nonnulls(device_name, ip_address, user_agent, created_at, last_used_at) > 0 THEN $2
				WHEN revoked_at <= now() - make_interval(secs => $3) THEN $3
			END AS overdue
			FROM refresh_tokens WHERE revoked_at IS NOT NULL) due
		WHERE overdue IS NOT NULL`
)

// SweepRevokedSignals removes what a revoked session no longer needs: the
// machine ID and the full address after exactSignalLimit, and everything that
// only the past-session list shows after pastSessionView. It reports how many
// rows it changed, on an error too. It never touches the token hash, the
// lineage, the expiry or the revocation time, so reuse detection and
// login-family retirement see the same rows.
//
// Each batch is its own commit and skips a row that a request holds. Both
// limits count from revoked_at, so a retry or a restart extends neither.
func SweepRevokedSignals(ctx context.Context, db *sql.DB) (changed int64, err error) {
	for _, step := range []struct {
		name, query string
		limit       time.Duration
	}{
		{"end past-session view", endPastViewSQL, pastSessionView},
		{"reduce exact signals", reduceSignalsSQL, exactSignalLimit},
	} {
		for n := int64(retentionBatchSize); n == retentionBatchSize; {
			res, err := db.ExecContext(ctx, step.query, retentionBatchSize, step.limit.Seconds())
			if err != nil {
				return changed, fmt.Errorf("%s: %w", step.name, err)
			}
			if n, err = res.RowsAffected(); err != nil {
				return changed, fmt.Errorf("%s: rows affected: %w", step.name, err)
			}
			changed += n
		}
	}
	return changed, nil
}

// OverdueRevokedSignals counts the revoked sessions that still hold something
// past its limit, the 90-day row limit included, and how late the oldest is.
func OverdueRevokedSignals(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	err = db.QueryRowContext(ctx, overdueSQL,
		exactSignalLimit.Seconds(), pastSessionView.Seconds(), reuseEvidenceLimit.Seconds()).Scan(&count, &seconds)
	if err != nil {
		return 0, 0, fmt.Errorf("count overdue session signals: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}
