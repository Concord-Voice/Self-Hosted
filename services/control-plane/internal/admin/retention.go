package admin

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const auditExpiryBatch = 1000

// SweepExpiredAudit removes admin and moderation audit records 45 days after
// their event. The runtime cannot delete audit rows: expire_audit_records
// (migration 000296) decides what has expired. It reports how many rows went,
// on an error too.
func SweepExpiredAudit(ctx context.Context, db *sql.DB) (changed int64, err error) {
	for {
		var n int64
		if err := db.QueryRowContext(ctx, `SELECT public.expire_audit_records($1)`, auditExpiryBatch).Scan(&n); err != nil {
			return changed, fmt.Errorf("expire audit records: %w", err)
		}
		if n == 0 {
			return changed, nil
		}
		changed += n
	}
}

// OverdueAudit counts the audit records past 45 days, and how late the oldest is.
func OverdueAudit(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	if err := db.QueryRowContext(ctx, `
		SELECT count(*), COALESCE(extract(epoch FROM now() - min(at)), 0) FROM (
			SELECT ts + interval '1080 hours' AS at FROM admin_audit_log WHERE ts <= now() - interval '1080 hours'
			UNION ALL
			-- A row without a time is overdue at once. It counts as one day late.
			SELECT COALESCE(created_at + interval '1080 hours', now() - interval '1 day') FROM audit_log
			WHERE created_at <= now() - interval '1080 hours' OR created_at IS NULL
		) due`).Scan(&count, &seconds); err != nil {
		return 0, 0, fmt.Errorf("count overdue audit records: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}
