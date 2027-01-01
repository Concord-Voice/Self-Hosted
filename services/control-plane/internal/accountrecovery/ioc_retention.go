package accountrecovery

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// iocBatch is how many rows one call of expire_account_recovery_iocs deletes at most.
const iocBatch = 1000

// SweepExpiredIOCs deletes reports past their deadline. The runtime cannot
// delete a row itself, so the database decides which have ended (000309).
func SweepExpiredIOCs(ctx context.Context, db *sql.DB) (changed int64, err error) {
	for n := int64(iocBatch); n == iocBatch; changed += n {
		if err := db.QueryRowContext(ctx, `SELECT public.expire_account_recovery_iocs()`).Scan(&n); err != nil {
			return changed, fmt.Errorf("accountrecovery: sweep expired iocs: %w", err)
		}
	}
	return changed, nil
}

// OverdueIOCs counts reports past their deadline, and how late the oldest is.
func OverdueIOCs(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	if err := db.QueryRowContext(ctx, `
		SELECT count(*), LEAST(COALESCE(extract(epoch FROM now() - min(expires_at)), 0), 9e9)
		FROM account_recovery_iocs WHERE expires_at <= now()`).Scan(&count, &seconds); err != nil {
		return 0, 0, fmt.Errorf("accountrecovery: count overdue iocs: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}
