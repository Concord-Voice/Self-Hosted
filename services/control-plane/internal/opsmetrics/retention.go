package opsmetrics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// SweepExpired enforces both limits without the collector (#888), which stops
// when an operator turns metrics off and keeps raw samples while a rollup
// fails. It rolls up what it can, then removes expired rows either way.
func SweepExpired(ctx context.Context, db *sql.DB) (changed int64, err error) {
	now := time.Now().UTC()
	// Its own time limit, so that a slow rollup leaves time for both deletes.
	rollupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	_, rollupErr := db.ExecContext(rollupCtx, rollupSQL, completedHour(now))
	cancel()
	if rollupErr != nil {
		rollupErr = fmt.Errorf("roll up operations metrics: %w", rollupErr)
	}
	raw, rawErr := deleteBefore(ctx, db, pruneRawSQL, now.Add(-rawSampleRetention))
	hourly, hourlyErr := deleteBefore(ctx, db, pruneRollupSQL, now.Add(-rollupRetention))
	return raw + hourly, errors.Join(rollupErr, rawErr, hourlyErr)
}

func deleteBefore(ctx context.Context, db *sql.DB, query string, before time.Time) (int64, error) {
	res, err := db.ExecContext(ctx, query, before)
	if err != nil {
		return 0, fmt.Errorf("delete expired operations metrics: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete expired operations metrics: rows affected: %w", err)
	}
	return n, nil
}

// OverdueMetrics counts what SweepExpired should have deleted, and how far the
// oldest row is past its limit.
func OverdueMetrics(ctx context.Context, db *sql.DB) (count int64, oldest time.Duration, err error) {
	var seconds float64
	if err := db.QueryRowContext(ctx, `
		SELECT count(*), COALESCE(extract(epoch FROM now() - min(due)), 0) FROM (
			SELECT ts + interval '24 hours' AS due FROM ops_metric_samples
			UNION ALL
			SELECT bucket_start + interval '192 hours' FROM ops_metric_rollups
		) AS metrics WHERE due < now()`).Scan(&count, &seconds); err != nil {
		return 0, 0, fmt.Errorf("count overdue operations metrics: %w", err)
	}
	return count, time.Duration(seconds * float64(time.Second)), nil
}
