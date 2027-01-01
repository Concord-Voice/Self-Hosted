package opsmetrics

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExpiredMetricsEndWithoutTheCollector(t *testing.T) {
	db := setupOpsMetricsIntegrationDB(t)
	store := newOpsMetricsIntegrationStore(t, db)
	ctx := t.Context()
	now := time.Now().UTC()
	hour := now.Truncate(time.Hour)
	writeOpsMetricsIntegrationSample(t, store, now.Add(-25*time.Hour), 1)
	insertReaderSample(t, db, store.nodeID, MetricHostCPUPercent, now.Add(-23*time.Hour), 2)
	for _, age := range []time.Duration{8*24*time.Hour + time.Hour, 7 * 24 * time.Hour} {
		insertReaderRollup(t, db, store.nodeID, MetricHostCPUPercent, hour.Add(-age), 3, 3, 3, 3, 1)
	}
	samples := `SELECT COUNT(*) FROM ops_metric_samples`
	rollups := `SELECT COUNT(*) FROM ops_metric_rollups`

	// The read cutoff holds before anything is removed.
	reader, err := NewPostgresReader(db)
	require.NoError(t, err)
	buckets, err := reader.Series(ctx, store.nodeID, MetricHostCPUPercent, now.Add(-48*time.Hour), now)
	require.NoError(t, err)
	require.Len(t, buckets, 1)
	assert.Equal(t, 2.0, buckets[0].Last)

	overdue, oldest, err := OverdueMetrics(ctx, db)
	require.NoError(t, err)
	assert.Equal(t, int64(2), overdue)
	assert.InDelta(t, time.Hour, oldest, float64(time.Hour+time.Minute))

	// A rollup that fails cannot keep raw samples past their limit.
	_, err = db.ExecContext(ctx, `ALTER TABLE ops_metric_rollups ADD CONSTRAINT refuse CHECK (last_value <> 1)`)
	require.NoError(t, err)
	changed, err := SweepExpired(ctx, db)
	require.ErrorContains(t, err, "roll up")
	assert.Equal(t, int64(2), changed)
	assert.Equal(t, 1, opsMetricsIntegrationRowCount(t, db, samples))
	assert.Equal(t, 1, opsMetricsIntegrationRowCount(t, db, rollups))

	// A retry rolls up the rest and removes nothing early.
	changed, err = SweepExpired(ctx, db)
	require.NoError(t, err)
	assert.Zero(t, changed)
	assert.Equal(t, 1, opsMetricsIntegrationRowCount(t, db, samples))
	assert.Equal(t, 2, opsMetricsIntegrationRowCount(t, db, rollups))
	overdue, _, err = OverdueMetrics(ctx, db)
	require.NoError(t, err)
	assert.Zero(t, overdue)

	ended, cancel := context.WithCancel(ctx)
	cancel()
	_, err = SweepExpired(ended, db)
	require.Error(t, err)
	_, _, err = OverdueMetrics(ended, db)
	require.Error(t, err)
}
