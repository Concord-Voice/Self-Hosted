package memberactivity

import (
	"context"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestConfigRequiresExplicitSingleWriterOptIn(t *testing.T) {
	for _, value := range []string{"", "false", "1", "TRUE", " true ", "true"} {
		t.Setenv("CONCORD_MEMBER_ACTIVITY_SINGLE_WRITER_PRUNING_ENABLED", value)
		require.Equal(t, value == "true", ConfigFromEnv().SingleWriterPruningEnabled, "value %q", value)
	}
}

func TestServiceLifecycleRequiresBothWriters(t *testing.T) {
	ctx := t.Context()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	cfg := Config{SingleWriterPruningEnabled: true}
	require.ErrorIs(t, NewService(nil).Start(ctx), errUnavailable)

	db, _ := testdb.SetupTestDB(t)
	s := NewService(db)
	require.ErrorIs(t, s.Start(canceled), context.Canceled)
	require.ErrorIs(t, s.EnableBasis(ctx, BasisVisibleOnline), errUnavailable)
	require.NoError(t, s.Start(ctx))
	t.Cleanup(func() { require.NoError(t, s.Stop(context.Background())) })
	require.ErrorIs(t, s.Start(ctx), errUnavailable)
	require.ErrorIs(t, s.EnableBasis(ctx, "unknown"), errUnavailable)
	require.ErrorIs(t, s.EnableBasis(canceled, BasisServerActivity), errUnavailable)
	require.NoError(t, s.EnableBasis(ctx, BasisVisibleOnline))
	require.ErrorIs(t, s.EnablePruning(ctx, cfg), errUnavailable)
	require.NoError(t, s.EnableBasis(ctx, BasisServerActivity))
	require.NoError(t, s.EnablePruning(ctx, Config{}))
	require.False(t, s.PruningReady(BasisVisibleOnline))
	require.ErrorIs(t, s.EnablePruning(canceled, cfg), context.Canceled)
	require.NoError(t, s.EnablePruning(ctx, cfg))
	require.ErrorIs(t, s.EnablePruning(ctx, cfg), errUnavailable)
	require.True(t, s.PruningReady(BasisServerActivity))

	require.NoError(t, s.Stop(ctx))
	require.False(t, s.PruningReady(BasisServerActivity))
	require.Nil(t, s.lease)
	require.Zero(t, db.Stats().InUse, "shutdown must release the dedicated connection")
	require.NoError(t, s.Stop(ctx))

	// Hold the worker at its final release so the canceled caller wins
	// deterministically. The worker must still finish after Stop returns.
	require.NoError(t, s.Start(ctx))
	s.leaseMu.Lock()
	err := s.Stop(canceled)
	s.leaseMu.Unlock()
	require.ErrorIs(t, err, context.Canceled)
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop after the canceled wait")
	}
}

// Drive each worker step synchronously so a background flush cannot race
// the queue and lease assertions.
func steppedService(t *testing.T) *Service {
	t.Helper()
	db, _ := testdb.SetupTestDB(t)
	s := NewService(db)
	s.cancel = func() {}
	t.Cleanup(s.release)
	require.NoError(t, s.EnableBasis(t.Context(), BasisVisibleOnline))
	require.NoError(t, s.EnableBasis(t.Context(), BasisServerActivity))
	require.NoError(t, s.EnablePruning(t.Context(), Config{SingleWriterPruningEnabled: true}))
	return s
}

func TestQueueOverflowPreservesUpdatesAndSuspendsPruning(t *testing.T) {
	s := steppedService(t)
	id, extra := uuid.New(), uuid.New()
	at := time.Now().UTC()
	s.RecordVisible(uuid.Nil, at)
	s.RecordVisible(id, time.Time{})
	require.Empty(t, s.pending)

	s.RecordVisible(id, at)
	for i := 1; i < queueLimit; i++ {
		s.RecordVisible(uuid.New(), at)
	}
	later := at.Add(time.Second)
	s.RecordVisible(id, later)
	s.RecordVisible(id, at)
	require.Equal(t, later, s.pending[id], "a full queue must still coalesce newer observations")
	require.True(t, s.PruningReady(BasisVisibleOnline))

	s.RecordVisible(extra, later)
	require.False(t, s.VisibleObservationPending(extra))
	require.Len(t, s.pending, queueLimit)
	require.False(t, s.PruningReady(BasisVisibleOnline))
}

func TestFlushFailureRequiresNewVisibleCoverage(t *testing.T) {
	s := steppedService(t)
	ctx := t.Context()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	generation := func(basis Basis) int64 {
		t.Helper()
		var result int64
		require.NoError(t, s.db.QueryRowContext(ctx, `SELECT generation FROM member_activity_coverage WHERE basis=$1`, basis).Scan(&result))
		return result
	}
	visible, server := generation(BasisVisibleOnline), generation(BasisServerActivity)
	id := uuid.New()
	s.RecordVisible(id, time.Now())
	s.flush(canceled)
	require.True(t, s.VisibleObservationPending(id))
	require.False(t, s.PruningReady(BasisVisibleOnline))

	s.flush(ctx)
	require.False(t, s.VisibleObservationPending(id))
	require.False(t, s.PruningReady(BasisVisibleOnline), "retry cannot certify a gap in coverage")
	s.refresh(ctx)
	require.True(t, s.PruningReady(BasisVisibleOnline))
	require.Equal(t, visible+1, generation(BasisVisibleOnline))
	require.Equal(t, server, generation(BasisServerActivity))
	s.refresh(ctx)
	require.Equal(t, visible+1, generation(BasisVisibleOnline), "the gap must only reset coverage once")
}

func TestReplicaInvalidationForcesLeaseHolderToStepDown(t *testing.T) {
	s := steppedService(t)
	ctx := t.Context()
	replica := NewService(s.db)
	replica.refresh(ctx)
	s.refresh(ctx)
	require.False(t, s.PruningReady(BasisVisibleOnline))
	require.False(t, s.PruningReady(BasisServerActivity))
	require.Nil(t, s.lease)
	require.Zero(t, s.db.Stats().InUse)
}

func TestCanceledRenewalWithdrawsReadiness(t *testing.T) {
	s := steppedService(t)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	s.refresh(canceled)
	require.False(t, s.PruningReady(BasisVisibleOnline), "failed lease renewal must withdraw readiness")
	require.Nil(t, s.lease)
}

func TestExpireKeepsLivePreviewsAndRecentReceipts(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	ctx := t.Context()
	owner, server := testdb.CreateUser(t, db), uuid.New()
	_, err := db.ExecContext(ctx, `INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Activity cleanup', $2)`, server, owner)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO member_prune_previews
        (server_id, actor_id, session_id, basis, period, cutoff, generation, created_at, expires_at, confirmed_at, selection)
        SELECT $1, $2, label, 'visible_online', '7d', created - interval '7 days', 1, created, created + interval '5 minutes',
               CASE WHEN confirmed THEN created + interval '1 minute' END,
               CASE WHEN confirmed THEN jsonb_build_array($2::uuid) END
        FROM (VALUES
            ('active', now(), false),
            ('expired', now() - interval '1 hour', false),
            ('recent', now() - interval '23 hours', true),
            ('old', now() - interval '25 hours', true)
        ) AS fixtures(label, created, confirmed)`, server, owner)
	require.NoError(t, err)

	NewService(db).expire(ctx)
	var remaining string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT string_agg(session_id, ',' ORDER BY session_id)
        FROM member_prune_previews WHERE server_id=$1`, server).Scan(&remaining))
	require.Equal(t, "active,recent", remaining)
}
