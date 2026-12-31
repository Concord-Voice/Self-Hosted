package voicecommand

import (
	"context"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func storedSequences(t *testing.T, r *Repository) (sequences []int64) {
	t.Helper()
	rows, err := r.DB.Query(`SELECT sequence FROM voice_command_outbox ORDER BY sequence`)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var n int64
		require.NoError(t, rows.Scan(&n))
		sequences = append(sequences, n)
	}
	require.NoError(t, rows.Err())
	return sequences
}

func sweepRetired(t *testing.T, r *Repository) int64 {
	t.Helper()
	n, err := SweepRetired(t.Context(), r.DB)
	require.NoError(t, err)
	return n
}

// Nothing goes at the acknowledgement or at the prepared proof. The rows go
// after the broker removal is recorded, and only up to the recorded sequence.
func TestSweepRetired_DeletesOnlyTheRecordedPrefix(t *testing.T) {
	db, repository, receipt := retirementFixture(t, 7, 5)
	assert.Zero(t, sweepRetired(t, repository), "acknowledgement alone deletes nothing")

	intent := retirementPrepare(t, repository, receipt, 3)
	assert.Zero(t, sweepRetired(t, repository), "a prepared proof deletes nothing")
	assert.Equal(t, []int64{1, 2, 3, 4, 5, 6, 7}, storedSequences(t, repository))

	require.NoError(t, repository.CompleteRetirement(t.Context(), intent))
	assert.EqualValues(t, 3, sweepRetired(t, repository))
	assert.Equal(t, []int64{4, 5, 6, 7}, storedSequences(t, repository), "unacknowledged, last published and unpublished commands stay")
	assert.Zero(t, sweepRetired(t, repository))

	// A restarted worker reads the same checkpoint and predecessor, and a lost
	// completion receipt still resolves.
	restarted := NewRepository(db)
	state, err := restarted.ReadRetirement(t.Context())
	require.NoError(t, err)
	assert.EqualValues(t, 3, state.RetiredThrough)
	_, err = restarted.Published(t.Context(), 5)
	require.NoError(t, err)
	require.NoError(t, restarted.CompleteRetirement(t.Context(), intent))
	assert.True(t, retirementCompleted(t, db, intent.ID))

	next := retirementPrepare(t, restarted, receipt, 5)
	assert.EqualValues(t, 3, next.From)
	require.NoError(t, restarted.CompleteRetirement(t.Context(), next))
	assert.EqualValues(t, 1, sweepRetired(t, restarted))
	assert.Equal(t, []int64{5, 6, 7}, storedSequences(t, restarted), "the last published command is always kept")
}

// The first pass after an update meets the whole history of the server.
func TestSweepRetired_DrainsABacklogInBatches(t *testing.T) {
	_, repository, receipt := retirementFixture(t, 2*retiredBatchSize+10, 2*retiredBatchSize+10)
	require.NoError(t, repository.CompleteRetirement(t.Context(), retirementPrepare(t, repository, receipt, 2*retiredBatchSize+5)))
	assert.EqualValues(t, 2*retiredBatchSize+5, sweepRetired(t, repository))
	assert.Len(t, storedSequences(t, repository), 5)
}

// A stalled command is reported at any age and never dropped.
func TestOverdueCommands_CountsStalledWorkAndKeepsIt(t *testing.T) {
	db, repository, receipt := retirementFixture(t, 4, 3)
	age := func() {
		t.Helper()
		_, err := testdb.AdminDB(t).Exec(`BEGIN;
			ALTER TABLE voice_command_outbox DISABLE TRIGGER protect_voice_command_outbox_envelope;
			UPDATE voice_command_outbox SET created_at = clock_timestamp() - interval '46 days';
			ALTER TABLE voice_command_outbox ENABLE TRIGGER protect_voice_command_outbox_envelope;
			COMMIT`)
		require.NoError(t, err)
	}
	count, oldest, err := OverdueCommands(t.Context(), db)
	require.NoError(t, err)
	assert.Zero(t, count)
	assert.Zero(t, oldest)

	age()
	assert.Zero(t, sweepRetired(t, repository), "age alone deletes nothing")
	count, oldest, err = OverdueCommands(t.Context(), db)
	require.NoError(t, err)
	assert.EqualValues(t, 3, count, "two unacknowledged and one unpublished; the last published command is not counted")
	assert.InDelta(t, (46*24*time.Hour - stalledAfter).Hours(), oldest.Hours(), 0.1)

	require.NoError(t, repository.CompleteRetirement(t.Context(), retirementPrepare(t, repository, receipt, 3)))
	assert.EqualValues(t, 2, sweepRetired(t, repository), "late acknowledgement releases them at once")
	count, _, err = OverdueCommands(t.Context(), db)
	require.NoError(t, err)
	assert.EqualValues(t, 1, count)
}

func TestSweepRetired_ReportsAFailure(t *testing.T) {
	db, _, _ := retirementFixture(t, 1, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := SweepRetired(ctx, db)
	assert.ErrorIs(t, err, context.Canceled)
	_, _, err = OverdueCommands(ctx, db)
	assert.ErrorIs(t, err, context.Canceled)
}
