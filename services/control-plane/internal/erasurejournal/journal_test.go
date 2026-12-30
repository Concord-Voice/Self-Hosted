package erasurejournal

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Simulates a separate, trusted commit history which survives loss of the
// application database. The expected outcomes are driven by the fixture.
type independentHistory struct {
	tip int64
	log map[int64]Event
}

func (w *independentHistory) Tip(context.Context, uuid.UUID, uuid.UUID) (int64, error) {
	return w.tip, nil
}
func (w *independentHistory) Register(_ context.Context, e Event) error {
	if w.tip+1 != e.Revision {
		return ErrCoverage
	}
	w.tip++
	return nil
}
func (w *independentHistory) Outcome(_ context.Context, e Event) (Event, error) {
	result, ok := w.log[e.Revision]
	if !ok {
		return Event{}, ErrCoverage
	}
	return result, nil
}

// FenceAbort records the abort: this history has a single writer.
func (w *independentHistory) FenceAbort(ctx context.Context, e Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := w.log[e.Revision]; ok || w.tip != e.Revision {
		return ErrCoverage
	}
	e.Aborted = true
	w.log[e.Revision] = e
	return nil
}

func fixture(t *testing.T) (*Journal, *independentHistory) {
	t.Helper()
	w := &independentHistory{log: make(map[int64]Event)}
	dir, err := os.MkdirTemp(t.TempDir(), "journal-")
	require.NoError(t, err)
	return &Journal{Directory: dir, Deployment: uuid.New(), Generation: uuid.New(), Witness: w}, w
}

func TestJournalMissingAckAndCrashRecovery(t *testing.T) {
	ctx := t.Context()
	j, w := fixture(t)
	op := uuid.New()
	a, err := j.Reserve(ctx, op, "admission", "keep_eligible", 0)
	require.NoError(t, err)
	_, err = j.Reserve(ctx, op, "content", "keep_eligible", 1)
	require.ErrorIs(t, err, ErrCoverage)
	_, err = j.Verify(ctx, 0)
	require.ErrorIs(t, err, ErrCoverage)
	// A lost client response leaves the external transaction witness intact.
	w.log[1] = a
	restarted := *j
	b, err := restarted.Reserve(ctx, op, "content", "keep_eligible", 1)
	require.NoError(t, err)
	b.Aborted = true
	w.log[2] = b
	c, err := restarted.Reserve(ctx, op, "content", "keep_eligible", 1)
	require.NoError(t, err)
	w.log[3] = c
	got, err := restarted.Verify(ctx, 0)
	require.NoError(t, err)
	require.Equal(t, []Event{a, b, c}, got)
	require.NoError(t, os.Remove(j.path(2)))
	got, err = restarted.Verify(ctx, 0)
	require.ErrorIs(t, err, ErrCoverage)
	require.Nil(t, got)
}

func TestJournalMissingTailAndConflictingIdentity(t *testing.T) {
	for _, mode := range []string{"tail", "truncated", "stream", "outcome", "malformed", "generation", "late-tip"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			j, w := fixture(t)
			a, err := j.Reserve(ctx, uuid.New(), "admission", "keep_eligible", 0)
			require.NoError(t, err)
			w.log[1] = a
			switch mode {
			case "tail":
				require.NoError(t, os.Remove(j.path(1)))
			case "truncated":
				require.NoError(t, os.Truncate(j.path(1), 4))
			case "stream":
				j.Deployment = uuid.New()
			case "outcome":
				a.OperationID = uuid.New()
				w.log[1] = a
			case "generation":
				j.Generation = uuid.New()
			case "malformed":
				require.NoError(t, os.WriteFile(j.path(1), []byte("{}{}"), 0600))
			case "late-tip":
				w.tip++
			}
			got, err := j.Verify(ctx, 0)
			require.ErrorIs(t, err, ErrCoverage)
			require.Nil(t, got)
		})
	}
}

func TestJournalInvalidOrMissingDependency(t *testing.T) {
	j, _ := fixture(t)
	ctx := t.Context()
	_, err := j.Reserve(ctx, uuid.Nil, "content", "keep_eligible", 1)
	require.ErrorIs(t, err, ErrCoverage)
	_, err = j.Reserve(ctx, uuid.New(), "unknown", "keep_eligible", 0)
	require.ErrorIs(t, err, ErrCoverage)
	_, err = j.Verify(ctx, 1)
	require.ErrorIs(t, err, ErrCoverage)
	j.Witness = nil
	_, err = j.Verify(ctx, 0)
	require.ErrorIs(t, err, ErrCoverage)
	require.ErrorIs(t, (Event{}).Record(ctx, nil), ErrCoverage)
}

func TestDisposalIntentRequiresExactEvidence(t *testing.T) {
	ctx := t.Context()
	j, w := fixture(t)
	op, obligation := uuid.New(), uuid.New()
	a, err := j.Reserve(ctx, op, "admission", "purge_authored", 0)
	require.NoError(t, err)
	w.log[1] = a
	_, err = j.Reserve(ctx, op, "disposal", a.Action, 1)
	require.ErrorIs(t, err, ErrCoverage)
	for _, tc := range []struct {
		id    uuid.UUID
		token int64
		state string
	}{
		{uuid.Nil, 1, "deleting"}, {obligation, 0, "retry"}, {obligation, 1, "done"},
	} {
		_, err = j.ReserveDisposal(ctx, op, a.Action, 1, tc.id, tc.token, tc.state)
		require.ErrorIs(t, err, ErrCoverage)
	}
	require.EqualValues(t, 1, w.tip)
	e, err := j.ReserveDisposal(ctx, op, a.Action, 1, obligation, 7, "deleting")
	require.NoError(t, err)
	require.ErrorIs(t, j.Committed(ctx, e), ErrCoverage)
	for _, change := range []func(*Event){
		func(r *Event) { r.ObligationID = uuid.New() },
		func(r *Event) { r.LeaseToken++ },
		func(r *Event) { r.Transition = "absent" },
	} {
		other := e
		change(&other)
		w.log[2] = other
		require.ErrorIs(t, j.Committed(ctx, e), ErrCoverage)
	}
	w.log[2] = e
	require.NoError(t, j.Committed(ctx, e))
}

// A slot whose writer never called Commit must not block later work, whatever
// ended the attempt. Once Commit was called, only the witness may settle it.
func TestRollbackFencesEverySlotThatNeverReachedCommit(t *testing.T) {
	for _, commitSent := range []bool{false, true} {
		j, _ := fixture(t)
		event, err := j.Reserve(t.Context(), uuid.New(), "admission", "keep_eligible", 0)
		require.NoError(t, err)
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		j.Rollback(cancelled, nil, event, commitSent)
		_, err = j.Reserve(t.Context(), uuid.New(), "admission", "keep_eligible", 0)
		if commitSent {
			require.ErrorIs(t, err, ErrCoverage)
			continue
		}
		require.NoError(t, err)
	}
}

func TestWitnessDecisionSurvivesRestartButCannotReplaceWitness(t *testing.T) {
	j, w := fixture(t)
	event, err := j.Reserve(t.Context(), uuid.New(), "admission", "keep_eligible", 0)
	require.NoError(t, err)
	w.log[1] = event
	require.NoError(t, j.Committed(t.Context(), event))
	restarted := *j
	require.FileExists(t, j.path(1)+".outcome")
	delete(w.log, 1)
	_, err = restarted.Verify(t.Context(), 0)
	require.ErrorIs(t, err, ErrCoverage)
	changed := event
	changed.Aborted = true
	w.log[1] = changed
	_, err = restarted.Verify(t.Context(), 0)
	require.ErrorIs(t, err, ErrCoverage)
	w.log[1] = event
	require.NoError(t, restarted.Committed(t.Context(), event))
	require.NoError(t, os.Truncate(j.path(1)+".outcome", 0))
	_, err = restarted.Verify(t.Context(), 0)
	require.ErrorIs(t, err, ErrCoverage)
}
