package erasurerecovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurejournal"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

var errStore = errors.New("store unavailable")

// failNth fails the nth dependency call it sees, across every interface the
// lifecycle and verifier use.
type failNth struct{ left int }

func (f *failNth) err() error {
	f.left--
	if f.left == 0 {
		return errStore
	}
	return nil
}

type faultyEvidence struct {
	*memoryCopies
	*failNth
}

func (s faultyEvidence) Get(ctx context.Context, id uuid.UUID) (Copy, bool, error) {
	if err := s.err(); err != nil {
		return Copy{}, false, err
	}
	return s.memoryCopies.Get(ctx, id)
}
func (s faultyEvidence) Save(ctx context.Context, item Copy) error {
	if err := s.err(); err != nil {
		return err
	}
	return s.memoryCopies.Save(ctx, item)
}
func (s faultyEvidence) Children(ctx context.Context, id uuid.UUID) ([]Copy, error) {
	if err := s.err(); err != nil {
		return nil, err
	}
	return s.memoryCopies.Children(ctx, id)
}
func (s faultyEvidence) Pending(context.Context, uuid.UUID) (bool, error) { return false, s.err() }
func (s faultyEvidence) Held(context.Context, uuid.UUID) (bool, error)    { return false, s.err() }
func (s faultyEvidence) Active(context.Context, uuid.UUID, uuid.UUID) (bool, error) {
	return false, s.err()
}
func (s faultyEvidence) Disposed(context.Context, Copy) (bool, error) { return true, s.err() }

// Evidence is retired only when every store answered. An outage must never be
// read as "no dependency", "no hold" or "disposed".
func TestEvidenceIsNeverRetiredOnAStoreFailure(t *testing.T) {
	captured := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	item := Copy{ID: uuid.New(), OwnerID: uuid.New(), OriginalCapturedAt: captured, Deadline: captured.Add(time.Hour)}
	store := faultyEvidence{&memoryCopies{copies: map[uuid.UUID]Copy{}}, &failNth{}}
	l := Lifecycle{Copies: store, Dependencies: store, Holds: store, Exceptions: store, Witness: store}

	for n := 1; n <= 2; n++ {
		store.left = n
		_, err := l.Register(t.Context(), item)
		require.Error(t, err)
		require.Empty(t, store.copies)
	}
	_, err := l.Register(t.Context(), item)
	require.NoError(t, err)
	for n := 1; n <= 7; n++ {
		store.left = n
		require.Error(t, l.Retire(t.Context(), item.ID, item.OwnerID), "store call %d failed", n)
		require.False(t, store.copies[item.ID].Retired, "store call %d failed", n)
	}
	require.NoError(t, l.Retire(t.Context(), item.ID, item.OwnerID))
	require.True(t, store.copies[item.ID].Retired)
	require.ErrorIs(t, Lifecycle{}.Retire(t.Context(), item.ID, item.OwnerID), ErrCoverage)

	orphan := item
	orphan.ID, orphan.ParentID = uuid.New(), item.ID
	orphan.OriginalCapturedAt = captured.Add(time.Minute)
	_, err = l.Register(t.Context(), orphan)
	require.ErrorIs(t, err, ErrCoverage, "a retired parent cannot gain a copy")
}

func TestEvidenceChildCannotRestartItsCaptureDate(t *testing.T) {
	captured := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	parent := Copy{ID: uuid.New(), OwnerID: uuid.New(), OriginalCapturedAt: captured, Deadline: captured.Add(time.Hour)}
	l := Lifecycle{Copies: &memoryCopies{copies: map[uuid.UUID]Copy{parent.ID: parent}}}
	child := parent
	child.ID, child.ParentID, child.OriginalCapturedAt = uuid.New(), parent.ID, captured.Add(time.Minute)
	_, err := l.Register(t.Context(), child)
	require.ErrorIs(t, err, ErrCoverage)
}

func TestFilePositionsRefusesUnsafeCheckpoints(t *testing.T) {
	b := recoveryBinding()
	first := Position{Revision: 1, EventID: uuid.New()}
	for name, damage := range map[string]func(*testing.T, *FilePositions, string){
		"relative directory": func(_ *testing.T, p *FilePositions, _ string) { p.Directory = "positions" },
		"shared directory":   func(t *testing.T, p *FilePositions, _ string) { require.NoError(t, os.Chmod(p.Directory, 0o750)) }, //nolint:gosec // G302: the loose mode is what this case must reject
		"shared checkpoint":  func(t *testing.T, _ *FilePositions, path string) { require.NoError(t, os.Chmod(path, 0o640)) },     //nolint:gosec // G302: the loose mode is what this case must reject
		"oversized": func(t *testing.T, _ *FilePositions, path string) {
			require.NoError(t, os.WriteFile(path, []byte(strings.Repeat(" ", 4096)), 0o600))
		},
		"not a checkpoint": func(t *testing.T, _ *FilePositions, path string) {
			require.NoError(t, os.WriteFile(path, []byte("{}{}"), 0o600))
		},
		"directory instead": func(t *testing.T, _ *FilePositions, path string) {
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Mkdir(path, 0o700))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, err := os.MkdirTemp(t.TempDir(), "positions-")
			require.NoError(t, err)
			p := &FilePositions{Directory: dir}
			require.NoError(t, p.Advance(t.Context(), b, first))
			damage(t, p, filepath.Join(dir, b.RestoreSet.String()+".checkpoint"))
			_, _, err = p.Load(t.Context(), b)
			require.ErrorIs(t, err, ErrCoverage)
			require.ErrorIs(t, p.Advance(t.Context(), b, Position{Revision: 2, EventID: uuid.New()}), ErrCoverage)
		})
	}
	dir, err := os.MkdirTemp(t.TempDir(), "positions-")
	require.NoError(t, err)
	p := &FilePositions{Directory: dir}
	require.ErrorIs(t, p.Advance(t.Context(), b, Position{}), ErrCoverage, "a zero position is not progress")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = p.Load(ctx, b)
	require.ErrorIs(t, err, context.Canceled)
}

type faultyRecovery struct {
	*failNth
	journal   *fixtureJournal
	positions *fixturePositions
	gate      *fixtureGate
}

func (r faultyRecovery) Verify(ctx context.Context, from int64) ([]erasurejournal.Event, error) {
	if err := r.err(); err != nil {
		return nil, err
	}
	return r.journal.Verify(ctx, from)
}
func (r faultyRecovery) Load(ctx context.Context, b Binding) (Position, bool, error) {
	if err := r.err(); err != nil {
		return Position{}, false, err
	}
	return r.positions.Load(ctx, b)
}
func (r faultyRecovery) Advance(ctx context.Context, b Binding, p Position) error {
	if err := r.err(); err != nil {
		return err
	}
	return r.positions.Advance(ctx, b, p)
}
func (r faultyRecovery) Quarantine(ctx context.Context, b Binding) error {
	if err := r.err(); err != nil {
		return err
	}
	return r.gate.Quarantine(ctx, b)
}
func (r faultyRecovery) Transfer(ctx context.Context, p RecoveryProof, check func(context.Context) error) error {
	if err := r.err(); err != nil {
		return err
	}
	return r.gate.Transfer(ctx, p, check)
}

type faultyConsumer struct {
	*failNth
	*syntheticReader
}

func (c faultyConsumer) Apply(ctx context.Context, in ReplayInput) error {
	if err := c.err(); err != nil {
		return err
	}
	return c.syntheticReader.Apply(ctx, in)
}
func (c faultyConsumer) Verify(ctx context.Context, b Binding) error {
	if err := c.err(); err != nil {
		return err
	}
	return c.syntheticReader.Verify(ctx, b)
}

// Every dependency call is failed in turn. None may open the target, and the
// same recovery must finish once the dependency answers.
func TestVerifyAndReleaseStaysClosedOnEveryDependencyFailure(t *testing.T) {
	binding := recoveryBinding()
	events, actions := recoveryEvents(binding)
	r := faultyRecovery{&failNth{}, &fixtureJournal{events: events}, &fixturePositions{}, &fixtureGate{}}
	reader := &syntheticReader{actions: actions, applied: map[uuid.UUID]bool{}, accountLive: true, oldReader: true, objectLink: true}
	v := Verifier{Journal: r, Positions: r, Gate: r, Consumers: []Consumer{faultyConsumer{r.failNth, reader}}}
	failures := 0
	for n := 1; n < 60; n++ {
		r.left = n
		if err := v.VerifyAndRelease(t.Context(), binding); err == nil {
			break
		}
		failures++
		require.False(t, r.gate.released, "dependency call %d failed but the target opened", n)
	}
	require.True(t, r.gate.released)
	require.Greater(t, failures, 6)
	require.Equal(t, binding.Cutoff, r.positions.position.Revision)
}

func TestVerifyAndReleaseRefusesIncompleteSetup(t *testing.T) {
	binding := recoveryBinding()
	events, _ := recoveryEvents(binding)
	journal := &fixtureJournal{events: events}
	reader := &syntheticReader{}
	release := func(v Verifier, b Binding) error { return v.VerifyAndRelease(t.Context(), b) }
	require.ErrorIs(t, release(Verifier{}, binding), ErrCoverage)

	gate := &fixtureGate{}
	require.ErrorIs(t, release(Verifier{Gate: gate, Journal: journal, Positions: &fixturePositions{}}, binding), ErrCoverage, "no consumer")
	require.ErrorIs(t, release(Verifier{Gate: gate, Journal: journal, Positions: &fixturePositions{}, Consumers: []Consumer{nil}}, binding), ErrCoverage)
	beyond := &fixturePositions{found: true, position: Position{Revision: binding.Cutoff + 1, EventID: uuid.New()}}
	require.ErrorIs(t, release(Verifier{Gate: gate, Journal: journal, Positions: beyond, Consumers: []Consumer{reader}}, binding), ErrCoverage)
	other := &fixturePositions{found: true, position: Position{Revision: 1, EventID: uuid.New()}}
	require.ErrorIs(t, release(Verifier{Gate: gate, Journal: journal, Positions: other, Consumers: []Consumer{reader}}, binding), ErrCoverage, "the checkpoint names another event")

	// The stream changes between replay and transfer.
	done := &fixturePositions{found: true, position: Position{Revision: binding.Cutoff, EventID: events[len(events)-1].ID}}
	restricted := &syntheticReader{hold: true, expired: true}
	gate.beforeTransfer = func() {
		changed := append([]erasurejournal.Event(nil), events...)
		changed[len(changed)-1].Aborted = !changed[len(changed)-1].Aborted
		journal.events = changed
	}
	require.ErrorIs(t, release(Verifier{Gate: gate, Journal: journal, Positions: done, Consumers: []Consumer{restricted}}, binding), ErrCoverage)
	require.False(t, gate.released)
}
