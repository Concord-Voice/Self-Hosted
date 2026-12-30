// Package erasureproof provides a synthetic witness only for disposable
// fixtures. A query against the live test DB cannot certify a real restore.
package erasureproof

import (
	"context"
	"database/sql"
	"os"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurejournal"
	"github.com/google/uuid"
)

type fixture struct {
	mu         sync.Mutex
	db         *sql.DB
	tip        int64
	registered map[int64]erasurejournal.Event
	outcomes   map[int64]erasurejournal.Event
}

// Journal exposes a private directory and an in-process, single-writer test
// witness. It is intentionally incapable of inferring abort from a missing row.
func Journal(t testing.TB, db *sql.DB) *erasurejournal.Journal {
	t.Helper()
	dir, err := os.MkdirTemp(t.TempDir(), "journal-")
	if err != nil {
		t.Fatal(err)
	}
	return &erasurejournal.Journal{Directory: dir, Deployment: uuid.New(), Generation: uuid.New(), Witness: &fixture{db: db, registered: make(map[int64]erasurejournal.Event), outcomes: make(map[int64]erasurejournal.Event)}}
}

func (f *fixture) Tip(context.Context, uuid.UUID, uuid.UUID) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tip, nil
}

func (f *fixture) Register(_ context.Context, e erasurejournal.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e.Revision != f.tip+1 {
		return erasurejournal.ErrCoverage
	}
	f.tip = e.Revision
	f.registered[e.Revision] = e
	return nil
}

func (f *fixture) Outcome(ctx context.Context, e erasurejournal.Event) (erasurejournal.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.registered[e.Revision] != e {
		return erasurejournal.Event{}, erasurejournal.ErrCoverage
	}
	if outcome, ok := f.outcomes[e.Revision]; ok {
		return outcome, nil
	}
	var committed bool
	err := f.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM erasure_history_mutations JOIN erasure_history_operations USING(operation_id)
 WHERE action=$7 AND event_id=$1 AND operation_id=$2 AND revision=$3 AND kind=$4 AND deployment_id=$5 AND generation=$6)`, e.ID, e.OperationID, e.Revision, e.Kind, e.Deployment, e.Generation, e.Action).Scan(&committed)
	if err != nil || !committed {
		return erasurejournal.Event{}, erasurejournal.ErrCoverage
	}
	f.outcomes[e.Revision] = e
	return e, nil
}

// FenceAbort refuses: this witness cannot rule out a later commit.
func (f *fixture) FenceAbort(context.Context, erasurejournal.Event) error {
	return erasurejournal.ErrCoverage
}

// FencedJournal models a single writer whose synchronous transaction has
// ended before another attempt can start. Only these fixtures exercise the
// explicit abort-fence path. Journal alone leaves every unknown tip pending.
func FencedJournal(t testing.TB, db *sql.DB) *erasurejournal.Journal {
	j := Journal(t, db)
	j.Witness = &singleWriter{j.Witness.(*fixture)}
	return j
}

type singleWriter struct{ *fixture }

func (w *singleWriter) FenceAbort(_ context.Context, e erasurejournal.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tip != e.Revision || w.registered[e.Revision] != e {
		return erasurejournal.ErrCoverage
	}
	if _, resolved := w.outcomes[e.Revision]; resolved {
		return erasurejournal.ErrCoverage
	}
	e.Aborted = true
	w.outcomes[e.Revision] = e
	return nil
}
