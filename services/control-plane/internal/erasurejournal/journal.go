// Package erasurejournal records ordered reservations outside application
// snapshots. No production deployment provisions this adapter yet.
package erasurejournal

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/google/uuid"
)

// ErrCoverage means the independent stream or a required outcome is unproved.
var ErrCoverage = errors.New("erasure recovery coverage is incomplete")

// Event carries no credential, message, account locator or status receipt.
// Revision is a stream position, not a PostgreSQL sequence.
type Event struct {
	Deployment, Generation uuid.UUID
	Revision, Previous     int64
	Action                 string
	ID, OperationID        uuid.UUID
	Kind                   string
	Aborted                bool

	// A disposal addresses an immutable inventory obligation. Never copy
	// provider identifiers, object paths or credentials into the stream.
	ObligationID uuid.UUID
	LeaseToken   int64
	Transition   string
}

// Witness must be independent of both this directory and the restored DB.
// Register serializes reservations at the next position, refusing any
// unresolved predecessor. Outcome must establish the committed transaction
// or a fenced abort. An absent row on a recovered primary is never proof.
type Witness interface {
	Tip(ctx context.Context, deployment, generation uuid.UUID) (int64, error)
	Register(context.Context, Event) error
	Outcome(context.Context, Event) (Event, error)
	// FenceAbort serializes with every writer of this slot and prevents any
	// later commit. The request alone is never sufficient evidence for an abort.
	FenceAbort(context.Context, Event) error
}

// Journal uses a private, pre-provisioned directory per stream generation.
// A new stream cannot silently take over the directory of another generation.
type Journal struct {
	Directory              string
	Deployment, Generation uuid.UUID
	Witness                Witness
}

func (j *Journal) tip(ctx context.Context) (int64, error) {
	if j == nil || j.Witness == nil || j.Deployment == uuid.Nil || j.Generation == uuid.Nil || !filepath.IsAbs(j.Directory) {
		return 0, ErrCoverage
	}
	info, err := os.Lstat(j.Directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return 0, ErrCoverage
	}
	n, err := j.Witness.Tip(ctx, j.Deployment, j.Generation)
	if err != nil || n < 0 {
		return 0, ErrCoverage
	}
	return n, nil
}

func (j *Journal) path(rev int64) string {
	return filepath.Join(j.Directory, fmt.Sprintf("%020d.intent", rev))
}

// Reserve never authorizes an effect. Registration precedes the file write
// so a crash between them is a visible gap, including at the stream tail.
func (j *Journal) Reserve(ctx context.Context, operation uuid.UUID, kind, action string, previous int64) (Event, error) {
	return j.reserve(ctx, Event{OperationID: operation, Kind: kind, Action: action, Previous: previous})
}

// ReserveDisposal binds each provider attempt and its eventual result to
// a single immutable generation and lease, including across worker restarts.
func (j *Journal) ReserveDisposal(ctx context.Context, operation uuid.UUID, action string, previous int64, obligation uuid.UUID, token int64, transition string) (Event, error) {
	return j.reserve(ctx, Event{OperationID: operation, Kind: "disposal", Action: action, Previous: previous,
		ObligationID: obligation, LeaseToken: token, Transition: transition})
}

// SupportedKind reports whether the stream format defines the event's kind.
// Holds, expiry and reference changes are part of the reviewed recording
// contract. Their writers are not staged yet.
func (e Event) SupportedKind() bool {
	switch e.Kind {
	case "admission", "context", "content", "finalize", "disposal", "restriction", "hold", "expiry", "reference":
		return true
	default:
		return false
	}
}

// WellFormed checks one event alone, without its stream position or outcome.
func (e Event) WellFormed() bool {
	if e.OperationID == uuid.Nil || (e.Action != "keep_eligible" && e.Action != "purge_authored") ||
		e.Previous < 0 || (e.Kind == "admission") != (e.Previous == 0) || !e.SupportedKind() {
		return false
	}
	if e.Kind != "disposal" {
		return e.ObligationID == uuid.Nil && e.LeaseToken == 0 && e.Transition == ""
	}
	return e.ObligationID != uuid.Nil && e.LeaseToken > 0 &&
		(e.Transition == "deleting" || e.Transition == "retry" || e.Transition == "absent")
}

func (e Event) validIntent() bool { return e.WellFormed() && !e.Aborted }

// SyncDir makes a completed file publication in dir survive a crash.
func SyncDir(dir string) error {
	f, err := os.OpenInRoot(dir, ".")
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func (j *Journal) reserve(ctx context.Context, e Event) (Event, error) {
	if !e.validIntent() {
		return Event{}, ErrCoverage
	}
	n, err := j.tip(ctx)
	if err != nil || n+1 <= 0 || e.Previous > n {
		return Event{}, ErrCoverage
	}
	if n > 0 {
		if _, err = j.resolved(ctx, n); err != nil {
			return Event{}, ErrCoverage
		}
	}
	e.Deployment, e.Generation, e.Revision, e.ID = j.Deployment, j.Generation, n+1, uuid.New()
	if err = j.Witness.Register(ctx, e); err != nil {
		return Event{}, ErrCoverage
	}
	f, err := os.OpenFile(j.path(e.Revision), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return Event{}, ErrCoverage
	}
	err = json.NewEncoder(f).Encode(e)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return Event{}, ErrCoverage
	}
	if SyncDir(j.Directory) != nil {
		return Event{}, ErrCoverage
	}
	return e, nil
}

// Record binds the witness position to the same transaction as the change.
func (e Event) Record(ctx context.Context, tx *sql.Tx) error {
	if tx == nil || !e.validIntent() || e.ID == uuid.Nil || e.Revision <= e.Previous {
		return ErrCoverage
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO erasure_history_mutations(event_id,operation_id,kind,revision,deployment_id,generation)
 SELECT $1,$2,$3,$4,$5,$6 FROM erasure_history_operations o
 WHERE o.operation_id=$2 AND o.action=$7 AND o.admitted_at IS NOT NULL
 AND COALESCE((SELECT MAX(m.revision) FROM erasure_history_mutations m
     WHERE m.operation_id=o.operation_id AND m.deployment_id=$5 AND m.generation=$6),0)=$8`,
		e.ID, e.OperationID, e.Kind, e.Revision, e.Deployment, e.Generation, e.Action, e.Previous)
	if err != nil {
		return ErrCoverage
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrCoverage
	}
	return nil
}

func (j *Journal) resolved(ctx context.Context, n int64) (Event, error) {
	f, err := os.Open(j.path(n))
	if err != nil {
		return Event{}, ErrCoverage
	}
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 2048 {
		return Event{}, ErrCoverage
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var e Event
	if dec.Decode(&e) != nil || dec.Decode(new(any)) != io.EOF || !e.validIntent() || e.ID == uuid.Nil || e.Previous >= n ||
		e.Deployment != j.Deployment || e.Generation != j.Generation || e.Revision != n {
		return Event{}, ErrCoverage
	}
	verified, err := j.Witness.Outcome(ctx, e)
	if err != nil {
		return Event{}, ErrCoverage
	}
	e.Aborted = verified.Aborted
	if e != verified || j.recordOutcome(verified) != nil {
		return Event{}, ErrCoverage
	}
	return verified, nil
}

// Committed checks one known event without scanning the entire
// history on every batch. Full interval verification belongs to restore.
func (j *Journal) Committed(ctx context.Context, expected Event) error {
	tip, err := j.tip(ctx)
	if err != nil || expected.Aborted || expected.Revision < 1 || expected.Revision > tip {
		return ErrCoverage
	}
	actual, err := j.resolved(ctx, expected.Revision)
	if err != nil || actual != expected {
		return ErrCoverage
	}
	return nil
}

// Verify returns no partial results. Callers must also check the sealed
// cutoff at the point of writer transfer, after applying the returned events.
func (j *Journal) Verify(ctx context.Context, from int64) ([]Event, error) {
	n, err := j.tip(ctx)
	if err != nil || from < 0 || n < from {
		return nil, ErrCoverage
	}
	var events []Event
	for from < n {
		from++
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		e, err := j.resolved(ctx, from)
		if err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	end, err := j.tip(ctx)
	if err != nil || end != n {
		return nil, ErrCoverage
	}
	return events, nil
}
