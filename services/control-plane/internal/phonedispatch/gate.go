// Package phonedispatch serializes admission of phone sends with an operator
// stop. The database is shared by all sending replicas.
package phonedispatch

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// State describes one snapshot of the gate and all outstanding senders.
type State struct {
	Revision int64
	Open     bool
	Pending  int64
}

// Status reads the gate and permits in a single statement snapshot.
func Status(ctx context.Context, db *sql.DB) (State, error) {
	var s State
	err := db.QueryRowContext(ctx, `SELECT revision, admission_open,
 (SELECT count(*) FROM phone_mfa_dispatch_permits)
 FROM phone_mfa_dispatch_gate WHERE singleton`).Scan(&s.Revision, &s.Open, &s.Pending)
	return s, err
}

// OpenRevision checks admission without holding a lock during other work.
// Only Admit can authorize a provider call.
func OpenRevision(ctx context.Context, tx *sql.Tx) (int64, error) {
	var rev int64
	err := tx.QueryRowContext(ctx, `SELECT revision FROM phone_mfa_dispatch_gate
 WHERE singleton AND admission_open`).Scan(&rev)
	return rev, err
}

// Admit locks the same row Close updates until the caller commits. A sender
// that lost a race with close (even close followed by reopen) gets no permit.
// Each dispatch has one owner. Never recover a permit by replaying the send.
func Admit(ctx context.Context, tx *sql.Tx, revision int64, dispatchID string) error {
	var admitted int64
	return tx.QueryRowContext(ctx, `INSERT INTO phone_mfa_dispatch_permits(dispatch_id,revision)
 SELECT $1, revision FROM phone_mfa_dispatch_gate
 WHERE singleton AND admission_open AND revision=$2 FOR SHARE
 RETURNING revision`, dispatchID, revision).Scan(&admitted)
}

// Finish is called only after the owner can no longer start this invocation.
// Even a disconnected or suspended sender must remain visible until then.
func Finish(ctx context.Context, db *sql.DB, dispatchID string, revision int64) error {
	// Completion is idempotent. A missing match cannot confer send authority.
	_, err := db.ExecContext(ctx, `MERGE INTO phone_mfa_dispatch_permits AS permit
 USING (VALUES ($1::uuid,$2::bigint)) AS completed(dispatch_id,revision)
 ON permit.dispatch_id=completed.dispatch_id AND permit.revision=completed.revision
 WHEN MATCHED THEN DELETE`, dispatchID, revision)
	return err
}

// ErrGateChanged reports a gate that moved, or permits that are still
// unresolved, under a revision-bound operation.
var ErrGateChanged = errors.New("phone dispatch gate changed or has unresolved sends")

// ErrCloseNotCommitted means Close never committed the closure, so admission
// may still be open. Any other Close error comes after the closure committed.
var ErrCloseNotCommitted = errors.New("phone dispatch closure not committed")

// Close commits closure before waiting. A canceled wait never reopens the gate.
// Until confirmation the caller must assume previous senders can still start.
func Close(ctx context.Context, db *sql.DB) (State, error) {
	var rev int64
	err := db.QueryRowContext(ctx, `UPDATE phone_mfa_dispatch_gate
 SET admission_open=false, revision=revision+CASE WHEN admission_open THEN 1 ELSE 0 END,
 updated_at=clock_timestamp() WHERE singleton RETURNING revision`).Scan(&rev)
	if err != nil {
		return State{}, fmt.Errorf("%w: %w", ErrCloseNotCommitted, err)
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var last State // the last count read; zero until one is
	for {
		s, err := Status(ctx, db)
		if err != nil {
			return last, err
		}
		last = s
		if s.Open || s.Revision != rev {
			return s, ErrGateChanged
		}
		if s.Pending == 0 {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return s, ctx.Err()
		case <-ticker.C:
		}
	}
}

// Reopen requires the exact closed revision, with all senders accounted for.
// Use a fresh snapshot after acquiring the lock. A statement that began
// before Close committed could otherwise miss its last admitted sender.
func Reopen(ctx context.Context, db *sql.DB, revision int64) (State, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return State{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var current int64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM phone_mfa_dispatch_gate
 WHERE singleton AND NOT admission_open AND revision=$1 FOR UPDATE`, revision).Scan(&current)
	if err != nil {
		return State{}, err
	}
	var s State
	err = tx.QueryRowContext(ctx, `UPDATE phone_mfa_dispatch_gate SET admission_open=true,
 revision=revision+1,updated_at=clock_timestamp()
 WHERE singleton AND NOT admission_open AND revision=$1
 AND NOT EXISTS(SELECT 1 FROM phone_mfa_dispatch_permits)
 RETURNING revision,admission_open`, current).Scan(&s.Revision, &s.Open)
	if errors.Is(err, sql.ErrNoRows) {
		return State{}, ErrGateChanged
	}
	if err != nil {
		return State{}, err
	}
	if err = tx.Commit(); err != nil {
		return State{}, err
	}
	return s, nil
}

// ResolveMinAge is the youngest permit Resolve removes. A sender must start
// its provider call by its dispatch deadline, at most 10 seconds after it
// reserved the permit, and then has a few seconds to record and finish. A
// permit this old has no live owner unless that owner's process is suspended,
// which the operator rules out before calling Resolve.
const ResolveMinAge = time.Minute

// Resolved is one permit Resolve removed.
type Resolved struct {
	DispatchID string
	Revision   int64
	CreatedAt  time.Time
}

// Resolve removes permits whose sender was lost, after the operator has
// verified that no replica can still start a provider call for them (every
// sending process stopped or restarted since the permit was admitted). It
// runs only while the gate is closed at the exact revision given, so it never
// races an admission, and it never removes a permit younger than
// ResolveMinAge. It never reopens the gate. The caller records what it removed.
func Resolve(ctx context.Context, db *sql.DB, revision int64) (State, []Resolved, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return State{}, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	// The gate row first, then the permits: the order Reopen takes them.
	var current int64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM phone_mfa_dispatch_gate
 WHERE singleton AND NOT admission_open AND revision=$1 FOR UPDATE`, revision).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return State{}, nil, ErrGateChanged
	}
	if err != nil {
		return State{}, nil, err
	}
	rows, err := tx.QueryContext(ctx, `DELETE FROM phone_mfa_dispatch_permits
 WHERE created_at < clock_timestamp() - $1 * interval '1 second'
 RETURNING dispatch_id, revision, created_at`, int64(ResolveMinAge/time.Second))
	if err != nil {
		return State{}, nil, err
	}
	defer func() { _ = rows.Close() }()
	var resolved []Resolved
	for rows.Next() {
		var r Resolved
		if err = rows.Scan(&r.DispatchID, &r.Revision, &r.CreatedAt); err != nil {
			return State{}, nil, err
		}
		resolved = append(resolved, r)
	}
	if err = rows.Err(); err != nil {
		return State{}, nil, err
	}
	s := State{Revision: current}
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM phone_mfa_dispatch_permits`).Scan(&s.Pending); err != nil {
		return State{}, nil, err
	}
	if err = tx.Commit(); err != nil {
		return State{}, nil, err
	}
	return s, resolved, nil
}
