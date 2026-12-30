package erasurehistory

import (
	"context"
	"database/sql"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurejournal"
	"github.com/google/uuid"
)

func (s *Service) coveredMutation(ctx context.Context, op uuid.UUID, kind string, apply func(*sql.Tx) error) error {
	if apply == nil {
		return ErrUnavailable
	}
	return s.coveredEvent(ctx, op, kind, func(tx *sql.Tx, _ uuid.UUID) error { return apply(tx) })
}

// coveredEvent is the only transaction owner for post-handoff writes.
// Never consult an independent store while holding application row locks.
func (s *Service) coveredEvent(ctx context.Context, op uuid.UUID, kind string, apply func(*sql.Tx, uuid.UUID) error) error {
	if s == nil || s.DB == nil || s.Journal == nil || apply == nil {
		return ErrUnavailable
	}
	if op == uuid.Nil {
		return ErrInvalid
	}
	j := s.Journal
	var start, previous int64
	var action string
	var id uuid.UUID
	if err := s.DB.QueryRowContext(ctx, `SELECT revision,event_id,o.action,
 (SELECT max(revision) FROM erasure_history_mutations WHERE operation_id=$1 AND deployment_id=$2 AND generation=$3)
 FROM erasure_history_mutations JOIN erasure_history_operations o USING(operation_id)
 WHERE operation_id=$1 AND kind='admission' AND deployment_id=$2 AND generation=$3`, op, j.Deployment, j.Generation).Scan(&start, &id, &action, &previous); err != nil {
		return ErrUnavailable
	}
	admission := erasurejournal.Event{ID: id, OperationID: op, Deployment: j.Deployment, Generation: j.Generation, Revision: start, Kind: "admission", Action: action}
	if j.Committed(ctx, admission) != nil {
		return ErrUnavailable
	}
	reservation, err := j.Reserve(ctx, op, kind, action, previous)
	if err != nil {
		return ErrUnavailable
	}
	var tx *sql.Tx
	commitSent := false
	defer func() { j.Rollback(ctx, tx, reservation, commitSent) }()
	if tx, err = s.DB.BeginTx(ctx, nil); err != nil {
		return ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, `SET LOCAL lock_timeout='3s'`); err != nil {
		return ErrUnavailable
	}
	if err = reservation.Record(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if err = apply(tx, reservation.ID); err != nil {
		return err
	}
	// A lost reply cannot establish an abort. Keep the external slot open
	// until the witness supplies the matching authoritative outcome.
	commitSent = true
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}
