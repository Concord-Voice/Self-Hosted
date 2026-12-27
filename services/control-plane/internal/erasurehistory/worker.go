package erasurehistory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
)

const workerGeneration = 2

// Lease identifies the worker and fencing token for one operation.
type Lease struct {
	OperationID, Owner uuid.UUID
	Token              int64
}

func stageContexts(ctx context.Context, tx *sql.Tx, id uuid.UUID, m manifest) error {
	for _, c := range m.Snapshot.Contexts {
		if c.Effect != "retire" && c.Effect != "survive" {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO erasure_history_contexts(operation_id,kind,context_id,revision,effect,epoch)
   VALUES($1,$2,$3,$4,$5,$6)`, id, c.Kind, c.ID, c.Revision, c.Effect, c.Epoch); err != nil {
			return dbError(err)
		}
	}
	return nil
}

// Claim is independent of intake so compatible workers can continue draining.
func (s *Service) Claim(ctx context.Context, owner uuid.UUID) (Lease, error) {
	if owner == uuid.Nil {
		return Lease{}, ErrInvalid
	}
	if s == nil || s.DB == nil {
		return Lease{}, ErrUnavailable
	}
	l := Lease{Owner: owner}
	err := s.DB.QueryRowContext(ctx, `WITH candidate AS (
 SELECT j.operation_id FROM erasure_history_jobs j JOIN erasure_history_operations o USING(operation_id)
 WHERE j.generation=$1 AND o.state='erasure_in_progress' AND (j.lease_until IS NULL OR j.lease_until<=clock_timestamp())
 AND NOT EXISTS (SELECT FROM erasure_history_outbox b WHERE b.operation_id=j.operation_id AND b.event='content_handoff')
 ORDER BY j.lease_until NULLS FIRST,o.admitted_at,j.operation_id LIMIT 1 FOR UPDATE OF j SKIP LOCKED)
 UPDATE erasure_history_jobs AS j SET lease_owner=$2, lease_token=lease_token+1,
 attempts=attempts+1,lease_until=clock_timestamp()+interval '30 seconds'
 FROM candidate c WHERE j.operation_id=c.operation_id RETURNING j.operation_id,j.lease_token`, workerGeneration, owner).Scan(&l.OperationID, &l.Token)
	if err != nil {
		return Lease{}, err
	}
	return l, nil
}

// Both statements require the same live lease. Check again at the end
// because a worker can run past its deadline during the transition.
const (
	lockHistoryJobSQL = `
		SELECT o.subject_id, o.manifest, o.action, o.nonce
		FROM erasure_history_jobs j JOIN erasure_history_operations o USING (operation_id)
		WHERE o.state = 'erasure_in_progress'
		  AND j.operation_id = $1 AND j.lease_owner = $2 AND j.lease_token = $3
		  AND j.generation = $4 AND j.lease_until > clock_timestamp()
		FOR UPDATE OF j, o`
	finishHistoryStepSQL = `
		UPDATE erasure_history_jobs AS j
		SET lease_until = CASE WHEN $5 THEN NULL ELSE lease_until END,
		    lease_owner = CASE WHEN $5 THEN NULL ELSE lease_owner END
		WHERE j.operation_id = $1 AND j.lease_owner = $2 AND j.lease_token = $3
		  AND j.generation = $4 AND j.lease_until > clock_timestamp()`
)

// Advance commits one transition with its notification and replay obligations.
// The result signals handoff to the content stage, never final erasure.
func (s *Service) Advance(ctx context.Context, l Lease, transition func(context.Context, *sql.Tx, uuid.UUID, uuid.UUID, Context) error) (bool, error) {
	if s == nil || s.DB == nil {
		return false, ErrUnavailable
	}
	var done bool
	apply := func(tx *sql.Tx) error {
		var err error
		done, err = advanceContext(ctx, tx, l, transition)
		return err
	}
	err := s.coveredMutation(ctx, l.OperationID, "context", apply)
	return done && err == nil, err
}

func advanceContext(ctx context.Context, tx *sql.Tx, l Lease, transition func(context.Context, *sql.Tx, uuid.UUID, uuid.UUID, Context) error) (bool, error) {
	var err error
	var user, nonce uuid.UUID
	var raw []byte
	var action Action
	err = tx.QueryRowContext(ctx, lockHistoryJobSQL, l.OperationID, l.Owner, l.Token, workerGeneration).
		Scan(&user, &raw, &action, &nonce)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrConflict
	}
	if err != nil {
		return false, ErrUnavailable
	}
	var m manifest
	if json.Unmarshal(raw, &m) != nil || !validChoice(action, nonce, m.Decisions) || !m.validForDrain(user) {
		return false, ErrUnavailable
	}
	// Intake may close, but the original writer generation and subject
	// revocation must remain in force even for an empty context inventory.
	var generation uuid.UUID
	if err = tx.QueryRowContext(ctx, `SELECT generation FROM erasure_history_tracking WHERE id FOR SHARE`).Scan(&generation); err != nil {
		return false, ErrUnavailable
	}
	if generation != m.Generation {
		return false, ErrConflict
	}
	var disabled bool
	err = tx.QueryRowContext(ctx, `SELECT disabled AND disabled_reason='account_erasure' FROM users WHERE id=$1 FOR UPDATE`, user).Scan(&disabled)
	if err != nil || !disabled {
		return false, ErrConflict
	}
	pending, err := remaining(ctx, tx, l.OperationID, m)
	if err != nil {
		return false, err
	}
	done := pending == nil
	if done {
		if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_history_outbox(operation_id,event,event_key)
   VALUES ($1,'content_handoff',$2),($1,'replay','contexts_complete') ON CONFLICT DO NOTHING`, l.OperationID, action); err != nil {
			return false, ErrUnavailable
		}
	} else {
		if transition == nil {
			return false, ErrUnavailable
		}
		if err = transition(ctx, tx, l.OperationID, user, *pending); err != nil {
			return false, err
		}
		if err = changeOne(ctx, tx, `UPDATE erasure_history_contexts SET completed_at=clock_timestamp()
   WHERE operation_id=$1 AND kind=$2 AND context_id=$3 AND completed_at IS NULL`, l.OperationID, pending.Kind, pending.ID); err != nil {
			return false, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO erasure_history_outbox(operation_id,event,event_key)
   VALUES ($1,'context_revoked',$2),($1,'replay',$2)`, l.OperationID, pending.Kind+"/"+pending.ID.String()); err != nil {
			return false, ErrUnavailable
		}
	}
	// A worker losing its lease during the callback rolls back every effect.
	if err = changeOne(ctx, tx, finishHistoryStepSQL, l.OperationID, l.Owner, l.Token, workerGeneration, done); err != nil {
		return false, err
	}
	return done, nil
}

// Validate the frozen inventory independently of current writer counters.
// Legitimate revocations advance the live counters as each context drains.
func (m manifest) validForDrain(user uuid.UUID) bool {
	snap := m.Snapshot
	if user == uuid.Nil || m.Generation == uuid.Nil || m.PreviewID == "" || snap.Contexts == nil ||
		len(snap.Contexts) > MaxContexts || len(snap.Blockers) != 0 || snap.Revision != snapshotFingerprint(snap) {
		return false
	}
	return m.validRevisions(user) && validDrainContexts(snap) && m.validRetirements(user)
}

func (m manifest) validRevisions(user uuid.UUID) bool {
	ids := domains(user, m.Snapshot)
	if len(m.Revisions) != len(ids) {
		return false
	}
	for _, id := range ids {
		if v, ok := m.Revisions[uuid.MustParse(id)]; !ok || v < 0 {
			return false
		}
	}
	return true
}

// A strict order also excludes duplicate context identities.
func validDrainContexts(snap Snapshot) bool {
	for i, c := range snap.Contexts {
		if c.ID == uuid.Nil || c.Revision != contextFingerprint(c) || len(c.Members) > maxContextMembers {
			return false
		}
		if i > 0 {
			prev := snap.Contexts[i-1]
			if prev.Kind > c.Kind || prev.Kind == c.Kind && prev.ID.String() >= c.ID.String() {
				return false
			}
		}
	}
	return true
}

func (m manifest) validRetirements(user uuid.UUID) bool {
	remainingDecisions := make(map[uuid.UUID]string, len(m.Decisions))
	for _, d := range m.Decisions {
		remainingDecisions[d.ContextID] = d.Revision
	}
	for _, c := range m.Snapshot.Contexts {
		if c.Effect == effectRetire {
			if c.Kind != contextKindDM || !provenPersonalDM(c, user) || remainingDecisions[c.ID] != c.Revision {
				return false
			}
			delete(remainingDecisions, c.ID)
		} else if c.Effect != effectSurvive {
			return false
		}
	}
	return len(remainingDecisions) == 0
}

// Check the complete, bounded inventory before interpreting absence as done.
func remaining(ctx context.Context, tx *sql.Tx, id uuid.UUID, m manifest) (*Context, error) {
	rows, err := tx.QueryContext(ctx, `SELECT kind,context_id,revision,effect,epoch,completed_at IS NULL FROM erasure_history_contexts
 WHERE operation_id=$1 ORDER BY kind DESC,context_id FOR UPDATE`, id)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = rows.Close() }()
	left := make(map[string]*Context, len(m.Snapshot.Contexts))
	for i := range m.Snapshot.Contexts {
		c := &m.Snapshot.Contexts[i]
		left[c.Kind+"/"+c.ID.String()] = c
	}
	var next *Context
	for rows.Next() {
		var kind, rev, effect string
		var item uuid.UUID
		var epoch int64
		var pending bool
		if err = rows.Scan(&kind, &item, &rev, &effect, &epoch, &pending); err != nil {
			return nil, ErrUnavailable
		}
		key := kind + "/" + item.String()
		c := left[key]
		if c == nil || c.Revision != rev || c.Effect != effect || c.Epoch != epoch {
			return nil, ErrConflict
		}
		if next == nil && pending {
			next = c
		}
		delete(left, key)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if len(left) != 0 {
		return nil, ErrConflict
	}
	return next, nil
}
