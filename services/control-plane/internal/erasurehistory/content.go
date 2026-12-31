package erasurehistory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
)

// Both queries below select workable items: items i that are not done and that
// no hold covers, directly or through an attached file. Any operation's hold
// counts. The marked predicate is written twice so that each query stays one
// literal; TestWorkableItemPredicateIsShared keeps the copies identical.
const claimContentSQL = `WITH candidate AS (
 SELECT j.operation_id FROM erasure_history_jobs j JOIN erasure_history_operations o USING(operation_id)
 WHERE j.generation=$1 AND o.state IN ('erasure_in_progress','restricted')
   AND (j.lease_until IS NULL OR j.lease_until<=clock_timestamp())
   AND EXISTS (SELECT FROM erasure_history_outbox h WHERE h.operation_id=j.operation_id AND h.event='content_handoff' AND h.event_key=o.action)
   AND (o.state<>'restricted'
     OR EXISTS (SELECT FROM erasure_history_items i WHERE i.operation_id=j.operation_id AND /* workable item */ NOT EXISTS (SELECT FROM erasure_history_content_progress p WHERE p.operation_id=i.operation_id AND p.kind=i.kind AND p.item_id=i.item_id)
 AND NOT EXISTS (SELECT FROM erasure_history_holds h WHERE h.kind=i.kind AND h.item_id=i.item_id AND h.released_at IS NULL)
 AND NOT EXISTS (
   SELECT FROM erasure_history_holds h
   LEFT JOIN erasure_media_generation_registry g ON h.kind='derivative' AND h.item_id=g.generation_id
   WHERE h.released_at IS NULL AND h.kind IN ('file','derivative')
     AND COALESCE(g.file_id,h.item_id) IN (
       SELECT i.item_id WHERE i.kind='file'
       UNION ALL SELECT a.file_id FROM message_attachments a WHERE i.kind='channel' AND a.message_id=i.item_id
       UNION ALL SELECT a.file_id FROM dm_message_attachments a WHERE i.kind='dm' AND a.message_id=i.item_id)) /* workable item */ )
     OR NOT EXISTS (SELECT FROM erasure_history_items i WHERE i.operation_id=j.operation_id AND NOT EXISTS (
         SELECT FROM erasure_history_content_progress p WHERE p.operation_id=i.operation_id AND p.kind=i.kind AND p.item_id=i.item_id))
       AND NOT EXISTS (SELECT FROM erasure_history_holds h WHERE h.kind='account' AND h.item_id=o.subject_id AND h.released_at IS NULL))
   AND EXISTS (SELECT FROM erasure_history_mutations m WHERE m.operation_id=j.operation_id AND m.kind='admission')
   AND NOT EXISTS (SELECT FROM erasure_history_outbox c WHERE c.operation_id=j.operation_id AND c.event='content_complete' AND c.event_key=o.action)
 ORDER BY j.lease_until NULLS FIRST,o.admitted_at,j.operation_id LIMIT 1 FOR UPDATE OF j SKIP LOCKED)
 UPDATE erasure_history_jobs j SET lease_owner=$2,lease_token=lease_token+1,attempts=attempts+1,
 lease_until=clock_timestamp()+interval '30 seconds' FROM candidate c WHERE j.operation_id=c.operation_id
 RETURNING j.operation_id,j.lease_token`

const nextContentItemSQL = `SELECT i.kind,i.item_id,i.context_id,i.authored,
 EXISTS (SELECT FROM erasure_history_contexts c WHERE c.operation_id=i.operation_id AND c.kind='dm'
         AND i.kind='dm' AND c.context_id=i.context_id AND c.effect='retire')
 FROM erasure_history_items i
 WHERE i.operation_id=$1 AND /* workable item */ NOT EXISTS (SELECT FROM erasure_history_content_progress p WHERE p.operation_id=i.operation_id AND p.kind=i.kind AND p.item_id=i.item_id)
 AND NOT EXISTS (SELECT FROM erasure_history_holds h WHERE h.kind=i.kind AND h.item_id=i.item_id AND h.released_at IS NULL)
 AND NOT EXISTS (
   SELECT FROM erasure_history_holds h
   LEFT JOIN erasure_media_generation_registry g ON h.kind='derivative' AND h.item_id=g.generation_id
   WHERE h.released_at IS NULL AND h.kind IN ('file','derivative')
     AND COALESCE(g.file_id,h.item_id) IN (
       SELECT i.item_id WHERE i.kind='file'
       UNION ALL SELECT a.file_id FROM message_attachments a WHERE i.kind='channel' AND a.message_id=i.item_id
       UNION ALL SELECT a.file_id FROM dm_message_attachments a WHERE i.kind='dm' AND a.message_id=i.item_id)) /* workable item */ ORDER BY (i.kind='file'),i.kind,i.item_id LIMIT 1 FOR UPDATE OF i`

// ClaimContent reuses the fenced operation job only after the context worker
// commits its handoff and admission has independent recovery coverage.
func (s *Service) ClaimContent(ctx context.Context, owner uuid.UUID) (Lease, error) {
	if owner == uuid.Nil {
		return Lease{}, ErrInvalid
	}
	if s == nil || s.DB == nil || s.Journal == nil {
		return Lease{}, ErrUnavailable
	}
	l := Lease{Owner: owner}
	err := s.DB.QueryRowContext(ctx, claimContentSQL, workerGeneration, owner).Scan(&l.OperationID, &l.Token)
	if errors.Is(err, sql.ErrNoRows) {
		return Lease{}, ErrConflict
	}
	if err != nil {
		return Lease{}, ErrUnavailable
	}
	return l, nil
}

// AdvanceContent applies exactly one immutable content partition in a covered
// transaction. It never delegates to the legacy account-wide purge path.
func (s *Service) AdvanceContent(ctx context.Context, l Lease) (bool, error) {
	if s == nil || s.DB == nil || s.Journal == nil || l.OperationID == uuid.Nil || l.Owner == uuid.Nil || l.Token <= 0 {
		return false, ErrUnavailable
	}
	var done bool
	err := s.coveredEvent(ctx, l.OperationID, "content", func(tx *sql.Tx, eventID uuid.UUID) error {
		var err error
		done, err = advanceContent(ctx, tx, l, eventID)
		return err
	})
	if err != nil {
		return false, err
	}
	return done, nil
}

const lockContentJobSQL = `SELECT o.subject_id,o.manifest,o.action,o.nonce
 FROM erasure_history_jobs j JOIN erasure_history_operations o USING(operation_id)
 WHERE o.state IN ('erasure_in_progress','restricted') AND j.operation_id=$1 AND j.lease_owner=$2 AND j.lease_token=$3
   AND j.generation=$4 AND j.lease_until>clock_timestamp()
   AND EXISTS (SELECT FROM erasure_history_outbox h WHERE h.operation_id=o.operation_id AND h.event='content_handoff' AND h.event_key=o.action)
   AND EXISTS (SELECT FROM erasure_history_mutations m WHERE m.operation_id=o.operation_id AND m.kind='admission')
   AND NOT EXISTS (SELECT FROM erasure_history_outbox c WHERE c.operation_id=o.operation_id AND c.event='content_complete' AND c.event_key=o.action)
 FOR UPDATE OF j,o`

type contentWork struct {
	kind               string
	itemID, contextID  uuid.UUID
	authored, retiring bool
}

func advanceContent(ctx context.Context, tx *sql.Tx, l Lease, eventID uuid.UUID) (bool, error) {
	var subject, nonce uuid.UUID
	var raw []byte
	var action Action
	err := tx.QueryRowContext(ctx, lockContentJobSQL, l.OperationID, l.Owner, l.Token, workerGeneration).Scan(&subject, &raw, &action, &nonce)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrConflict
	}
	if err != nil {
		return false, ErrUnavailable
	}
	var m manifest
	if json.Unmarshal(raw, &m) != nil || !validChoice(action, nonce, m.Decisions) || !m.validForDrain(subject) {
		return false, ErrConflict
	}
	var generation uuid.UUID
	if err = tx.QueryRowContext(ctx, `SELECT generation FROM erasure_history_tracking WHERE id FOR SHARE`).Scan(&generation); err != nil {
		return false, ErrUnavailable
	}
	if generation != m.Generation {
		return false, ErrConflict
	}
	var disabled bool
	if err = tx.QueryRowContext(ctx, `SELECT disabled AND disabled_reason='account_erasure' FROM users WHERE id=$1 FOR UPDATE`, subject).Scan(&disabled); err != nil || !disabled {
		return false, ErrConflict
	}
	work, held, err := nextContentWork(ctx, tx, l.OperationID, subject)
	if err != nil {
		return false, err
	}
	if work == nil && held {
		if err = changeOne(ctx, tx, `UPDATE erasure_history_operations SET state='restricted'
 WHERE operation_id=$1 AND state IN ('erasure_in_progress','restricted')`, l.OperationID); err != nil {
			return false, err
		}
		return false, changeOne(ctx, tx, finishHistoryStepSQL, l.OperationID, l.Owner, l.Token, workerGeneration, true)
	}
	// A released restriction must return to the admitted state before attribution can change.
	if err = changeOne(ctx, tx, `UPDATE erasure_history_operations SET state='erasure_in_progress'
 WHERE operation_id=$1 AND state IN ('erasure_in_progress','restricted')`, l.OperationID); err != nil {
		return false, err
	}
	if work == nil {
		if err = changeOne(ctx, tx, `INSERT INTO erasure_history_outbox(operation_id,event,event_key) VALUES($1,'content_complete',$2)`, l.OperationID, action); err != nil {
			return false, err
		}
		return true, changeOne(ctx, tx, finishHistoryStepSQL, l.OperationID, l.Owner, l.Token, workerGeneration, true)
	}
	switch work.kind {
	case "channel", "dm":
		if work.retiring {
			action = PurgeAuthored
		}
		err = applyMessageContent(ctx, tx, l.OperationID, eventID, subject, action, *work)
	case "file":
		err = applyFileContent(ctx, tx, l.OperationID, eventID, subject, *work)
	case "private_retirement":
		err = applyPrivateRetirement(ctx, tx, l.OperationID, subject, *work)
	case "account":
		// Account-only reactions and pin actor references are removed by
		// their user FKs in the final transaction. Do not unpin peer content.
		err = nil
	default:
		err = ErrConflict
	}
	if err != nil {
		return false, err
	}
	if err = changeOne(ctx, tx, `INSERT INTO erasure_history_content_progress(operation_id,kind,item_id)
 VALUES($1,$2,$3)`, l.OperationID, work.kind, work.itemID); err != nil {
		return false, err
	}
	key := work.kind
	if work.kind != "account" {
		key += "/" + work.itemID.String()
	}
	if err = changeOne(ctx, tx, `INSERT INTO erasure_history_outbox(operation_id,event,event_key)
 VALUES($1,'content_invalidated',$2)`, l.OperationID, key); err != nil {
		return false, err
	}
	if err = changeOne(ctx, tx, finishHistoryStepSQL, l.OperationID, l.Owner, l.Token, workerGeneration, false); err != nil {
		return false, err
	}
	return false, nil
}

func nextContentWork(ctx context.Context, tx *sql.Tx, operationID, subject uuid.UUID) (*contentWork, bool, error) {
	var w contentWork
	err := tx.QueryRowContext(ctx, nextContentItemSQL, operationID).Scan(&w.kind, &w.itemID, &w.contextID, &w.authored, &w.retiring)
	if err == nil {
		return &w, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrUnavailable
	}
	var itemsLeft bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM erasure_history_items i WHERE i.operation_id=$1 AND NOT EXISTS (SELECT FROM erasure_history_content_progress p WHERE p.operation_id=i.operation_id AND p.kind=i.kind AND p.item_id=i.item_id))`, operationID).Scan(&itemsLeft); err != nil {
		return nil, false, ErrUnavailable
	}
	if itemsLeft {
		return nil, true, nil
	}
	var privateID uuid.UUID
	err = tx.QueryRowContext(ctx, `SELECT c.context_id FROM erasure_history_contexts c
 WHERE c.operation_id=$1 AND c.kind='dm' AND c.effect='retire' AND NOT EXISTS (
 SELECT FROM erasure_history_content_progress p WHERE p.operation_id=c.operation_id AND p.kind='private_retirement' AND p.item_id=c.context_id)
 ORDER BY c.context_id LIMIT 1 FOR UPDATE`, operationID).Scan(&privateID)
	if err == nil {
		return &contentWork{kind: "private_retirement", itemID: privateID, contextID: privateID}, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrUnavailable
	}
	var accountComplete bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM erasure_history_content_progress WHERE operation_id=$1 AND kind='account' AND item_id=$1)`, operationID).Scan(&accountComplete); err != nil {
		return nil, false, ErrUnavailable
	}
	if accountComplete {
		return nil, false, nil
	}
	var held bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM erasure_history_holds WHERE kind='account' AND item_id=$1 AND released_at IS NULL)`, subject).Scan(&held); err != nil {
		return nil, false, ErrUnavailable
	}
	if held {
		return nil, true, nil
	}
	return &contentWork{kind: "account", itemID: operationID}, false, nil
}
