package erasurehistory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
)

// FinalizeActive is intentionally separate from delivery and physical
// disposal. The account adapter acquires the established user barriers,
// then performs the account-only work inside this same transaction.
func (s *Service) FinalizeActive(ctx context.Context, op uuid.UUID,
	lock, remove func(context.Context, *sql.Tx, uuid.UUID) error) error {
	if s == nil || s.DB == nil || s.Journal == nil || lock == nil || remove == nil {
		return ErrUnavailable
	}
	var complete, ready bool
	err := s.DB.QueryRowContext(ctx, `SELECT state='completed' AND active_done,
 EXISTS(SELECT FROM erasure_history_outbox b WHERE b.operation_id=o.operation_id
 AND b.event='content_complete' AND b.event_key=o.action)
 FROM erasure_history_operations o WHERE operation_id=$1`, op).Scan(&complete, &ready)
	if errors.Is(err, sql.ErrNoRows) || !ready && err == nil {
		return ErrConflict
	}
	if err != nil {
		return ErrUnavailable
	}
	if complete {
		return nil
	}
	return s.coveredMutation(ctx, op, "finalize", func(tx *sql.Tx) error {
		var subject, nonce, generation uuid.UUID
		var raw []byte
		var action Action
		err := tx.QueryRowContext(ctx, `SELECT o.subject_id,o.manifest,o.nonce,o.action,t.generation
 FROM erasure_history_operations o JOIN erasure_history_jobs j USING(operation_id)
 JOIN erasure_history_tracking t ON t.id
 WHERE o.operation_id=$1 AND o.state='erasure_in_progress' AND o.admitted_at IS NOT NULL
 AND j.generation=$2 AND NOT o.active_done
 AND EXISTS(SELECT FROM erasure_history_mutations WHERE operation_id=$1 AND kind='content')
 AND EXISTS(SELECT FROM erasure_history_outbox WHERE operation_id=$1 AND event='content_handoff' AND event_key=o.action)
 AND EXISTS(SELECT FROM erasure_history_outbox WHERE operation_id=$1 AND event='content_complete' AND event_key=o.action)
 FOR UPDATE OF j,o FOR SHARE OF t`, op, workerGeneration).Scan(&subject, &raw, &nonce, &action, &generation)
		if err != nil {
			return ErrConflict
		}
		var m manifest
		if json.Unmarshal(raw, &m) != nil || generation != m.Generation || !validChoice(action, nonce, m.Decisions) || !m.validForDrain(subject) {
			return ErrConflict
		}
		if err = lock(ctx, tx, subject); err != nil {
			return err
		}
		pending, err := remaining(ctx, tx, op, m)
		if err != nil {
			return err
		}
		if pending != nil {
			return ErrConflict
		}
		if err = checkFinalScope(ctx, tx, op, subject); err != nil {
			return err
		}
		// Migration 274 blocks deletion during scoped work. Clear the private
		// inventory and remove the subject atomically, never in two commits.
		if err = changeOne(ctx, tx, `UPDATE erasure_history_operations
 SET state='completed',active_done=TRUE,subject_id=NULL,family_id=NULL,binding=NULL,manifest=NULL
 WHERE operation_id=$1 AND state='erasure_in_progress' AND subject_id=$2`, op, subject); err != nil {
			return err
		}
		if err = remove(ctx, tx, subject); err != nil {
			return err
		}
		var remains bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM users WHERE id=$1)
 OR EXISTS(SELECT FROM presence_history WHERE sender_id=$1)
 OR EXISTS(SELECT FROM user_presence_settings WHERE user_id=$1)`, subject).Scan(&remains); err != nil {
			return ErrUnavailable
		}
		if remains {
			return ErrConflict
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO erasure_history_outbox(operation_id,event,event_key)
 VALUES ($1,'replay','active_complete'),($1,'invalidation','account_removed')`, op)
		if err != nil {
			return ErrUnavailable
		}
		return nil
	})
}

// Deny unreviewed cascades even if a worker has reported success. The
// locked user row prevents new foreign-key references during this check.
func checkFinalScope(ctx context.Context, tx *sql.Tx, op, subject uuid.UUID) error {
	var blocked bool
	err := tx.QueryRowContext(ctx, `SELECT
 NOT EXISTS(SELECT FROM users WHERE id=$2 AND disabled AND disabled_reason='account_erasure')
 OR EXISTS(SELECT FROM servers WHERE owner_id=$2)
 OR EXISTS(SELECT FROM server_members WHERE user_id=$2)
 OR EXISTS(SELECT FROM dm_participants WHERE user_id=$2)
 OR EXISTS(SELECT FROM dm_conversations WHERE created_by=$2)
 OR EXISTS(SELECT FROM channel_initial_key_distributions WHERE creator_id=$2)
 OR EXISTS(SELECT FROM messages WHERE user_id=$2)
 OR EXISTS(SELECT FROM dm_messages WHERE user_id=$2)
 OR EXISTS(SELECT FROM erasure_history_holds WHERE released_at IS NULL AND
 (operation_id=$1 OR (kind='account' AND item_id=$2)))
 OR NOT EXISTS(SELECT FROM erasure_history_content_progress WHERE operation_id=$1 AND kind='account' AND item_id=$1)
 OR EXISTS(SELECT FROM erasure_history_contexts c WHERE c.operation_id=$1 AND c.effect='retire'
  AND NOT EXISTS(SELECT FROM erasure_history_content_progress p
   WHERE p.operation_id=c.operation_id AND p.kind='private_retirement' AND p.item_id=c.context_id))
 OR EXISTS(SELECT FROM erasure_history_items i WHERE operation_id=$1 AND
  NOT EXISTS(SELECT FROM erasure_history_content_progress p
   WHERE p.operation_id=i.operation_id AND p.kind=i.kind AND p.item_id=i.item_id))
 OR EXISTS(SELECT FROM account_erasure_jobs WHERE user_id=$2)`, op, subject).Scan(&blocked)
	if err != nil {
		return ErrUnavailable
	}
	if blocked {
		return ErrConflict
	}
	return nil
}
