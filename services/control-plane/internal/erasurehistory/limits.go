package erasurehistory

import (
	"context"
	"database/sql"

	"github.com/google/uuid"
)

// PreserveLimits installs the item-only representation before the evidence
// custodian may retire an operation. It never authorizes evidence destruction.
// The maintenance transaction briefly fences overlapping grant changes. Rejoin
// and key loss subsequently narrow both representations via migration 291.
func (s *Service) PreserveLimits(ctx context.Context, op uuid.UUID) error {
	return s.coveredMutation(ctx, op, "restriction", func(tx *sql.Tx) error {
		// Fence source triggers before taking the snapshot. Ordinary reads continue.
		if _, err := tx.ExecContext(ctx, `LOCK TABLE erasure_history_reader_grants, erasure_history_item_audience_viewers
 IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return ErrUnavailable
		}
		var ready bool
		if err := tx.QueryRowContext(ctx, `SELECT active_done AND state='completed' AND subject_id IS NULL
 AND NOT EXISTS(SELECT FROM erasure_history_holds WHERE operation_id=$1 AND released_at IS NULL)
 FROM erasure_history_operations WHERE operation_id=$1 FOR UPDATE`, op).Scan(&ready); err != nil || !ready {
			return ErrConflict
		}
		// Seed readers only for newly created limits. A prior limit can never
		// regain a viewer, even from a newer operation on the same attachment.
		if _, err := tx.ExecContext(ctx, `WITH added AS (
 INSERT INTO erasure_history_item_audience_limits(kind,item_id,context_id,server_id,epoch,compacted_at)
 SELECT kind,item_id,context_id,server_id,epoch,now() FROM erasure_history_items WHERE operation_id=$1
 ON CONFLICT(kind,item_id) DO NOTHING RETURNING audience_id,kind,item_id)
 INSERT INTO erasure_history_item_audience_viewers(audience_id,viewer_id)
 SELECT a.audience_id,g.viewer_id FROM added a JOIN erasure_history_reader_grants g USING(kind,item_id)
 JOIN users u ON u.id=g.viewer_id AND NOT u.disabled
 WHERE g.operation_id=$1 AND erasure_history_can_read(g.kind,g.item_id,g.viewer_id)`, op); err != nil {
			return ErrUnavailable
		}
		// Reconcile with all applicable restrictions. A mismatched context or
		// epoch cannot be merged into a different item authorization.
		var mismatch bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT FROM erasure_history_items i LEFT JOIN erasure_history_item_audience_limits a USING(kind,item_id)
 WHERE i.operation_id=$1 AND (a.audience_id IS NULL OR
 (i.context_id,i.server_id,i.epoch) IS DISTINCT FROM (a.context_id,a.server_id,a.epoch)))`, op).Scan(&mismatch); err != nil || mismatch {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `MERGE INTO erasure_history_item_audience_viewers v
 USING (SELECT a.audience_id,i.kind,i.item_id FROM erasure_history_items i
 JOIN erasure_history_item_audience_limits a USING(kind,item_id) WHERE i.operation_id=$1) s
 ON v.audience_id=s.audience_id
 WHEN MATCHED AND NOT erasure_history_can_read(s.kind,s.item_id,v.viewer_id) THEN DELETE`, op); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.ExecContext(ctx, `UPDATE erasure_history_item_audience_limits a SET deny_all=TRUE
 FROM erasure_history_items i WHERE i.operation_id=$1 AND (a.kind,a.item_id)=(i.kind,i.item_id)
 AND NOT EXISTS(SELECT FROM erasure_history_item_audience_viewers v WHERE v.audience_id=a.audience_id)`, op); err != nil {
			return ErrUnavailable
		}
		return nil
	})
}
