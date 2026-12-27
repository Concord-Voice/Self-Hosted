package members

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/google/uuid"
)

// The visibility capture lock is already held. Use the same lifecycle lock as
// voice admission before the moderation user and channel locks.
func lockDepartureVoiceTx(ctx context.Context, tx *sql.Tx, target string) error {
	id, err := uuid.Parse(target)
	if err != nil {
		return fmt.Errorf("parse departure target: %w", err)
	}
	if err := rbac.LockServerVoiceLifecycleTx(ctx, tx, id); err != nil {
		return fmt.Errorf("lock departure voice lifecycle: %w", err)
	}
	return nil
}

// The caller owns the lifecycle and membership locks and has captured the
// audience. The existing membership fence revokes channel access once.
func clearDepartureOverridesTx(ctx context.Context, tx *sql.Tx, serverID, userID string) error {
	if err := voice.DeleteMemberTemporaryGrantsTx(ctx, tx, serverID, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
  DELETE FROM channel_permission_overrides o USING channels c
  WHERE o.channel_id=c.id AND c.server_id=$1
    AND o.target_type='user' AND o.target_id=$2 AND NOT o.is_temporary`, serverID, userID); err != nil {
		return fmt.Errorf("remove departing member channel targets: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
  DELETE FROM category_permission_overrides o USING channel_groups g
  WHERE o.category_id=g.id AND g.server_id=$1
    AND o.target_type='user' AND o.target_id=$2`, serverID, userID); err != nil {
		return fmt.Errorf("remove departing member category targets: %w", err)
	}
	return nil
}

// A preemptive ban normally has no lost access to fence. A stale temporary
// grant is the exception. The visibility and lifecycle locks stabilize this set.
func (h *Handler) lockStaleGrantsTx(ctx context.Context, tx *sql.Tx, req banFenceRequest, fence *memberAuthorityFence) (err error) {
	rows, err := tx.QueryContext(ctx, `
  SELECT o.channel_id FROM channel_permission_overrides o
  JOIN channels c ON c.id=o.channel_id
  WHERE c.server_id=$1 AND o.target_type='user' AND o.target_id=$2
    AND o.is_temporary AND o.temporary_reason='move_granted'
  ORDER BY o.channel_id`, req.serverID, req.targetUserID)
	if err != nil {
		return fmt.Errorf("read stale move grants: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close stale move grants: %w", closeErr)
		}
	}()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return fmt.Errorf("read move grant channel: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate move grants: %w", err)
	}
	if len(ids) == 0 {
		return nil
	}
	if h.authority == nil {
		return errors.New("member authority coordinator unavailable")
	}
	if _, err := h.authority.LockServerAuthorityChannelsTx(ctx, tx, req.serverID); err != nil {
		return fmt.Errorf("lock stale grant authority: %w", err)
	}
	fence.channelIDs = ids
	return nil
}
