package voice

import (
	"context"
	"database/sql"
	"fmt"
)

// DeleteMemberTemporaryGrantsTx is the membership-loss path for move grants.
// The caller holds server visibility, voice lifecycle and authority locks,
// captures the departing audience and owns the single key fence and the
// post-commit disconnect. A stand-alone revoke must use the grant manager.
func DeleteMemberTemporaryGrantsTx(ctx context.Context, tx *sql.Tx, serverID, userID string) error {
	_, err := tx.ExecContext(ctx, `
  DELETE FROM channel_permission_overrides o USING channels c
  WHERE o.channel_id=c.id AND c.server_id=$1
    AND o.target_type='user' AND o.target_id=$2
    AND o.is_temporary AND o.temporary_reason=$3`, serverID, userID, tempGrantReason)
	if err != nil {
		return fmt.Errorf("remove departing member move grants: %w", err)
	}
	return nil
}
