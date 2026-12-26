// Package serveractivity records the privacy-preserving aggregate activity
// timestamp for a current server membership.
package serveractivity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrMembershipIncarnationChanged means the expected membership ended or was replaced.
var ErrMembershipIncarnationChanged = errors.New("server membership incarnation changed")

// RecordCurrentTx locks the current membership and advances its aggregate
// activity timestamp using the database clock. The shared membership lock is
// held through the caller's transaction, so a leave cannot race this write.
func RecordCurrentTx(ctx context.Context, tx *sql.Tx, serverID, userID string) error {
	if tx == nil {
		return errors.New("server activity transaction unavailable")
	}

	var joinedAt time.Time
	if err := tx.QueryRowContext(ctx, `
		SELECT joined_at
		FROM server_members
		WHERE server_id = $1 AND user_id = $2
		FOR SHARE
	`, serverID, userID).Scan(&joinedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMembershipIncarnationChanged
		}
		return fmt.Errorf("lock current server membership for activity: %w", err)
	}

	return RecordTx(ctx, tx, serverID, userID, joinedAt)
}

// RecordTx advances activity for the exact membership incarnation already
// locked by the caller. The database supplies the instant so no client or
// media-plane timestamp becomes activity evidence.
func RecordTx(ctx context.Context, tx *sql.Tx, serverID, userID string, joinedAt time.Time) error {
	if tx == nil {
		return errors.New("server activity transaction unavailable")
	}
	if joinedAt.IsZero() {
		return errors.New("server activity membership incarnation unavailable")
	}

	var recorded int
	err := tx.QueryRowContext(ctx, `
		INSERT INTO server_member_activity (
			server_id, user_id, joined_at, last_server_activity_at
		)
		SELECT server_id, user_id, joined_at, clock_timestamp()
		FROM server_members
		WHERE server_id = $1 AND user_id = $2 AND joined_at = $3
		ON CONFLICT (server_id, user_id) DO UPDATE
		SET last_server_activity_at = GREATEST(
			COALESCE(
				server_member_activity.last_server_activity_at,
				EXCLUDED.last_server_activity_at
			),
			EXCLUDED.last_server_activity_at
		)
		WHERE server_member_activity.joined_at = EXCLUDED.joined_at
		RETURNING 1
	`, serverID, userID, joinedAt).Scan(&recorded)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMembershipIncarnationChanged
	}
	if err != nil {
		return fmt.Errorf("record server member activity: %w", err)
	}
	if recorded != 1 {
		return fmt.Errorf("record server member activity returned %d rows", recorded)
	}
	return nil
}
