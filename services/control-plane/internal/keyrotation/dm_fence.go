package keyrotation

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"
)

// RecordDMFenceTx revokes the conversation's newest wrapped epoch in tx and
// names its successor. It records any DM epoch fence, not only departures.
// It is a no-op, returning (0, 0), when no epoch exists or when no
// participant other than the departing users remains. ON CONFLICT keeps an
// earlier fence's row, so two departures before a mint collapse into one.
//
// departing lets a caller fence before its participant rows are gone; a nil
// slice is treated as empty. An empty actorID writes revoked_by NULL.
//
// RecordDMFenceTx takes no lock. The caller holds the dm_conversations row
// FOR NO KEY UPDATE or stronger in tx before calling, so the ledger
// trigger's FOR SHARE never waits.
func RecordDMFenceTx(ctx context.Context, tx *sql.Tx, conversationID string,
	departing []string, reason, actorID string) (revoked, successor int, err error) {
	if departing == nil {
		// lib/pq sends a nil slice as NULL, and `<> ALL(NULL)` is NULL, which
		// would skip the fence silently.
		departing = []string{}
	}
	var current int
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(key_version), 0) FROM dm_channel_keys WHERE conversation_id = $1`,
		conversationID).Scan(&current); err != nil {
		return 0, 0, fmt.Errorf("record dm fence: read epoch: %w", err)
	}
	if current == 0 {
		return 0, 0, nil
	}
	var remaining bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM dm_participants WHERE conversation_id = $1 AND user_id <> ALL($2::uuid[]))`,
		conversationID, pq.Array(departing)).Scan(&remaining); err != nil {
		return 0, 0, fmt.Errorf("record dm fence: read participants: %w", err)
	}
	if !remaining {
		return 0, 0, nil
	}
	actor := sql.NullString{String: actorID, Valid: actorID != ""}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO dm_key_revocations (conversation_id, revoked_epoch, successor_epoch, reason, revoked_by)
		 VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (conversation_id, revoked_epoch) DO NOTHING`,
		conversationID, current, current+1, reason, actor); err != nil {
		return 0, 0, fmt.Errorf("record dm fence: insert: %w", err)
	}
	return current, current + 1, nil
}
