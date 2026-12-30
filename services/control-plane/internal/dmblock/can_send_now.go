package dmblock

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// CanSendNow reports whether userID may currently send into conversationID
// (current participant and conversation passes guardBlockedConversationTx).
// Runs in a read-only transaction with no row locks and fails closed on nil db,
// non-membership, blocked pair, pending reconciliation, or any DB error.
func CanSendNow(ctx context.Context, db *sql.DB, conversationID, userID string) (err error) {
	if db == nil {
		return ErrUnavailable
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("dm can send now begin tx: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("dm can send now rollback tx: %w", rbErr))
		}
	}()

	var isParticipant bool
	if err := tx.QueryRowContext(
		ctx,
		`SELECT EXISTS(SELECT 1 FROM dm_participants WHERE conversation_id = $1 AND user_id = $2)`,
		conversationID, userID,
	).Scan(&isParticipant); err != nil {
		return fmt.Errorf("dm can send now check participant: %w", err)
	}
	if !isParticipant {
		return ErrUnavailable
	}
	return guardBlockedConversationTx(ctx, tx, conversationID)
}
