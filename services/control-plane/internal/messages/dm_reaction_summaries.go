package messages

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/lib/pq"
)

// Keep the entire query static. The visibility clause is checked against
// purge.HiddenRangeFilter("dm", 2) in dm_reaction_summaries_test.go.
const dmNegotiatedReactionsForMessagesSQL = `
    WITH grouped AS (
        SELECT mr.message_id, mr.emoji, COUNT(*) AS reaction_count, BOOL_OR(mr.user_id = $2) AS me
        FROM dm_message_reactions mr
        INNER JOIN dm_messages dm ON dm.id = mr.message_id
        WHERE mr.message_id = ANY($1::uuid[])
          AND erasure_history_can_read('dm', dm.id, $2::uuid)
          AND NOT EXISTS (
              SELECT 1 FROM dm_message_hidden_ranges hr
              WHERE hr.user_id = $2 AND hr.conversation_id = dm.conversation_id
                AND dm.created_at >= hr.hidden_from AND dm.created_at < hr.hidden_to
                AND dm.pinned_at IS NULL
                AND (hr.includes_own OR dm.user_id IS DISTINCT FROM $2))
        GROUP BY mr.message_id, mr.emoji
    ), ranked AS (
        SELECT message_id, emoji, reaction_count, me,
               ROW_NUMBER() OVER (PARTITION BY message_id ORDER BY emoji ASC) AS emoji_rank
        FROM grouped
    )
    SELECT message_id, emoji, reaction_count, me, emoji_rank
    FROM ranked
    WHERE emoji_rank <= $3
    ORDER BY message_id, emoji_rank
`

// LoadNegotiatedDMReactionsForMessages returns bounded, name-free summaries
// and continuations for messages whose stored identities exceed one page.
func LoadNegotiatedDMReactionsForMessages(ctx context.Context, db *sql.DB, messageIDs []string, viewerID string) (map[string][]models.ReactionSummary, map[string]string, error) {
	if len(messageIDs) == 0 {
		return nil, nil, nil
	}
	rows, err := db.QueryContext(ctx, dmNegotiatedReactionsForMessagesSQL, pq.Array(messageIDs), viewerID, collection.ReactionLimit+1)
	if err != nil {
		return nil, nil, fmt.Errorf("query negotiated DM reactions: %w", err)
	}
	return scanNegotiatedReactionRows(ctx, db, rows, viewerID)
}
