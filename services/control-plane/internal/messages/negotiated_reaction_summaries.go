package messages

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/lib/pq"
)

const negotiatedReactionsForMessagesSQL = `
    WITH grouped AS (
        SELECT mr.message_id, mr.emoji, COUNT(*) AS reaction_count, BOOL_OR(mr.user_id = $2) AS me
        FROM message_reactions mr
        WHERE mr.message_id = ANY($1::uuid[])
          AND erasure_history_can_read('channel', mr.message_id, $2::uuid)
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

func loadNegotiatedReactionsForMessages(ctx context.Context, db *sql.DB, messageIDs []string, viewerID string) (map[string][]models.ReactionSummary, map[string]string, error) {
	if len(messageIDs) == 0 {
		return nil, nil, nil
	}
	rows, err := db.QueryContext(ctx, negotiatedReactionsForMessagesSQL, pq.Array(messageIDs), viewerID, collection.ReactionLimit+1)
	if err != nil {
		return nil, nil, fmt.Errorf("query negotiated reactions: %w", err)
	}
	return scanNegotiatedReactionRows(ctx, db, rows, viewerID)
}

func scanNegotiatedReactionRows(ctx context.Context, db *sql.DB, rows *sql.Rows, viewerID string) (map[string][]models.ReactionSummary, map[string]string, error) {
	defer func() { _ = rows.Close() }()
	summaries := make(map[string][]models.ReactionSummary)
	overflow := make(map[string]bool)
	for rows.Next() {
		var messageID, emoji string
		var summary models.ReactionSummary
		var rank int
		if err := rows.Scan(&messageID, &emoji, &summary.Count, &summary.Me, &rank); err != nil {
			return nil, nil, fmt.Errorf("scan negotiated reaction: %w", err)
		}
		summary.Emoji = emoji
		if rank <= collection.ReactionLimit {
			summaries[messageID] = append(summaries[messageID], summary)
		} else {
			overflow[messageID] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("iterate negotiated reactions: %w", err)
	}
	hydrateReactionMap(db, summaries)
	cursors := make(map[string]string, len(overflow))
	for messageID := range overflow {
		page, err := collection.New(ctx, collection.Reactions, viewerID, messageID, "")
		if err != nil {
			return nil, nil, fmt.Errorf("create reaction continuation: %w", err)
		}
		reactions := summaries[messageID]
		token, err := page.Cursor(collection.Key{Emoji: reactions[len(reactions)-1].Emoji})
		if err != nil {
			return nil, nil, fmt.Errorf("encode reaction continuation: %w", err)
		}
		cursors[messageID] = token
	}
	return summaries, cursors, nil
}
