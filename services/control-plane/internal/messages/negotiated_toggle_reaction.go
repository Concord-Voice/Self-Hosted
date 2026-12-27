package messages

import (
	"context"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
)

// Keep this query static. Its visibility clause is equivalent to
// purge.HiddenRangeFilter("dm", 3), while message ID, emoji, and viewer remain
// bound query parameters.
const dmNegotiatedReactionSummarySQL = `
    SELECT COUNT(*), COALESCE(BOOL_OR(mr.user_id = $3),false)
    FROM dm_message_reactions mr
    INNER JOIN dm_messages dm ON dm.id = mr.message_id
    WHERE mr.message_id = $1 AND mr.emoji = $2
      AND erasure_history_can_read('dm', dm.id, $3::uuid)
      AND NOT EXISTS (
          SELECT 1 FROM dm_message_hidden_ranges hr
          WHERE hr.user_id = $3 AND hr.conversation_id = dm.conversation_id
            AND dm.created_at >= hr.hidden_from AND dm.created_at < hr.hidden_to
            AND dm.pinned_at IS NULL
            AND (hr.includes_own OR dm.user_id IS DISTINCT FROM $3))
`

func (h *Handler) buildNegotiatedDMReactionSummary(ctx context.Context, messageID, emoji, viewerID string) *models.ReactionSummary {
	summary := &models.ReactionSummary{Emoji: emoji}
	if err := h.db.QueryRowContext(ctx, dmNegotiatedReactionSummarySQL, messageID, emoji, viewerID).Scan(&summary.Count, &summary.Me); err != nil {
		h.log.Error("query negotiated reaction summary", "error", err)
		return nil
	}
	if summary.Count == 0 {
		return nil
	}
	hydrateReactionSummary(h.db, summary, h.log.Warn)
	return summary
}
