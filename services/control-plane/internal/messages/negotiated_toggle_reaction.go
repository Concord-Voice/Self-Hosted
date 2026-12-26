package messages

import (
	"context"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/purge"
)

//nolint:gosec // HiddenRangeFilter has a hardcoded alias and placeholder; values remain parameterized.
var dmNegotiatedReactionSummarySQL = `
    SELECT COUNT(*), COALESCE(BOOL_OR(mr.user_id = $3),false)
    FROM dm_message_reactions mr
    INNER JOIN dm_messages dm ON dm.id = mr.message_id
    WHERE mr.message_id = $1 AND mr.emoji = $2
    ` + purge.HiddenRangeFilter("dm", 3) + `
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
