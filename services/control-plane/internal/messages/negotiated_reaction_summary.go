package messages

import (
	"context"
	"net/http"
	"net/url"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/gin-gonic/gin"
)

// ParseReactionSummary negotiates count and viewer state independently of
// history pagination. Reject ambiguous values before any toggle is performed.
func ParseReactionSummary(c *gin.Context) (bool, bool) {
	query, err := url.ParseQuery(c.Request.URL.RawQuery)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid reaction summary"})
		return false, false
	}
	values, present := query["reaction_summary"]
	if !present {
		return false, true
	}
	if len(values) != 1 || values[0] != "v1" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid reaction summary"})
		return false, false
	}
	return true, true
}

func (h *Handler) enrichNegotiatedMessages(ctx context.Context, messages []models.MessageWithUser, userID string) error {
	if len(messages) == 0 {
		return nil
	}
	messageIDs := make([]string, len(messages))
	for i, message := range messages {
		messageIDs[i] = message.ID
	}
	reactionMap, cursors, err := loadNegotiatedReactionsForMessages(ctx, h.db, messageIDs, userID)
	if err != nil {
		return err
	}
	for i := range messages {
		if reactions, ok := reactionMap[messages[i].ID]; ok {
			messages[i].Reactions = reactions
		}
		if cursor, ok := cursors[messages[i].ID]; ok {

			messages[i].ReactionsNextCursor = &cursor
		}
	}
	h.attachRepliedTo(messages, userID)
	h.attachAttachments(messages, userID)
	return nil
}

func negotiatedReactionSummary(summary *models.ReactionSummary) *models.ReactionSummary {
	if summary == nil {
		return nil
	}
	summaryCopy := *summary
	summaryCopy.Users = nil
	return &summaryCopy
}
