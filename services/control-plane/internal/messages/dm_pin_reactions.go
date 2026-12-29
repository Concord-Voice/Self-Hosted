package messages

import "context"

func (h *Handler) attachNegotiatedDMPinReactions(ctx context.Context, pinned []dmPinnedMessage, userID string) error {
	if len(pinned) == 0 {
		return nil
	}
	messageIDs := make([]string, len(pinned))
	for i, message := range pinned {
		messageIDs[i] = message.ID
	}
	reactionMap, cursors, err := LoadNegotiatedDMReactionsForMessages(ctx, h.db, messageIDs, userID)
	if err != nil {
		return err
	}
	for i := range pinned {
		if reactions, ok := reactionMap[pinned[i].ID]; ok {
			pinned[i].Reactions = reactions
		}
		if cursor, ok := cursors[pinned[i].ID]; ok {

			pinned[i].ReactionsNextCursor = &cursor
		}
	}
	return nil
}
