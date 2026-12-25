package api

import (
	"context"
	"log"

	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
)

type dmConversationBroadcaster interface {
	BroadcastToDMParticipantsExceptContext(ctx context.Context, conversationID uuid.UUID, excludeUser *uuid.UUID, msg websocket.OutgoingMessage) bool
}

type hubDMConversationNotifier struct {
	hub dmConversationBroadcaster
}

var _ media.DMConversationNotifier = (*hubDMConversationNotifier)(nil)

func newDMConversationNotifier(hub dmConversationBroadcaster) media.DMConversationNotifier {
	if hub == nil {
		return nil
	}
	return &hubDMConversationNotifier{hub: hub}
}

func (n *hubDMConversationNotifier) BroadcastDMConversationUpdated(ctx context.Context, conversationID uuid.UUID, name, iconURL *string) {
	if n == nil || n.hub == nil {
		return
	}
	if !n.hub.BroadcastToDMParticipantsExceptContext(ctx, conversationID, nil, websocket.OutgoingMessage{
		Type: "dm_conversation_updated",
		Data: map[string]interface{}{
			"conversation_id": conversationID.String(),
			"name":            name,
			"icon_url":        iconURL,
		},
	}) {
		log.Printf("Failed to broadcast dm_conversation_updated for conversation %s", conversationID)
	}
}
