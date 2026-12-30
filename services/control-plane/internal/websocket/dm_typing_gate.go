package websocket

import (
	"context"
	"log"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmblock"
)

const dmTypingGateConcurrency = 8

func (h *Hub) dmTypingAllowed(ctx context.Context, conversationID, userID string) error {
	if h.dmTypingCheck != nil {
		return h.dmTypingCheck(ctx, conversationID, userID)
	}
	return dmblock.CanSendNow(ctx, h.db, conversationID, userID)
}

func (h *Hub) dispatchDMTyping(broadcastMsg DMBroadcastMessage, conversationID, userID string) {
	slots := h.dmTypingSlots
	if slots == nil {
		// Defensive fail-closed: hubs without initialized slots drop transient typing.
		return
	}
	select {
	case slots <- struct{}{}:
	default:
		// Pool saturated; drop transient typing indicator instead of blocking Run.
		return
	}
	parentCtx := h.ingressCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	go func() {
		defer func() { <-slots }()
		ctx, cancel := context.WithTimeout(parentCtx, channelAuthCtxTimeout)
		defer cancel()
		if err := h.dmTypingAllowed(ctx, conversationID, userID); err != nil {
			if ctx.Err() != nil && parentCtx.Err() == nil {
				log.Printf("dm_typing sender gate timed out for conversation %s", sanitizeLogValue(conversationID))
			}
			return
		}
		select {
		case h.dmBroadcast <- broadcastMsg:
		case <-h.done:
		default:
		}
	}()
}
