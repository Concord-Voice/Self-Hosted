package websocket

import (
	"context"
	"log"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/google/uuid"
)

// checkTypingDeliveryPermissions re-checks the sender's current membership,
// timeout, VIEW, and SEND permissions (uncached), then resolves recipients in
// one fresh readers query (VIEW + ReadMessageHistory). Every denial on this
// path is silent and non-definitive so a VIEW-only subscriber stays subscribed
// for live messages.
func (h *Hub) checkTypingDeliveryPermissions(
	ctx context.Context,
	req channelDeliveryRequest,
	checker ChannelPermissionChecker,
) ([]channelDeliveryDecision, bool) {
	if h.db == nil || req.serverID == uuid.Nil || req.viewPerm == 0 {
		return nil, false
	}

	// Sender gate: member exists, not timed out, holds VIEW and SEND uncached.
	memberExists, timedOut, _, _, err := h.decideActiveMemberTimeout(ctx, req.serverID, req.senderGateUserID)
	if err != nil || !memberExists || timedOut {
		if err != nil && ctx.Err() == nil {
			log.Printf("Failed to check typing sender timeout status: %v", err)
		}
		return nil, false
	}
	canSend, err := h.decideChannelPermissions(
		ctx, checker, req.serverID, req.channelID, req.senderGateUserID,
		[]int64{req.viewPerm, channelperm.SendMessages}, true,
	)
	if err != nil || !canSend {
		if err != nil && ctx.Err() == nil {
			log.Printf("Failed to check typing sender permissions: %v", err)
		}
		return nil, false
	}

	readersChecker, ok := checker.(ChannelReadersChecker)
	if !ok || readersChecker == nil {
		log.Printf("Channel readers permission checker not configured")
		return nil, false
	}

	userIDs := make([]string, 0, len(req.recipients))
	seen := make(map[uuid.UUID]struct{}, len(req.recipients))
	for _, r := range req.recipients {
		if _, exists := seen[r.userID]; !exists {
			seen[r.userID] = struct{}{}
			userIDs = append(userIDs, r.userID.String())
		}
	}
	queryCtx, cancel := context.WithTimeout(ctx, channelAuthCtxTimeout)
	readerIDs, err := readersChecker.FilterReadableUserIDsForChannelFresh(
		queryCtx, req.serverID.String(), req.channelID.String(), userIDs,
	)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("Failed to check typing recipients: %v", err)
		}
		return nil, false
	}

	allowed := make(map[string]struct{}, len(readerIDs))
	for _, id := range readerIDs {
		allowed[id] = struct{}{}
	}
	decisions := make([]channelDeliveryDecision, 0, len(req.recipients))
	for _, r := range req.recipients {
		_, hasRead := allowed[r.userID.String()]
		decisions = append(decisions, channelDeliveryDecision{
			clientID:   r.clientID,
			userID:     r.userID,
			allowed:    hasRead,
			definitive: false,
		})
	}
	return decisions, false
}

// markDecisionsNonDefinitive prevents typing-frame denials (including NSFW)
// from unsubscribing a recipient who still legitimately receives live messages.
func markDecisionsNonDefinitive(decisions []channelDeliveryDecision) []channelDeliveryDecision {
	for i := range decisions {
		decisions[i].definitive = false
	}
	return decisions
}
