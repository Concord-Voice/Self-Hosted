package websocket

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// BroadcastChannelMessageMutation binds a pin or reaction event to the source
// item. Only the delivery worker resolves its audience, after the queue wait.
func (h *Hub) BroadcastChannelMessageMutation(channelID uuid.UUID, messageID string, message OutgoingMessage) {
	source, err := uuid.Parse(messageID)
	if err != nil || source == uuid.Nil || channelID == uuid.Nil {
		return
	}
	h.broadcast <- BroadcastMessage{ChannelID: channelID, RequireViewAuth: true, historyMessageID: source, Data: message}
}

// Keep the existing view and NSFW decisions for ordinary messages. Retained
// items also require both a historical grant and current history permission.
// Losing one item's grant must never unsubscribe a user from the channel.
func (h *Hub) filterHistoryDelivery(ctx context.Context, req channelDeliveryRequest, decisions []channelDeliveryDecision) ([]channelDeliveryDecision, error) {
	if req.historyMessageID == uuid.Nil || len(decisions) == 0 {
		return decisions, nil
	}
	if h.db == nil || req.serverID == uuid.Nil || req.channelID == uuid.Nil {
		return nil, errors.New("missing channel history delivery authority")
	}
	ctx, cancel := context.WithTimeout(ctx, channelAuthCtxTimeout)
	defer cancel()
	var granted pq.StringArray
	err := h.db.QueryRowContext(ctx, `SELECT ARRAY(
        SELECT viewer FROM unnest($2::uuid[]) AS viewer
        WHERE erasure_history_can_read('channel',$1,viewer)
            AND EXISTS (SELECT FROM messages WHERE id=$1 AND channel_id=$3)
    ) WHERE EXISTS (
        SELECT FROM erasure_history_items i JOIN erasure_history_operations o USING(operation_id)
        WHERE i.kind='channel' AND i.item_id=$1 AND o.admitted_at IS NOT NULL
    )`, req.historyMessageID, pq.Array(uniqueRecipientUserIDs(req.recipients)), req.channelID).Scan(&granted)
	if errors.Is(err, sql.ErrNoRows) {
		return decisions, nil
	}
	if err != nil {
		return nil, err
	}
	ids, err := channelperm.FilterUsers(ctx, h.db, req.serverID.String(), req.channelID.String(), granted, channelperm.ReadMessageHistory)
	if err != nil {
		return nil, err
	}
	readers := make(map[string]bool, len(ids))
	for _, id := range ids {
		readers[id] = true
	}
	for i, d := range decisions {
		if d.allowed && !readers[d.userID.String()] {
			decisions[i].allowed = false
			decisions[i].definitive = false
		}
	}
	return decisions, nil
}
