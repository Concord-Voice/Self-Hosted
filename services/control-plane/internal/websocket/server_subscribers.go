package websocket

import (
	"context"

	"github.com/google/uuid"
)

type serverSubscribersQuery struct {
	serverID uuid.UUID
	reply    chan []string
}

func (h *Hub) collectServerSubscriberUserIDs(serverID uuid.UUID) []string {
	subs, ok := h.serverSubscriptions[serverID]
	if !ok || len(subs) == 0 {
		return nil
	}
	seen := make(map[uuid.UUID]struct{}, len(subs))
	userIDs := make([]string, 0, len(subs))
	for clientID := range subs {
		client, ok := h.clients[clientID]
		if !ok {
			continue
		}
		if _, dup := seen[client.UserID]; dup {
			continue
		}
		seen[client.UserID] = struct{}{}
		userIDs = append(userIDs, client.UserID.String())
	}
	return userIDs
}

// ServerSubscriberUserIDs returns the distinct user IDs with at least one
// active connection subscribed to serverID. Safe to call from any goroutine;
// returns nil if the hub is nil, stopped, or ctx expires before Run responds.
func (h *Hub) ServerSubscriberUserIDs(ctx context.Context, serverID uuid.UUID) []string {
	if h == nil || h.queryServerSubscribers == nil || serverID == uuid.Nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reply := make(chan []string, 1)
	query := serverSubscribersQuery{
		serverID: serverID,
		reply:    reply,
	}
	select {
	case h.queryServerSubscribers <- query:
	case <-h.done:
		return nil
	case <-ctx.Done():
		return nil
	}
	select {
	case userIDs := <-reply:
		return userIDs
	case <-h.done:
		return nil
	case <-ctx.Done():
		return nil
	}
}
