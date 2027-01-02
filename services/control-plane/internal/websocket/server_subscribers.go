package websocket

import (
	"github.com/google/uuid"
)

func (h *Hub) recordServerSubUser(serverID, userID uuid.UUID) {
	if h == nil || serverID == uuid.Nil || userID == uuid.Nil {
		return
	}
	h.serverSubSnapshotMu.Lock()
	defer h.serverSubSnapshotMu.Unlock()
	if h.serverSubUsers == nil {
		h.serverSubUsers = make(map[uuid.UUID]map[uuid.UUID]int)
	}
	users, ok := h.serverSubUsers[serverID]
	if !ok {
		users = make(map[uuid.UUID]int)
		h.serverSubUsers[serverID] = users
	}
	users[userID]++
}

func (h *Hub) unrecordServerSubUser(serverID, userID uuid.UUID) {
	if h == nil || serverID == uuid.Nil || userID == uuid.Nil {
		return
	}
	h.serverSubSnapshotMu.Lock()
	defer h.serverSubSnapshotMu.Unlock()
	users, ok := h.serverSubUsers[serverID]
	if !ok {
		return
	}
	count := users[userID]
	if count <= 1 {
		delete(users, userID)
	} else {
		users[userID] = count - 1
	}
	if len(users) == 0 {
		delete(h.serverSubUsers, serverID)
	}
}

// ServerSubscriberUserIDs returns the distinct user IDs with at least one
// active connection subscribed to serverID, along with whether the snapshot
// succeeded. Reads an RWMutex-guarded mirror so callers holding a database
// transaction never block waiting on Hub.Run.
func (h *Hub) ServerSubscriberUserIDs(serverID uuid.UUID) ([]string, bool) {
	if h == nil || serverID == uuid.Nil {
		return nil, false
	}
	if h.done != nil {
		select {
		case <-h.done:
			return nil, false
		default:
		}
	}
	h.serverSubSnapshotMu.RLock()
	users := h.serverSubUsers[serverID]
	if len(users) == 0 {
		h.serverSubSnapshotMu.RUnlock()
		return nil, true
	}
	userIDs := make([]string, 0, len(users))
	for userID, count := range users {
		if count > 0 {
			userIDs = append(userIDs, userID.String())
		}
	}
	h.serverSubSnapshotMu.RUnlock()
	return userIDs, true
}
