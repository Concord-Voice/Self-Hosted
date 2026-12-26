package websocket

import (
	"time"

	"github.com/google/uuid"
)

// NotePublicMemberPresenceForTest drives the hub boundary after audience and
// hidden-presence decisions. It is test-only so external tests do not reach a
// private presentation detail.
func NotePublicMemberPresenceForTest(h *Hub, userID uuid.UUID, visible bool, at time.Time) {
	h.notePublicMemberPresence(userID, visible, at)
}
