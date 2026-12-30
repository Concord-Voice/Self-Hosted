package websocket

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDMTypingGate_DropsDeniedAndFullPool(t *testing.T) {
	convID, userID := uuid.New(), uuid.New()

	t.Run("denied sender drops frame", func(t *testing.T) {
		hub := newMinimalHub()
		hub.dmTypingSlots = make(chan struct{}, dmTypingGateConcurrency)
		hub.dmTypingCheck = func(context.Context, string, string) error { return errors.New("blocked") }
		client := newTestClient(hub, userID)
		hub.clients[client.ID] = client
		hub.dmSubscriptions[convID] = map[uuid.UUID]bool{client.ID: true}

		hub.handleDMTyping(IncomingMessage{
			Type:     "dm_typing",
			ClientID: client.ID,
			UserID:   userID,
			Data:     map[string]any{keyConversationID: convID.String(), keyIsTyping: true},
		})
		select {
		case <-hub.dmBroadcast:
			t.Fatal("denied dm_typing must not be broadcast")
		case <-time.After(80 * time.Millisecond):
		}
	})

	t.Run("full slot pool drops frame without blocking", func(t *testing.T) {
		hub := newMinimalHub()
		hub.dmTypingSlots = make(chan struct{}, 1)
		hub.dmTypingSlots <- struct{}{}
		hub.dmTypingCheck = func(context.Context, string, string) error {
			t.Fatal("must not call checker when slot pool is full")
			return nil
		}
		client := newTestClient(hub, userID)
		hub.clients[client.ID] = client
		hub.dmSubscriptions[convID] = map[uuid.UUID]bool{client.ID: true}

		hub.handleDMTyping(IncomingMessage{
			Type:     "dm_typing",
			ClientID: client.ID,
			UserID:   userID,
			Data:     map[string]any{keyConversationID: convID.String(), keyIsTyping: true},
		})
		assert.Empty(t, hub.dmBroadcast)
	})

	t.Run("allowed participant delivers frame", func(t *testing.T) {
		hub := newMinimalHub()
		hub.dmTypingSlots = make(chan struct{}, dmTypingGateConcurrency)
		hub.dmTypingCheck = func(context.Context, string, string) error { return nil }
		client := newTestClient(hub, userID)
		hub.clients[client.ID] = client
		hub.dmSubscriptions[convID] = map[uuid.UUID]bool{client.ID: true}

		hub.handleDMTyping(IncomingMessage{
			Type:     "dm_typing",
			ClientID: client.ID,
			UserID:   userID,
			Data:     map[string]any{keyConversationID: convID.String(), keyIsTyping: true},
		})
		select {
		case msg := <-hub.dmBroadcast:
			require.Equal(t, "dm_typing", msg.Data.Type)
			assert.Equal(t, convID, msg.ConversationID)
		case <-time.After(500 * time.Millisecond):
			t.Fatal("expected allowed dm_typing frame to be queued")
		}
	})
}
