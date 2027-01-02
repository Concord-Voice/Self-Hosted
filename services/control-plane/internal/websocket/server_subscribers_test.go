package websocket

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func TestIsVoiceCountInvalidatingServerEvent_IncludesNewEvents(t *testing.T) {
	assert.True(t, isVoiceCountInvalidatingServerEvent("channel_permissions_updated"))
	assert.True(t, isVoiceCountInvalidatingServerEvent("ownership_transferred"))
	assert.True(t, isVoiceCountInvalidatingServerEvent("ownership_transfer_reversed"))
	assert.False(t, isVoiceCountInvalidatingServerEvent("message"))
}

func TestServerSubscriberUserIDs_DeduplicatesAndHandlesNil(t *testing.T) {
	var nilHub *Hub
	assert.Nil(t, nilHub.ServerSubscriberUserIDs(context.Background(), uuid.New()))

	hub := NewHub(nil, nil)
	serverID := uuid.New()
	u1 := uuid.New()
	u2 := uuid.New()
	c1 := &Client{ID: uuid.New(), UserID: u1}
	c2 := &Client{ID: uuid.New(), UserID: u1}
	c3 := &Client{ID: uuid.New(), UserID: u2}
	hub.clients[c1.ID] = c1
	hub.clients[c2.ID] = c2
	hub.clients[c3.ID] = c3
	hub.serverSubscriptions[serverID] = map[uuid.UUID]bool{
		c1.ID: true,
		c2.ID: true,
		c3.ID: true,
	}

	got := hub.collectServerSubscriberUserIDs(serverID)
	assert.ElementsMatch(t, []string{u1.String(), u2.String()}, got)

	// Cancelled context when Run is not started returns nil immediately without blocking.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	assert.Nil(t, hub.ServerSubscriberUserIDs(ctx, serverID))
}
