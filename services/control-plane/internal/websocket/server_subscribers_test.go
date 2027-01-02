package websocket

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubChannelListChecker struct {
	visible map[string][]string
}

func (s stubChannelListChecker) HasChannelPermission(context.Context, string, string, string, int64) (bool, error) {
	return false, nil
}

func (s stubChannelListChecker) HasChannelPermissionsUncached(context.Context, string, string, string, ...int64) (bool, error) {
	return false, nil
}

func (s stubChannelListChecker) VisibleChannelIDsForUsersFresh(_ context.Context, _ string, userIDs, _ []string) (map[string][]string, error) {
	out := make(map[string][]string, len(userIDs))
	for _, uid := range userIDs {
		out[uid] = s.visible[uid]
	}
	return out, nil
}

func TestIsVoiceCountInvalidatingServerEvent_IncludesNewEvents(t *testing.T) {
	assert.True(t, isVoiceCountInvalidatingServerEvent("channel_permissions_updated"))
	assert.True(t, isVoiceCountInvalidatingServerEvent("ownership_transferred"))
	assert.True(t, isVoiceCountInvalidatingServerEvent("ownership_transfer_reversed"))
	assert.False(t, isVoiceCountInvalidatingServerEvent("message"))
}

func TestServerSubscriberUserIDs_NilAndStoppedHub(t *testing.T) {
	var nilHub *Hub
	ids, ok := nilHub.ServerSubscriberUserIDs(uuid.New())
	assert.False(t, ok)
	assert.Nil(t, ids)

	hub := NewHub(nil, nil)
	ids, ok = hub.ServerSubscriberUserIDs(uuid.Nil)
	assert.False(t, ok)
	assert.Nil(t, ids)

	serverID := uuid.New()
	u1 := uuid.New()
	hub.recordServerSubUser(serverID, u1)
	ids, ok = hub.ServerSubscriberUserIDs(serverID)
	assert.True(t, ok)
	assert.Equal(t, []string{u1.String()}, ids)

	close(hub.done)
	ids, ok = hub.ServerSubscriberUserIDs(serverID)
	assert.False(t, ok)
	assert.Nil(t, ids)
}

func TestServerSubscriberUserIDs_DeduplicatesTracksMultiClientAndEvicts(t *testing.T) {
	hub := NewHub(nil, nil)
	serverID := uuid.New()
	u1 := uuid.New()
	u2 := uuid.New()

	// u1 has two clients, u2 has one.
	hub.recordServerSubUser(serverID, u1)
	hub.recordServerSubUser(serverID, u1)
	hub.recordServerSubUser(serverID, u2)

	ids, ok := hub.ServerSubscriberUserIDs(serverID)
	require.True(t, ok)
	assert.ElementsMatch(t, []string{u1.String(), u2.String()}, ids)

	// Dropping one of u1's clients keeps u1 subscribed.
	hub.unrecordServerSubUser(serverID, u1)
	ids, ok = hub.ServerSubscriberUserIDs(serverID)
	require.True(t, ok)
	assert.ElementsMatch(t, []string{u1.String(), u2.String()}, ids)

	// Dropping u1's second client removes u1.
	hub.unrecordServerSubUser(serverID, u1)
	ids, ok = hub.ServerSubscriberUserIDs(serverID)
	require.True(t, ok)
	assert.ElementsMatch(t, []string{u2.String()}, ids)

	// evictServerSubscriber updates the mirror map.
	c2 := &Client{ID: uuid.New(), UserID: u2}
	hub.clients[c2.ID] = c2
	hub.userClients[u2] = map[uuid.UUID]bool{c2.ID: true}
	hub.serverSubscriptions[serverID] = map[uuid.UUID]bool{c2.ID: true}
	hub.evictServerSubscriber(serverID, u2)
	ids, ok = hub.ServerSubscriberUserIDs(serverID)
	require.True(t, ok)
	assert.Empty(t, ids)

	// removeClientSubscriptions updates the mirror map.
	c3 := &Client{ID: uuid.New(), UserID: u1, Channels: map[uuid.UUID]bool{}}
	hub.clients[c3.ID] = c3
	hub.serverSubscriptions[serverID] = map[uuid.UUID]bool{c3.ID: true}
	hub.recordServerSubUser(serverID, u1)
	hub.removeClientSubscriptions(c3)
	ids, ok = hub.ServerSubscriberUserIDs(serverID)
	require.True(t, ok)
	assert.Empty(t, ids)
}

func TestServerSubscriberUserIDs_ConcurrentRaceFree(t *testing.T) {
	hub := NewHub(nil, nil)
	serverID := uuid.New()
	u1 := uuid.New()
	u2 := uuid.New()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				hub.recordServerSubUser(serverID, u1)
				hub.recordServerSubUser(serverID, u2)
				hub.unrecordServerSubUser(serverID, u1)
				hub.unrecordServerSubUser(serverID, u2)
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_, ok := hub.ServerSubscriberUserIDs(serverID)
				assert.True(t, ok)
			}
		}()
	}
	wg.Wait()
	ids, ok := hub.ServerSubscriberUserIDs(serverID)
	require.True(t, ok)
	assert.Empty(t, ids)
}

func TestBroadcastChannelListToViewers_ChannelPermissionsUpdatedProjectsPerViewer(t *testing.T) {
	hub := NewHub(nil, nil)
	serverID := uuid.New()
	chVisible := uuid.New()
	chHidden := uuid.New()
	viewerID := uuid.New()
	nonViewerID := uuid.New()

	viewerClient := &Client{ID: uuid.New(), UserID: viewerID, Send: make(chan []byte, 4)}
	nonViewerClient := &Client{ID: uuid.New(), UserID: nonViewerID, Send: make(chan []byte, 4)}

	req := channelDeliveryRequest{
		serverID: serverID,
		recipients: []channelDeliveryRecipient{
			{clientID: viewerClient.ID, userID: viewerID},
			{clientID: nonViewerClient.ID, userID: nonViewerID},
		},
		channelListEvent: &ChannelListEvent{
			Type:    "channel_permissions_updated",
			Data:    map[string]interface{}{"server_id": serverID.String()},
			ListKey: "channel_ids",
			Entries: []ChannelListEntry{
				{ChannelID: chVisible, Value: chVisible.String()},
				{ChannelID: chHidden, Value: chHidden.String()},
			},
		},
	}

	checker := stubChannelListChecker{
		visible: map[string][]string{
			viewerID.String(): {chVisible.String()},
		},
	}
	decisions, retry := hub.checkChannelListDeliveryRecipients(context.Background(), req, checker)
	require.False(t, retry)
	require.Len(t, decisions, 2)

	var viewerDecision, nonViewerDecision channelDeliveryDecision
	for _, d := range decisions {
		if d.clientID == viewerClient.ID {
			viewerDecision = d
		} else {
			nonViewerDecision = d
		}
	}

	assert.True(t, viewerDecision.allowed)
	var payload OutgoingMessage
	require.NoError(t, json.Unmarshal(viewerDecision.data, &payload))
	assert.Equal(t, "channel_permissions_updated", payload.Type)
	assert.Equal(t, serverID.String(), payload.Data["server_id"])
	assert.Equal(t, []interface{}{chVisible.String()}, payload.Data["channel_ids"])

	assert.False(t, nonViewerDecision.allowed)
	assert.Empty(t, nonViewerDecision.data)
}

func TestServerSubscriberUserIDs_EdgeCases(t *testing.T) {
	var nilHub *Hub
	nilHub.recordServerSubUser(uuid.New(), uuid.New())
	nilHub.unrecordServerSubUser(uuid.New(), uuid.New())
	ids, ok := nilHub.ServerSubscriberUserIDs(uuid.New())
	assert.False(t, ok)
	assert.Nil(t, ids)

	hub := &Hub{done: make(chan struct{})}
	hub.recordServerSubUser(uuid.Nil, uuid.New())
	hub.unrecordServerSubUser(uuid.Nil, uuid.New())
	hub.unrecordServerSubUser(uuid.New(), uuid.New())

	ids, ok = hub.ServerSubscriberUserIDs(uuid.Nil)
	assert.False(t, ok)
	assert.Nil(t, ids)

	ids, ok = hub.ServerSubscriberUserIDs(uuid.New())
	assert.True(t, ok)
	assert.Nil(t, ids)

	close(hub.done)
	ids, ok = hub.ServerSubscriberUserIDs(uuid.New())
	assert.False(t, ok)
	assert.Nil(t, ids)
}
