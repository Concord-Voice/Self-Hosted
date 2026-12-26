package websocket

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fanoutTestChecker struct {
	mu      sync.Mutex
	viewers map[string][]string
	lists   map[string][]string
	err     error
	started chan struct{}
	release chan struct{}
}

func (c *fanoutTestChecker) HasChannelPermission(context.Context, string, string, string, int64) (bool, error) {
	return false, c.err
}

func (c *fanoutTestChecker) HasChannelPermissionsUncached(context.Context, string, string, string, ...int64) (bool, error) {
	return false, c.err
}

func (c *fanoutTestChecker) FilterVisibleUserIDsForChannelFresh(_ context.Context, _, channelID string, candidates []string) ([]string, error) {
	c.mu.Lock()
	started, release := c.started, c.release
	c.mu.Unlock()
	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if release != nil {
		<-release
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil, c.err
	}
	allowed := make(map[string]struct{}, len(c.viewers[channelID]))
	for _, id := range c.viewers[channelID] {
		allowed[id] = struct{}{}
	}
	out := make([]string, 0, len(candidates))
	for _, cand := range candidates {
		if _, ok := allowed[cand]; ok {
			out = append(out, cand)
		}
	}
	return out, nil
}

func (c *fanoutTestChecker) VisibleChannelIDsForUsersFresh(_ context.Context, _ string, userIDs, channelIDs []string) (map[string][]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil, c.err
	}
	wanted := make(map[string]struct{}, len(channelIDs))
	for _, cid := range channelIDs {
		wanted[cid] = struct{}{}
	}
	out := make(map[string][]string, len(userIDs))
	for _, uid := range userIDs {
		for _, cid := range c.lists[uid] {
			if _, ok := wanted[cid]; ok {
				out[uid] = append(out[uid], cid)
			}
		}
	}
	return out, nil
}

func newFanoutHub(t *testing.T, serverID uuid.UUID, checker ChannelPermissionChecker) *Hub {
	t.Helper()
	hub := NewHub(openScriptedRowsDB(t,
		[]string{"allow_embedded_content", "server_id", "type", "is_nsfw"},
		[][]driver.Value{{false, serverID.String(), "text", false}}, nil,
	), nil, nil)
	hub.SetChannelPermissionChecker(checker)
	return hub
}

func startFanoutHub(t *testing.T, hub *Hub) {
	t.Helper()
	go hub.Run()
	t.Cleanup(func() {
		hub.Shutdown()
	})
}

func attachServerClient(hub *Hub, serverID, userID uuid.UUID) *Client {
	c := newTestClient(hub, userID)
	hub.clients[c.ID] = c
	if hub.serverSubscriptions[serverID] == nil {
		hub.serverSubscriptions[serverID] = make(map[uuid.UUID]bool)
	}
	hub.serverSubscriptions[serverID][c.ID] = true
	if hub.userClients[userID] == nil {
		hub.userClients[userID] = make(map[uuid.UUID]bool)
	}
	hub.userClients[userID][c.ID] = true
	return c
}

func waitForFrame(t *testing.T, c *Client, timeout time.Duration) (map[string]any, bool) {
	t.Helper()
	select {
	case raw := <-c.Send:
		var parsed map[string]any
		require.NoError(t, json.Unmarshal(raw, &parsed))
		return parsed, true
	case <-time.After(timeout):
		return nil, false
	}
}

func TestChannelEventToViewers_OnlyViewerReceives(t *testing.T) {
	serverID, channelID := uuid.New(), uuid.New()
	viewerID, nonViewerID := uuid.New(), uuid.New()
	checker := &fanoutTestChecker{viewers: map[string][]string{channelID.String(): {viewerID.String()}}}
	hub := newFanoutHub(t, serverID, checker)
	viewer := attachServerClient(hub, serverID, viewerID)
	nonViewer := attachServerClient(hub, serverID, nonViewerID)
	startFanoutHub(t, hub)

	require.True(t, hub.BroadcastChannelEventToViewers(t.Context(), serverID, channelID, OutgoingMessage{
		Type: "channel_updated",
		Data: map[string]any{"channel_id": channelID.String()},
	}))

	frame, ok := waitForFrame(t, viewer, 2*time.Second)
	require.True(t, ok, "viewer must receive channel_updated")
	assert.Equal(t, "channel_updated", frame["type"])
	_, gotNonViewer := waitForFrame(t, nonViewer, 100*time.Millisecond)
	assert.False(t, gotNonViewer, "non-viewer must not receive channel_updated")
}

func TestChannelEventToViewers_ChannelOnlySubscriberNotAdded(t *testing.T) {
	serverID, channelID := uuid.New(), uuid.New()
	channelOnlyID := uuid.New()
	checker := &fanoutTestChecker{viewers: map[string][]string{channelID.String(): {channelOnlyID.String()}}}
	hub := newFanoutHub(t, serverID, checker)
	c := newTestClient(hub, channelOnlyID)
	hub.clients[c.ID] = c
	hub.channelSubscriptions[channelID] = map[uuid.UUID]bool{c.ID: true}
	startFanoutHub(t, hub)

	require.True(t, hub.BroadcastChannelEventToViewers(t.Context(), serverID, channelID, OutgoingMessage{
		Type: "channel_updated",
		Data: map[string]any{"channel_id": channelID.String()},
	}))
	_, got := waitForFrame(t, c, 150*time.Millisecond)
	assert.False(t, got, "channel-only subscriber must not receive server-scoped event")
}

func TestChannelEventToViewers_ExemptUserReceivesWithoutView(t *testing.T) {
	serverID, channelID := uuid.New(), uuid.New()
	removedID, nonViewerID := uuid.New(), uuid.New()
	checker := &fanoutTestChecker{viewers: map[string][]string{}}
	hub := newFanoutHub(t, serverID, checker)
	removed := attachServerClient(hub, serverID, removedID)
	nonViewer := attachServerClient(hub, serverID, nonViewerID)
	startFanoutHub(t, hub)

	require.True(t, hub.BroadcastChannelEventToViewers(t.Context(), serverID, channelID, OutgoingMessage{
		Type: "key_revocation",
		Data: map[string]any{"channel_id": channelID.String(), "removed_user_id": removedID.String()},
	}, removedID))

	frame, ok := waitForFrame(t, removed, 2*time.Second)
	require.True(t, ok, "exempt removed_user_id must receive key_revocation")
	assert.Equal(t, "key_revocation", frame["type"])
	_, gotNonViewer := waitForFrame(t, nonViewer, 100*time.Millisecond)
	assert.False(t, gotNonViewer, "non-viewer must not receive key_revocation")
}

func TestChannelEventToViewers_ExemptUserMustStillBeServerSubscriber(t *testing.T) {
	serverID, channelID := uuid.New(), uuid.New()
	removedID, bystanderID := uuid.New(), uuid.New()
	checker := &fanoutTestChecker{
		viewers: map[string][]string{},
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	hub := newFanoutHub(t, serverID, checker)
	removed := attachServerClient(hub, serverID, removedID)
	attachServerClient(hub, serverID, bystanderID)
	startFanoutHub(t, hub)

	require.True(t, hub.BroadcastChannelEventToViewers(t.Context(), serverID, channelID, OutgoingMessage{
		Type: "key_revocation",
		Data: map[string]any{"channel_id": channelID.String(), "removed_user_id": removedID.String()},
	}, removedID))

	select {
	case <-checker.started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not reach viewer check")
	}

	// Prune removedID via the hub's serialized serverBroadcast lane before releasing the worker.
	hub.BroadcastToServerAndPrune(serverID, OutgoingMessage{
		Type: "member_removed",
		Data: map[string]any{"user_id": removedID.String()},
	}, removedID)
	removedFrame, gotRemoved := waitForFrame(t, removed, 2*time.Second)
	require.True(t, gotRemoved, "removed user must receive member_removed before prune")
	assert.Equal(t, "member_removed", removedFrame["type"])
	close(checker.release)

	for {
		extraFrame, gotExtra := waitForFrame(t, removed, 150*time.Millisecond)
		if !gotExtra {
			break
		}
		assert.NotEqual(t, "key_revocation", extraFrame["type"], "pruned exempt user must not receive key_revocation")
	}
}

func TestChannelEventToViewers_NilCheckerDeliversNothing(t *testing.T) {
	serverID, channelID := uuid.New(), uuid.New()
	userID := uuid.New()
	hub := newFanoutHub(t, serverID, nil)
	c := attachServerClient(hub, serverID, userID)
	startFanoutHub(t, hub)

	require.True(t, hub.BroadcastChannelEventToViewers(t.Context(), serverID, channelID, OutgoingMessage{
		Type: "channel_updated",
		Data: map[string]any{"channel_id": channelID.String()},
	}, userID))
	_, got := waitForFrame(t, c, 150*time.Millisecond)
	assert.False(t, got, "nil checker must fail closed")
}

func TestChannelEventToSnapshot_OnlySnapshotMembersReceive(t *testing.T) {
	serverID, channelID := uuid.New(), uuid.New()
	viewerID, nonViewerID := uuid.New(), uuid.New()
	hub := newFanoutHub(t, serverID, nil)
	viewer := attachServerClient(hub, serverID, viewerID)
	nonViewer := attachServerClient(hub, serverID, nonViewerID)
	startFanoutHub(t, hub)

	require.True(t, hub.BroadcastChannelEventToSnapshot(t.Context(), serverID, channelID, nil, OutgoingMessage{
		Type: "channel_deleted",
		Data: map[string]any{"channel_id": channelID.String()},
	}))
	_, gotEmpty := waitForFrame(t, viewer, 80*time.Millisecond)
	assert.False(t, gotEmpty, "empty snapshot must deliver nothing")

	require.True(t, hub.BroadcastChannelEventToSnapshot(t.Context(), serverID, channelID, []uuid.UUID{viewerID}, OutgoingMessage{
		Type: "channel_deleted",
		Data: map[string]any{"channel_id": channelID.String()},
	}))
	frame, ok := waitForFrame(t, viewer, 2*time.Second)
	require.True(t, ok, "snapshot member must receive channel_deleted even when checker is nil")
	assert.Equal(t, "channel_deleted", frame["type"])
	_, gotNonViewer := waitForFrame(t, nonViewer, 100*time.Millisecond)
	assert.False(t, gotNonViewer, "non-snapshot member must not receive channel_deleted")
}

func TestChannelEventFanout_PerChannelOrder(t *testing.T) {
	serverID, channelID, viewerID := uuid.New(), uuid.New(), uuid.New()
	checker := &fanoutTestChecker{viewers: map[string][]string{channelID.String(): {viewerID.String()}}}
	hub := newFanoutHub(t, serverID, checker)
	viewer := attachServerClient(hub, serverID, viewerID)
	startFanoutHub(t, hub)

	require.True(t, hub.BroadcastChannelEventToViewers(t.Context(), serverID, channelID, OutgoingMessage{
		Type: "channel_updated",
		Data: map[string]any{"seq": 1},
	}))
	require.True(t, hub.BroadcastChannelEventToViewers(t.Context(), serverID, channelID, OutgoingMessage{
		Type: "channel_updated",
		Data: map[string]any{"seq": 2},
	}))
	require.True(t, hub.BroadcastChannelEventToSnapshot(t.Context(), serverID, channelID, []uuid.UUID{viewerID}, OutgoingMessage{
		Type: "channel_deleted",
		Data: map[string]any{"seq": 3},
	}))

	for _, wantType := range []string{"channel_updated", "channel_updated", "channel_deleted"} {
		frame, ok := waitForFrame(t, viewer, 2*time.Second)
		require.True(t, ok, "expected frame %s", wantType)
		assert.Equal(t, wantType, frame["type"])
	}
}

func TestChannelListToViewers_PerRecipientProjection(t *testing.T) {
	serverID := uuid.New()
	chA, chB, chC := uuid.New(), uuid.New(), uuid.New()
	userAB, userNone := uuid.New(), uuid.New()
	checker := &fanoutTestChecker{
		lists: map[string][]string{
			userAB.String(): {chC.String(), chA.String()},
		},
	}
	hub := newFanoutHub(t, serverID, checker)
	clientAB := attachServerClient(hub, serverID, userAB)
	clientNone := attachServerClient(hub, serverID, userNone)
	startFanoutHub(t, hub)

	require.True(t, hub.BroadcastChannelListToViewers(t.Context(), serverID, ChannelListEvent{
		Type:    "channels_reordered",
		Data:    map[string]any{"server_id": serverID.String()},
		ListKey: "channels",
		Entries: []ChannelListEntry{
			{ChannelID: chA, Value: map[string]any{"id": chA.String(), "position": 0}},
			{ChannelID: chB, Value: map[string]any{"id": chB.String(), "position": 1}},
			{ChannelID: chC, Value: map[string]any{"id": chC.String(), "position": 2}},
		},
	}))

	frame, ok := waitForFrame(t, clientAB, 2*time.Second)
	require.True(t, ok)
	data, ok := frame["data"].(map[string]any)
	require.True(t, ok)
	channels, ok := data["channels"].([]any)
	require.True(t, ok)
	require.Len(t, channels, 2)
	firstEntry, ok := channels[0].(map[string]any)
	require.True(t, ok)
	secondEntry, ok := channels[1].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, chA.String(), firstEntry["id"], "entry order must be preserved")
	assert.Equal(t, chC.String(), secondEntry["id"], "entry order must be preserved")

	_, gotNone := waitForFrame(t, clientNone, 100*time.Millisecond)
	assert.False(t, gotNone, "recipient with empty projection must receive no frame")
}

func TestChannelListToViewers_PerServerOrder(t *testing.T) {
	serverID, chA, userID := uuid.New(), uuid.New(), uuid.New()
	checker := &fanoutTestChecker{lists: map[string][]string{userID.String(): {chA.String()}}}
	hub := newFanoutHub(t, serverID, checker)
	client := attachServerClient(hub, serverID, userID)
	startFanoutHub(t, hub)

	for _, seq := range []float64{1, 2} {
		require.True(t, hub.BroadcastChannelListToViewers(t.Context(), serverID, ChannelListEvent{
			Type:    "channels_reordered",
			Data:    map[string]any{"server_id": serverID.String(), "seq": seq},
			ListKey: "channels",
			Entries: []ChannelListEntry{{ChannelID: chA, Value: chA.String()}},
		}))
	}

	for _, wantSeq := range []float64{1, 2} {
		frame, ok := waitForFrame(t, client, 2*time.Second)
		require.True(t, ok)
		frameData, ok := frame["data"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, wantSeq, frameData["seq"])
	}
}

func TestChannelListToViewers_ResolverErrorDeliversNothing(t *testing.T) {
	serverID, chA, userID := uuid.New(), uuid.New(), uuid.New()
	checker := &fanoutTestChecker{err: errors.New("db down")}
	hub := newFanoutHub(t, serverID, checker)
	client := attachServerClient(hub, serverID, userID)
	startFanoutHub(t, hub)

	require.True(t, hub.BroadcastChannelListToViewers(t.Context(), serverID, ChannelListEvent{
		Type:    "channels_reordered",
		Data:    map[string]any{"server_id": serverID.String()},
		ListKey: "channels",
		Entries: []ChannelListEntry{{ChannelID: chA, Value: chA.String()}},
	}))
	_, got := waitForFrame(t, client, 150*time.Millisecond)
	assert.False(t, got, "resolver error must deliver nothing")
}
