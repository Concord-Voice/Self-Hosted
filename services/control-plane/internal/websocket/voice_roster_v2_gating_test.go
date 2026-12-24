package websocket

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type voiceChannelStubConnector struct {
	serverID uuid.UUID
}

func (c voiceChannelStubConnector) Connect(context.Context) (driver.Conn, error) {
	return voiceChannelStubConn(c), nil
}

func (c voiceChannelStubConnector) Driver() driver.Driver { return nil }

type voiceChannelStubConn struct {
	serverID uuid.UUID
}

func (voiceChannelStubConn) Prepare(string) (driver.Stmt, error) { return nil, io.EOF }
func (voiceChannelStubConn) Close() error                        { return nil }
func (voiceChannelStubConn) Begin() (driver.Tx, error)           { return nil, io.EOF }

func (c voiceChannelStubConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "FROM users") {
		return &voiceChannelStubRows{
			cols: []string{"exists", "successor"},
			vals: []driver.Value{true, false},
		}, nil
	}
	return &voiceChannelStubRows{
		cols: []string{"allow_embedded_content", "server_id", "type", "is_nsfw"},
		vals: []driver.Value{true, c.serverID.String(), "voice", false},
	}, nil
}

type voiceChannelStubRows struct {
	cols []string
	vals []driver.Value
	done bool
}

func (r *voiceChannelStubRows) Columns() []string { return r.cols }
func (*voiceChannelStubRows) Close() error        { return nil }
func (r *voiceChannelStubRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dest, r.vals)
	return nil
}

type allowAllVoicePermissionChecker struct{}

func (allowAllVoicePermissionChecker) HasChannelPermission(
	_ context.Context, _, _, _ string, _ int64,
) (bool, error) {
	return true, nil
}

func (allowAllVoicePermissionChecker) HasChannelPermissionsUncached(
	_ context.Context, _, _, _ string, _ ...int64,
) (bool, error) {
	return true, nil
}

func newTestGatingClient(hub *Hub, userID uuid.UUID, v2Capable bool) *Client {
	return &Client{
		ID:                   uuid.New(),
		UserID:               userID,
		Hub:                  hub,
		Send:                 make(chan []byte, 16),
		Channels:             make(map[uuid.UUID]bool),
		voiceRosterV2Capable: v2Capable,
	}
}

func decodeTestFrame(t *testing.T, raw []byte) OutgoingMessage {
	t.Helper()
	var msg OutgoingMessage
	require.NoError(t, json.Unmarshal(raw, &msg))
	return msg
}

func TestRequireVoiceRosterV2_QueryParamParsing(t *testing.T) {
	cases := []struct {
		name  string
		query string
		want  bool
	}{
		{name: "absent", query: "", want: false},
		{name: "explicit zero", query: "voice_roster_v2=0", want: false},
		{name: "boolean true string", query: "voice_roster_v2=true", want: false},
		{name: "duplicate params fail closed", query: "voice_roster_v2=1&voice_roster_v2=1", want: false},
		{name: "conflicting duplicate params", query: "voice_roster_v2=1&voice_roster_v2=0", want: false},
		{name: "exact single 1", query: "voice_roster_v2=1", want: true},
		{name: "exact single 1 with other params", query: "ticket=abc&voice_roster_v2=1&activity_rich_presence=1", want: true},
	}

	assert.False(t, requestSupportsVoiceRosterV2(nil))
	assert.False(t, requestSupportsVoiceRosterV2(&http.Request{}))

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{URL: &url.URL{Path: "/api/v1/ws", RawQuery: tc.query}}
			assert.Equal(t, tc.want, requestSupportsVoiceRosterV2(req))
		})
	}
}

func TestRequireVoiceRosterV2_ServerBroadcastFiltersLegacyClients(t *testing.T) {
	hub := NewHub(nil, nil)
	serverID := uuid.New()
	channelID := uuid.New()
	v2Client := newTestGatingClient(hub, uuid.New(), true)
	legacyClient := newTestGatingClient(hub, uuid.New(), false)

	hub.clients[v2Client.ID] = v2Client
	hub.clients[legacyClient.ID] = legacyClient
	hub.serverSubscriptions[serverID] = map[uuid.UUID]bool{
		v2Client.ID:     true,
		legacyClient.ID: true,
	}

	v2Payload := OutgoingMessage{
		Type: "voice_state_update",
		Data: map[string]interface{}{
			"channel_id": channelID.String(),
			"server_id":  serverID.String(),
			"action":     "soft_disconnected",
		},
	}
	assert.True(t, hub.handleServerBroadcast(ServerBroadcastMessage{
		ServerID:             serverID,
		Data:                 v2Payload,
		RequireVoiceRosterV2: true,
	}))

	select {
	case raw := <-v2Client.Send:
		got := decodeTestFrame(t, raw)
		assert.Equal(t, "voice_state_update", got.Type)
		assert.Equal(t, "soft_disconnected", got.Data["action"])
	default:
		t.Fatal("v2 client must receive RequireVoiceRosterV2 server broadcast")
	}

	select {
	case raw := <-legacyClient.Send:
		t.Fatalf("legacy client must never receive RequireVoiceRosterV2 server broadcast, got %s", string(raw))
	default:
	}

	// Positive control: un-gated broadcast reaches BOTH clients.
	legacyAllowed := OutgoingMessage{
		Type: "voice_state_update",
		Data: map[string]interface{}{
			"channel_id": channelID.String(),
			"server_id":  serverID.String(),
			"action":     "joined",
		},
	}
	assert.True(t, hub.handleServerBroadcast(ServerBroadcastMessage{
		ServerID: serverID,
		Data:     legacyAllowed,
	}))
	<-v2Client.Send
	raw := <-legacyClient.Send
	got := decodeTestFrame(t, raw)
	assert.Equal(t, "joined", got.Data["action"])
}

func TestRequireVoiceRosterV2_AuthorizedServerVoiceBroadcastFiltersLegacyClients(t *testing.T) {
	serverID := uuid.New()
	db := sql.OpenDB(voiceChannelStubConnector{serverID: serverID})
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	hub := NewHub(db, nil)
	hub.SetChannelPermissionChecker(allowAllVoicePermissionChecker{})
	go hub.Run()
	defer hub.Shutdown()

	channelID := uuid.New()
	participantID := uuid.New()
	v2Client := newTestGatingClient(hub, uuid.New(), true)
	legacyClient := newTestGatingClient(hub, uuid.New(), false)

	hub.mu.Lock()
	hub.clients[v2Client.ID] = v2Client
	hub.clients[legacyClient.ID] = legacyClient
	hub.serverSubscriptions[serverID] = map[uuid.UUID]bool{
		v2Client.ID:     true,
		legacyClient.ID: true,
	}
	hub.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Send v2-only soft_disconnected followed by an ordinary joined control frame.
	// Because authorized server voice delivery is FIFO per (server, channel), observing
	// the control frame on the legacy client proves the preceding v2 frame was skipped.
	require.True(t, hub.BroadcastToServerVoiceParticipantV2Context(ctx, serverID, channelID, participantID, OutgoingMessage{
		Type: "voice_state_update",
		Data: map[string]interface{}{
			"channel_id": channelID.String(),
			"server_id":  serverID.String(),
			"user_id":    participantID.String(),
			"action":     "soft_disconnected",
		},
	}))
	require.True(t, hub.BroadcastToServerVoiceParticipantContext(ctx, serverID, channelID, participantID, OutgoingMessage{
		Type: "voice_state_update",
		Data: map[string]interface{}{
			"channel_id": channelID.String(),
			"server_id":  serverID.String(),
			"user_id":    participantID.String(),
			"action":     "joined",
		},
	}))

	select {
	case raw := <-v2Client.Send:
		got := decodeTestFrame(t, raw)
		assert.Equal(t, "soft_disconnected", got.Data["action"])
	case <-ctx.Done():
		t.Fatal("timed out waiting for soft_disconnected on v2 client")
	}
	select {
	case raw := <-v2Client.Send:
		got := decodeTestFrame(t, raw)
		assert.Equal(t, "joined", got.Data["action"])
	case <-ctx.Done():
		t.Fatal("timed out waiting for joined control on v2 client")
	}

	// First frame received by legacy client MUST be the joined control, never soft_disconnected.
	select {
	case raw := <-legacyClient.Send:
		got := decodeTestFrame(t, raw)
		assert.Equal(t, "joined", got.Data["action"], "legacy client must skip v2 soft_disconnected and only receive joined")
	case <-ctx.Done():
		t.Fatal("timed out waiting for joined control on legacy client")
	}
}

func TestRequireVoiceRosterV2_UserAndDMBroadcastFilterLegacyClients(t *testing.T) {
	hub := NewHub(nil, nil)
	userID := uuid.New()
	convID := uuid.New()
	v2Client := newTestGatingClient(hub, userID, true)
	legacyClient := newTestGatingClient(hub, userID, false)

	hub.clients[v2Client.ID] = v2Client
	hub.clients[legacyClient.ID] = legacyClient
	hub.userClients[userID] = map[uuid.UUID]bool{
		v2Client.ID:     true,
		legacyClient.ID: true,
	}
	hub.dmSubscriptions[convID] = map[uuid.UUID]bool{
		v2Client.ID:     true,
		legacyClient.ID: true,
	}

	// User broadcast with RequireVoiceRosterV2=true
	hub.handleUserBroadcast(UserBroadcastMessage{
		UserID: userID,
		Data: OutgoingMessage{
			Type: "dm_voice_state_update",
			Data: map[string]interface{}{"action": "soft_disconnected"},
		},
		RequireVoiceRosterV2: true,
	})

	select {
	case raw := <-v2Client.Send:
		got := decodeTestFrame(t, raw)
		assert.Equal(t, "soft_disconnected", got.Data["action"])
	default:
		t.Fatal("v2 client must receive RequireVoiceRosterV2 user broadcast")
	}
	select {
	case raw := <-legacyClient.Send:
		t.Fatalf("legacy client must never receive RequireVoiceRosterV2 user broadcast, got %s", string(raw))
	default:
	}

	// DM broadcast with RequireVoiceRosterV2=true
	hub.handleDMBroadcast(DMBroadcastMessage{
		ConversationID: convID,
		Data: OutgoingMessage{
			Type: "dm_voice_state_update",
			Data: map[string]interface{}{"action": "soft_disconnected"},
		},
		RequireVoiceRosterV2: true,
	})

	select {
	case raw := <-v2Client.Send:
		got := decodeTestFrame(t, raw)
		assert.Equal(t, "soft_disconnected", got.Data["action"])
	default:
		t.Fatal("v2 client must receive RequireVoiceRosterV2 DM broadcast")
	}
	select {
	case raw := <-legacyClient.Send:
		t.Fatalf("legacy client must never receive RequireVoiceRosterV2 DM broadcast, got %s", string(raw))
	default:
	}
}
