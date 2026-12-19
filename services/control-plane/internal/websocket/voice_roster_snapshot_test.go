package websocket

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- Query-dispatching SQL stub + stubbed VoiceVisibilityChecker for sandbox -race tests ---

type voiceRosterStubHandler func(ctx context.Context, query string, args []driver.NamedValue) ([]string, [][]driver.Value, error)

type voiceRosterStubConnector struct {
	handler voiceRosterStubHandler
}

func (c voiceRosterStubConnector) Connect(context.Context) (driver.Conn, error) {
	return voiceRosterStubConn(c), nil
}

func (c voiceRosterStubConnector) Driver() driver.Driver { return nil }

type voiceRosterStubConn struct {
	handler voiceRosterStubHandler
}

func (voiceRosterStubConn) Prepare(string) (driver.Stmt, error) { return nil, io.EOF }
func (voiceRosterStubConn) Close() error                        { return nil }
func (voiceRosterStubConn) Begin() (driver.Tx, error)           { return nil, io.EOF }

func (c voiceRosterStubConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	cols, rows, err := c.handler(ctx, query, args)
	if err != nil {
		return nil, err
	}
	return &scriptedRows{columns: cols, values: rows}, nil
}

var _ driver.QueryerContext = (*voiceRosterStubConn)(nil)

func openVoiceRosterStubDB(t *testing.T, handler voiceRosterStubHandler) *sql.DB {
	t.Helper()
	db := sql.OpenDB(voiceRosterStubConnector{handler: handler})
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

type stubVoiceVisibilityChecker struct {
	mu            sync.RWMutex
	userChannels  map[string]map[string]bool // userID -> channelID -> allowed
	userErr       error
	serverErr     map[string]error // serverID -> err
	userCalls     atomic.Int32
	freshCalls    atomic.Int32
	allowAllUsers bool
}

func newStubVoiceVisibilityChecker() *stubVoiceVisibilityChecker {
	return &stubVoiceVisibilityChecker{
		userChannels: make(map[string]map[string]bool),
		serverErr:    make(map[string]error),
	}
}

func (s *stubVoiceVisibilityChecker) grant(userID, channelID uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	uid := userID.String()
	if s.userChannels[uid] == nil {
		s.userChannels[uid] = make(map[string]bool)
	}
	s.userChannels[uid][channelID.String()] = true
}

func (s *stubVoiceVisibilityChecker) revoke(userID, channelID uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	uid := userID.String()
	if s.userChannels[uid] != nil {
		delete(s.userChannels[uid], channelID.String())
	}
}

func (s *stubVoiceVisibilityChecker) setUserErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.userErr = err
}

func (s *stubVoiceVisibilityChecker) setServerErr(serverID uuid.UUID, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		delete(s.serverErr, serverID.String())
	} else {
		s.serverErr[serverID.String()] = err
	}
}

func (s *stubVoiceVisibilityChecker) HasChannelPermission(
	_ context.Context, _, userID, channelID string, _ int64,
) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.allowAllUsers {
		return true, nil
	}
	return s.userChannels[userID][channelID], nil
}

func (s *stubVoiceVisibilityChecker) HasChannelPermissionsUncached(
	ctx context.Context, serverID, userID, channelID string, permBits ...int64,
) (bool, error) {
	if len(permBits) == 0 {
		return true, nil
	}
	return s.HasChannelPermission(ctx, serverID, userID, channelID, permBits[0])
}

func (s *stubVoiceVisibilityChecker) FilterVisibleChannelIDsForUser(
	_ context.Context, userID string, channelIDs []string,
) ([]string, error) {
	s.userCalls.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.userErr != nil {
		return nil, s.userErr
	}
	if s.allowAllUsers {
		return append([]string(nil), channelIDs...), nil
	}
	allowed := s.userChannels[userID]
	out := make([]string, 0, len(channelIDs))
	for _, chID := range channelIDs {
		if allowed[chID] {
			out = append(out, chID)
		}
	}
	return out, nil
}

func (s *stubVoiceVisibilityChecker) FilterVisibleUsersForChannelsFresh(
	_ context.Context, serverID string, channelIDs []string, candidateUserIDs []string,
) (map[string][]string, error) {
	s.freshCalls.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.serverErr[serverID]; err != nil {
		return nil, err
	}
	out := make(map[string][]string, len(channelIDs))
	for _, chID := range channelIDs {
		for _, uid := range candidateUserIDs {
			if s.allowAllUsers || s.userChannels[uid][chID] {
				out[chID] = append(out[chID], uid)
			}
		}
	}
	return out, nil
}

var (
	_ ChannelPermissionChecker = (*stubVoiceVisibilityChecker)(nil)
	_ VoiceVisibilityChecker   = (*stubVoiceVisibilityChecker)(nil)
)

type decodedVoiceRosterSnapshotEnvelope struct {
	Type string `json:"type"`
	Data struct {
		SnapshotTsUs       int64                               `json:"snapshot_ts_us"`
		ServerChannels     map[string]voiceRosterServerChannel `json:"server_channels"`
		DMCalls            map[string]voiceRosterDMCall        `json:"dm_calls"`
		SelfSoftDisconnect json.RawMessage                     `json:"self_soft_disconnect"`
	} `json:"data"`
}

type decodedServerVoiceCountsEnvelope struct {
	Type string `json:"type"`
	Data struct {
		Counts map[string]int `json:"counts"`
	} `json:"data"`
}

func readFrameWithTimeout(t *testing.T, client *Client, timeout time.Duration) []byte {
	t.Helper()
	select {
	case raw := <-client.Send:
		return raw
	case <-time.After(timeout):
		t.Fatalf("timed out after %v waiting for outbound WebSocket frame", timeout)
		return nil
	}
}

func decodeSnapshotFrame(t *testing.T, raw []byte) decodedVoiceRosterSnapshotEnvelope {
	t.Helper()
	var env decodedVoiceRosterSnapshotEnvelope
	require.NoError(t, json.Unmarshal(raw, &env))
	return env
}

func decodeCountsFrame(t *testing.T, raw []byte) decodedServerVoiceCountsEnvelope {
	t.Helper()
	var env decodedServerVoiceCountsEnvelope
	require.NoError(t, json.Unmarshal(raw, &env))
	return env
}

var serverVoiceBootstrapCols = []string{
	"server_id", "server_name", "channel_id", "channel_name",
	"user_id", "username", "display_name", "avatar_url",
	"is_muted", "is_deafened", "is_video_on", "is_screen_sharing",
	"server_muted", "server_deafened",
	"joined_at", "disconnected_at", "disconnect_expires_at", "lifecycle_event_at",
}

var dmVoiceBootstrapCols = []string{
	"conversation_id", "is_group", "conversation_name",
	"user_id", "username", "display_name", "avatar_url",
	"is_muted", "is_deafened", "is_video_on", "is_screen_sharing",
	"joined_at", "disconnected_at", "disconnect_expires_at", "lifecycle_event_at",
}

var occupancyCols = []string{"server_id", "channel_id", "count", "is_nsfw"}

// --- Sandbox-runnable -race unit tests ---

func TestServerVoiceCountsFiltersHiddenSBACChannelsUnit(t *testing.T) {
	serverID := uuid.New()
	publicVC := uuid.New()
	privateVC := uuid.New()
	pubUser := uuid.New()
	privActiveUser := uuid.New()
	privSoftUser := uuid.New()
	regularMember := uuid.New()
	authorizedMember := uuid.New()

	joinedAt := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Microsecond)
	discAt := time.Now().UTC().Add(-15 * time.Second).Truncate(time.Microsecond)
	expAt := discAt.Add(60 * time.Second)
	eventAt := discAt

	serverRows := [][]driver.Value{
		{
			serverID.String(), "Ops Server", publicVC.String(), "Public VC",
			pubUser.String(), "pubuser", "Public User", "/api/v1/media/avatars/" + pubUser.String(),
			false, false, false, false, false, false,
			joinedAt, nil, nil, joinedAt,
		},
		{
			serverID.String(), "Ops Server", privateVC.String(), "Secret VC",
			privActiveUser.String(), "privactive", "", "",
			true, false, false, false, true, false,
			joinedAt, nil, nil, joinedAt,
		},
		{
			serverID.String(), "Ops Server", privateVC.String(), "Secret VC",
			privSoftUser.String(), "privsoft", "Soft Peer", "",
			false, true, false, false, false, true,
			joinedAt, discAt, expAt, eventAt,
		},
	}

	db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
		switch {
		case strings.Contains(query, "GROUP BY c.server_id, vp.channel_id"):
			return occupancyCols, [][]driver.Value{
				{serverID.String(), publicVC.String(), int64(1), false},
				{serverID.String(), privateVC.String(), int64(2), false},
			}, nil
		case strings.Contains(query, "FROM voice_participants"):
			return serverVoiceBootstrapCols, serverRows, nil
		case strings.Contains(query, "FROM dm_voice_participants"):
			return dmVoiceBootstrapCols, nil, nil
		default:
			return nil, nil, errors.New("unexpected query")
		}
	})

	checker := newStubVoiceVisibilityChecker()
	checker.grant(regularMember, publicVC)
	checker.grant(authorizedMember, publicVC)
	checker.grant(authorizedMember, privateVC)

	hub := NewHub(db, nil)
	hub.voiceCountCoalesceDelay = 15 * time.Millisecond
	hub.SetChannelPermissionChecker(checker)

	// 1. Regular member (denied Private VC) sees ONLY Public VC and count == 1.
	regClient := newTestGatingClient(hub, regularMember, true)
	regClient.beginVoiceBootstrap()
	hub.sendVoiceBootstrapSnapshots(context.Background(), regClient)

	regSnap := decodeSnapshotFrame(t, readFrameWithTimeout(t, regClient, time.Second))
	assert.Equal(t, "voice_roster_snapshot", regSnap.Type)
	assert.Positive(t, regSnap.Data.SnapshotTsUs)
	require.Contains(t, regSnap.Data.ServerChannels, publicVC.String())
	assert.NotContains(t, regSnap.Data.ServerChannels, privateVC.String(), "regular member must not see hidden SBAC voice channel")
	assert.Len(t, regSnap.Data.ServerChannels[publicVC.String()].Participants, 1)

	regCounts := decodeCountsFrame(t, readFrameWithTimeout(t, regClient, time.Second))
	assert.Equal(t, "server_voice_counts", regCounts.Type)
	assert.Equal(t, 1, regCounts.Data.Counts[serverID.String()])

	// 2. Authorized member (granted Private VC) sees BOTH channels (including soft-disconnected metadata) and count == 3.
	authClient := newTestGatingClient(hub, authorizedMember, true)
	authClient.beginVoiceBootstrap()
	hub.sendVoiceBootstrapSnapshots(context.Background(), authClient)

	authSnap := decodeSnapshotFrame(t, readFrameWithTimeout(t, authClient, time.Second))
	require.Contains(t, authSnap.Data.ServerChannels, publicVC.String())
	require.Contains(t, authSnap.Data.ServerChannels, privateVC.String())
	privParticipants := authSnap.Data.ServerChannels[privateVC.String()].Participants
	require.Len(t, privParticipants, 2)
	// Empty avatar_url / display_name must be nil (omitted, never "").
	assert.Nil(t, privParticipants[0].AvatarURL)
	assert.Nil(t, privParticipants[0].DisplayName)
	assert.Equal(t, "connected", privParticipants[0].ConnectionState)
	assert.Equal(t, "soft_disconnected", privParticipants[1].ConnectionState)
	require.NotNil(t, privParticipants[1].DisconnectedAt)
	require.NotNil(t, privParticipants[1].DisconnectExpiresAt)
	assert.Equal(t, eventAt.UnixMicro(), privParticipants[1].EventTsUs)
	assert.True(t, privParticipants[1].ServerDeafened)
	assert.Nil(t, privParticipants[1].AvatarURL)

	authCounts := decodeCountsFrame(t, readFrameWithTimeout(t, authClient, time.Second))
	assert.Equal(t, 3, authCounts.Data.Counts[serverID.String()])

	// 3. Adversarial fail-closed: nil VoiceVisibilityChecker omits ALL server channels & counts.
	nilCheckerHub := NewHub(db, nil)
	nilClient := newTestGatingClient(nilCheckerHub, authorizedMember, true)
	nilClient.beginVoiceBootstrap()
	nilCheckerHub.sendVoiceBootstrapSnapshots(context.Background(), nilClient)

	nilSnap := decodeSnapshotFrame(t, readFrameWithTimeout(t, nilClient, time.Second))
	assert.Empty(t, nilSnap.Data.ServerChannels, "nil VoiceVisibilityChecker must fail closed and omit all server channels")
	nilCounts := decodeCountsFrame(t, readFrameWithTimeout(t, nilClient, time.Second))
	assert.Empty(t, nilCounts.Data.Counts, "nil VoiceVisibilityChecker must fail closed and omit all server counts")

	// 4. Adversarial fail-closed: RBAC error omits errored server on BOTH bootstrap and live broadcast.
	checker.setUserErr(errors.New("rbac db timeout"))
	errClient := newTestGatingClient(hub, authorizedMember, true)
	errClient.beginVoiceBootstrap()
	hub.sendVoiceBootstrapSnapshots(context.Background(), errClient)

	errSnap := decodeSnapshotFrame(t, readFrameWithTimeout(t, errClient, time.Second))
	assert.Empty(t, errSnap.Data.ServerChannels, "RBAC error must fail closed on bootstrap")
	errCounts := decodeCountsFrame(t, readFrameWithTimeout(t, errClient, time.Second))
	assert.Empty(t, errCounts.Data.Counts, "RBAC error must fail closed on bootstrap counts")
	checker.setUserErr(nil)

	// 5. Live revocation broadcast drops authorized member count from 3 -> 1 without reconnect.
	go hub.Run()
	defer hub.Shutdown()

	hub.mu.Lock()
	hub.clients[regClient.ID] = regClient
	hub.clients[authClient.ID] = authClient
	hub.serverSubscriptions[serverID] = map[uuid.UUID]bool{
		regClient.ID:  true,
		authClient.ID: true,
	}
	hub.mu.Unlock()

	// RBAC error on live broadcast omits errored server fail-closed.
	checker.setServerErr(serverID, errors.New("fresh RBAC lookup failed"))
	hub.BroadcastServerVoiceCounts()
	errLive := decodeCountsFrame(t, readFrameWithTimeout(t, authClient, time.Second))
	_, leaked := errLive.Data.Counts[serverID.String()]
	assert.False(t, leaked, "live broadcast must omit server when RBAC lookup fails")
	_ = readFrameWithTimeout(t, regClient, time.Second)
	checker.setServerErr(serverID, nil)

	// Revoke Private VC from authorizedMember and trigger RevalidateChannelSubscriptions.
	checker.revoke(authorizedMember, privateVC)
	hub.RevalidateChannelSubscriptions(serverID, privateVC)

	revokedAuthCounts := decodeCountsFrame(t, readFrameWithTimeout(t, authClient, time.Second))
	assert.Equal(t, "server_voice_counts", revokedAuthCounts.Type)
	assert.Equal(t, 1, revokedAuthCounts.Data.Counts[serverID.String()],
		"revoking PermViewVoiceChannels must drop live server_voice_counts without reconnect")
	revokedRegCounts := decodeCountsFrame(t, readFrameWithTimeout(t, regClient, time.Second))
	assert.Equal(t, 1, revokedRegCounts.Data.Counts[serverID.String()])
}

func TestLegacyClientNeverReceivesVoiceRosterSnapshotOrSoftDisconnected(t *testing.T) {
	serverID := uuid.New()
	publicVC := uuid.New()
	privateVC := uuid.New()
	viewer := uuid.New()
	joinedAt := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)

	dmQueryCalled := atomic.Bool{}
	db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
		switch {
		case strings.Contains(query, "FROM voice_participants"):
			return serverVoiceBootstrapCols, [][]driver.Value{
				{
					serverID.String(), "Srv", publicVC.String(), "Pub",
					uuid.NewString(), "alice", "Alice", "",
					false, false, false, false, false, false,
					joinedAt, nil, nil, joinedAt,
				},
				{
					serverID.String(), "Srv", privateVC.String(), "Hidden",
					uuid.NewString(), "bob", "Bob", "",
					false, false, false, false, false, false,
					joinedAt, nil, nil, joinedAt,
				},
			}, nil
		case strings.Contains(query, "FROM dm_voice_participants"):
			dmQueryCalled.Store(true)
			return dmVoiceBootstrapCols, nil, nil
		default:
			return nil, nil, errors.New("unexpected query")
		}
	})

	checker := newStubVoiceVisibilityChecker()
	checker.grant(viewer, publicVC)

	hub := NewHub(db, nil)
	hub.SetChannelPermissionChecker(checker)

	legacyClient := newTestGatingClient(hub, viewer, false)
	v2Client := newTestGatingClient(hub, viewer, true)
	hub.clients[legacyClient.ID] = legacyClient
	hub.clients[v2Client.ID] = v2Client
	hub.serverSubscriptions[serverID] = map[uuid.UUID]bool{
		legacyClient.ID: true,
		v2Client.ID:     true,
	}

	// Arm voice bootstrap for legacy client and buffer one legacy-compatible joined delta
	// plus one v2-only soft_disconnected delta (the latter must be skipped before enqueue).
	legacyClient.beginVoiceBootstrap()
	hub.handleServerBroadcast(ServerBroadcastMessage{
		ServerID: serverID,
		Data: OutgoingMessage{
			Type: "voice_state_update",
			Data: map[string]interface{}{
				"channel_id": publicVC.String(),
				"action":     "soft_disconnected",
			},
		},
		RequireVoiceRosterV2: true,
	})
	hub.handleServerBroadcast(ServerBroadcastMessage{
		ServerID: serverID,
		Data: OutgoingMessage{
			Type: "voice_state_update",
			Data: map[string]interface{}{
				"channel_id": publicVC.String(),
				"action":     "joined",
			},
		},
	})

	hub.sendVoiceBootstrapSnapshots(context.Background(), legacyClient)

	assert.False(t, dmQueryCalled.Load(), "legacy client must skip DM voice snapshot query")

	// Frame 1 on legacy client MUST be RBAC-filtered server_voice_counts (NEVER voice_roster_snapshot).
	first := decodeCountsFrame(t, readFrameWithTimeout(t, legacyClient, time.Second))
	assert.Equal(t, "server_voice_counts", first.Type)
	assert.Equal(t, 1, first.Data.Counts[serverID.String()])

	// Frame 2 MUST be the buffered joined frame (soft_disconnected was never queued for legacy).
	second := decodeTestFrame(t, readFrameWithTimeout(t, legacyClient, time.Second))
	assert.Equal(t, "voice_state_update", second.Type)
	assert.Equal(t, "joined", second.Data["action"])

	select {
	case extra := <-legacyClient.Send:
		t.Fatalf("unexpected extra frame on legacy client: %s", string(extra))
	default:
	}

	// Confirm v2 client received BOTH soft_disconnected and joined.
	v2First := decodeTestFrame(t, readFrameWithTimeout(t, v2Client, time.Second))
	assert.Equal(t, "soft_disconnected", v2First.Data["action"])
	v2Second := decodeTestFrame(t, readFrameWithTimeout(t, v2Client, time.Second))
	assert.Equal(t, "joined", v2Second.Data["action"])
}

func TestVoiceBootstrapBuffersLiveDeltasAfterSnapshot(t *testing.T) {
	serverID := uuid.New()
	channelID := uuid.New()
	convID := uuid.New()
	viewer := uuid.New()

	db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
		switch {
		case strings.Contains(query, "FROM voice_participants"):
			return serverVoiceBootstrapCols, nil, nil
		case strings.Contains(query, "FROM dm_voice_participants"):
			return dmVoiceBootstrapCols, nil, nil
		default:
			return nil, nil, errors.New("unexpected query")
		}
	})

	hub := NewHub(db, nil)
	client := newTestGatingClient(hub, viewer, true)
	hub.clients[client.ID] = client
	hub.serverSubscriptions[serverID] = map[uuid.UUID]bool{client.ID: true}
	hub.dmSubscriptions[convID] = map[uuid.UUID]bool{client.ID: true}

	client.beginVoiceBootstrap()

	// Enqueue live voice deltas while voiceBootstrapActive == true.
	liveServerDelta, err := json.Marshal(OutgoingMessage{
		Type: "voice_state_update",
		Data: map[string]interface{}{
			"channel_id": channelID.String(),
			"action":     "joined",
		},
	})
	require.NoError(t, err)
	liveDMDelta, err := json.Marshal(OutgoingMessage{
		Type: "dm_voice_state_update",
		Data: map[string]interface{}{
			"conversation_id": convID.String(),
			"action":          "muted",
		},
	})
	require.NoError(t, err)

	require.True(t, client.enqueueVoiceOutbound(liveServerDelta))
	require.True(t, client.enqueueVoiceOutbound(liveDMDelta))

	// Nothing may reach client.Send before bootstrap finishes.
	assert.Empty(t, client.Send, "live voice deltas must buffer while voiceBootstrapActive is true")

	hub.sendVoiceBootstrapSnapshots(context.Background(), client)

	// Strict order: voice_roster_snapshot -> server_voice_counts -> liveServerDelta -> liveDMDelta.
	f1 := decodeTestFrame(t, readFrameWithTimeout(t, client, time.Second))
	f2 := decodeTestFrame(t, readFrameWithTimeout(t, client, time.Second))
	f3 := decodeTestFrame(t, readFrameWithTimeout(t, client, time.Second))
	f4 := decodeTestFrame(t, readFrameWithTimeout(t, client, time.Second))
	assert.Equal(t, "voice_roster_snapshot", f1.Type)
	assert.Equal(t, "server_voice_counts", f2.Type)
	assert.Equal(t, "voice_state_update", f3.Type)
	assert.Equal(t, "joined", f3.Data["action"])
	assert.Equal(t, "dm_voice_state_update", f4.Type)
	assert.Equal(t, "muted", f4.Data["action"])

	// Post-bootstrap live voice frame flows straight to Send.
	afterDelta, err := json.Marshal(OutgoingMessage{
		Type: "voice_state_update",
		Data: map[string]interface{}{"action": "left"},
	})
	require.NoError(t, err)
	require.True(t, client.enqueueVoiceOutbound(afterDelta))
	f5 := decodeTestFrame(t, readFrameWithTimeout(t, client, time.Second))
	assert.Equal(t, "left", f5.Data["action"])

	// Bounded queue safety + concurrent producer -race stress test up to exact limit.
	boundedClient := &Client{
		ID:                   uuid.New(),
		UserID:               viewer,
		Hub:                  hub,
		Send:                 make(chan []byte, voiceBootstrapFrameLimit+8),
		Channels:             make(map[uuid.UUID]bool),
		voiceRosterV2Capable: true,
	}
	boundedClient.beginVoiceBootstrap()

	var wg sync.WaitGroup
	const workers = 4
	const perWorker = voiceBootstrapFrameLimit / workers
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerIdx int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				frame, mErr := json.Marshal(OutgoingMessage{
					Type: "voice_state_update",
					Data: map[string]interface{}{"seq": workerIdx*1000 + i},
				})
				if mErr == nil {
					boundedClient.enqueueVoiceOutbound(frame)
				}
			}
		}(w)
	}
	wg.Wait()

	boundedClient.voiceBootstrapMu.Lock()
	queuedLen := len(boundedClient.voiceBootstrapQueue)
	overflowed := boundedClient.voiceBootstrapOverflowed
	boundedClient.voiceBootstrapMu.Unlock()
	assert.Equal(t, voiceBootstrapFrameLimit, queuedLen, "voiceBootstrapQueue must hold up to voiceBootstrapFrameLimit frames")
	assert.False(t, overflowed, "exact-limit buffering must not mark overflowed")

	// Voice bootstrap buffering must never mark presence bootstrap failed.
	boundedClient.bootstrapMu.Lock()
	assert.False(t, boundedClient.bootstrapFailed)
	boundedClient.bootstrapMu.Unlock()

	hub.sendVoiceBootstrapSnapshots(context.Background(), boundedClient)
	// First two frames are still snapshot + counts, followed by all buffered deltas.
	b1 := decodeTestFrame(t, readFrameWithTimeout(t, boundedClient, time.Second))
	b2 := decodeTestFrame(t, readFrameWithTimeout(t, boundedClient, time.Second))
	assert.Equal(t, "voice_roster_snapshot", b1.Type)
	assert.Equal(t, "server_voice_counts", b2.Type)
}

func TestCompleteVoiceBootstrapFailsClosedOnFullSendOrOverflowUnit(t *testing.T) {
	viewer := uuid.New()
	db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
		switch {
		case strings.Contains(query, "FROM voice_participants"):
			return serverVoiceBootstrapCols, nil, nil
		case strings.Contains(query, "FROM dm_voice_participants"):
			return dmVoiceBootstrapCols, nil, nil
		default:
			return nil, nil, errors.New("unexpected query")
		}
	})

	t.Run("full c.Send channel fails closed and disconnects client", func(t *testing.T) {
		hub := NewHub(db, nil)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		// Buffer capacity 2 with 1 pre-existing frame leaves headroom 1 < 2 required
		// for [voice_roster_snapshot, server_voice_counts].
		client := &Client{
			ID:                   uuid.New(),
			UserID:               viewer,
			Hub:                  hub,
			Send:                 make(chan []byte, 2),
			Channels:             make(map[uuid.UUID]bool),
			voiceRosterV2Capable: true,
		}
		preexisting := []byte(`{"type":"ping"}`)
		client.Send <- preexisting
		client.beginVoiceBootstrap()

		snapshotFrame := []byte(`{"type":"voice_roster_snapshot","data":{}}`)
		countsFrame := []byte(`{"type":"server_voice_counts","data":{"counts":{}}}`)
		ok := client.completeVoiceBootstrap(context.Background(), snapshotFrame, countsFrame)
		assert.False(t, ok, "completeVoiceBootstrap must return false when c.Send lacks headroom")
		assert.Equal(t, int32(1), disconnected.Load(), "backpressured voice bootstrap must disconnect client so it reconnects cleanly")

		// Pre-existing frame remains untouched; snapshot was NOT partially enqueued or silently dropped.
		assert.Equal(t, 1, len(client.Send))
		assert.Equal(t, preexisting, <-client.Send)

		client.voiceBootstrapMu.Lock()
		assert.False(t, client.voiceBootstrapActive)
		assert.True(t, client.voiceBootstrapCanceled)
		assert.Empty(t, client.voiceBootstrapQueue)
		client.voiceBootstrapMu.Unlock()
	})

	t.Run("overflowed voiceBootstrapQueue fails closed under concurrent load", func(t *testing.T) {
		hub := NewHub(db, nil)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		client := &Client{
			ID:                   uuid.New(),
			UserID:               viewer,
			Hub:                  hub,
			Send:                 make(chan []byte, voiceBootstrapFrameLimit+16),
			Channels:             make(map[uuid.UUID]bool),
			voiceRosterV2Capable: true,
		}
		client.beginVoiceBootstrap()

		var wg sync.WaitGroup
		const workers = 4
		const perWorker = (voiceBootstrapFrameLimit / workers) + 20
		var rejectedCount atomic.Int32
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(workerIdx int) {
				defer wg.Done()
				for i := 0; i < perWorker; i++ {
					frame, mErr := json.Marshal(OutgoingMessage{
						Type: "voice_state_update",
						Data: map[string]interface{}{"seq": workerIdx*1000 + i},
					})
					if mErr == nil && !client.enqueueVoiceOutbound(frame) {
						rejectedCount.Add(1)
					}
				}
			}(w)
		}
		wg.Wait()

		assert.Positive(t, rejectedCount.Load(), "frames beyond voiceBootstrapFrameLimit must be rejected rather than bypassing snapshot")

		client.voiceBootstrapMu.Lock()
		queuedLen := len(client.voiceBootstrapQueue)
		overflowed := client.voiceBootstrapOverflowed
		client.voiceBootstrapMu.Unlock()
		assert.Equal(t, voiceBootstrapFrameLimit, queuedLen, "voiceBootstrapQueue must remain strictly bounded at voiceBootstrapFrameLimit")
		assert.True(t, overflowed, "overflow must latch voiceBootstrapOverflowed")

		// Voice bootstrap overflow must remain decoupled from presence bootstrapFailed.
		client.bootstrapMu.Lock()
		assert.False(t, client.bootstrapFailed)
		client.bootstrapMu.Unlock()

		// Completing via sendVoiceBootstrapSnapshots must fail closed and disconnect,
		// enqueueing zero frames to c.Send.
		hub.sendVoiceBootstrapSnapshots(context.Background(), client)
		assert.Equal(t, int32(1), disconnected.Load(), "overflowed voice bootstrap must disconnect client")
		assert.Empty(t, client.Send, "overflowed voice bootstrap must not emit partial roster frames")
	})

	t.Run("sendVoiceBootstrapSnapshots fails closed when c.Send is completely full", func(t *testing.T) {
		hub := NewHub(db, nil)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		client := &Client{
			ID:                   uuid.New(),
			UserID:               viewer,
			Hub:                  hub,
			Send:                 make(chan []byte, 1),
			Channels:             make(map[uuid.UUID]bool),
			voiceRosterV2Capable: true,
		}
		client.Send <- []byte(`{"type":"blocker"}`)
		client.beginVoiceBootstrap()

		hub.sendVoiceBootstrapSnapshots(context.Background(), client)
		assert.Equal(t, int32(1), disconnected.Load(), "full c.Send during sendVoiceBootstrapSnapshots must disconnect client")
		assert.Equal(t, 1, len(client.Send))
	})
}

func TestSelfSoftDisconnectNamePrivacyUnit(t *testing.T) {
	viewer := uuid.New()
	serverID := uuid.New()
	channelID := uuid.New()
	convID := uuid.New()
	joinedAt := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Microsecond)
	discAt := time.Now().UTC().Add(-10 * time.Second).Truncate(time.Microsecond)
	expAt := discAt.Add(60 * time.Second)

	t.Run("1:1 DM blocked or erased peer returns null conversation_name", func(t *testing.T) {
		db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			switch {
			case strings.Contains(query, "FROM voice_participants"):
				return serverVoiceBootstrapCols, nil, nil
			case strings.Contains(query, "FROM dm_voice_participants"):
				return dmVoiceBootstrapCols, [][]driver.Value{
					{
						convID.String(), false, "",
						viewer.String(), "me", "Me", "",
						false, false, false, false,
						joinedAt, discAt, expAt, discAt,
					},
				}, nil
			case strings.Contains(query, "FROM dm_participants dp"):
				// Blocked or erased peer matches 0 rows in the guarded SQL predicate.
				assert.Contains(t, query, "f.status = 'blocked'")
				assert.Contains(t, query, "u.disabled = FALSE")
				return []string{"peer_name"}, nil, nil
			default:
				return nil, nil, errors.New("unexpected query")
			}
		})
		hub := NewHub(db, nil)
		client := newTestGatingClient(hub, viewer, true)
		client.beginVoiceBootstrap()
		hub.sendVoiceBootstrapSnapshots(context.Background(), client)

		snap := decodeSnapshotFrame(t, readFrameWithTimeout(t, client, time.Second))
		var selfDM selfSoftDisconnectDMCall
		require.NoError(t, json.Unmarshal(snap.Data.SelfSoftDisconnect, &selfDM))
		assert.Equal(t, "dm_call", selfDM.Scope)
		assert.Equal(t, convID.String(), selfDM.ConversationID)
		assert.False(t, selfDM.IsGroup)
		assert.Nil(t, selfDM.ConversationName, "blocked or erased 1:1 DM peer must yield conversation_name: null")
	})

	t.Run("1:1 DM active unblocked non-erased peer returns peer name", func(t *testing.T) {
		db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			switch {
			case strings.Contains(query, "FROM voice_participants"):
				return serverVoiceBootstrapCols, nil, nil
			case strings.Contains(query, "FROM dm_voice_participants"):
				return dmVoiceBootstrapCols, [][]driver.Value{
					{
						convID.String(), false, "",
						viewer.String(), "me", "Me", "",
						false, false, false, false,
						joinedAt, discAt, expAt, discAt,
					},
				}, nil
			case strings.Contains(query, "FROM dm_participants dp"):
				return []string{"peer_name"}, [][]driver.Value{{"Alice Display"}}, nil
			default:
				return nil, nil, errors.New("unexpected query")
			}
		})
		hub := NewHub(db, nil)
		client := newTestGatingClient(hub, viewer, true)
		client.beginVoiceBootstrap()
		hub.sendVoiceBootstrapSnapshots(context.Background(), client)

		snap := decodeSnapshotFrame(t, readFrameWithTimeout(t, client, time.Second))
		var selfDM selfSoftDisconnectDMCall
		require.NoError(t, json.Unmarshal(snap.Data.SelfSoftDisconnect, &selfDM))
		assert.Equal(t, "dm_call", selfDM.Scope)
		assert.False(t, selfDM.IsGroup)
		require.NotNil(t, selfDM.ConversationName)
		assert.Equal(t, "Alice Display", *selfDM.ConversationName)
	})

	t.Run("Group DM returns nullable dm_conversations.name", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			dbName   string
			expected *string
		}{
			{name: "named group", dbName: "Squad Raid", expected: nullableNonEmptyString("Squad Raid")},
			{name: "unnamed group", dbName: "", expected: nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
					switch {
					case strings.Contains(query, "FROM voice_participants"):
						return serverVoiceBootstrapCols, nil, nil
					case strings.Contains(query, "FROM dm_voice_participants"):
						return dmVoiceBootstrapCols, [][]driver.Value{
							{
								convID.String(), true, tc.dbName,
								viewer.String(), "me", "Me", "",
								false, false, false, false,
								joinedAt, discAt, expAt, discAt,
							},
						}, nil
					default:
						return nil, nil, errors.New("unexpected query")
					}
				})
				hub := NewHub(db, nil)
				client := newTestGatingClient(hub, viewer, true)
				client.beginVoiceBootstrap()
				hub.sendVoiceBootstrapSnapshots(context.Background(), client)

				snap := decodeSnapshotFrame(t, readFrameWithTimeout(t, client, time.Second))
				var selfDM selfSoftDisconnectDMCall
				require.NoError(t, json.Unmarshal(snap.Data.SelfSoftDisconnect, &selfDM))
				assert.Equal(t, "dm_call", selfDM.Scope)
				assert.True(t, selfDM.IsGroup)
				assert.Equal(t, tc.expected, selfDM.ConversationName)
			})
		}
	})

	t.Run("Server VC revoked PermViewVoiceChannels suppresses self_soft_disconnect fail-closed", func(t *testing.T) {
		db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			switch {
			case strings.Contains(query, "FROM voice_participants"):
				return serverVoiceBootstrapCols, [][]driver.Value{
					{
						serverID.String(), "Secret Guild", channelID.String(), "Hidden Room",
						viewer.String(), "me", "Me", "",
						false, false, false, false, false, false,
						joinedAt, discAt, expAt, discAt,
					},
				}, nil
			case strings.Contains(query, "FROM dm_voice_participants"):
				return dmVoiceBootstrapCols, nil, nil
			default:
				return nil, nil, errors.New("unexpected query")
			}
		})

		checker := newStubVoiceVisibilityChecker()
		// Denied: viewer has NO PermViewVoiceChannels on channelID.
		hub := NewHub(db, nil)
		hub.SetChannelPermissionChecker(checker)

		deniedClient := newTestGatingClient(hub, viewer, true)
		deniedClient.beginVoiceBootstrap()
		hub.sendVoiceBootstrapSnapshots(context.Background(), deniedClient)

		deniedSnap := decodeSnapshotFrame(t, readFrameWithTimeout(t, deniedClient, time.Second))
		assert.Equal(t, "null", string(deniedSnap.Data.SelfSoftDisconnect),
			"revoked PermViewVoiceChannels must return self_soft_disconnect: null (fail closed)")

		// Positive control: once granted, server_channel self_soft_disconnect carries names and deadlines.
		checker.grant(viewer, channelID)
		allowedClient := newTestGatingClient(hub, viewer, true)
		allowedClient.beginVoiceBootstrap()
		hub.sendVoiceBootstrapSnapshots(context.Background(), allowedClient)

		allowedSnap := decodeSnapshotFrame(t, readFrameWithTimeout(t, allowedClient, time.Second))
		var selfServer selfSoftDisconnectServerChannel
		require.NoError(t, json.Unmarshal(allowedSnap.Data.SelfSoftDisconnect, &selfServer))
		assert.Equal(t, "server_channel", selfServer.Scope)
		assert.Equal(t, serverID.String(), selfServer.ServerID)
		assert.Equal(t, "Secret Guild", selfServer.ServerName)
		assert.Equal(t, channelID.String(), selfServer.ChannelID)
		assert.Equal(t, "Hidden Room", selfServer.ChannelName)
		assert.Equal(t, formatVoiceTimestamp(discAt), selfServer.DisconnectedAt)
		assert.Equal(t, formatVoiceTimestamp(expAt), selfServer.DisconnectExpiresAt)
	})
}

func TestBroadcastServerVoiceCountsOffRunCoalescingAndDedupUnit(t *testing.T) {
	serverA := uuid.New()
	serverB := uuid.New()
	chanA := uuid.New()
	chanB := uuid.New()
	user1 := uuid.New()
	user2 := uuid.New()
	user3 := uuid.New()

	var (
		queryCalls    atomic.Int32
		inFlight      atomic.Int32
		maxConcurrent atomic.Int32
		blockQueries  atomic.Bool
	)
	enteredCh := make(chan struct{}, 8)
	releaseCh := make(chan struct{})

	db := openVoiceRosterStubDB(t, func(ctx context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
		if !strings.Contains(query, "GROUP BY c.server_id, vp.channel_id") {
			return nil, nil, errors.New("unexpected query")
		}
		cur := inFlight.Add(1)
		for {
			prev := maxConcurrent.Load()
			if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)

		queryCalls.Add(1)
		if blockQueries.Load() {
			enteredCh <- struct{}{}
			select {
			case <-releaseCh:
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		return occupancyCols, [][]driver.Value{
			{serverA.String(), chanA.String(), int64(2), false},
			{serverB.String(), chanB.String(), int64(1), false},
		}, nil
	})

	checker := newStubVoiceVisibilityChecker()
	// user1 & user2 share identical visibility ({serverA: 2, serverB: 1});
	// user3 can only see serverA ({serverA: 2, serverB: 0}).
	checker.grant(user1, chanA)
	checker.grant(user1, chanB)
	checker.grant(user2, chanA)
	checker.grant(user2, chanB)
	checker.grant(user3, chanA)

	hub := NewHub(db, nil)
	hub.voiceCountCoalesceDelay = 30 * time.Millisecond
	hub.SetChannelPermissionChecker(checker)
	go hub.Run()
	defer hub.Shutdown()

	c1 := newTestGatingClient(hub, user1, true)
	c2 := newTestGatingClient(hub, user2, true)
	c3 := newTestGatingClient(hub, user3, false)

	hub.mu.Lock()
	hub.clients[c1.ID] = c1
	hub.clients[c2.ID] = c2
	hub.clients[c3.ID] = c3
	hub.serverSubscriptions[serverA] = map[uuid.UUID]bool{c1.ID: true, c2.ID: true, c3.ID: true}
	hub.serverSubscriptions[serverB] = map[uuid.UUID]bool{c1.ID: true, c2.ID: true, c3.ID: true}
	hub.mu.Unlock()

	// 1. Coalescing burst: 20 rapid signals collapse into 1 off-Run broadcast.
	for i := 0; i < 20; i++ {
		hub.BroadcastServerVoiceCounts()
	}

	raw1 := readFrameWithTimeout(t, c1, time.Second)
	raw2 := readFrameWithTimeout(t, c2, time.Second)
	raw3 := readFrameWithTimeout(t, c3, time.Second)

	assert.Equal(t, raw1, raw2, "clients with identical visible counts receive deduplicated identical payloads")
	assert.NotEqual(t, raw1, raw3, "client denied serverB channel must receive distinct filtered payload")

	counts1 := decodeCountsFrame(t, raw1)
	counts3 := decodeCountsFrame(t, raw3)
	assert.Equal(t, 2, counts1.Data.Counts[serverA.String()])
	assert.Equal(t, 1, counts1.Data.Counts[serverB.String()])
	assert.Equal(t, 2, counts3.Data.Counts[serverA.String()])
	assert.Equal(t, 0, counts3.Data.Counts[serverB.String()])
	assert.Equal(t, int32(1), queryCalls.Load(), "20 coalesced signals must run exactly 1 occupancy query")

	// 2. Serialized voiceCountSlots = 1 + dirty re-dispatch when saturated.
	blockQueries.Store(true)
	hub.BroadcastServerVoiceCounts()
	select {
	case <-enteredCh:
	case <-time.After(time.Second):
		t.Fatal("worker 1 did not start")
	}

	// Slot 1 is full; fire 2 more signals which must coalesce into voiceCountPending without exceeding 1 worker.
	hub.BroadcastServerVoiceCounts()
	hub.BroadcastServerVoiceCounts()
	time.Sleep(60 * time.Millisecond)
	assert.LessOrEqual(t, maxConcurrent.Load(), int32(voiceCountWorkerSlotLimit),
		"concurrent voice count workers must never exceed voiceCountSlots (1)")

	// Release blocked worker; the pending dirty signal MUST automatically run a follow-up worker.
	blockQueries.Store(false)
	close(releaseCh)

	require.Eventually(t, func() bool {
		return queryCalls.Load() >= 3 // 1 initial + 1 blocked + 1 dirty re-dispatch
	}, time.Second, 10*time.Millisecond, "dirty signal arriving while voiceCountSlots was busy must never be dropped")

	// 3. On-subscribe catch-up filters hidden SBAC channels via FilterVisibleChannelIDsForUser
	// end-to-end through Hub.Run -> applyVoiceCountCatchup -> c3.Send.
	// Wait for the dirty worker's frame to land, then drain c3.Send before testing catch-up.
	time.Sleep(50 * time.Millisecond)
drainLoop:
	for {
		select {
		case <-c3.Send:
		default:
			break drainLoop
		}
	}

	hub.dispatchSubscribedVoiceCounts(c3.ID, user3, []uuid.UUID{serverA, serverB})
	catchupCounts := decodeCountsFrame(t, readFrameWithTimeout(t, c3, time.Second))
	assert.Equal(t, "server_voice_counts", catchupCounts.Type)
	assert.Equal(t, 2, catchupCounts.Data.Counts[serverA.String()])
	assert.Equal(t, 0, catchupCounts.Data.Counts[serverB.String()], "subscribe catch-up must filter hidden SBAC channel")

	// Fail-closed subscribe catch-up when RBAC errors: occupied servers are omitted.
	checker.setUserErr(errors.New("subscribe rbac unavailable"))
	hub.dispatchSubscribedVoiceCounts(c3.ID, user3, []uuid.UUID{serverA, serverB})
	catchupErrCounts := decodeCountsFrame(t, readFrameWithTimeout(t, c3, time.Second))
	assert.Empty(t, catchupErrCounts.Data.Counts, "subscribe catch-up must omit occupied servers fail-closed on RBAC error")
	checker.setUserErr(nil)
}

// --- Full Postgres integration tests (matching hub_integration_test.go pattern) ---

func TestServerVoiceCountsFiltersHiddenSBACChannels(t *testing.T) {
	db := setupHubTestDB(t)
	hub := NewHub(db, nil)
	hub.voiceCountCoalesceDelay = 15 * time.Millisecond
	hub.SetChannelPermissionChecker(&testChannelPermissionChecker{db: db})

	owner := seedVoiceTestUser(t, db, "sbacvcowner")
	regularMember := seedVoiceTestUser(t, db, "sbacvcreg")
	authMember := seedVoiceTestUser(t, db, "sbacvcauth")
	softUser := seedVoiceTestUser(t, db, "sbacvcsoft")

	serverID := uuid.New()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id, allow_embedded_content) VALUES ($1, 'SBAC Voice', $2, true)`,
		serverID.String(), owner.String())
	require.NoError(t, err)

	defaultRoleID := uuid.New()
	_, err = db.Exec(`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed) VALUES ($1, $2, '@all', 0, $3, TRUE, TRUE)`,
		defaultRoleID.String(), serverID.String(), testPermViewVoiceChannels)
	require.NoError(t, err)

	for _, uid := range []uuid.UUID{owner, regularMember, authMember, softUser} {
		role := "member"
		if uid == owner {
			role = "owner"
		}
		_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, $3)`,
			serverID.String(), uid.String(), role)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`,
			serverID.String(), uid.String(), defaultRoleID.String())
		require.NoError(t, err)
	}

	publicVC := uuid.New()
	privateVC := uuid.New()
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'Public VC', 'voice')`,
		publicVC.String(), serverID.String())
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'Private VC', 'voice')`,
		privateVC.String(), serverID.String())
	require.NoError(t, err)

	// Deny @all on Private VC; explicitly grant authMember on Private VC.
	_, err = db.Exec(`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny) VALUES ($1, 'role', $2, 0, $3)`,
		privateVC.String(), defaultRoleID.String(), testPermViewVoiceChannels)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny) VALUES ($1, 'user', $2, $3, 0)`,
		privateVC.String(), authMember.String(), testPermViewVoiceChannels)
	require.NoError(t, err)

	// 1 active user in Public VC; 1 active + 1 unexpired soft-disconnected user in Private VC.
	_, err = db.Exec(`INSERT INTO voice_participants (channel_id, user_id) VALUES ($1, $2)`,
		publicVC.String(), owner.String())
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO voice_participants (channel_id, user_id) VALUES ($1, $2)`,
		privateVC.String(), authMember.String())
	require.NoError(t, err)
	discAt := time.Now().UTC().Add(-5 * time.Second).Truncate(time.Microsecond)
	expAt := discAt.Add(60 * time.Second)
	_, err = db.Exec(`INSERT INTO voice_participants (channel_id, user_id, disconnected_at, disconnect_expires_at) VALUES ($1, $2, $3, $4)`,
		privateVC.String(), softUser.String(), discAt, expAt)
	require.NoError(t, err)

	regClient := newTestGatingClient(hub, regularMember, true)
	regClient.beginVoiceBootstrap()
	hub.sendVoiceBootstrapSnapshots(context.Background(), regClient)

	regSnap := decodeSnapshotFrame(t, readFrameWithTimeout(t, regClient, time.Second))
	require.Contains(t, regSnap.Data.ServerChannels, publicVC.String())
	assert.NotContains(t, regSnap.Data.ServerChannels, privateVC.String())
	regCounts := decodeCountsFrame(t, readFrameWithTimeout(t, regClient, time.Second))
	assert.Equal(t, 1, regCounts.Data.Counts[serverID.String()])

	authClient := newTestGatingClient(hub, authMember, true)
	authClient.beginVoiceBootstrap()
	hub.sendVoiceBootstrapSnapshots(context.Background(), authClient)

	authSnap := decodeSnapshotFrame(t, readFrameWithTimeout(t, authClient, time.Second))
	require.Contains(t, authSnap.Data.ServerChannels, publicVC.String())
	require.Contains(t, authSnap.Data.ServerChannels, privateVC.String())
	authCounts := decodeCountsFrame(t, readFrameWithTimeout(t, authClient, time.Second))
	assert.Equal(t, 3, authCounts.Data.Counts[serverID.String()])

	// Revoke authMember's override and verify live count drops to 1 without reconnect.
	go hub.Run()
	defer hub.Shutdown()

	hub.mu.Lock()
	hub.clients[authClient.ID] = authClient
	hub.serverSubscriptions[serverID] = map[uuid.UUID]bool{authClient.ID: true}
	hub.mu.Unlock()

	_, err = db.Exec(`DELETE FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`,
		privateVC.String(), authMember.String())
	require.NoError(t, err)

	hub.RevalidateChannelSubscriptions(serverID, privateVC)
	updated := decodeCountsFrame(t, readFrameWithTimeout(t, authClient, time.Second))
	assert.Equal(t, 1, updated.Data.Counts[serverID.String()])
}

func TestSelfSoftDisconnectNamePrivacy(t *testing.T) {
	db := setupHubTestDB(t)
	hub := NewHub(db, nil)
	hub.SetChannelPermissionChecker(&testChannelPermissionChecker{db: db})

	viewer := seedVoiceTestUser(t, db, "selfsoftviewer")
	peer := seedVoiceTestUser(t, db, "selfsoftpeer")
	_, err := db.Exec(`UPDATE users SET display_name = 'Peer Friendly' WHERE id = $1`, peer.String())
	require.NoError(t, err)

	convID := uuid.New()
	_, err = db.Exec(`INSERT INTO dm_conversations (id, is_group, created_by) VALUES ($1, FALSE, $2)`,
		convID.String(), viewer.String())
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)`,
		convID.String(), viewer.String(), peer.String())
	require.NoError(t, err)

	discAt := time.Now().UTC().Add(-5 * time.Second).Truncate(time.Microsecond)
	expAt := discAt.Add(60 * time.Second)
	_, err = db.Exec(`INSERT INTO dm_voice_participants (conversation_id, user_id, disconnected_at, disconnect_expires_at) VALUES ($1, $2, $3, $4)`,
		convID.String(), viewer.String(), discAt, expAt)
	require.NoError(t, err)

	// 1. Unblocked active peer yields display name.
	c1 := newTestGatingClient(hub, viewer, true)
	c1.beginVoiceBootstrap()
	hub.sendVoiceBootstrapSnapshots(context.Background(), c1)
	s1 := decodeSnapshotFrame(t, readFrameWithTimeout(t, c1, time.Second))
	var dm1 selfSoftDisconnectDMCall
	require.NoError(t, json.Unmarshal(s1.Data.SelfSoftDisconnect, &dm1))
	require.NotNil(t, dm1.ConversationName)
	assert.Equal(t, "Peer Friendly", *dm1.ConversationName)

	// 2. Blocking the peer immediately suppresses conversation_name to null.
	seedBlockedFriendshipWithReconciliation(t, db, viewer, peer)

	c2 := newTestGatingClient(hub, viewer, true)
	c2.beginVoiceBootstrap()
	hub.sendVoiceBootstrapSnapshots(context.Background(), c2)
	s2 := decodeSnapshotFrame(t, readFrameWithTimeout(t, c2, time.Second))
	var dm2 selfSoftDisconnectDMCall
	require.NoError(t, json.Unmarshal(s2.Data.SelfSoftDisconnect, &dm2))
	assert.Nil(t, dm2.ConversationName, "blocked 1:1 DM peer must yield conversation_name: null")

	// 3. Revoked server VC suppresses self_soft_disconnect to null (fail closed).
	_, err = db.Exec(`DELETE FROM dm_voice_participants WHERE conversation_id = $1`, convID.String())
	require.NoError(t, err)

	owner := seedVoiceTestUser(t, db, "selfsoftowner")
	serverID := uuid.New()
	_, err = db.Exec(`INSERT INTO servers (id, name, owner_id, allow_embedded_content) VALUES ($1, 'PrivateSrv', $2, true)`,
		serverID.String(), owner.String())
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'owner'), ($1, $3, 'member')`,
		serverID.String(), owner.String(), viewer.String())
	require.NoError(t, err)
	vcID := uuid.New()
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'LockedVC', 'voice')`,
		vcID.String(), serverID.String())
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO voice_participants (channel_id, user_id, disconnected_at, disconnect_expires_at) VALUES ($1, $2, $3, $4)`,
		vcID.String(), viewer.String(), discAt, expAt)
	require.NoError(t, err)

	c3 := newTestGatingClient(hub, viewer, true)
	c3.beginVoiceBootstrap()
	hub.sendVoiceBootstrapSnapshots(context.Background(), c3)
	s3 := decodeSnapshotFrame(t, readFrameWithTimeout(t, c3, time.Second))
	assert.Equal(t, "null", string(s3.Data.SelfSoftDisconnect),
		"viewer without PermViewVoiceChannels must receive self_soft_disconnect: null")
}

func seedBlockedFriendshipWithReconciliation(t *testing.T, db *sql.DB, requester, addressee uuid.UUID) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`INSERT INTO friendships (requester_id, addressee_id, status) VALUES ($1, $2, 'blocked')`,
		requester.String(), addressee.String())
	require.NoError(t, err)
	_, err = tx.Exec(`INSERT INTO dm_block_reconciliations (user_a_id, user_b_id, operation_id, remove_a, remove_b)
		VALUES (LEAST($1::uuid, $2::uuid), GREATEST($1::uuid, $2::uuid), $3, TRUE, FALSE)`,
		requester.String(), addressee.String(), uuid.New())
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
}

// TestVoiceBootstrapMembershipAndE2BlockFilters is an adversarial test proving:
//  1. A lingering voice_participants row for a user removed from server_members is
//     excluded from BOTH voice_roster_snapshot.server_channels AND server_voice_counts.
//  2. A lingering dm_voice_participants row for a user removed from dm_participants
//     is excluded from voice_roster_snapshot.dm_calls.
//  3. In a 1:1 DM, blocked or disabled non-self peers are excluded from
//     voice_roster_snapshot.dm_calls while the viewer's own soft-disconnect slot
//     is preserved with conversation_name: null.
func TestVoiceBootstrapMembershipAndE2BlockFilters(t *testing.T) {
	db := setupHubTestDB(t)
	hub := NewHub(db, nil)
	hub.SetChannelPermissionChecker(&testChannelPermissionChecker{db: db})

	owner := seedVoiceTestUser(t, db, "bootmem_owner")
	exMember := seedVoiceTestUser(t, db, "bootmem_exsrv")
	viewer := seedVoiceTestUser(t, db, "bootmem_viewer")
	exDMPeer := seedVoiceTestUser(t, db, "bootmem_exdm")
	blockedPeer := seedVoiceTestUser(t, db, "bootmem_blocked")
	disabledPeer := seedVoiceTestUser(t, db, "bootmem_disabled")

	_, err := db.Exec(`UPDATE users SET disabled = TRUE WHERE id = $1`, disabledPeer.String())
	require.NoError(t, err)

	// Server with owner + viewer as members, but exMember is NOT in server_members.
	serverID := uuid.New()
	_, err = db.Exec(`INSERT INTO servers (id, name, owner_id, allow_embedded_content) VALUES ($1, 'FilterSrv', $2, true)`,
		serverID.String(), owner.String())
	require.NoError(t, err)
	defaultRoleID := uuid.New()
	_, err = db.Exec(`INSERT INTO roles (id, server_id, name, position, permissions, is_default) VALUES ($1, $2, '@all', 0, $3, true)`,
		defaultRoleID.String(), serverID.String(), testPermViewVoiceChannels)
	require.NoError(t, err)
	for _, m := range []struct {
		id   uuid.UUID
		role string
	}{{owner, "owner"}, {viewer, "member"}} {
		_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, $3)`,
			serverID.String(), m.id.String(), m.role)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`,
			serverID.String(), m.id.String(), defaultRoleID.String())
		require.NoError(t, err)
	}
	vcID := uuid.New()
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'OpenVC', 'voice')`,
		vcID.String(), serverID.String())
	require.NoError(t, err)
	// Insert both owner (valid member) and exMember (non-member) into voice_participants.
	_, err = db.Exec(`INSERT INTO voice_participants (channel_id, user_id) VALUES ($1, $2), ($1, $3)`,
		vcID.String(), owner.String(), exMember.String())
	require.NoError(t, err)

	// Group DM with viewer + exDMPeer (where exDMPeer is NOT in dm_participants).
	groupConvID := uuid.New()
	_, err = db.Exec(`INSERT INTO dm_conversations (id, is_group, name, created_by) VALUES ($1, TRUE, 'Crew', $2)`,
		groupConvID.String(), viewer.String())
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`,
		groupConvID.String(), viewer.String())
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_voice_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)`,
		groupConvID.String(), viewer.String(), exDMPeer.String())
	require.NoError(t, err)

	// 1:1 DM with blockedPeer (both in dm_participants & dm_voice_participants; viewer soft-disconnected, peer active).
	blockedConvID := uuid.New()
	_, err = db.Exec(`INSERT INTO dm_conversations (id, is_group, created_by) VALUES ($1, FALSE, $2)`,
		blockedConvID.String(), viewer.String())
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)`,
		blockedConvID.String(), viewer.String(), blockedPeer.String())
	require.NoError(t, err)
	discAt := time.Now().UTC().Add(-5 * time.Second).Truncate(time.Microsecond)
	expAt := discAt.Add(60 * time.Second)
	_, err = db.Exec(`INSERT INTO dm_voice_participants (conversation_id, user_id, disconnected_at, disconnect_expires_at) VALUES ($1, $2, $3, $4)`,
		blockedConvID.String(), viewer.String(), discAt, expAt)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_voice_participants (conversation_id, user_id) VALUES ($1, $2)`,
		blockedConvID.String(), blockedPeer.String())
	require.NoError(t, err)
	seedBlockedFriendshipWithReconciliation(t, db, viewer, blockedPeer)

	// 1:1 DM with disabledPeer (both in dm_participants; disabledPeer in dm_voice_participants).
	disabledConvID := uuid.New()
	_, err = db.Exec(`INSERT INTO dm_conversations (id, is_group, created_by) VALUES ($1, FALSE, $2)`,
		disabledConvID.String(), viewer.String())
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)`,
		disabledConvID.String(), viewer.String(), disabledPeer.String())
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_voice_participants (conversation_id, user_id) VALUES ($1, $2)`,
		disabledConvID.String(), disabledPeer.String())
	require.NoError(t, err)

	// Verify bootstrap snapshot + counts.
	client := newTestGatingClient(hub, viewer, true)
	client.beginVoiceBootstrap()
	hub.sendVoiceBootstrapSnapshots(context.Background(), client)

	snap := decodeSnapshotFrame(t, readFrameWithTimeout(t, client, time.Second))
	counts := decodeCountsFrame(t, readFrameWithTimeout(t, client, time.Second))

	// Server VC: only owner appears, exMember excluded, count == 1.
	srvEntry, ok := snap.Data.ServerChannels[vcID.String()]
	require.True(t, ok)
	require.Len(t, srvEntry.Participants, 1, "ex-server-member must be excluded from server voice roster")
	assert.Equal(t, owner.String(), srvEntry.Participants[0].UserID)
	assert.Equal(t, 1, counts.Data.Counts[serverID.String()], "bootstrap count must exclude ex-server-member")

	// Occupancy query used by BroadcastServerVoiceCounts MUST also exclude exMember (count == 1).
	occ, occErr := hub.queryVoiceChannelOccupancy(context.Background())
	require.NoError(t, occErr)
	require.Len(t, occ[serverID], 1)
	assert.Equal(t, 1, occ[serverID][0].count, "queryVoiceChannelOccupancy must exclude ex-server-member")

	// Group DM: only viewer appears, exDMPeer excluded.
	grpEntry, ok := snap.Data.DMCalls[groupConvID.String()]
	require.True(t, ok)
	require.Len(t, grpEntry.Participants, 1, "non-member exDMPeer must be excluded from DM roster")
	assert.Equal(t, viewer.String(), grpEntry.Participants[0].UserID)

	// Blocked 1:1 DM: blockedPeer excluded, viewer's own soft-disconnected slot retained with conversation_name: null.
	blkEntry, ok := snap.Data.DMCalls[blockedConvID.String()]
	require.True(t, ok)
	require.Len(t, blkEntry.Participants, 1, "blocked 1:1 DM peer must be excluded from DM roster")
	assert.Equal(t, viewer.String(), blkEntry.Participants[0].UserID)
	var selfSoft selfSoftDisconnectDMCall
	require.NoError(t, json.Unmarshal(snap.Data.SelfSoftDisconnect, &selfSoft))
	assert.Equal(t, blockedConvID.String(), selfSoft.ConversationID)
	assert.Nil(t, selfSoft.ConversationName)

	// Disabled 1:1 DM: disabledPeer excluded entirely (conversation omitted from dm_calls).
	assert.NotContains(t, snap.Data.DMCalls, disabledConvID.String(),
		"disabled 1:1 DM peer must be excluded from DM roster")
}

func TestVoiceBootstrapSQLAndLogHygiene(t *testing.T) {
	source, err := os.ReadFile("voice_bootstrap.go") // #nosec G304 -- fixed sibling source
	require.NoError(t, err)
	text := string(source)

	assert.NotContains(t, text, ": %v\"", "voice_bootstrap.go must not log raw driver errors with %v")
	assert.NotContains(t, text, "LEFT JOIN server_members sm_p",
		"queryBootstrapServerVoiceRows must INNER JOIN server_members sm_p")

	occStart := strings.Index(text, "func (h *Hub) queryVoiceChannelOccupancy(")
	require.GreaterOrEqual(t, occStart, 0)
	occEnd := strings.Index(text[occStart+1:], "\nfunc ")
	require.Greater(t, occEnd, 0)
	assert.Contains(t, text[occStart:occStart+1+occEnd], "INNER JOIN server_members sm_p",
		"queryVoiceChannelOccupancy must INNER JOIN server_members sm_p")

	dmStart := strings.Index(text, "func (h *Hub) queryBootstrapDMVoiceRows(")
	require.GreaterOrEqual(t, dmStart, 0)
	dmEnd := strings.Index(text[dmStart+1:], "\nfunc ")
	require.Greater(t, dmEnd, 0)
	dmBody := text[dmStart : dmStart+1+dmEnd]
	assert.Contains(t, dmBody, "INNER JOIN dm_participants dp_p",
		"queryBootstrapDMVoiceRows must INNER JOIN dm_participants dp_p")
	assert.Contains(t, dmBody, "u.disabled = FALSE",
		"queryBootstrapDMVoiceRows must exclude disabled 1:1 DM peers")
	assert.Contains(t, dmBody, "f.status = 'blocked'",
		"queryBootstrapDMVoiceRows must exclude blocked 1:1 DM peers")
}

// TestVoiceBootstrapAuthRevocationFenceUnit proves SH-1 and SH-11:
//  1. A single genuine mid-flight revocation affecting the viewer's observed
//     server retries cleanly (bounded to 3 attempts) and delivers fresh
//     post-revocation state without needlessly disconnecting.
//  2. Persistent mid-flight revocations across all 3 attempts fail closed and
//     disconnect the client with zero stale frames delivered.
//  3. Client-initiated unsubscribe frames, routine DM broadcasts, and unrelated
//     user/server revocations NEVER invalidate or disconnect a bootstrapping client.
func TestVoiceBootstrapAuthRevocationFenceUnit(t *testing.T) {
	joinedAt := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)

	t.Run("single mid-flight revocation retries cleanly and delivers fresh post-revocation state", func(t *testing.T) {
		serverID := uuid.New()
		channelID := uuid.New()
		viewer := uuid.New()

		var attempts atomic.Int32
		var hubRef atomic.Pointer[Hub]
		checker := newStubVoiceVisibilityChecker()
		checker.grant(viewer, channelID)

		db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			switch {
			case strings.Contains(query, "FROM voice_participants"):
				attempt := attempts.Add(1)
				if attempt == 1 {
					// Revoke viewer's channel access mid-flight during attempt 1.
					checker.revoke(viewer, channelID)
					if h := hubRef.Load(); h != nil {
						h.RevalidateChannelSubscriptionsOnly(serverID, channelID)
					}
				}
				return serverVoiceBootstrapCols, [][]driver.Value{{
					serverID.String(), "Srv", channelID.String(), "Secret VC",
					uuid.NewString(), "alice", "Alice", "",
					false, false, false, false, false, false,
					joinedAt, nil, nil, joinedAt,
				}}, nil
			case strings.Contains(query, "FROM dm_voice_participants"):
				return dmVoiceBootstrapCols, nil, nil
			default:
				return nil, nil, errors.New("unexpected query")
			}
		})

		hub := NewHub(db, nil)
		hub.SetChannelPermissionChecker(checker)
		hubRef.Store(hub)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		client := newTestGatingClient(hub, viewer, true)
		client.beginVoiceBootstrap()
		hub.sendVoiceBootstrapSnapshots(context.Background(), client)

		assert.Equal(t, int32(2), attempts.Load(), "must retry once after single mid-flight revocation")
		assert.Equal(t, int32(0), disconnected.Load(), "clean retry must not disconnect client")
		snap := decodeSnapshotFrame(t, readFrameWithTimeout(t, client, time.Second))
		assert.Empty(t, snap.Data.ServerChannels, "retried snapshot must reflect post-revocation visibility")
	})

	t.Run("persistent mid-flight revocations across 3 attempts fail closed and disconnect", func(t *testing.T) {
		serverID := uuid.New()
		channelID := uuid.New()
		viewer := uuid.New()

		var attempts atomic.Int32
		var hubRef atomic.Pointer[Hub]
		db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			switch {
			case strings.Contains(query, "FROM voice_participants"):
				attempts.Add(1)
				if h := hubRef.Load(); h != nil {
					h.RevalidateChannelSubscriptionsOnly(serverID, channelID)
				}
				return serverVoiceBootstrapCols, [][]driver.Value{{
					serverID.String(), "Srv", channelID.String(), "Secret VC",
					uuid.NewString(), "alice", "Alice", "",
					false, false, false, false, false, false,
					joinedAt, nil, nil, joinedAt,
				}}, nil
			case strings.Contains(query, "FROM dm_voice_participants"):
				return dmVoiceBootstrapCols, nil, nil
			default:
				return nil, nil, errors.New("unexpected query")
			}
		})

		checker := newStubVoiceVisibilityChecker()
		checker.grant(viewer, channelID)
		hub := NewHub(db, nil)
		hub.SetChannelPermissionChecker(checker)
		hubRef.Store(hub)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		client := newTestGatingClient(hub, viewer, true)
		client.beginVoiceBootstrap()
		hub.sendVoiceBootstrapSnapshots(context.Background(), client)

		assert.Equal(t, int32(maxVoiceBootstrapAuthRetries), attempts.Load(), "must exhaust bounded 3-attempt retry budget")
		assert.Equal(t, int32(1), disconnected.Load(), "persistent revocation must disconnect client fail-closed")
		assert.Empty(t, client.Send, "stale voice_roster_snapshot must not be delivered after persistent revocation")
	})

	t.Run("unrelated client unsubscribe and unrelated user or server revocations do not abort bootstrap", func(t *testing.T) {
		serverA := uuid.New()
		serverB := uuid.New()
		chanA := uuid.New()
		chanOther := uuid.New()
		viewer := uuid.New()
		otherUser := uuid.New()

		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		var attempts atomic.Int32
		db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			switch {
			case strings.Contains(query, "FROM voice_participants"):
				attempts.Add(1)
				entered <- struct{}{}
				<-release
				return serverVoiceBootstrapCols, [][]driver.Value{{
					serverA.String(), "SrvA", chanA.String(), "Lounge",
					uuid.NewString(), "alice", "Alice", "",
					false, false, false, false, false, false,
					joinedAt, nil, nil, joinedAt,
				}}, nil
			case strings.Contains(query, "FROM dm_voice_participants"):
				return dmVoiceBootstrapCols, nil, nil
			default:
				return nil, nil, errors.New("unexpected query")
			}
		})

		checker := newStubVoiceVisibilityChecker()
		checker.grant(viewer, chanA)
		hub := NewHub(db, nil)
		hub.SetChannelPermissionChecker(checker)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		client := newTestGatingClient(hub, viewer, true)
		otherClient := newTestGatingClient(hub, otherUser, true)
		hub.clients[otherClient.ID] = otherClient
		hub.serverSubscriptions[serverB] = map[uuid.UUID]bool{otherClient.ID: true}
		hub.dmSubscriptions[chanOther] = map[uuid.UUID]bool{otherClient.ID: true}

		client.beginVoiceBootstrap()
		done := make(chan struct{})
		go func() {
			defer close(done)
			hub.sendVoiceBootstrapSnapshots(context.Background(), client)
		}()

		<-entered
		// Unrelated client-initiated unsubscribes + unrelated server/user revocations:
		hub.handleUnsubscribe(IncomingMessage{ClientID: otherClient.ID, Data: map[string]interface{}{"channel_id": chanOther.String()}})
		hub.handleUnsubscribeServer(IncomingMessage{ClientID: otherClient.ID, Data: map[string]interface{}{"server_id": serverB.String()}})
		hub.handleUnsubscribeDM(IncomingMessage{ClientID: otherClient.ID, Data: map[string]interface{}{"conversation_id": chanOther.String()}})
		hub.RevalidateServerSubscriptions(serverB)
		hub.evictServerSubscriber(serverA, otherUser)
		close(release)
		<-done

		assert.Equal(t, int32(1), attempts.Load(), "unrelated unsubscribes and revocations must not trigger retry")
		assert.Equal(t, int32(0), disconnected.Load(), "unrelated activity must not disconnect bootstrapping client")
		snap := decodeSnapshotFrame(t, readFrameWithTimeout(t, client, time.Second))
		assert.Contains(t, snap.Data.ServerChannels, chanA.String())
	})

	t.Run("open BeginAudienceRevocation bracket blocks delivery and retries cleanly after release (SH-14)", func(t *testing.T) {
		serverID := uuid.New()
		channelID := uuid.New()
		viewer := uuid.New()

		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		var attempts atomic.Int32
		checker := newStubVoiceVisibilityChecker()
		checker.grant(viewer, channelID)

		db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			switch {
			case strings.Contains(query, "FROM voice_participants"):
				if attempts.Add(1) == 1 {
					entered <- struct{}{}
					<-release
				}
				return serverVoiceBootstrapCols, [][]driver.Value{{
					serverID.String(), "Srv", channelID.String(), "Secret VC",
					uuid.NewString(), "alice", "Alice", "",
					false, false, false, false, false, false,
					joinedAt, nil, nil, joinedAt,
				}}, nil
			case strings.Contains(query, "FROM dm_voice_participants"):
				return dmVoiceBootstrapCols, nil, nil
			default:
				return nil, nil, errors.New("unexpected query")
			}
		})

		hub := NewHub(db, nil)
		hub.SetChannelPermissionChecker(checker)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		client := newTestGatingClient(hub, viewer, true)
		client.beginVoiceBootstrap()

		done := make(chan struct{})
		go func() {
			defer close(done)
			hub.sendVoiceBootstrapSnapshots(context.Background(), client)
		}()

		<-entered
		// Open a revocation bracket while attempt 1 is in flight and keep it open
		// until after attempt 1 finishes its query.
		closeBracket := hub.BeginAudienceRevocation()
		close(release)
		time.Sleep(15 * time.Millisecond)
		assert.Empty(t, client.Send, "open BeginAudienceRevocation bracket must block bootstrap delivery")

		// Revoke visibility before closing the bracket, then release.
		checker.revoke(viewer, channelID)
		closeBracket()
		<-done

		assert.Equal(t, int32(2), attempts.Load(), "bootstrap must retry after revocation bracket closes")
		assert.Equal(t, int32(0), disconnected.Load())
		snap := decodeSnapshotFrame(t, readFrameWithTimeout(t, client, time.Second))
		assert.Empty(t, snap.Data.ServerChannels, "retried snapshot must reflect post-bracket visibility")
	})

	t.Run("BeginAudienceRevocation that opens and closes mid-query triggers retry rather than delivering pre-commit state (SH-14)", func(t *testing.T) {
		serverID := uuid.New()
		channelID := uuid.New()
		viewer := uuid.New()

		var attempts atomic.Int32
		var hubRef atomic.Pointer[Hub]
		checker := newStubVoiceVisibilityChecker()
		checker.grant(viewer, channelID)

		db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			switch {
			case strings.Contains(query, "FROM voice_participants"):
				if attempts.Add(1) == 1 {
					// Open AND close the revocation bracket completely during attempt 1.
					if h := hubRef.Load(); h != nil {
						closeBracket := h.BeginAudienceRevocation()
						checker.revoke(viewer, channelID)
						closeBracket()
					}
				}
				return serverVoiceBootstrapCols, [][]driver.Value{{
					serverID.String(), "Srv", channelID.String(), "Secret VC",
					uuid.NewString(), "alice", "Alice", "",
					false, false, false, false, false, false,
					joinedAt, nil, nil, joinedAt,
				}}, nil
			case strings.Contains(query, "FROM dm_voice_participants"):
				return dmVoiceBootstrapCols, nil, nil
			default:
				return nil, nil, errors.New("unexpected query")
			}
		})

		hub := NewHub(db, nil)
		hub.SetChannelPermissionChecker(checker)
		hubRef.Store(hub)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		client := newTestGatingClient(hub, viewer, true)
		client.beginVoiceBootstrap()
		hub.sendVoiceBootstrapSnapshots(context.Background(), client)

		assert.Equal(t, int32(2), attempts.Load(), "completed mid-query revocation bracket must still trigger retry")
		assert.Equal(t, int32(0), disconnected.Load())
		snap := decodeSnapshotFrame(t, readFrameWithTimeout(t, client, time.Second))
		assert.Empty(t, snap.Data.ServerChannels, "retried snapshot must not deliver pre-commit visibility")
	})

	t.Run("retry across revocation discards pre-revocation buffered deltas and delivers only post-revocation deltas", func(t *testing.T) {
		serverID := uuid.New()
		secretVC := uuid.New()
		publicVC := uuid.New()
		viewer := uuid.New()

		var attempts atomic.Int32
		var hubRef atomic.Pointer[Hub]
		var clientRef atomic.Pointer[Client]
		checker := newStubVoiceVisibilityChecker()
		checker.grant(viewer, secretVC)
		checker.grant(viewer, publicVC)

		preRevDelta, err := json.Marshal(OutgoingMessage{
			Type: "voice_state_update",
			Data: map[string]interface{}{
				"channel_id": secretVC.String(),
				"user_id":    uuid.NewString(),
				"action":     "joined",
			},
		})
		require.NoError(t, err)
		postRevDelta, err := json.Marshal(OutgoingMessage{
			Type: "voice_state_update",
			Data: map[string]interface{}{
				"channel_id": publicVC.String(),
				"user_id":    uuid.NewString(),
				"action":     "joined",
			},
		})
		require.NoError(t, err)

		db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			switch {
			case strings.Contains(query, "FROM voice_participants"):
				switch attempts.Add(1) {
				case 1:
					if c := clientRef.Load(); c != nil {
						require.True(t, c.enqueueVoiceOutboundForServer(serverID, preRevDelta))
					}
					checker.revoke(viewer, secretVC)
					if h := hubRef.Load(); h != nil {
						h.RevalidateChannelSubscriptionsOnly(serverID, secretVC)
					}
				case 2:
					if c := clientRef.Load(); c != nil {
						require.True(t, c.enqueueVoiceOutboundForServer(serverID, postRevDelta))
					}
				}
				return serverVoiceBootstrapCols, [][]driver.Value{{
					serverID.String(), "Srv", secretVC.String(), "Secret VC",
					uuid.NewString(), "alice", "Alice", "",
					false, false, false, false, false, false,
					joinedAt, nil, nil, joinedAt,
				}}, nil
			case strings.Contains(query, "FROM dm_voice_participants"):
				return dmVoiceBootstrapCols, nil, nil
			default:
				return nil, nil, errors.New("unexpected query")
			}
		})

		hub := NewHub(db, nil)
		hub.SetChannelPermissionChecker(checker)
		hubRef.Store(hub)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		client := newTestGatingClient(hub, viewer, true)
		clientRef.Store(client)
		client.beginVoiceBootstrap()
		hub.sendVoiceBootstrapSnapshots(context.Background(), client)

		assert.Equal(t, int32(2), attempts.Load(), "must retry once after mid-flight revocation")
		assert.Equal(t, int32(0), disconnected.Load(), "clean retry must not disconnect client")

		snap := decodeSnapshotFrame(t, readFrameWithTimeout(t, client, time.Second))
		assert.Empty(t, snap.Data.ServerChannels, "rebuilt snapshot must exclude revoked channel")
		counts := decodeCountsFrame(t, readFrameWithTimeout(t, client, time.Second))
		assert.Equal(t, "server_voice_counts", counts.Type)
		delta := decodeTestFrame(t, readFrameWithTimeout(t, client, time.Second))
		assert.Equal(t, "voice_state_update", delta.Type)
		assert.Equal(t, publicVC.String(), delta.Data["channel_id"],
			"only post-revocation buffered delta may be flushed after retry; pre-revocation delta must be discarded")
		assert.Empty(t, client.Send, "no pre-revocation buffered delta may remain in outbound queue")
	})

	t.Run("pre-bootstrap server revocation discards pre-buffered frame even when DB roster is empty", func(t *testing.T) {
		serverID := uuid.New()
		secretVC := uuid.New()
		viewer := uuid.New()

		var attempts atomic.Int32
		db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			switch {
			case strings.Contains(query, "FROM voice_participants"):
				attempts.Add(1)
				return serverVoiceBootstrapCols, nil, nil
			case strings.Contains(query, "FROM dm_voice_participants"):
				return dmVoiceBootstrapCols, nil, nil
			default:
				return nil, nil, errors.New("unexpected query")
			}
		})

		hub := NewHub(db, nil)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		client := newTestGatingClient(hub, viewer, true)
		client.beginVoiceBootstrap()

		preRevDelta, err := json.Marshal(OutgoingMessage{
			Type: "voice_state_update",
			Data: map[string]interface{}{
				"channel_id": secretVC.String(),
				"user_id":    uuid.NewString(),
				"action":     "joined",
			},
		})
		require.NoError(t, err)
		require.True(t, client.enqueueVoiceOutboundForServer(serverID, preRevDelta))

		// Server-scoped revocation lands after beginVoiceBootstrap() and before
		// sendVoiceBootstrapSnapshots() runs, while DB has 0 rows for serverID.
		hub.RevalidateChannelSubscriptionsOnly(serverID, secretVC)
		hub.sendVoiceBootstrapSnapshots(context.Background(), client)

		assert.Equal(t, int32(2), attempts.Load(), "buffered frame server revocation must trigger retry even with empty DB")
		assert.Equal(t, int32(0), disconnected.Load())
		snap := decodeSnapshotFrame(t, readFrameWithTimeout(t, client, time.Second))
		assert.Empty(t, snap.Data.ServerChannels)
		counts := decodeCountsFrame(t, readFrameWithTimeout(t, client, time.Second))
		assert.Equal(t, "server_voice_counts", counts.Type)
		assert.Empty(t, client.Send, "pre-revocation buffered frame must be discarded and never flushed")
	})

	t.Run("buffered server_voice_counts frame covering revoked server triggers retry and is discarded", func(t *testing.T) {
		serverID := uuid.New()
		secretVC := uuid.New()
		viewer := uuid.New()

		var attempts atomic.Int32
		db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			switch {
			case strings.Contains(query, "FROM voice_participants"):
				attempts.Add(1)
				return serverVoiceBootstrapCols, nil, nil
			case strings.Contains(query, "FROM dm_voice_participants"):
				return dmVoiceBootstrapCols, nil, nil
			default:
				return nil, nil, errors.New("unexpected query")
			}
		})

		hub := NewHub(db, nil)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		client := newTestGatingClient(hub, viewer, true)
		hub.clients[client.ID] = client
		hub.serverSubscriptions[serverID] = map[uuid.UUID]bool{client.ID: true}
		client.beginVoiceBootstrap()

		// Buffer a pre-revocation server_voice_counts frame via applyVoiceCountCatchup.
		hub.applyVoiceCountCatchup(voiceCountCatchup{
			clientID: client.ID,
			counts:   map[string]int{serverID.String(): 2},
			subGen:   client.voiceSubGen.Load(),
			authSnap: hub.captureVoiceAuthRevSnapshot(viewer, []uuid.UUID{serverID}),
		})

		// Revoke visibility on serverID while DB has 0 rows for serverID.
		hub.RevalidateChannelSubscriptionsOnly(serverID, secretVC)
		hub.sendVoiceBootstrapSnapshots(context.Background(), client)

		assert.Equal(t, int32(2), attempts.Load(), "buffered server_voice_counts for revoked server must trigger retry")
		assert.Equal(t, int32(0), disconnected.Load())
		snap := decodeSnapshotFrame(t, readFrameWithTimeout(t, client, time.Second))
		assert.Empty(t, snap.Data.ServerChannels)
		counts := decodeCountsFrame(t, readFrameWithTimeout(t, client, time.Second))
		assert.Empty(t, counts.Data.Counts, "rebuilt bootstrap counts must be empty")
		assert.Empty(t, client.Send, "stale pre-revocation buffered server_voice_counts frame must be discarded")
	})

	t.Run("SQL error fallback after mid-flight revocation discards pre-revocation buffered frames and disconnects", func(t *testing.T) {
		serverID := uuid.New()
		secretVC := uuid.New()
		viewer := uuid.New()

		var hubRef atomic.Pointer[Hub]
		var clientRef atomic.Pointer[Client]
		preRevDelta, err := json.Marshal(OutgoingMessage{
			Type: "voice_state_update",
			Data: map[string]interface{}{
				"channel_id": secretVC.String(),
				"user_id":    uuid.NewString(),
				"action":     "joined",
			},
		})
		require.NoError(t, err)

		db := openVoiceRosterStubDB(t, func(_ context.Context, _ string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			if c := clientRef.Load(); c != nil {
				require.True(t, c.enqueueVoiceOutboundForServer(serverID, preRevDelta))
			}
			if h := hubRef.Load(); h != nil {
				h.RevalidateChannelSubscriptionsOnly(serverID, secretVC)
			}
			return nil, nil, errors.New("transient sql query failure")
		})

		hub := NewHub(db, nil)
		hubRef.Store(hub)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}

		client := newTestGatingClient(hub, viewer, true)
		clientRef.Store(client)
		client.beginVoiceBootstrap()
		hub.sendVoiceBootstrapSnapshots(context.Background(), client)

		assert.Equal(t, int32(1), disconnected.Load(), "SQL-error fallback after revocation must disconnect fail-closed")
		assert.Empty(t, client.Send, "pre-revocation buffered frame must never be flushed on SQL-error fallback")
	})
}

// TestVoiceBootstrapDeadlineTimeoutDisconnectsClientUnit proves SH-7: a context
// deadline during server or DM bootstrap queries disconnects a still-connected
// client rather than silently latching voiceBootstrapCanceled.
func TestVoiceBootstrapDeadlineTimeoutDisconnectsClientUnit(t *testing.T) {
	viewer := uuid.New()

	t.Run("deadline exceeded during server voice query disconnects client", func(t *testing.T) {
		db := openVoiceRosterStubDB(t, func(ctx context.Context, _ string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			<-ctx.Done()
			return nil, nil, ctx.Err()
		})
		hub := NewHub(db, nil)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}
		client := newTestGatingClient(hub, viewer, true)
		client.beginVoiceBootstrap()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
		defer cancel()
		hub.sendVoiceBootstrapSnapshots(ctx, client)

		assert.Equal(t, int32(1), disconnected.Load(), "deadline timeout on server voice bootstrap must disconnect client")
		assert.Empty(t, client.Send)
	})

	t.Run("deadline exceeded during DM voice query disconnects client", func(t *testing.T) {
		db := openVoiceRosterStubDB(t, func(ctx context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
			if strings.Contains(query, "FROM voice_participants") {
				return serverVoiceBootstrapCols, nil, nil
			}
			<-ctx.Done()
			return nil, nil, ctx.Err()
		})
		hub := NewHub(db, nil)
		var disconnected atomic.Int32
		hub.customTextClientDisconnect = func(_ *Client) error {
			disconnected.Add(1)
			return nil
		}
		client := newTestGatingClient(hub, viewer, true)
		client.beginVoiceBootstrap()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
		defer cancel()
		hub.sendVoiceBootstrapSnapshots(ctx, client)

		assert.Equal(t, int32(1), disconnected.Load(), "deadline timeout on DM voice bootstrap must disconnect client")
		assert.Empty(t, client.Send)
	})
}

// TestVoiceCountWorkerAndCatchupAuthAndGenerationFencesUnit proves SH-2 and SH-4:
//  1. Off-Run voice-count worker discards stale counts and reschedules when voiceAuthRev bumps mid-query.
//  2. Off-Run voice-count worker drops superseded dispatch generations.
//  3. Subscribe catch-up discards stale counts on voiceAuthRev change and drops superseded voiceSubGen results.
func TestVoiceCountWorkerAndCatchupAuthAndGenerationFencesUnit(t *testing.T) {
	serverA := uuid.New()
	serverB := uuid.New()
	chanA := uuid.New()
	viewer := uuid.New()

	var bumpOnQuery atomic.Bool
	var hubRef atomic.Pointer[Hub]
	db := openVoiceRosterStubDB(t, func(_ context.Context, query string, _ []driver.NamedValue) ([]string, [][]driver.Value, error) {
		if !strings.Contains(query, "GROUP BY c.server_id, vp.channel_id") {
			return nil, nil, errors.New("unexpected query")
		}
		if bumpOnQuery.CompareAndSwap(true, false) {
			if h := hubRef.Load(); h != nil {
				h.InvalidatePresenceAudiences()
			}
		}
		return occupancyCols, [][]driver.Value{{serverA.String(), chanA.String(), int64(2), false}}, nil
	})

	checker := newStubVoiceVisibilityChecker()
	checker.grant(viewer, chanA)

	hub := NewHub(db, nil)
	hub.voiceCountCoalesceDelay = 15 * time.Millisecond
	hub.SetChannelPermissionChecker(checker)
	hubRef.Store(hub)

	client := newTestGatingClient(hub, viewer, true)
	hub.clients[client.ID] = client
	hub.serverSubscriptions[serverA] = map[uuid.UUID]bool{client.ID: true}

	// 1. Mid-query auth revocation discards worker publication and signals a retry.
	bumpOnQuery.Store(true)
	staleSnap := hub.snapshotServerVoiceCountTargets()
	hub.runServerVoiceCountWorker(context.Background(), staleSnap)
	assert.Empty(t, client.Send, "worker must discard counts when voiceAuthRev changes mid-query")
	select {
	case <-hub.voiceCountSignal:
	default:
		t.Fatal("worker must re-schedule BroadcastServerVoiceCounts after auth revocation discard")
	}

	// 2. Superseded dispatch generation is dropped.
	olderSnap := hub.snapshotServerVoiceCountTargets()
	newerSnap := hub.snapshotServerVoiceCountTargets()
	hub.runServerVoiceCountWorker(context.Background(), newerSnap)
	fresh := decodeCountsFrame(t, readFrameWithTimeout(t, client, time.Second))
	assert.Equal(t, 2, fresh.Data.Counts[serverA.String()])

	hub.runServerVoiceCountWorker(context.Background(), olderSnap)
	assert.Empty(t, client.Send, "superseded voice count generation must be dropped")

	// 3. Stale subscribe catch-up with older voiceSubGen is dropped (never zeroes newly subscribed serverB).
	hub.serverSubscriptions[serverB] = map[uuid.UUID]bool{client.ID: true}
	oldSubGen := client.voiceSubGen.Load()
	client.voiceSubGen.Add(1)
	hub.applyVoiceCountCatchup(voiceCountCatchup{
		clientID: client.ID,
		counts:   map[string]int{serverA.String(): 2},
		subGen:   oldSubGen,
		authSnap: hub.captureVoiceAuthRevSnapshot(viewer, []uuid.UUID{serverA, serverB}),
	})
	assert.Empty(t, client.Send, "catch-up with superseded voiceSubGen must be dropped")

	// 4. Subscribe catch-up with stale authSnap is discarded and re-triggers BroadcastServerVoiceCounts.
	currentSubGen := client.voiceSubGen.Load()
	oldAuthSnap := hub.captureVoiceAuthRevSnapshot(viewer, []uuid.UUID{serverA, serverB})
	hub.InvalidatePresenceAudiences()
	hub.applyVoiceCountCatchup(voiceCountCatchup{
		clientID: client.ID,
		counts:   map[string]int{serverA.String(): 2},
		subGen:   currentSubGen,
		authSnap: oldAuthSnap,
	})
	assert.Empty(t, client.Send, "catch-up with stale authSnap must be discarded")
	select {
	case <-hub.voiceCountSignal:
	default:
		t.Fatal("stale authSnap catch-up must reschedule BroadcastServerVoiceCounts")
	}

	// 5. Unrelated user eviction does NOT starve or discard viewer's count publication.
	otherUser := uuid.New()
	freshSnap := hub.snapshotServerVoiceCountTargets()
	hub.evictServerSubscriber(serverB, otherUser)
	hub.runServerVoiceCountWorker(context.Background(), freshSnap)
	unaffected := decodeCountsFrame(t, readFrameWithTimeout(t, client, time.Second))
	assert.Equal(t, 2, unaffected.Data.Counts[serverA.String()],
		"unrelated user eviction must not discard or starve viewer's server_voice_counts")
}
