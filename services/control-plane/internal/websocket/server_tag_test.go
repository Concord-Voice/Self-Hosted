package websocket_test

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	gorillaWS "github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubServerTierResolver struct {
	mu    sync.RWMutex
	tiers map[string]string
}

func newStubServerTierResolver() *stubServerTierResolver {
	return &stubServerTierResolver{tiers: make(map[string]string)}
}

func (s *stubServerTierResolver) setTier(serverID, tier string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tiers[serverID] = tier
}

func (s *stubServerTierResolver) GetServerTier(_ context.Context, serverID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if tier, ok := s.tiers[serverID]; ok {
		return tier
	}
	return entitlements.TierGroundspeed
}

func (s *stubServerTierResolver) GetServerTiers(_ context.Context, serverIDs []string) map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(serverIDs))
	for _, id := range serverIDs {
		if id == "" {
			continue
		}
		if tier, ok := s.tiers[id]; ok {
			out[id] = tier
		} else {
			out[id] = entitlements.TierGroundspeed
		}
	}
	return out
}

func seedServerTagDB(t *testing.T, db *sql.DB, serverID, text, icon, color string) {
	t.Helper()
	_, err := db.Exec(
		`UPDATE servers SET tag_text = $1, tag_icon = $2, tag_color = $3 WHERE id = $4`,
		text, icon, color, serverID,
	)
	require.NoError(t, err)
}

func setUserBadgeDB(t *testing.T, db *sql.DB, userID, serverID string) {
	t.Helper()
	_, err := db.Exec(`UPDATE users SET badge_server_id = $1 WHERE id = $2`, serverID, userID)
	require.NoError(t, err)
}

func clearUserBadgeDB(t *testing.T, db *sql.DB, userID string) {
	t.Helper()
	_, err := db.Exec(`UPDATE users SET badge_server_id = NULL WHERE id = $1`, userID)
	require.NoError(t, err)
}

func mustWSMapField(t *testing.T, obj map[string]any, key string) map[string]any {
	t.Helper()
	raw, exists := obj[key]
	require.True(t, exists, "expected key %q in %v", key, obj)
	m, ok := raw.(map[string]any)
	require.True(t, ok, "expected %q to be a JSON object, got %T", key, raw)
	return m
}

func dialAndSubscribeWS(t *testing.T, wsURL, token, channelID, convID string) *gorillaWS.Conn {
	t.Helper()
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+token)
	conn, _, err := gorillaWS.DefaultDialer.Dial(wsURL, headers)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	if channelID != "" {
		require.NoError(t, conn.WriteJSON(map[string]any{
			"type": "subscribe",
			"data": map[string]any{"channel_id": channelID},
		}))
	}
	if convID != "" {
		require.NoError(t, conn.WriteJSON(map[string]any{
			"type": "subscribe_dm",
			"data": map[string]any{"conversation_id": convID},
		}))
	}
	// Deterministic barrier: Hub.Run processes invalid subscribe_server after the
	// subscribe frames above in FIFO order on h.incoming.
	require.NoError(t, conn.WriteJSON(map[string]any{
		"type": "subscribe_server",
		"data": map[string]any{"server_id": "not-a-uuid"},
	}))
	for {
		var frame map[string]any
		require.NoError(t, conn.ReadJSON(&frame))
		if frame["type"] == "error" {
			break
		}
	}
	return conn
}

func readNextEventByTypeAndSender(t *testing.T, conn *gorillaWS.Conn, eventType, senderID string) map[string]any {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	for {
		var frame map[string]any
		require.NoError(t, conn.ReadJSON(&frame))
		if frame["type"] == eventType {
			data := mustWSMapField(t, frame, "data")
			if data["user_id"] == senderID {
				return data
			}
		}
	}
}

func TestWebSocketMessages_ServerTagResolvedFreshPerMessage(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	resolver := newStubServerTierResolver()
	ts.Hub.SetServerTierResolver(resolver)

	wsServer := httptest.NewServer(ts.Router)
	t.Cleanup(wsServer.Close)
	wsURL := "ws" + wsServer.URL[len("http"):] + "/api/v1/ws"

	sender := ts.CreateTestUser(t, "wstag_sender")
	receiver := ts.CreateTestUser(t, "wstag_receiver")

	chatServerID := ts.CreateTestServer(t, sender.ID, "WS Chat Server")
	channelID := ts.CreateTestChannel(t, chatServerID, "general")
	ts.AddMemberToServer(t, chatServerID, receiver.ID, "member")

	badgeServerID := ts.CreateTestServer(t, sender.ID, "WS Badge Server")
	seedServerTagDB(t, ts.DB, badgeServerID, "APEX", "shield", "cobalt")
	resolver.setTier(badgeServerID, entitlements.TierMach2)
	setUserBadgeDB(t, ts.DB, sender.ID, badgeServerID)

	ts.CreateFriendship(t, sender.ID, receiver.ID, "accepted")
	convID := ts.CreateDMConversation(t, sender.ID, receiver.ID)

	senderWS := dialAndSubscribeWS(t, wsURL, sender.AccessToken, channelID, convID)
	receiverWS := dialAndSubscribeWS(t, wsURL, receiver.AccessToken, channelID, convID)

	t.Run("channel message resolves entitled tag fresh and clears on downgrade or badge removal without reconnect", func(t *testing.T) {
		require.NoError(t, senderWS.WriteJSON(map[string]any{
			"type": "message",
			"data": map[string]any{
				"channel_id":  channelID,
				"content":     testhelpers.ValidCiphertext(),
				"key_version": 1,
			},
		}))
		msg1 := readNextEventByTypeAndSender(t, receiverWS, "message", sender.ID)
		tag1 := mustWSMapField(t, msg1, "server_tag")
		assert.Equal(t, "APEX", tag1["text"])
		assert.Equal(t, "shield", tag1["icon"])
		assert.Equal(t, "cobalt", tag1["color"])

		// Downgrade server without reconnecting either WS client.
		resolver.setTier(badgeServerID, entitlements.TierGroundspeed)
		require.NoError(t, senderWS.WriteJSON(map[string]any{
			"type": "message",
			"data": map[string]any{
				"channel_id":  channelID,
				"content":     testhelpers.ValidCiphertext(),
				"key_version": 1,
			},
		}))
		msg2 := readNextEventByTypeAndSender(t, receiverWS, "message", sender.ID)
		assert.NotContains(t, msg2, "server_tag", "downgraded server tag must vanish on next message without reconnect")

		// Re-upgrade to SelfHost without reconnecting WS client.
		resolver.setTier(badgeServerID, entitlements.TierSelfHost)
		require.NoError(t, senderWS.WriteJSON(map[string]any{
			"type": "message",
			"data": map[string]any{
				"channel_id":  channelID,
				"content":     testhelpers.ValidCiphertext(),
				"key_version": 1,
			},
		}))
		msg3 := readNextEventByTypeAndSender(t, receiverWS, "message", sender.ID)
		assert.Equal(t, "APEX", mustWSMapField(t, msg3, "server_tag")["text"])

		// Clear user's badge_server_id without reconnecting WS client.
		clearUserBadgeDB(t, ts.DB, sender.ID)
		require.NoError(t, senderWS.WriteJSON(map[string]any{
			"type": "message",
			"data": map[string]any{
				"channel_id":  channelID,
				"content":     testhelpers.ValidCiphertext(),
				"key_version": 1,
			},
		}))
		msg4 := readNextEventByTypeAndSender(t, receiverWS, "message", sender.ID)
		assert.NotContains(t, msg4, "server_tag", "cleared badge_server_id must omit server_tag on next message without reconnect")
	})

	t.Run("dm_message resolves entitled tag fresh and clears on downgrade or badge removal without reconnect", func(t *testing.T) {
		setUserBadgeDB(t, ts.DB, sender.ID, badgeServerID)
		resolver.setTier(badgeServerID, entitlements.TierMach3)

		require.NoError(t, senderWS.WriteJSON(map[string]any{
			"type": "dm_message",
			"data": map[string]any{
				"conversation_id": convID,
				"content":         testhelpers.ValidCiphertext(),
				"key_version":     1,
			},
		}))
		dm1 := readNextEventByTypeAndSender(t, receiverWS, "dm_message", sender.ID)
		tag1 := mustWSMapField(t, dm1, "server_tag")
		assert.Equal(t, "APEX", tag1["text"])
		assert.Equal(t, "shield", tag1["icon"])
		assert.Equal(t, "cobalt", tag1["color"])

		// Downgrade to Mach 1 without reconnecting.
		resolver.setTier(badgeServerID, entitlements.TierMach1)
		require.NoError(t, senderWS.WriteJSON(map[string]any{
			"type": "dm_message",
			"data": map[string]any{
				"conversation_id": convID,
				"content":         testhelpers.ValidCiphertext(),
				"key_version":     1,
			},
		}))
		dm2 := readNextEventByTypeAndSender(t, receiverWS, "dm_message", sender.ID)
		assert.NotContains(t, dm2, "server_tag")

		// Restore Mach 2 then clear badge_server_id without reconnecting.
		resolver.setTier(badgeServerID, entitlements.TierMach2)
		clearUserBadgeDB(t, ts.DB, sender.ID)
		require.NoError(t, senderWS.WriteJSON(map[string]any{
			"type": "dm_message",
			"data": map[string]any{
				"conversation_id": convID,
				"content":         testhelpers.ValidCiphertext(),
				"key_version":     1,
			},
		}))
		dm3 := readNextEventByTypeAndSender(t, receiverWS, "dm_message", sender.ID)
		assert.NotContains(t, dm3, "server_tag")
	})
}
