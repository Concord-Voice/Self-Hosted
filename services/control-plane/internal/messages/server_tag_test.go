package messages_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/messages"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubServerTierResolver struct {
	mu                  sync.RWMutex
	tiers               map[string]string
	getServerTierCalls  atomic.Int64
	getServerTiersCalls atomic.Int64
}

func newStubServerTierResolver() *stubServerTierResolver {
	return &stubServerTierResolver{tiers: make(map[string]string)}
}

func (s *stubServerTierResolver) setTier(serverID, tier string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tiers[serverID] = tier
}

func (s *stubServerTierResolver) resetCallCounts() {
	s.getServerTierCalls.Store(0)
	s.getServerTiersCalls.Store(0)
}

func (s *stubServerTierResolver) totalCalls() int64 {
	return s.getServerTierCalls.Load() + s.getServerTiersCalls.Load()
}

func (s *stubServerTierResolver) GetServerTier(_ context.Context, serverID string) string {
	s.getServerTierCalls.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if tier, ok := s.tiers[serverID]; ok {
		return tier
	}
	return entitlements.TierGroundspeed
}

func (s *stubServerTierResolver) GetServerTiers(_ context.Context, serverIDs []string) map[string]string {
	s.getServerTiersCalls.Add(1)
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

type messageTagHarness struct {
	ts       *testhelpers.TestServer
	router   *gin.Engine
	resolver *stubServerTierResolver
}

func setupMessageTagHarness(t *testing.T) *messageTagHarness {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")
	permCache := rbac.NewPermissionCache(ts.Redis)
	rbacResolver := rbac.NewResolver(ts.DB, permCache, log)
	resolver := newStubServerTierResolver()

	h := messages.NewHandler(ts.DB, log, ts.Hub, rbacResolver, nil, nil)
	h.SetServerTierResolver(resolver)

	r := gin.New()
	protected := r.Group("/api/v1")
	protected.Use(middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil))
	{
		protected.POST("/messages", h.SendMessage)
		protected.GET("/channels/:id/messages", h.GetMessages)
		protected.GET("/channels/:id/messages/bulk", h.GetMessagesBulk)
	}

	return &messageTagHarness{
		ts:       ts,
		router:   r,
		resolver: resolver,
	}
}

func doMsgTagReq(t *testing.T, router *gin.Engine, method, path string, body any, token string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(encoded)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header = testhelpers.AuthHeaders(token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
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

func parseMsgJSONMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func mustMsgMapField(t *testing.T, obj map[string]any, key string) map[string]any {
	t.Helper()
	raw, exists := obj[key]
	require.True(t, exists, "expected key %q in %v", key, obj)
	m, ok := raw.(map[string]any)
	require.True(t, ok, "expected %q to be a JSON object, got %T", key, raw)
	return m
}

func mustMsgSliceField(t *testing.T, obj map[string]any, key string) []any {
	t.Helper()
	raw, exists := obj[key]
	require.True(t, exists, "expected key %q in %v", key, obj)
	s, ok := raw.([]any)
	require.True(t, ok, "expected %q to be a JSON array, got %T", key, raw)
	return s
}

func findMessageByUser(t *testing.T, list []any, userID string) map[string]any {
	t.Helper()
	for _, item := range list {
		m, ok := item.(map[string]any)
		require.True(t, ok, "expected message entry object, got %T", item)
		if m["user_id"] == userID {
			return m
		}
	}
	t.Fatalf("message from user %s not found", userID)
	return nil
}

func TestChannelMessages_ServerTagFilteringAndBulkOmission(t *testing.T) {
	h := setupMessageTagHarness(t)
	owner := h.ts.CreateTestUser(t, "msgtagown")
	staleWearer := h.ts.CreateTestUser(t, "msgtagstale")

	serverID := h.ts.CreateTestServer(t, owner.ID, "Messages Server")
	channelID := h.ts.CreateTestChannel(t, serverID, "general")
	h.ts.AddMemberToServer(t, serverID, staleWearer.ID, "member")

	seedServerTagDB(t, h.ts.DB, serverID, "APEX", "shield", "cobalt")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	staleBadgeServerID := h.ts.CreateTestServer(t, owner.ID, "Removed Badge Server")
	seedServerTagDB(t, h.ts.DB, staleBadgeServerID, "LEFT", "flame", "coral")
	h.resolver.setTier(staleBadgeServerID, entitlements.TierMach2)
	// owner wears active entitled server badge; staleWearer wears a server badge without membership.
	setUserBadgeDB(t, h.ts.DB, owner.ID, serverID)
	setUserBadgeDB(t, h.ts.DB, staleWearer.ID, staleBadgeServerID)

	t.Run("SendMessage includes server_tag when entitled and suppresses on downgrade or non-member", func(t *testing.T) {
		wSend := doMsgTagReq(t, h.router, http.MethodPost, "/api/v1/messages", map[string]any{
			"channel_id":  channelID,
			"content":     testhelpers.ValidCiphertext(),
			"key_version": 1,
		}, owner.AccessToken)
		require.Equal(t, http.StatusCreated, wSend.Code, wSend.Body.String())

		sentMsg := mustMsgMapField(t, parseMsgJSONMap(t, wSend.Body.Bytes()), "message")
		tag := mustMsgMapField(t, sentMsg, "server_tag")
		assert.Equal(t, "APEX", tag["text"])
		assert.Equal(t, "shield", tag["icon"])
		assert.Equal(t, "cobalt", tag["color"])

		wStale := doMsgTagReq(t, h.router, http.MethodPost, "/api/v1/messages", map[string]any{
			"channel_id":  channelID,
			"content":     testhelpers.ValidCiphertext(),
			"key_version": 1,
		}, staleWearer.AccessToken)
		require.Equal(t, http.StatusCreated, wStale.Code, wStale.Body.String())
		staleMsg := mustMsgMapField(t, parseMsgJSONMap(t, wStale.Body.Bytes()), "message")
		assert.NotContains(t, staleMsg, "server_tag")

		h.resolver.setTier(serverID, entitlements.TierGroundspeed)
		wDown := doMsgTagReq(t, h.router, http.MethodPost, "/api/v1/messages", map[string]any{
			"channel_id":  channelID,
			"content":     testhelpers.ValidCiphertext(),
			"key_version": 1,
		}, owner.AccessToken)
		require.Equal(t, http.StatusCreated, wDown.Code, wDown.Body.String())
		downMsg := mustMsgMapField(t, parseMsgJSONMap(t, wDown.Body.Bytes()), "message")
		assert.NotContains(t, downMsg, "server_tag")
	})

	t.Run("GetMessages includes entitled tag, suppresses downgraded or stale pointer", func(t *testing.T) {
		h.resolver.setTier(serverID, entitlements.TierSelfHost)
		wGet := doMsgTagReq(t, h.router, http.MethodGet, "/api/v1/channels/"+channelID+"/messages", nil, owner.AccessToken)
		require.Equal(t, http.StatusOK, wGet.Code, wGet.Body.String())

		list := mustMsgSliceField(t, parseMsgJSONMap(t, wGet.Body.Bytes()), "messages")
		ownerMsg := findMessageByUser(t, list, owner.ID)
		tag := mustMsgMapField(t, ownerMsg, "server_tag")
		assert.Equal(t, "APEX", tag["text"])

		staleMsg := findMessageByUser(t, list, staleWearer.ID)
		assert.NotContains(t, staleMsg, "server_tag")

		h.resolver.setTier(serverID, entitlements.TierMach1)
		wDownGet := doMsgTagReq(t, h.router, http.MethodGet, "/api/v1/channels/"+channelID+"/messages", nil, owner.AccessToken)
		require.Equal(t, http.StatusOK, wDownGet.Code, wDownGet.Body.String())
		downList := mustMsgSliceField(t, parseMsgJSONMap(t, wDownGet.Body.Bytes()), "messages")
		assert.NotContains(t, findMessageByUser(t, downList, owner.ID), "server_tag")
	})

	t.Run("GetMessagesBulk omits server_tag and makes zero ServerTierResolver calls", func(t *testing.T) {
		h.resolver.setTier(serverID, entitlements.TierMach2)
		h.resolver.resetCallCounts()

		wBulk := doMsgTagReq(t, h.router, http.MethodGet, "/api/v1/channels/"+channelID+"/messages/bulk", nil, owner.AccessToken)
		require.Equal(t, http.StatusOK, wBulk.Code, wBulk.Body.String())

		assert.Zero(t, h.resolver.totalCalls(), "GetMessagesBulk must not resolve server tiers")
		bulkList := mustMsgSliceField(t, parseMsgJSONMap(t, wBulk.Body.Bytes()), "messages")
		require.NotEmpty(t, bulkList)
		for _, item := range bulkList {
			msgObj, ok := item.(map[string]any)
			require.True(t, ok, "expected message object, got %T", item)
			assert.NotContains(t, msgObj, "server_tag")
		}
	})
}
