package dm_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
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

type dmTagHarness struct {
	ts       *testhelpers.TestServer
	router   *gin.Engine
	resolver *stubServerTierResolver
}

func setupDMTagHarness(t *testing.T) *dmTagHarness {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")
	resolver := newStubServerTierResolver()

	h := dm.NewHandler(dm.HandlerDeps{
		DB:    ts.DB,
		Log:   log,
		Hub:   ts.Hub,
		Cfg:   &config.Config{},
		Redis: ts.Redis,
	})
	h.SetServerTierResolver(resolver)

	r := gin.New()
	protected := r.Group("/api/v1")
	protected.Use(middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil))
	{
		protected.GET("/dm/conversations", h.ListConversations)
		protected.GET("/dm/conversations/:id", h.GetConversation)
		protected.GET("/dm/conversations/:id/messages", h.GetMessages)
	}

	return &dmTagHarness{
		ts:       ts,
		router:   r,
		resolver: resolver,
	}
}

func doDMTagReq(t *testing.T, router *gin.Engine, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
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

func seedDMMessageDB(t *testing.T, db *sql.DB, convID, userID, content string) {
	t.Helper()
	_, err := db.Exec(`
		INSERT INTO dm_messages (id, conversation_id, user_id, content, type, key_version)
		VALUES (gen_random_uuid(), $1, $2, $3, 'user', 1)
	`, convID, userID, content)
	require.NoError(t, err)
}

func parseDMJSONMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func mustDMMapField(t *testing.T, obj map[string]any, key string) map[string]any {
	t.Helper()
	raw, exists := obj[key]
	require.True(t, exists, "expected key %q in %v", key, obj)
	m, ok := raw.(map[string]any)
	require.True(t, ok, "expected %q to be a JSON object, got %T", key, raw)
	return m
}

func mustDMSliceField(t *testing.T, obj map[string]any, key string) []any {
	t.Helper()
	raw, exists := obj[key]
	require.True(t, exists, "expected key %q in %v", key, obj)
	s, ok := raw.([]any)
	require.True(t, ok, "expected %q to be a JSON array, got %T", key, raw)
	return s
}

func findEntryByUserID(t *testing.T, entries []any, userID string) map[string]any {
	t.Helper()
	for _, item := range entries {
		m, ok := item.(map[string]any)
		require.True(t, ok, "expected entry object, got %T", item)
		if m["user_id"] == userID {
			return m
		}
	}
	t.Fatalf("user %s not found in list", userID)
	return nil
}

func TestDM_ConversationsAndMessages_ServerTagFiltering(t *testing.T) {
	h := setupDMTagHarness(t)
	caller := h.ts.CreateTestUser(t, "dmtagcaller")
	activeWearer := h.ts.CreateTestUser(t, "dmtagactive")
	staleWearer := h.ts.CreateTestUser(t, "dmtagstale")

	entitledServerID := h.ts.CreateTestServer(t, activeWearer.ID, "DM Active Tag Server")
	seedServerTagDB(t, h.ts.DB, entitledServerID, "CREW", "crown", "violet")
	h.resolver.setTier(entitledServerID, entitlements.TierMach2)
	setUserBadgeDB(t, h.ts.DB, activeWearer.ID, entitledServerID)

	staleServerID := h.ts.CreateTestServer(t, caller.ID, "DM Stale Tag Server")
	seedServerTagDB(t, h.ts.DB, staleServerID, "GHOST", "flame", "ember")
	h.resolver.setTier(staleServerID, entitlements.TierMach2)
	// staleWearer is NOT a member of staleServerID.
	setUserBadgeDB(t, h.ts.DB, staleWearer.ID, staleServerID)

	convID := h.ts.CreateGroupDMConversation(t, caller.ID, activeWearer.ID, staleWearer.ID)
	seedDMMessageDB(t, h.ts.DB, convID, activeWearer.ID, testhelpers.ValidCiphertext())
	seedDMMessageDB(t, h.ts.DB, convID, staleWearer.ID, testhelpers.ValidCiphertext())

	t.Run("ListConversations and GetConversation filter participant server_tag by tier and membership", func(t *testing.T) {
		wList := doDMTagReq(t, h.router, "/api/v1/dm/conversations", caller.AccessToken)
		require.Equal(t, http.StatusOK, wList.Code, wList.Body.String())

		convs := mustDMSliceField(t, parseDMJSONMap(t, wList.Body.Bytes()), "conversations")
		require.Len(t, convs, 1)
		convObj, ok := convs[0].(map[string]any)
		require.True(t, ok, "expected conversation object, got %T", convs[0])

		listParts := mustDMSliceField(t, convObj, "participants")
		activePart := findEntryByUserID(t, listParts, activeWearer.ID)
		stalePart := findEntryByUserID(t, listParts, staleWearer.ID)
		assert.Equal(t, "CREW", mustDMMapField(t, activePart, "server_tag")["text"])
		assert.NotContains(t, stalePart, "server_tag", "stale badge_server_id without membership must fail closed")

		wGet := doDMTagReq(t, h.router, "/api/v1/dm/conversations/"+convID, caller.AccessToken)
		require.Equal(t, http.StatusOK, wGet.Code, wGet.Body.String())
		getConv := mustDMMapField(t, parseDMJSONMap(t, wGet.Body.Bytes()), "conversation")
		getParts := mustDMSliceField(t, getConv, "participants")
		assert.Equal(t, "CREW", mustDMMapField(t, findEntryByUserID(t, getParts, activeWearer.ID), "server_tag")["text"])
		assert.NotContains(t, findEntryByUserID(t, getParts, staleWearer.ID), "server_tag")
	})

	t.Run("GetMessages filters sender server_tag by tier and membership", func(t *testing.T) {
		wMsgs := doDMTagReq(t, h.router, "/api/v1/dm/conversations/"+convID+"/messages", caller.AccessToken)
		require.Equal(t, http.StatusOK, wMsgs.Code, wMsgs.Body.String())

		msgs := mustDMSliceField(t, parseDMJSONMap(t, wMsgs.Body.Bytes()), "messages")
		activeMsg := findEntryByUserID(t, msgs, activeWearer.ID)
		staleMsg := findEntryByUserID(t, msgs, staleWearer.ID)

		tag := mustDMMapField(t, activeMsg, "server_tag")
		assert.Equal(t, "CREW", tag["text"])
		assert.Equal(t, "crown", tag["icon"])
		assert.Equal(t, "violet", tag["color"])
		assert.NotContains(t, staleMsg, "server_tag")
	})

	t.Run("downgrading badge server suppresses server_tag on conversations and messages", func(t *testing.T) {
		h.resolver.setTier(entitledServerID, entitlements.TierGroundspeed)

		wList := doDMTagReq(t, h.router, "/api/v1/dm/conversations", caller.AccessToken)
		require.Equal(t, http.StatusOK, wList.Code, wList.Body.String())
		convs := mustDMSliceField(t, parseDMJSONMap(t, wList.Body.Bytes()), "conversations")
		convObj, ok := convs[0].(map[string]any)
		require.True(t, ok, "expected conversation object, got %T", convs[0])
		assert.NotContains(t, findEntryByUserID(t, mustDMSliceField(t, convObj, "participants"), activeWearer.ID), "server_tag")

		wGet := doDMTagReq(t, h.router, "/api/v1/dm/conversations/"+convID, caller.AccessToken)
		require.Equal(t, http.StatusOK, wGet.Code, wGet.Body.String())
		getConv := mustDMMapField(t, parseDMJSONMap(t, wGet.Body.Bytes()), "conversation")
		assert.NotContains(t, findEntryByUserID(t, mustDMSliceField(t, getConv, "participants"), activeWearer.ID), "server_tag")

		wMsgs := doDMTagReq(t, h.router, "/api/v1/dm/conversations/"+convID+"/messages", caller.AccessToken)
		require.Equal(t, http.StatusOK, wMsgs.Code, wMsgs.Body.String())
		msgs := mustDMSliceField(t, parseDMJSONMap(t, wMsgs.Body.Bytes()), "messages")
		assert.NotContains(t, findEntryByUserID(t, msgs, activeWearer.ID), "server_tag")
	})
}
