package friends_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/friends"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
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

type friendsTagHarness struct {
	ts       *testhelpers.TestServer
	router   *gin.Engine
	resolver *stubServerTierResolver
}

func setupFriendsTagHarness(t *testing.T) *friendsTagHarness {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")
	resolver := newStubServerTierResolver()

	h := friends.NewHandler(ts.DB, log, ts.Hub)
	h.SetServerTierResolver(resolver)

	r := gin.New()
	protected := r.Group("/api/v1")
	protected.Use(middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil))
	{
		protected.GET("/friends", h.ListFriends)
		protected.GET("/friends/requests", h.ListRequests)
	}

	return &friendsTagHarness{
		ts:       ts,
		router:   r,
		resolver: resolver,
	}
}

func doFriendTagReq(t *testing.T, router *gin.Engine, path, token string) *httptest.ResponseRecorder {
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

func parseFriendJSONMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func mustFriendMapField(t *testing.T, obj map[string]any, key string) map[string]any {
	t.Helper()
	raw, exists := obj[key]
	require.True(t, exists, "expected key %q in %v", key, obj)
	m, ok := raw.(map[string]any)
	require.True(t, ok, "expected %q to be a JSON object, got %T", key, raw)
	return m
}

func mustFriendSliceField(t *testing.T, obj map[string]any, key string) []any {
	t.Helper()
	raw, exists := obj[key]
	require.True(t, exists, "expected key %q in %v", key, obj)
	s, ok := raw.([]any)
	require.True(t, ok, "expected %q to be a JSON array, got %T", key, raw)
	return s
}

func findFriendByField(t *testing.T, list []any, field, value string) map[string]any {
	t.Helper()
	for _, item := range list {
		m, ok := item.(map[string]any)
		require.True(t, ok, "expected entry object, got %T", item)
		if m[field] == value {
			return m
		}
	}
	t.Fatalf("entry with %s=%s not found", field, value)
	return nil
}

func TestFriendsAndRequests_ServerTagFiltering(t *testing.T) {
	h := setupFriendsTagHarness(t)
	caller := h.ts.CreateTestUser(t, "frtagcaller")
	activeFriend := h.ts.CreateTestUser(t, "frtagactive")
	staleFriend := h.ts.CreateTestUser(t, "frtagstale")
	incomingRequester := h.ts.CreateTestUser(t, "frtagreqin")
	outgoingAddressee := h.ts.CreateTestUser(t, "frtagreqout")

	callerServerID := h.ts.CreateTestServer(t, caller.ID, "Caller Tag Server")
	seedServerTagDB(t, h.ts.DB, callerServerID, "SELF", "star", "mint")
	h.resolver.setTier(callerServerID, entitlements.TierMach2)
	setUserBadgeDB(t, h.ts.DB, caller.ID, callerServerID)

	activeServerID := h.ts.CreateTestServer(t, activeFriend.ID, "Active Friend Tag Server")
	seedServerTagDB(t, h.ts.DB, activeServerID, "APEX", "shield", "cobalt")
	h.resolver.setTier(activeServerID, entitlements.TierSelfHost)
	setUserBadgeDB(t, h.ts.DB, activeFriend.ID, activeServerID)

	staleServerID := h.ts.CreateTestServer(t, caller.ID, "Stale NonMember Friend Badge")
	seedServerTagDB(t, h.ts.DB, staleServerID, "GHOST", "flame", "coral")
	h.resolver.setTier(staleServerID, entitlements.TierMach2)
	// staleFriend is NOT a member of staleServerID.
	setUserBadgeDB(t, h.ts.DB, staleFriend.ID, staleServerID)

	reqServerID := h.ts.CreateTestServer(t, incomingRequester.ID, "Incoming Req Tag Server")
	seedServerTagDB(t, h.ts.DB, reqServerID, "CREW", "crown", "violet")
	h.resolver.setTier(reqServerID, entitlements.TierMach2)
	setUserBadgeDB(t, h.ts.DB, incomingRequester.ID, reqServerID)
	// outgoingAddressee wears a stale non-member server badge too.
	setUserBadgeDB(t, h.ts.DB, outgoingAddressee.ID, staleServerID)

	h.ts.CreateFriendship(t, caller.ID, activeFriend.ID, statusAccepted)
	h.ts.CreateFriendship(t, caller.ID, staleFriend.ID, statusAccepted)
	createPendingRequest(t, h.ts, incomingRequester.ID, caller.ID)
	createPendingRequest(t, h.ts, caller.ID, outgoingAddressee.ID)

	t.Run("ListFriends includes tier-filtered server_tag and suppresses stale non-member badge", func(t *testing.T) {
		w := doFriendTagReq(t, h.router, "/api/v1/friends", caller.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		friendsList := mustFriendSliceField(t, parseFriendJSONMap(t, w.Body.Bytes()), "friends")
		activeEntry := findFriendByField(t, friendsList, "user_id", activeFriend.ID)
		staleEntry := findFriendByField(t, friendsList, "user_id", staleFriend.ID)

		tag := mustFriendMapField(t, activeEntry, "server_tag")
		assert.Equal(t, "APEX", tag["text"])
		assert.Equal(t, "shield", tag["icon"])
		assert.Equal(t, "cobalt", tag["color"])
		assert.NotContains(t, staleEntry, "server_tag")
	})

	t.Run("ListRequests includes from_server_tag and to_server_tag filtered by tier and membership", func(t *testing.T) {
		w := doFriendTagReq(t, h.router, "/api/v1/friends/requests", caller.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		requests := mustFriendSliceField(t, parseFriendJSONMap(t, w.Body.Bytes()), "requests")
		received := findFriendByField(t, requests, "from_user_id", incomingRequester.ID)
		assert.Equal(t, "CREW", mustFriendMapField(t, received, "from_server_tag")["text"])
		assert.Equal(t, "SELF", mustFriendMapField(t, received, "to_server_tag")["text"])

		sent := findFriendByField(t, requests, "to_user_id", outgoingAddressee.ID)
		assert.Equal(t, "SELF", mustFriendMapField(t, sent, "from_server_tag")["text"])
		assert.NotContains(t, sent, "to_server_tag", "stale non-member pointer must fail closed")
	})

	t.Run("downgrading badge servers suppresses tags in ListFriends and ListRequests", func(t *testing.T) {
		h.resolver.setTier(activeServerID, entitlements.TierGroundspeed)
		h.resolver.setTier(reqServerID, entitlements.TierMach1)
		h.resolver.setTier(callerServerID, entitlements.TierGroundspeed)

		wFriends := doFriendTagReq(t, h.router, "/api/v1/friends", caller.AccessToken)
		require.Equal(t, http.StatusOK, wFriends.Code, wFriends.Body.String())
		friendsList := mustFriendSliceField(t, parseFriendJSONMap(t, wFriends.Body.Bytes()), "friends")
		assert.NotContains(t, findFriendByField(t, friendsList, "user_id", activeFriend.ID), "server_tag")

		wReqs := doFriendTagReq(t, h.router, "/api/v1/friends/requests", caller.AccessToken)
		require.Equal(t, http.StatusOK, wReqs.Code, wReqs.Body.String())
		requests := mustFriendSliceField(t, parseFriendJSONMap(t, wReqs.Body.Bytes()), "requests")
		received := findFriendByField(t, requests, "from_user_id", incomingRequester.ID)
		assert.NotContains(t, received, "from_server_tag")
		assert.NotContains(t, received, "to_server_tag")
	})
}
