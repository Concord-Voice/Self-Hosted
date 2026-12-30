package members_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/members"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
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

type memberTagHarness struct {
	ts       *testhelpers.TestServer
	router   *gin.Engine
	resolver *stubServerTierResolver
}

func setupMemberTagHarness(t *testing.T) *memberTagHarness {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")
	permCache := rbac.NewPermissionCache(ts.Redis)
	rbacResolver := rbac.NewResolver(ts.DB, permCache, log)
	rbacHandler := rbac.NewHandler(ts.DB, log, ts.Redis, ts.Hub, rbacResolver, permCache, nil)
	ring, err := mfa.ParseKeyring(strings.Repeat("00", 32), 1, "")
	require.NoError(t, err)
	mfaHandler := mfa.NewHandler(ts.DB, ts.Redis, log, ring, testhelpers.TestJWTSecret, nil, "test")

	resolver := newStubServerTierResolver()
	h := members.NewHandler(ts.DB, log, ts.Redis, ts.Hub, rbacResolver, rbac.NewAuditWriter(ts.DB, log))
	h.SetAuthorityHandler(rbacHandler)
	h.SetMFAVerifier(mfaHandler)
	h.SetServerTierResolver(resolver)

	r := gin.New()
	protected := r.Group("/api/v1")
	protected.Use(middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil))
	{
		protected.GET("/servers/:id/members", h.ListMembers)
		protected.DELETE("/servers/:id/members/:user_id", h.RemoveMember)
		protected.POST("/servers/:id/bans/:user_id", h.BanMember)
	}

	return &memberTagHarness{
		ts:       ts,
		router:   r,
		resolver: resolver,
	}
}

func doMemberReq(t *testing.T, router *gin.Engine, method, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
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

func setBadgeServerIDDB(t *testing.T, db *sql.DB, userID, serverID string) {
	t.Helper()
	_, err := db.Exec(`UPDATE users SET badge_server_id = $1 WHERE id = $2`, serverID, userID)
	require.NoError(t, err)
}

func readBadgeServerIDDB(t *testing.T, db *sql.DB, userID string) sql.NullString {
	t.Helper()
	var badge sql.NullString
	err := db.QueryRow(`SELECT badge_server_id FROM users WHERE id = $1`, userID).Scan(&badge)
	require.NoError(t, err)
	return badge
}

func parseJSONMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func mustMapField(t *testing.T, obj map[string]any, key string) map[string]any {
	t.Helper()
	raw, exists := obj[key]
	require.True(t, exists, "expected key %q in %v", key, obj)
	m, ok := raw.(map[string]any)
	require.True(t, ok, "expected %q to be a JSON object, got %T", key, raw)
	return m
}

func mustSliceField(t *testing.T, obj map[string]any, key string) []any {
	t.Helper()
	raw, exists := obj[key]
	require.True(t, exists, "expected key %q in %v", key, obj)
	s, ok := raw.([]any)
	require.True(t, ok, "expected %q to be a JSON array, got %T", key, raw)
	return s
}

func findMemberByUserID(t *testing.T, membersList []any, userID string) map[string]any {
	t.Helper()
	for _, item := range membersList {
		m, ok := item.(map[string]any)
		require.True(t, ok, "expected member entry to be JSON object, got %T", item)
		if m["user_id"] == userID {
			return m
		}
	}
	t.Fatalf("member %s not found in response", userID)
	return nil
}

func dialUserWS(t *testing.T, ts *testhelpers.TestServer, token string) *websocket.Conn {
	t.Helper()
	wsServer := httptest.NewServer(ts.Router)
	t.Cleanup(wsServer.Close)

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+wsServer.URL[len("http"):]+"/api/v1/ws", headers)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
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

func readNextProfileUpdated(t *testing.T, conn *websocket.Conn) map[string]any {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	for {
		var frame map[string]any
		require.NoError(t, conn.ReadJSON(&frame))
		if frame["type"] == "profile_updated" {
			return mustMapField(t, frame, "data")
		}
	}
}

func TestListMembers_ServerTagFilteringAndFailClosed(t *testing.T) {
	h := setupMemberTagHarness(t)
	owner := h.ts.CreateTestUser(t, "memtagowner")
	memberA := h.ts.CreateTestUser(t, "memtaga")
	memberB := h.ts.CreateTestUser(t, "memtagb")
	memberC := h.ts.CreateTestUser(t, "memtagc")

	viewServerID := h.ts.CreateTestServer(t, owner.ID, "Viewed Server")
	h.ts.AddMemberToServer(t, viewServerID, memberA.ID, "member")
	h.ts.AddMemberToServer(t, viewServerID, memberB.ID, "member")
	h.ts.AddMemberToServer(t, viewServerID, memberC.ID, "member")

	entitledBadgeServerID := h.ts.CreateTestServer(t, owner.ID, "Entitled Badge Server")
	seedServerTagDB(t, h.ts.DB, entitledBadgeServerID, "APEX", "shield", "cobalt")
	h.resolver.setTier(entitledBadgeServerID, entitlements.TierMach2)
	h.ts.AddMemberToServer(t, entitledBadgeServerID, memberA.ID, "member")

	staleBadgeServerID := h.ts.CreateTestServer(t, owner.ID, "Stale NonMember Badge")
	seedServerTagDB(t, h.ts.DB, staleBadgeServerID, "GHOST", "flame", "coral")
	h.resolver.setTier(staleBadgeServerID, entitlements.TierMach2)
	// memberB has stale badge_server_id without a server_members row in staleBadgeServerID.
	setBadgeServerIDDB(t, h.ts.DB, memberA.ID, entitledBadgeServerID)
	setBadgeServerIDDB(t, h.ts.DB, memberB.ID, staleBadgeServerID)

	t.Run("includes tag for active entitled badge and omits stale non-member or unset tags", func(t *testing.T) {
		w := doMemberReq(t, h.router, http.MethodGet, "/api/v1/servers/"+viewServerID+"/members", owner.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		membersList := mustSliceField(t, parseJSONMap(t, w.Body.Bytes()), "members")
		rowA := findMemberByUserID(t, membersList, memberA.ID)
		rowB := findMemberByUserID(t, membersList, memberB.ID)
		rowC := findMemberByUserID(t, membersList, memberC.ID)

		tagA := mustMapField(t, rowA, "server_tag")
		assert.Equal(t, "APEX", tagA["text"])
		assert.Equal(t, "shield", tagA["icon"])
		assert.Equal(t, "cobalt", tagA["color"])

		assert.NotContains(t, rowB, "server_tag", "stale badge_server_id without server_members row must fail closed")
		assert.NotContains(t, rowC, "server_tag")
	})

	t.Run("suppresses server_tag when badge server is downgraded", func(t *testing.T) {
		h.resolver.setTier(entitledBadgeServerID, entitlements.TierGroundspeed)

		w := doMemberReq(t, h.router, http.MethodGet, "/api/v1/servers/"+viewServerID+"/members", owner.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		membersList := mustSliceField(t, parseJSONMap(t, w.Body.Bytes()), "members")
		rowA := findMemberByUserID(t, membersList, memberA.ID)
		assert.NotContains(t, rowA, "server_tag")
	})
}

func TestRemoveAndBanMember_ClearsWornBadgeAndBroadcastsProfileUpdate(t *testing.T) {
	h := setupMemberTagHarness(t)

	for _, tc := range []struct {
		name        string
		suffix      string
		method      string
		buildPath   func(serverID, targetID string) string
		actorIsSelf bool
	}{
		{
			name:        "self leave clears worn badge for this server",
			suffix:      "a",
			method:      http.MethodDelete,
			buildPath:   func(serverID, targetID string) string { return "/api/v1/servers/" + serverID + "/members/" + targetID },
			actorIsSelf: true,
		},
		{
			name:        "kick clears worn badge for this server",
			suffix:      "b",
			method:      http.MethodDelete,
			buildPath:   func(serverID, targetID string) string { return "/api/v1/servers/" + serverID + "/members/" + targetID },
			actorIsSelf: false,
		},
		{
			name:        "ban clears worn badge for this server",
			suffix:      "c",
			method:      http.MethodPost,
			buildPath:   func(serverID, targetID string) string { return "/api/v1/servers/" + serverID + "/bans/" + targetID },
			actorIsSelf: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suffix := tc.suffix
			owner := h.ts.CreateTestUser(t, "modown"+suffix)
			target := h.ts.CreateTestUser(t, "modtarget"+suffix)
			otherTarget := h.ts.CreateTestUser(t, "modother"+suffix)
			friendObserver := h.ts.CreateTestUser(t, "modfriend"+suffix)
			h.ts.CreateFriendship(t, target.ID, friendObserver.ID, "accepted")

			serverID := h.ts.CreateTestServer(t, owner.ID, "Badge Revoke Server")
			seedServerTagDB(t, h.ts.DB, serverID, "CREW", "crown", "violet")
			h.resolver.setTier(serverID, entitlements.TierMach2)
			h.ts.AddMemberToServer(t, serverID, target.ID, "member")
			h.ts.AddMemberToServer(t, serverID, otherTarget.ID, "member")

			otherServerID := h.ts.CreateTestServer(t, owner.ID, "Other Badge Server")
			seedServerTagDB(t, h.ts.DB, otherServerID, "KEEP", "gem", "emerald")
			h.resolver.setTier(otherServerID, entitlements.TierMach2)
			h.ts.AddMemberToServer(t, otherServerID, otherTarget.ID, "member")

			// target wears THIS server's badge; otherTarget wears DIFFERENT server's badge.
			setBadgeServerIDDB(t, h.ts.DB, target.ID, serverID)
			setBadgeServerIDDB(t, h.ts.DB, otherTarget.ID, otherServerID)

			targetWS := dialUserWS(t, h.ts, target.AccessToken)
			observerWS := dialUserWS(t, h.ts, friendObserver.AccessToken)

			actorToken := owner.AccessToken
			if tc.actorIsSelf {
				actorToken = target.AccessToken
			}
			w := doMemberReq(t, h.router, tc.method, tc.buildPath(serverID, target.ID), actorToken)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			assert.False(t, readBadgeServerIDDB(t, h.ts.DB, target.ID).Valid, "badge_server_id must be cleared to NULL")

			selfData := readNextProfileUpdated(t, targetWS)
			assert.Equal(t, target.ID, selfData["user_id"])
			selfBadge, selfHasBadge := selfData["badge_server_id"]
			require.True(t, selfHasBadge, "self frame must carry explicit badge_server_id: null")
			assert.Nil(t, selfBadge)

			wsData := readNextProfileUpdated(t, observerWS)
			assert.Equal(t, target.ID, wsData["user_id"])
			assert.Equal(t, target.Username, wsData["username"])
			_, peerHasBadge := wsData["badge_server_id"]
			assert.False(t, peerHasBadge, "peer frame must never include badge_server_id")
			_, hasDisplay := wsData["display_name"]
			_, hasAvatar := wsData["avatar_url"]
			_, hasHeader := wsData["header_image_url"]
			_, hasColorScheme := wsData["color_scheme"]
			assert.True(t, hasDisplay)
			assert.True(t, hasAvatar)
			assert.True(t, hasHeader)
			assert.True(t, hasColorScheme)
			rawTag, hasTagKey := wsData["server_tag"]
			require.True(t, hasTagKey, "profile_updated must carry explicit server_tag: null")
			assert.Nil(t, rawTag)

			// Removing/banning otherTarget wearing a different server's badge leaves badge_server_id untouched.
			otherToken := owner.AccessToken
			if tc.actorIsSelf {
				otherToken = otherTarget.AccessToken
			}
			wOther := doMemberReq(t, h.router, tc.method, tc.buildPath(serverID, otherTarget.ID), otherToken)
			require.Equal(t, http.StatusOK, wOther.Code, wOther.Body.String())
			keptBadge := readBadgeServerIDDB(t, h.ts.DB, otherTarget.ID)
			require.True(t, keptBadge.Valid)
			assert.Equal(t, otherServerID, keptBadge.String)
		})
	}
}
