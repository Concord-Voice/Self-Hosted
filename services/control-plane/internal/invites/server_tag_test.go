package invites_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/invites"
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

type inviteTagHarness struct {
	ts       *testhelpers.TestServer
	router   *gin.Engine
	resolver *stubServerTierResolver
}

func setupInviteTagHarness(t *testing.T) *inviteTagHarness {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")
	permCache := rbac.NewPermissionCache(ts.Redis)
	rbacResolver := rbac.NewResolver(ts.DB, permCache, log)
	resolver := newStubServerTierResolver()

	h := invites.NewHandler(ts.DB, log, ts.Hub, rbacResolver)
	h.SetServerTierResolver(resolver)

	r := gin.New()
	r.GET("/api/v1/invites/:code/preview", h.GetPublicInvitePreview)
	authed := r.Group("/api/v1")
	authed.Use(middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil))
	{
		authed.GET("/invites/:code", h.GetInviteInfo)
		authed.POST("/invites/join", h.JoinServer)
	}

	return &inviteTagHarness{
		ts:       ts,
		router:   r,
		resolver: resolver,
	}
}

func doInviteReq(t *testing.T, router *gin.Engine, method, path string, body any, token string) *httptest.ResponseRecorder {
	t.Helper()
	var buf *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		buf = bytes.NewReader(b)
	} else {
		buf = bytes.NewReader(nil)
	}

	req := httptest.NewRequest(method, path, buf)
	if token != "" {
		req.Header = testhelpers.AuthHeaders(token)
	} else if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func seedServerTag(t *testing.T, ts *testhelpers.TestServer, serverID, text, icon, color string) {
	t.Helper()
	_, err := ts.DB.Exec(
		`UPDATE servers SET tag_text = $2, tag_icon = $3, tag_color = $4 WHERE id = $1`,
		serverID, text, icon, color,
	)
	require.NoError(t, err)
}

func parseJSONBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	testhelpers.ParseJSON(t, w, &body)
	return body
}

func requireMapField(t *testing.T, obj map[string]any, key string) map[string]any {
	t.Helper()
	raw, exists := obj[key]
	require.True(t, exists, "expected key %q in %v", key, obj)
	m, ok := raw.(map[string]any)
	require.True(t, ok, "expected %q to be a JSON object, got %T", key, raw)
	return m
}

func TestGetPublicInvitePreview_ServerTag(t *testing.T) {
	h := setupInviteTagHarness(t)
	owner := h.ts.CreateTestUser(t, "prevtagown")

	t.Run("Mach 2 and SelfHost return server_tag and omit server_id", func(t *testing.T) {
		for _, tier := range []string{entitlements.TierMach2, entitlements.TierSelfHost} {
			t.Run(tier, func(t *testing.T) {
				serverID := h.ts.CreateTestServer(t, owner.ID, "Preview "+tier)
				seedServerTag(t, h.ts, serverID, "APEX", "shield", "cobalt")
				h.resolver.setTier(serverID, tier)
				code := createInvite(t, h.ts, serverID, owner.AccessToken)

				w := doInviteReq(t, h.router, http.MethodGet, "/api/v1/invites/"+code+"/preview", nil, "")
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())

				body := parseJSONBody(t, w)
				assert.Equal(t, true, body["valid"])
				assert.NotContains(t, body, "server_id", "public preview must never expose server_id")
				tag := requireMapField(t, body, "server_tag")
				assert.Equal(t, "APEX", tag["text"])
				assert.Equal(t, "shield", tag["icon"])
				assert.Equal(t, "cobalt", tag["color"])
			})
		}
	})

	t.Run("Groundspeed and Mach 1 suppress stored server_tag", func(t *testing.T) {
		for _, tier := range []string{entitlements.TierGroundspeed, entitlements.TierMach1} {
			t.Run(tier, func(t *testing.T) {
				serverID := h.ts.CreateTestServer(t, owner.ID, "Preview Suppressed "+tier)
				seedServerTag(t, h.ts, serverID, "APEX", "shield", "cobalt")
				h.resolver.setTier(serverID, tier)
				code := createInvite(t, h.ts, serverID, owner.AccessToken)

				w := doInviteReq(t, h.router, http.MethodGet, "/api/v1/invites/"+code+"/preview", nil, "")
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())

				body := parseJSONBody(t, w)
				assert.Equal(t, true, body["valid"])
				assert.NotContains(t, body, "server_id")
				assert.NotContains(t, body, "server_tag")
			})
		}
	})

	t.Run("invalid and revoked invites return generic valid=false with no server_tag", func(t *testing.T) {
		serverID := h.ts.CreateTestServer(t, owner.ID, "Preview Revoked")
		seedServerTag(t, h.ts, serverID, "APEX", "shield", "cobalt")
		h.resolver.setTier(serverID, entitlements.TierMach2)
		revoked := createInvite(t, h.ts, serverID, owner.AccessToken)
		_, err := h.ts.DB.Exec(`UPDATE server_invites SET is_revoked = TRUE WHERE code = $1`, revoked)
		require.NoError(t, err)

		for _, tc := range []struct{ name, code string }{
			{name: "revoked", code: revoked},
			{name: "unknown", code: "GHJKMNPQ"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				w := doInviteReq(t, h.router, http.MethodGet, "/api/v1/invites/"+tc.code+"/preview", nil, "")
				require.Equal(t, http.StatusOK, w.Code)
				require.JSONEq(t, `{"valid":false}`, w.Body.String())
			})
		}
	})
}

func TestGetInviteInfo_ServerTag(t *testing.T) {
	h := setupInviteTagHarness(t)
	owner := h.ts.CreateTestUser(t, "infotagown")

	t.Run("Mach 2 and SelfHost include server_tag", func(t *testing.T) {
		for _, tier := range []string{entitlements.TierMach2, entitlements.TierSelfHost} {
			t.Run(tier, func(t *testing.T) {
				serverID := h.ts.CreateTestServer(t, owner.ID, "Info "+tier)
				seedServerTag(t, h.ts, serverID, "LABS", "gem", "sky")
				h.resolver.setTier(serverID, tier)
				code := createInvite(t, h.ts, serverID, owner.AccessToken)

				w := doInviteReq(t, h.router, http.MethodGet, "/api/v1/invites/"+code, nil, owner.AccessToken)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())

				body := parseJSONBody(t, w)
				assert.Equal(t, true, body["valid"])
				tag := requireMapField(t, body, "server_tag")
				assert.Equal(t, "LABS", tag["text"])
				assert.Equal(t, "gem", tag["icon"])
				assert.Equal(t, "sky", tag["color"])
			})
		}
	})

	t.Run("Groundspeed and Mach 1 suppress stored server_tag", func(t *testing.T) {
		for _, tier := range []string{entitlements.TierGroundspeed, entitlements.TierMach1} {
			t.Run(tier, func(t *testing.T) {
				serverID := h.ts.CreateTestServer(t, owner.ID, "Info Suppressed "+tier)
				seedServerTag(t, h.ts, serverID, "LABS", "gem", "sky")
				h.resolver.setTier(serverID, tier)
				code := createInvite(t, h.ts, serverID, owner.AccessToken)

				w := doInviteReq(t, h.router, http.MethodGet, "/api/v1/invites/"+code, nil, owner.AccessToken)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())

				body := parseJSONBody(t, w)
				assert.Equal(t, true, body["valid"])
				assert.NotContains(t, body, "server_tag")
			})
		}
	})

	t.Run("revoked and expired invites omit server_tag even on Mach 2 server", func(t *testing.T) {
		serverID := h.ts.CreateTestServer(t, owner.ID, "Info Invalid Tag")
		seedServerTag(t, h.ts, serverID, "LABS", "gem", "sky")
		h.resolver.setTier(serverID, entitlements.TierMach2)

		revokedCode := createInvite(t, h.ts, serverID, owner.AccessToken)
		_, err := h.ts.DB.Exec(`UPDATE server_invites SET is_revoked = TRUE WHERE code = $1`, revokedCode)
		require.NoError(t, err)

		w := doInviteReq(t, h.router, http.MethodGet, "/api/v1/invites/"+revokedCode, nil, owner.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		body := parseJSONBody(t, w)
		assert.Equal(t, false, body["valid"])
		assert.NotContains(t, body, "server_tag")

		expiredCode := createInvite(t, h.ts, serverID, owner.AccessToken)
		_, err = h.ts.DB.Exec(`UPDATE server_invites SET expires_at = NOW() - INTERVAL '1 hour' WHERE code = $1`, expiredCode)
		require.NoError(t, err)

		w = doInviteReq(t, h.router, http.MethodGet, "/api/v1/invites/"+expiredCode, nil, owner.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		body = parseJSONBody(t, w)
		assert.Equal(t, false, body["valid"])
		assert.NotContains(t, body, "server_tag")
	})
}

func TestJoinServer_PopulatesResolvedServerTierAndTag(t *testing.T) {
	h := setupInviteTagHarness(t)
	owner := h.ts.CreateTestUser(t, "jointagown")

	t.Run("entitled tiers populate server_tier and server_tag", func(t *testing.T) {
		for _, tier := range []string{entitlements.TierSelfHost, entitlements.TierMach2} {
			t.Run(tier, func(t *testing.T) {
				serverID := h.ts.CreateTestServer(t, owner.ID, "Join "+tier)
				seedServerTag(t, h.ts, serverID, "CREW", "crown", "violet")
				h.resolver.setTier(serverID, tier)
				code := createInvite(t, h.ts, serverID, owner.AccessToken)
				joiner := h.ts.CreateTestUser(t, "jointagmem"+tier)

				w := doInviteReq(t, h.router, http.MethodPost, "/api/v1/invites/join", map[string]any{
					"code": code,
				}, joiner.AccessToken)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())

				body := parseJSONBody(t, w)
				srv := requireMapField(t, body, "server")
				assert.Equal(t, tier, srv["server_tier"])
				tag := requireMapField(t, srv, "server_tag")
				assert.Equal(t, "CREW", tag["text"])
				assert.Equal(t, "crown", tag["icon"])
				assert.Equal(t, "violet", tag["color"])
			})
		}
	})

	t.Run("Groundspeed suppresses stored server_tag on join", func(t *testing.T) {
		serverID := h.ts.CreateTestServer(t, owner.ID, "Join Groundspeed")
		seedServerTag(t, h.ts, serverID, "CREW", "crown", "violet")
		h.resolver.setTier(serverID, entitlements.TierGroundspeed)
		code := createInvite(t, h.ts, serverID, owner.AccessToken)
		joiner := h.ts.CreateTestUser(t, "jointagfree")

		w := doInviteReq(t, h.router, http.MethodPost, "/api/v1/invites/join", map[string]any{
			"code": code,
		}, joiner.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		body := parseJSONBody(t, w)
		srv := requireMapField(t, body, "server")
		assert.Equal(t, entitlements.TierGroundspeed, srv["server_tier"])
		tagVal, hasTag := srv["server_tag"]
		require.True(t, hasTag)
		assert.Nil(t, tagVal)
	})
}

func subscribeInviteServerWS(t *testing.T, ts *testhelpers.TestServer, token, serverID string) *websocket.Conn {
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
		"data": map[string]any{"server_id": serverID},
	}))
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

func readNextMemberJoinedData(t *testing.T, conn *websocket.Conn, targetUserID string) map[string]any {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	for {
		var frame map[string]any
		require.NoError(t, conn.ReadJSON(&frame))
		if frame["type"] == "member_joined" {
			data := requireMapField(t, frame, "data")
			if data["user_id"] == targetUserID {
				return data
			}
		}
	}
}

func TestJoinServer_MemberJoinedBroadcast_ServerTag(t *testing.T) {
	h := setupInviteTagHarness(t)
	owner := h.ts.CreateTestUser(t, "joinwsown")
	targetServerID := h.ts.CreateTestServer(t, owner.ID, "Join WS Target")
	code := createInvite(t, h.ts, targetServerID, owner.AccessToken)
	ownerWS := subscribeInviteServerWS(t, h.ts, owner.AccessToken, targetServerID)

	t.Run("includes worn server_tag when badge server is entitled", func(t *testing.T) {
		joiner := h.ts.CreateTestUser(t, "joinwsentitled")
		badgeServerID := h.ts.CreateTestServer(t, joiner.ID, "Joiner Badge Server")
		seedServerTag(t, h.ts, badgeServerID, "APEX", "shield", "cobalt")
		h.resolver.setTier(badgeServerID, entitlements.TierMach2)
		_, err := h.ts.DB.Exec(`UPDATE users SET badge_server_id = $1 WHERE id = $2`, badgeServerID, joiner.ID)
		require.NoError(t, err)

		w := doInviteReq(t, h.router, http.MethodPost, "/api/v1/invites/join", map[string]any{
			"code": code,
		}, joiner.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		data := readNextMemberJoinedData(t, ownerWS, joiner.ID)
		tag := requireMapField(t, data, "server_tag")
		assert.Equal(t, "APEX", tag["text"])
		assert.Equal(t, "shield", tag["icon"])
		assert.Equal(t, "cobalt", tag["color"])
	})

	t.Run("omits server_tag when badge server is downgraded", func(t *testing.T) {
		joiner := h.ts.CreateTestUser(t, "joinwsdown")
		badgeServerID := h.ts.CreateTestServer(t, joiner.ID, "Joiner Downgraded Badge")
		seedServerTag(t, h.ts, badgeServerID, "OLD", "gem", "sky")
		h.resolver.setTier(badgeServerID, entitlements.TierGroundspeed)
		_, err := h.ts.DB.Exec(`UPDATE users SET badge_server_id = $1 WHERE id = $2`, badgeServerID, joiner.ID)
		require.NoError(t, err)

		w := doInviteReq(t, h.router, http.MethodPost, "/api/v1/invites/join", map[string]any{
			"code": code,
		}, joiner.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		data := readNextMemberJoinedData(t, ownerWS, joiner.ID)
		assert.NotContains(t, data, "server_tag")
	})

	t.Run("omits server_tag when user has no badge", func(t *testing.T) {
		joiner := h.ts.CreateTestUser(t, "joinwsnone")

		w := doInviteReq(t, h.router, http.MethodPost, "/api/v1/invites/join", map[string]any{
			"code": code,
		}, joiner.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		data := readNextMemberJoinedData(t, ownerWS, joiner.ID)
		assert.NotContains(t, data, "server_tag")
	})
}
