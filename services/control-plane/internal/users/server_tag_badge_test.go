package users_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubServerTierResolver struct {
	mu           sync.RWMutex
	tiers        map[string]string
	getTierCalls map[string]int
}

func newStubServerTierResolver() *stubServerTierResolver {
	return &stubServerTierResolver{
		tiers:        make(map[string]string),
		getTierCalls: make(map[string]int),
	}
}

func (s *stubServerTierResolver) setTier(serverID, tier string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tiers[serverID] = tier
}

func (s *stubServerTierResolver) tierCallCount(serverID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.getTierCalls[serverID]
}

func (s *stubServerTierResolver) GetServerTier(_ context.Context, serverID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getTierCalls[serverID]++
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

type badgeTestHarness struct {
	ts       *testhelpers.TestServer
	router   *gin.Engine
	resolver *stubServerTierResolver
}

func setupBadgeTestHarness(t *testing.T) *badgeTestHarness {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")
	entCache := entitlements.NewCacheForInstance(ts.Redis, ts.DB, config.InstanceTypeSaaS)
	resolver := newStubServerTierResolver()

	h := users.NewHandler(ts.DB, log, ts.Hub, nil, entCache, nil, nil)
	h.SetServerTierResolver(resolver)

	r := gin.New()
	protected := r.Group("/api/v1")
	protected.Use(middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil))
	{
		protected.GET("/users/me", h.GetMe)
		protected.PATCH("/users/me", h.UpdateMe)
		protected.GET("/users/:user_id/profile", h.GetPublicProfile)
	}

	return &badgeTestHarness{
		ts:       ts,
		router:   r,
		resolver: resolver,
	}
}

func doBadgeReq(t *testing.T, router *gin.Engine, method, path string, body any, token string) *httptest.ResponseRecorder {
	t.Helper()
	var buf *bytes.Reader
	switch v := body.(type) {
	case nil:
		buf = bytes.NewReader(nil)
	case string:
		buf = bytes.NewReader([]byte(v))
	case []byte:
		buf = bytes.NewReader(v)
	default:
		encoded, err := json.Marshal(v)
		require.NoError(t, err)
		buf = bytes.NewReader(encoded)
	}
	req := httptest.NewRequest(method, path, buf)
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

func setSearchableProfile(t *testing.T, db *sql.DB, userID string, searchable bool) {
	t.Helper()
	_, err := db.Exec(`
		INSERT INTO privacy_settings (user_id, searchable_by_username)
		VALUES ($1, $2)
		ON CONFLICT (user_id) DO UPDATE SET searchable_by_username = EXCLUDED.searchable_by_username
	`, userID, searchable)
	require.NoError(t, err)
}

func readDBBadgeServerID(t *testing.T, db *sql.DB, userID string) sql.NullString {
	t.Helper()
	var badge sql.NullString
	err := db.QueryRow(`SELECT badge_server_id FROM users WHERE id = $1`, userID).Scan(&badge)
	require.NoError(t, err)
	return badge
}

func parseJSONObject(t *testing.T, raw []byte) map[string]any {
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

func dialUserWS(t *testing.T, ts *testhelpers.TestServer, token string) *websocket.Conn {
	t.Helper()
	wsServer := httptest.NewServer(ts.Router)
	t.Cleanup(wsServer.Close)

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+wsServer.URL[len("http"):]+"/api/v1/ws", headers)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	// Deterministic registration barrier: wait for ReadPump to process an invalid frame.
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

func assertNoProfileUpdated(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	deadline := time.Now().Add(150 * time.Millisecond)
	require.NoError(t, conn.SetReadDeadline(deadline))
	for {
		var frame map[string]any
		err := conn.ReadJSON(&frame)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return
			}
			require.NoError(t, err)
		}
		assert.NotEqual(t, "profile_updated", frame["type"], "unexpected profile_updated received by excluded user")
	}
}

func TestUpdateMe_BadgeServerOptIn_HappyPathAndVisibility(t *testing.T) {
	h := setupBadgeTestHarness(t)
	viewer := h.ts.CreateTestUser(t, "badgeviewer")

	for _, tier := range []string{entitlements.TierMach2, entitlements.TierMach3, entitlements.TierSelfHost} {
		t.Run(tier, func(t *testing.T) {
			wearer := h.ts.CreateTestUser(t, "badgewearer"+tier)
			setSearchableProfile(t, h.ts.DB, wearer.ID, true)
			serverID := h.ts.CreateTestServer(t, wearer.ID, "Tag Server "+tier)
			seedServerTagDB(t, h.ts.DB, serverID, "APEX", "shield", "cobalt")
			h.resolver.setTier(serverID, tier)

			w := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", map[string]any{
				"badge_server_id": serverID,
			}, wearer.AccessToken)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			patchBody := parseJSONObject(t, w.Body.Bytes())
			patchUser := mustMapField(t, patchBody, "user")
			assert.Equal(t, serverID, patchUser["badge_server_id"])
			patchTag := mustMapField(t, patchUser, "server_tag")
			assert.Equal(t, "APEX", patchTag["text"])
			assert.Equal(t, "shield", patchTag["icon"])
			assert.Equal(t, "cobalt", patchTag["color"])

			// GET /users/me exposes both raw badge_server_id and active server_tag.
			wMe := doBadgeReq(t, h.router, http.MethodGet, "/api/v1/users/me", nil, wearer.AccessToken)
			require.Equal(t, http.StatusOK, wMe.Code, wMe.Body.String())
			meUser := mustMapField(t, parseJSONObject(t, wMe.Body.Bytes()), "user")
			assert.Equal(t, serverID, meUser["badge_server_id"])
			meTag := mustMapField(t, meUser, "server_tag")
			assert.Equal(t, "APEX", meTag["text"])
			assert.Equal(t, "shield", meTag["icon"])
			assert.Equal(t, "cobalt", meTag["color"])

			// GET /users/:id/profile returns server_tag and NEVER exposes badge_server_id.
			wProf := doBadgeReq(t, h.router, http.MethodGet, "/api/v1/users/"+wearer.ID+"/profile", nil, viewer.AccessToken)
			require.Equal(t, http.StatusOK, wProf.Code, wProf.Body.String())
			profUser := mustMapField(t, parseJSONObject(t, wProf.Body.Bytes()), "user")
			assert.NotContains(t, profUser, "badge_server_id")
			profTag := mustMapField(t, profUser, "server_tag")
			assert.Equal(t, "APEX", profTag["text"])
			assert.Equal(t, "shield", profTag["icon"])
			assert.Equal(t, "cobalt", profTag["color"])
		})
	}
}

func TestUpdateMe_BadgeServerID_TriStateAndValidation(t *testing.T) {
	h := setupBadgeTestHarness(t)
	wearer := h.ts.CreateTestUser(t, "tristatewearer")
	peer := h.ts.CreateTestUser(t, "tristatepeer")
	serverID := h.ts.CreateTestServer(t, wearer.ID, "TriState Server")
	h.ts.AddMemberToServer(t, serverID, peer.ID, "member")
	seedServerTagDB(t, h.ts.DB, serverID, "LABS", "gem", "sky")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	// Opt in first.
	w := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", map[string]any{
		"badge_server_id": serverID,
	}, wearer.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	peerWS := dialUserWS(t, h.ts, peer.AccessToken)

	t.Run("absent badge_server_id preserves badge_server_id and server_tag in HTTP and WS", func(t *testing.T) {
		w := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", map[string]any{
			"display_name": "Updated Badge Name",
		}, wearer.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		userObj := mustMapField(t, parseJSONObject(t, w.Body.Bytes()), "user")
		assert.Equal(t, serverID, userObj["badge_server_id"])
		tag := mustMapField(t, userObj, "server_tag")
		assert.Equal(t, "LABS", tag["text"])

		wsData := readNextProfileUpdated(t, peerWS)
		assert.Equal(t, wearer.ID, wsData["user_id"])
		assert.Equal(t, "Updated Badge Name", wsData["display_name"])
		wsTag := mustMapField(t, wsData, "server_tag")
		assert.Equal(t, "LABS", wsTag["text"])
		assert.Equal(t, "gem", wsTag["icon"])
		assert.Equal(t, "sky", wsTag["color"])
	})

	t.Run("malformed badge_server_id values return 400 invalid_badge_server_id", func(t *testing.T) {
		badPayloads := []struct {
			name string
			body string
		}{
			{name: "empty string", body: `{"badge_server_id":""}`},
			{name: "non-uuid string", body: `{"badge_server_id":"not-a-uuid"}`},
			{name: "numeric value", body: `{"badge_server_id":123}`},
			{name: "object value", body: `{"badge_server_id":{}}`},
		}
		for _, tc := range badPayloads {
			t.Run(tc.name, func(t *testing.T) {
				w := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", tc.body, wearer.AccessToken)
				require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
				resp := parseJSONObject(t, w.Body.Bytes())
				assert.Equal(t, "invalid_badge_server_id", resp["code"])
			})
		}
		assert.Equal(t, serverID, readDBBadgeServerID(t, h.ts.DB, wearer.ID).String)
	})

	t.Run("explicit null clears badge_server_id even when server downgraded and broadcasts null server_tag", func(t *testing.T) {
		h.resolver.setTier(serverID, entitlements.TierGroundspeed)

		w := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", `{"badge_server_id":null}`, wearer.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		userObj := mustMapField(t, parseJSONObject(t, w.Body.Bytes()), "user")
		rawBadge, badgePresent := userObj["badge_server_id"]
		require.True(t, badgePresent)
		assert.Nil(t, rawBadge)
		rawTag, tagPresent := userObj["server_tag"]
		require.True(t, tagPresent)
		assert.Nil(t, rawTag)
		assert.False(t, readDBBadgeServerID(t, h.ts.DB, wearer.ID).Valid)

		wsData := readNextProfileUpdated(t, peerWS)
		assert.Equal(t, wearer.ID, wsData["user_id"])
		wsTag, wsTagPresent := wsData["server_tag"]
		require.True(t, wsTagPresent, "profile_updated must include explicit server_tag: null")
		assert.Nil(t, wsTag)
	})
}

func TestUpdateMe_BadgeServer_AuthorizationAndGates(t *testing.T) {
	h := setupBadgeTestHarness(t)
	owner := h.ts.CreateTestUser(t, "gateowner")
	caller := h.ts.CreateTestUser(t, "gatecaller")

	t.Run("nonexistent server vs non-member server return identical 403 not_server_member body", func(t *testing.T) {
		nonMemberServerID := h.ts.CreateTestServer(t, owner.ID, "Private Tag Server")
		seedServerTagDB(t, h.ts.DB, nonMemberServerID, "PRIV", "lock", "amber")
		h.resolver.setTier(nonMemberServerID, entitlements.TierMach2)

		missingServerID := uuid.NewString()

		wNonMember := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", map[string]any{
			"badge_server_id": nonMemberServerID,
		}, caller.AccessToken)
		wMissing := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", map[string]any{
			"badge_server_id": missingServerID,
		}, caller.AccessToken)

		require.Equal(t, http.StatusForbidden, wNonMember.Code, wNonMember.Body.String())
		require.Equal(t, http.StatusForbidden, wMissing.Code, wMissing.Body.String())
		assert.Equal(t, wNonMember.Body.String(), wMissing.Body.String())

		body := parseJSONObject(t, wNonMember.Body.Bytes())
		assert.Equal(t, "not_server_member", body["code"])
		assert.False(t, readDBBadgeServerID(t, h.ts.DB, caller.ID).Valid)
		// Membership check must short-circuit before tier lookup so non-members
		// cannot trigger server-tier lookups or pollute the tier cache for
		// arbitrary UUIDs.
		assert.Zero(t, h.resolver.tierCallCount(nonMemberServerID))
		assert.Zero(t, h.resolver.tierCallCount(missingServerID))
	})

	t.Run("groundspeed and mach1 servers reject opt-in with 403 server_tag_unavailable", func(t *testing.T) {
		for _, tier := range []string{entitlements.TierGroundspeed, entitlements.TierMach1} {
			t.Run(tier, func(t *testing.T) {
				serverID := h.ts.CreateTestServer(t, caller.ID, "Gated "+tier)
				seedServerTagDB(t, h.ts.DB, serverID, "NOPE", "zap", "ember")
				h.resolver.setTier(serverID, tier)

				w := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", map[string]any{
					"badge_server_id": serverID,
				}, caller.AccessToken)
				require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

				body := parseJSONObject(t, w.Body.Bytes())
				assert.Equal(t, "server_tag_unavailable", body["code"])
			})
		}
	})

	t.Run("mach2 server without configured tag rejects opt-in with 400 server_has_no_tag", func(t *testing.T) {
		serverID := h.ts.CreateTestServer(t, caller.ID, "Untagged Mach2")
		h.resolver.setTier(serverID, entitlements.TierMach2)

		w := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", map[string]any{
			"badge_server_id": serverID,
		}, caller.AccessToken)
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

		body := parseJSONObject(t, w.Body.Bytes())
		assert.Equal(t, "server_has_no_tag", body["code"])
	})
}

func TestUsers_BadgeDowngradeAndReupgradeLifecycle(t *testing.T) {
	h := setupBadgeTestHarness(t)
	wearer := h.ts.CreateTestUser(t, "downgradewearer")
	viewer := h.ts.CreateTestUser(t, "downgradeviewer")
	setSearchableProfile(t, h.ts.DB, wearer.ID, true)

	serverID := h.ts.CreateTestServer(t, wearer.ID, "Downgrade Badge Server")
	seedServerTagDB(t, h.ts.DB, serverID, "CREW", "crown", "violet")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	wOpt := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", map[string]any{
		"badge_server_id": serverID,
	}, wearer.AccessToken)
	require.Equal(t, http.StatusOK, wOpt.Code, wOpt.Body.String())

	// Downgrade to Groundspeed: badge_server_id stays in DB and GET /users/me,
	// while server_tag is suppressed to null on /users/me and omitted on /:id/profile.
	h.resolver.setTier(serverID, entitlements.TierGroundspeed)

	wMeDown := doBadgeReq(t, h.router, http.MethodGet, "/api/v1/users/me", nil, wearer.AccessToken)
	require.Equal(t, http.StatusOK, wMeDown.Code, wMeDown.Body.String())
	meDownUser := mustMapField(t, parseJSONObject(t, wMeDown.Body.Bytes()), "user")
	assert.Equal(t, serverID, meDownUser["badge_server_id"])
	rawDownTag, hasDownTag := meDownUser["server_tag"]
	require.True(t, hasDownTag)
	assert.Nil(t, rawDownTag)

	wProfDown := doBadgeReq(t, h.router, http.MethodGet, "/api/v1/users/"+wearer.ID+"/profile", nil, viewer.AccessToken)
	require.Equal(t, http.StatusOK, wProfDown.Code, wProfDown.Body.String())
	profDownUser := mustMapField(t, parseJSONObject(t, wProfDown.Body.Bytes()), "user")
	assert.NotContains(t, profDownUser, "badge_server_id")
	assert.NotContains(t, profDownUser, "server_tag")

	// Re-upgrade restores server_tag immediately on both endpoints.
	h.resolver.setTier(serverID, entitlements.TierMach2)

	wMeUp := doBadgeReq(t, h.router, http.MethodGet, "/api/v1/users/me", nil, wearer.AccessToken)
	require.Equal(t, http.StatusOK, wMeUp.Code, wMeUp.Body.String())
	meUpUser := mustMapField(t, parseJSONObject(t, wMeUp.Body.Bytes()), "user")
	assert.Equal(t, serverID, meUpUser["badge_server_id"])
	meUpTag := mustMapField(t, meUpUser, "server_tag")
	assert.Equal(t, "CREW", meUpTag["text"])

	wProfUp := doBadgeReq(t, h.router, http.MethodGet, "/api/v1/users/"+wearer.ID+"/profile", nil, viewer.AccessToken)
	require.Equal(t, http.StatusOK, wProfUp.Code, wProfUp.Body.String())
	profUpUser := mustMapField(t, parseJSONObject(t, wProfUp.Body.Bytes()), "user")
	assert.NotContains(t, profUpUser, "badge_server_id")
	profUpTag := mustMapField(t, profUpUser, "server_tag")
	assert.Equal(t, "CREW", profUpTag["text"])
}

func TestUpdateMe_ProfileUpdatedEvent_FieldsAndBlockedAudience(t *testing.T) {
	h := setupBadgeTestHarness(t)
	wearer := h.ts.CreateTestUser(t, "wsaudwearer")
	friendUser := h.ts.CreateTestUser(t, "wsaudfriend")
	serverPeer := h.ts.CreateTestUser(t, "wsaudpeer")
	dmPeer := h.ts.CreateTestUser(t, "wsauddm")
	blockedFriend := h.ts.CreateTestUser(t, "wsaudblocked")
	stranger := h.ts.CreateTestUser(t, "wsaudstranger")

	serverID := h.ts.CreateTestServer(t, wearer.ID, "Audience Server")
	h.ts.AddMemberToServer(t, serverID, serverPeer.ID, "member")
	h.ts.AddMemberToServer(t, serverID, blockedFriend.ID, "member")
	seedServerTagDB(t, h.ts.DB, serverID, "STAR", "star", "emerald")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	h.ts.CreateFriendship(t, wearer.ID, friendUser.ID, "accepted")
	h.ts.CreateDMConversation(t, wearer.ID, dmPeer.ID)
	h.ts.CreateFriendship(t, wearer.ID, blockedFriend.ID, "blocked")

	selfWS := dialUserWS(t, h.ts, wearer.AccessToken)
	friendWS := dialUserWS(t, h.ts, friendUser.AccessToken)
	peerWS := dialUserWS(t, h.ts, serverPeer.AccessToken)
	dmWS := dialUserWS(t, h.ts, dmPeer.AccessToken)
	blockedWS := dialUserWS(t, h.ts, blockedFriend.AccessToken)
	strangerWS := dialUserWS(t, h.ts, stranger.AccessToken)

	w := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", map[string]any{
		"badge_server_id": serverID,
	}, wearer.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	for _, tc := range []struct {
		name   string
		conn   *websocket.Conn
		isSelf bool
	}{
		{name: "self", conn: selfWS, isSelf: true},
		{name: "accepted friend", conn: friendWS},
		{name: "shared server peer", conn: peerWS},
		{name: "DM co-participant", conn: dmWS},
	} {
		t.Run("delivers profile_updated to "+tc.name, func(t *testing.T) {
			data := readNextProfileUpdated(t, tc.conn)
			assert.Equal(t, wearer.ID, data["user_id"])
			assert.Equal(t, wearer.Username, data["username"])
			_, hasDisplay := data["display_name"]
			_, hasAvatar := data["avatar_url"]
			_, hasHeader := data["header_image_url"]
			_, hasColorScheme := data["color_scheme"]
			assert.True(t, hasDisplay)
			assert.True(t, hasAvatar)
			assert.True(t, hasHeader)
			assert.True(t, hasColorScheme)
			tag := mustMapField(t, data, "server_tag")
			assert.Equal(t, "STAR", tag["text"])
			assert.Equal(t, "star", tag["icon"])
			assert.Equal(t, "emerald", tag["color"])
			badgeVal, hasBadge := data["badge_server_id"]
			if tc.isSelf {
				require.True(t, hasBadge, "self frame must include badge_server_id")
				assert.Equal(t, serverID, badgeVal)
			} else {
				assert.False(t, hasBadge, "peer frames must never leak badge_server_id")
			}
		})
	}

	assertNoProfileUpdated(t, blockedWS)
	assertNoProfileUpdated(t, strangerWS)

	t.Run("self receives updated badge_server_id when switching between identical-tag servers and explicit null on paused clear", func(t *testing.T) {
		secondServerID := h.ts.CreateTestServer(t, wearer.ID, "Twin Tag Server")
		seedServerTagDB(t, h.ts.DB, secondServerID, "STAR", "star", "emerald")
		h.resolver.setTier(secondServerID, entitlements.TierMach2)

		wSwitch := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", map[string]any{
			"badge_server_id": secondServerID,
		}, wearer.AccessToken)
		require.Equal(t, http.StatusOK, wSwitch.Code, wSwitch.Body.String())

		selfData := readNextProfileUpdated(t, selfWS)
		assert.Equal(t, secondServerID, selfData["badge_server_id"])
		friendData := readNextProfileUpdated(t, friendWS)
		_, friendHasBadge := friendData["badge_server_id"]
		assert.False(t, friendHasBadge, "peer frame must omit badge_server_id on switch")
		_ = readNextProfileUpdated(t, peerWS)
		_ = readNextProfileUpdated(t, dmWS)

		// Downgrade secondServerID so badge is paused (server_tag already null), then clear
		h.resolver.setTier(secondServerID, entitlements.TierGroundspeed)
		wClear := doBadgeReq(t, h.router, http.MethodPatch, "/api/v1/users/me", `{"badge_server_id":null}`, wearer.AccessToken)
		require.Equal(t, http.StatusOK, wClear.Code, wClear.Body.String())

		selfCleared := readNextProfileUpdated(t, selfWS)
		clearedBadge, selfHasBadge := selfCleared["badge_server_id"]
		require.True(t, selfHasBadge, "self frame must explicitly carry badge_server_id: null on clear")
		assert.Nil(t, clearedBadge)
		clearedTag, selfHasTag := selfCleared["server_tag"]
		require.True(t, selfHasTag)
		assert.Nil(t, clearedTag)

		friendCleared := readNextProfileUpdated(t, friendWS)
		_, friendHasClearedBadge := friendCleared["badge_server_id"]
		assert.False(t, friendHasClearedBadge, "peer frame must omit badge_server_id on clear")
	})
}
