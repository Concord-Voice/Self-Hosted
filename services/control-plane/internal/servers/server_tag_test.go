package servers_test

import (
	"bytes"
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
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servers"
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

type serverTagHarness struct {
	ts       *testhelpers.TestServer
	router   *gin.Engine
	resolver *stubServerTierResolver
}

func setupServerTagHarness(t *testing.T) *serverTagHarness {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")
	permCache := rbac.NewPermissionCache(ts.Redis)
	rbacResolver := rbac.NewResolver(ts.DB, permCache, log)
	resolver := newStubServerTierResolver()

	h := servers.NewHandler(ts.DB, log, ts.Hub, rbacResolver, resolver)
	h.SetRedis(ts.Redis)
	ring, err := mfa.ParseKeyring(strings.Repeat("00", 32), 1, "")
	require.NoError(t, err)
	h.SetMFAVerifier(mfa.NewHandler(ts.DB, ts.Redis, log, ring, testhelpers.TestJWTSecret, nil, "test"))

	r := gin.New()
	protected := r.Group("/api/v1")
	protected.Use(middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil))
	{
		protected.GET("/servers", h.ListServers)
		protected.GET("/servers/:id", h.GetServer)
		protected.PATCH("/servers/:id", h.UpdateServer)
	}

	return &serverTagHarness{
		ts:       ts,
		router:   r,
		resolver: resolver,
	}
}

func doTagReq(t *testing.T, router *gin.Engine, method, path string, body any, token string) *httptest.ResponseRecorder {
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
		b, err := json.Marshal(v)
		require.NoError(t, err)
		buf = bytes.NewReader(b)
	}

	req := httptest.NewRequest(method, path, buf)
	req.Header = testhelpers.AuthHeaders(token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func readDBServerTag(t *testing.T, db *sql.DB, serverID string) (text, icon, color sql.NullString) {
	t.Helper()
	err := db.QueryRow(
		`SELECT tag_text, tag_icon, tag_color FROM servers WHERE id = $1`,
		serverID,
	).Scan(&text, &icon, &color)
	require.NoError(t, err)
	return text, icon, color
}

func parseBodyMap(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	testhelpers.ParseJSON(t, w, &body)
	return body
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

func subscribeServerWS(t *testing.T, ts *testhelpers.TestServer, token, serverID string) *websocket.Conn {
	t.Helper()
	wsServer := httptest.NewServer(ts.Router)
	t.Cleanup(wsServer.Close)

	wsHeaders := http.Header{}
	wsHeaders.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+wsServer.URL[len("http"):]+"/api/v1/ws", wsHeaders)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	// Deterministic join barrier: subscribe, then send an invalid subscribe_server
	// and wait for its error response so the hub has processed the subscription.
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

func readNextServerUpdatedData(t *testing.T, conn *websocket.Conn) map[string]any {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	for {
		var frame map[string]any
		require.NoError(t, conn.ReadJSON(&frame))
		if frame["type"] == "server_updated" {
			return mustMapField(t, frame, "data")
		}
	}
}

func TestUpdateServer_ServerTag_TierGateAndPersistence(t *testing.T) {
	h := setupServerTagHarness(t)
	owner := h.ts.CreateTestUser(t, "tagtierowner")

	t.Run("Groundspeed and Mach 1 reject setting server_tag with 403 and keep DB NULL", func(t *testing.T) {
		for _, tier := range []string{entitlements.TierGroundspeed, entitlements.TierMach1} {
			t.Run(tier, func(t *testing.T) {
				serverID := h.ts.CreateTestServer(t, owner.ID, "Denied "+tier)
				h.resolver.setTier(serverID, tier)

				w := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
					"name": "Denied " + tier,
					"server_tag": map[string]any{
						"text":  "APEX",
						"icon":  "shield",
						"color": "cobalt",
					},
				}, owner.AccessToken)
				require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

				body := parseBodyMap(t, w)
				assert.Equal(t, "server_tag_mach2", body["code"])
				assert.Equal(t, entitlements.TierMach2, body["required_tier"])
				assert.Equal(t, tier, body["current_tier"])

				txt, ic, col := readDBServerTag(t, h.ts.DB, serverID)
				assert.False(t, txt.Valid)
				assert.False(t, ic.Valid)
				assert.False(t, col.Valid)
			})
		}
	})

	t.Run("Mach 2, Mach 3, and SelfHost persist tag, return JSON, and broadcast server_updated", func(t *testing.T) {
		for _, tier := range []string{entitlements.TierMach2, entitlements.TierMach3, entitlements.TierSelfHost} {
			t.Run(tier, func(t *testing.T) {
				serverID := h.ts.CreateTestServer(t, owner.ID, "Allowed "+tier)
				h.resolver.setTier(serverID, tier)

				member := h.ts.CreateTestUser(t, "tagwsmem"+tier)
				h.ts.AddMemberToServer(t, serverID, member.ID, "member")
				wsConn := subscribeServerWS(t, h.ts, member.AccessToken, serverID)

				w := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
					"name": "Allowed " + tier,
					"server_tag": map[string]any{
						"text":  "APEX",
						"icon":  "shield",
						"color": "cobalt",
					},
				}, owner.AccessToken)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())

				body := parseBodyMap(t, w)
				srv := mustMapField(t, body, "server")
				assert.Equal(t, tier, srv["server_tier"])
				tag := mustMapField(t, srv, "server_tag")
				assert.Equal(t, "APEX", tag["text"])
				assert.Equal(t, "shield", tag["icon"])
				assert.Equal(t, "cobalt", tag["color"])

				txt, ic, col := readDBServerTag(t, h.ts.DB, serverID)
				assert.Equal(t, sql.NullString{String: "APEX", Valid: true}, txt)
				assert.Equal(t, sql.NullString{String: "shield", Valid: true}, ic)
				assert.Equal(t, sql.NullString{String: "cobalt", Valid: true}, col)

				wsData := readNextServerUpdatedData(t, wsConn)
				assert.Equal(t, serverID, wsData["server_id"])
				wsTag := mustMapField(t, wsData, "server_tag")
				assert.Equal(t, "APEX", wsTag["text"])
				assert.Equal(t, "shield", wsTag["icon"])
				assert.Equal(t, "cobalt", wsTag["color"])
			})
		}
	})
}

func TestUpdateServer_ServerTag_ValidationFailures(t *testing.T) {
	h := setupServerTagHarness(t)
	owner := h.ts.CreateTestUser(t, "tagvalowner")
	serverID := h.ts.CreateTestServer(t, owner.ID, "Validation Server")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	cases := []struct {
		name     string
		rawBody  string
		wantCode string
	}{
		{
			name:     "malformed server_tag JSON",
			rawBody:  `{"name":"Validation Server","server_tag":"not-an-object"}`,
			wantCode: "invalid_server_tag",
		},
		{
			name:     "unknown field inside server_tag",
			rawBody:  `{"name":"Validation Server","server_tag":{"text":"APEX","icon":"shield","color":"cobalt","extra":true}}`,
			wantCode: "invalid_server_tag",
		},
		{
			name:     "missing required color field",
			rawBody:  `{"name":"Validation Server","server_tag":{"text":"APEX","icon":"shield"}}`,
			wantCode: "invalid_server_tag",
		},
		{
			name:     "reserved text ADMIN",
			rawBody:  `{"name":"Validation Server","server_tag":{"text":"ADMIN","icon":"shield","color":"cobalt"}}`,
			wantCode: "server_tag_reserved",
		},
		{
			name:     "invalid text too short",
			rawBody:  `{"name":"Validation Server","server_tag":{"text":"A","icon":"shield","color":"cobalt"}}`,
			wantCode: "invalid_server_tag_text",
		},
		{
			name:     "invalid icon",
			rawBody:  `{"name":"Validation Server","server_tag":{"text":"APEX","icon":"<svg>","color":"cobalt"}}`,
			wantCode: "invalid_server_tag_icon",
		},
		{
			name:     "invalid color",
			rawBody:  `{"name":"Validation Server","server_tag":{"text":"APEX","icon":"shield","color":"#ff0000"}}`,
			wantCode: "invalid_server_tag_color",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, tc.rawBody, owner.AccessToken)
			require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			body := parseBodyMap(t, w)
			assert.Equal(t, tc.wantCode, body["code"])

			txt, ic, col := readDBServerTag(t, h.ts.DB, serverID)
			assert.False(t, txt.Valid)
			assert.False(t, ic.Valid)
			assert.False(t, col.Valid)
		})
	}
}

func TestUpdateServer_ServerTag_AbsentPreservesAndNullClears(t *testing.T) {
	h := setupServerTagHarness(t)
	owner := h.ts.CreateTestUser(t, "tagclearowner")
	member := h.ts.CreateTestUser(t, "tagclearmember")
	serverID := h.ts.CreateTestServer(t, owner.ID, "Preserve And Clear")
	h.ts.AddMemberToServer(t, serverID, member.ID, "member")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	wsConn := subscribeServerWS(t, h.ts, member.AccessToken, serverID)

	// Seed tag via PATCH.
	w := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "Preserve And Clear",
		"server_tag": map[string]any{
			"text":  "APEX",
			"icon":  "shield",
			"color": "cobalt",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	_ = readNextServerUpdatedData(t, wsConn)

	// Absent server_tag preserves existing tag.
	w = doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "Renamed Server",
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	body := parseBodyMap(t, w)
	srv := mustMapField(t, body, "server")
	assert.Equal(t, "Renamed Server", srv["name"])
	tag := mustMapField(t, srv, "server_tag")
	assert.Equal(t, "APEX", tag["text"])

	txt, ic, col := readDBServerTag(t, h.ts.DB, serverID)
	assert.Equal(t, sql.NullString{String: "APEX", Valid: true}, txt)
	assert.Equal(t, sql.NullString{String: "shield", Valid: true}, ic)
	assert.Equal(t, sql.NullString{String: "cobalt", Valid: true}, col)

	wsData := readNextServerUpdatedData(t, wsConn)
	wsTag := mustMapField(t, wsData, "server_tag")
	assert.Equal(t, "APEX", wsTag["text"])

	// Explicit null clears tag in DB, response, and WS broadcast.
	w = doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, `{"name":"Cleared Server","server_tag":null}`, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	body = parseBodyMap(t, w)
	srv = mustMapField(t, body, "server")
	tagVal, hasTag := srv["server_tag"]
	require.True(t, hasTag)
	assert.Nil(t, tagVal)

	txt, ic, col = readDBServerTag(t, h.ts.DB, serverID)
	assert.False(t, txt.Valid)
	assert.False(t, ic.Valid)
	assert.False(t, col.Valid)

	wsData = readNextServerUpdatedData(t, wsConn)
	wsTagVal, wsHasTag := wsData["server_tag"]
	require.True(t, wsHasTag)
	assert.Nil(t, wsTagVal)
}

func TestUpdateServer_ServerTag_DowngradeAndReupgradeLifecycle(t *testing.T) {
	h := setupServerTagHarness(t)
	owner := h.ts.CreateTestUser(t, "tagdgowner")
	serverID := h.ts.CreateTestServer(t, owner.ID, "Downgrade Lifecycle")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	// 1. Set tag while on Mach 2.
	w := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "Downgrade Lifecycle",
		"server_tag": map[string]any{
			"text":  "Café",
			"icon":  "gem",
			"color": "violet",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	// 2. Downgrade to Groundspeed: DB preserves columns while read paths suppress.
	h.resolver.setTier(serverID, entitlements.TierGroundspeed)

	txt, ic, col := readDBServerTag(t, h.ts.DB, serverID)
	assert.Equal(t, sql.NullString{String: "Café", Valid: true}, txt)
	assert.Equal(t, sql.NullString{String: "gem", Valid: true}, ic)
	assert.Equal(t, sql.NullString{String: "violet", Valid: true}, col)

	w = doTagReq(t, h.router, http.MethodGet, "/api/v1/servers", nil, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	listBody := parseBodyMap(t, w)
	listServers := mustSliceField(t, listBody, "servers")
	require.Len(t, listServers, 1)
	firstSrv, ok := listServers[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, entitlements.TierGroundspeed, firstSrv["server_tier"])
	listTag, hasListTag := firstSrv["server_tag"]
	require.True(t, hasListTag)
	assert.Nil(t, listTag)

	w = doTagReq(t, h.router, http.MethodGet, "/api/v1/servers/"+serverID, nil, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	getBody := parseBodyMap(t, w)
	getSrv := mustMapField(t, getBody, "server")
	assert.Equal(t, entitlements.TierGroundspeed, getSrv["server_tier"])
	getTag, hasGetTag := getSrv["server_tag"]
	require.True(t, hasGetTag)
	assert.Nil(t, getTag)

	// 3. Rename while omitting server_tag on downgraded server succeeds and keeps DB tag.
	w = doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "Renamed While Downgraded",
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	patchSrv := mustMapField(t, parseBodyMap(t, w), "server")
	assert.Equal(t, "Renamed While Downgraded", patchSrv["name"])
	patchTag, hasPatchTag := patchSrv["server_tag"]
	require.True(t, hasPatchTag)
	assert.Nil(t, patchTag)

	txt, ic, col = readDBServerTag(t, h.ts.DB, serverID)
	assert.Equal(t, sql.NullString{String: "Café", Valid: true}, txt)
	assert.Equal(t, sql.NullString{String: "gem", Valid: true}, ic)
	assert.Equal(t, sql.NullString{String: "violet", Valid: true}, col)

	// 4. Re-sending exact normalized tag (NFD Cafe\u0301 matching stored NFC Café) succeeds as no-op (#3856 parity).
	w = doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "Renamed With Echoed Tag",
		"server_tag": map[string]any{
			"text":  "Cafe\u0301",
			"icon":  "gem",
			"color": "violet",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	patchSrv = mustMapField(t, parseBodyMap(t, w), "server")
	assert.Equal(t, "Renamed With Echoed Tag", patchSrv["name"])
	patchTag, hasPatchTag = patchSrv["server_tag"]
	require.True(t, hasPatchTag)
	assert.Nil(t, patchTag)

	txt, ic, col = readDBServerTag(t, h.ts.DB, serverID)
	assert.Equal(t, sql.NullString{String: "Café", Valid: true}, txt)
	assert.Equal(t, sql.NullString{String: "gem", Valid: true}, ic)
	assert.Equal(t, sql.NullString{String: "violet", Valid: true}, col)

	// 5. Sending a different tag on downgraded server returns 403 server_tag_mach2.
	w = doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "Attempt Different Tag",
		"server_tag": map[string]any{
			"text":  "APEX",
			"icon":  "gem",
			"color": "violet",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	errBody := parseBodyMap(t, w)
	assert.Equal(t, "server_tag_mach2", errBody["code"])
	assert.Equal(t, entitlements.TierMach2, errBody["required_tier"])
	assert.Equal(t, entitlements.TierGroundspeed, errBody["current_tier"])

	txt, _, _ = readDBServerTag(t, h.ts.DB, serverID)
	assert.Equal(t, sql.NullString{String: "Café", Valid: true}, txt)

	// 6. Re-upgrading back to Mach 2 immediately reveals the preserved tag on ListServers and GetServer.
	h.resolver.setTier(serverID, entitlements.TierMach2)

	w = doTagReq(t, h.router, http.MethodGet, "/api/v1/servers", nil, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	listServers = mustSliceField(t, parseBodyMap(t, w), "servers")
	firstSrv, ok = listServers[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, entitlements.TierMach2, firstSrv["server_tier"])
	reListTag := mustMapField(t, firstSrv, "server_tag")
	assert.Equal(t, "Café", reListTag["text"])
	assert.Equal(t, "gem", reListTag["icon"])
	assert.Equal(t, "violet", reListTag["color"])

	w = doTagReq(t, h.router, http.MethodGet, "/api/v1/servers/"+serverID, nil, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	getSrv = mustMapField(t, parseBodyMap(t, w), "server")
	assert.Equal(t, entitlements.TierMach2, getSrv["server_tier"])
	reGetTag := mustMapField(t, getSrv, "server_tag")
	assert.Equal(t, "Café", reGetTag["text"])
	assert.Equal(t, "gem", reGetTag["icon"])
	assert.Equal(t, "violet", reGetTag["color"])

	// 7. Clearing tag (server_tag: null) while downgraded succeeds and wipes DB columns.
	h.resolver.setTier(serverID, entitlements.TierGroundspeed)
	w = doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID,
		`{"name":"Cleared While Downgraded","server_tag":null}`, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	txt, ic, col = readDBServerTag(t, h.ts.DB, serverID)
	assert.False(t, txt.Valid)
	assert.False(t, ic.Valid)
	assert.False(t, col.Valid)

	h.resolver.setTier(serverID, entitlements.TierMach2)
	w = doTagReq(t, h.router, http.MethodGet, "/api/v1/servers/"+serverID, nil, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	clearedVal, hasCleared := mustMapField(t, parseBodyMap(t, w), "server")["server_tag"]
	require.True(t, hasCleared)
	assert.Nil(t, clearedVal)
}

func TestUpdateServer_ServerTag_RBACEnforced(t *testing.T) {
	h := setupServerTagHarness(t)
	owner := h.ts.CreateTestUser(t, "tagrbacowner")
	member := h.ts.CreateTestUser(t, "tagrbacmember")
	serverID := h.ts.CreateTestServer(t, owner.ID, "RBAC Server")
	h.ts.AddMemberToServer(t, serverID, member.ID, "member")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	w := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "RBAC Server",
		"server_tag": map[string]any{
			"text":  "APEX",
			"icon":  "shield",
			"color": "cobalt",
		},
	}, member.AccessToken)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	txt, ic, col := readDBServerTag(t, h.ts.DB, serverID)
	assert.False(t, txt.Valid)
	assert.False(t, ic.Valid)
	assert.False(t, col.Valid)
}

func TestUpdateServer_ServerTag_MFAEnforced(t *testing.T) {
	h := setupServerTagHarness(t)
	env := &mfaEnv{ts: h.ts}
	owner := h.ts.CreateTestUser(t, "tagmfaowner")
	serverID := h.ts.CreateTestServer(t, owner.ID, "MFA Tag Server")
	enrollMFATOTP(t, env, owner.ID)
	setMFAFlag(t, env, serverID, true)

	// 1. On a downgraded MFA-enforcing server, mfa_required must precede server_tag_mach2
	// so unconfirmed callers cannot probe stored-tag state or bypass the gate.
	h.resolver.setTier(serverID, entitlements.TierGroundspeed)
	w := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "MFA Tag Server",
		"server_tag": map[string]any{
			"text":  "APEX",
			"icon":  "shield",
			"color": "cobalt",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	body := parseBodyMap(t, w)
	assert.Equal(t, true, body["mfa_required"])
	assert.NotContains(t, body, "code")

	// 2. With a valid mfa_code on the downgraded enforcing server, the tier check
	// rejects with server_tag_mach2, rolls back the transaction (backup code stays unspent),
	// and writes nothing.
	w = doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name":     "MFA Tag Server",
		"mfa_code": mfaBackupCode,
		"server_tag": map[string]any{
			"text":  "APEX",
			"icon":  "shield",
			"color": "cobalt",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	body = parseBodyMap(t, w)
	assert.Equal(t, "server_tag_mach2", body["code"])
	assert.False(t, backupCodeSpent(t, env, owner.ID), "rolled-back tier denial must not spend backup code")

	// 3. On a Mach 2 MFA-enforcing server, setting a server tag requires mfa_code.
	h.resolver.setTier(serverID, entitlements.TierMach2)
	w = doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "MFA Tag Server",
		"server_tag": map[string]any{
			"text":  "APEX",
			"icon":  "shield",
			"color": "cobalt",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Equal(t, true, parseBodyMap(t, w)["mfa_required"])

	// 4. Retrying with valid mfa_code succeeds, persists the tag, and spends the backup code.
	w = doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name":     "MFA Tag Server",
		"mfa_code": mfaBackupCode,
		"server_tag": map[string]any{
			"text":  "APEX",
			"icon":  "shield",
			"color": "cobalt",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.True(t, backupCodeSpent(t, env, owner.ID))
	txt, ic, col := readDBServerTag(t, h.ts.DB, serverID)
	assert.Equal(t, sql.NullString{String: "APEX", Valid: true}, txt)
	assert.Equal(t, sql.NullString{String: "shield", Valid: true}, ic)
	assert.Equal(t, sql.NullString{String: "cobalt", Valid: true}, col)

	// 5. Clearing server_tag to null within the same session's grace window succeeds.
	w = doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID,
		`{"name":"MFA Tag Server","server_tag":null}`, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	txt, ic, col = readDBServerTag(t, h.ts.DB, serverID)
	assert.False(t, txt.Valid)
	assert.False(t, ic.Valid)
	assert.False(t, col.Valid)
}

func TestUpdateServer_ServerTag_AllowlistedReservedText(t *testing.T) {
	h := setupServerTagHarness(t)
	owner := h.ts.CreateTestUser(t, "tagallowowner")
	serverID := h.ts.CreateTestServer(t, owner.ID, "Concord Voice")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	// Non-allowlisted server is refused with 400 server_tag_reserved.
	w := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID,
		`{"name":"Concord Voice","server_tag":{"text":"CNCRD","icon":"shield","color":"cobalt"}}`, owner.AccessToken)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.Equal(t, "server_tag_reserved", parseBodyMap(t, w)["code"])

	// Allowlist the server.
	_, err := h.ts.DB.Exec(`
		INSERT INTO server_reserved_term_allowlist (server_id, reason, granted_by)
		VALUES ($1, 'Official Concord Voice server', 'test-admin')
	`, serverID)
	require.NoError(t, err)

	// Allowlisted Mach 2+ server can set "CNCRD".
	w = doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID,
		`{"name":"Concord Voice","server_tag":{"text":"CNCRD","icon":"shield","color":"cobalt"}}`, owner.AccessToken)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	txt, ic, col := readDBServerTag(t, h.ts.DB, serverID)
	assert.Equal(t, "CNCRD", txt.String)
	assert.Equal(t, "shield", ic.String)
	assert.Equal(t, "cobalt", col.String)
}
