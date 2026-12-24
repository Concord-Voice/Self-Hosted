package servers_test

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

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/activepresence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servers"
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

type stubActivePlanRail struct {
	db *sql.DB
}

func (r *stubActivePlanRail) WithGatedRevocationTx(
	ctx context.Context, _ []uuid.UUID, revoke func() func(), fn func(*sql.Tx) error,
) error {
	if revoke != nil {
		if done := revoke(); done != nil {
			defer done()
		}
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return fn(tx)
}

func (r *stubActivePlanRail) CapturePlansTx(_ context.Context, _ *sql.Tx, _ []activepresence.Plan) error {
	return nil
}

func (r *stubActivePlanRail) CompleteAlreadyGated(_ context.Context, _ *sql.Tx, _ []activepresence.PlanKey) error {
	return nil
}

type serverTagFanoutHarness struct {
	ts         *testhelpers.TestServer
	router     *gin.Engine
	resolver   *stubServerTierResolver
	srvHandler *servers.Handler
}

func setupServerTagFanoutHarness(t *testing.T) *serverTagFanoutHarness {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	log := logger.New("test")
	permCache := rbac.NewPermissionCache(ts.Redis)
	rbacResolver := rbac.NewResolver(ts.DB, permCache, log)
	resolver := newStubServerTierResolver()

	ring, err := mfa.ParseKeyring(strings.Repeat("00", 32), 1, "")
	require.NoError(t, err)
	mfaHandler := mfa.NewHandler(ts.DB, ts.Redis, log, ring, testhelpers.TestJWTSecret, nil, "test")

	srvHandler := servers.NewHandler(ts.DB, log, ts.Hub, rbacResolver, resolver)
	srvHandler.SetRedis(ts.Redis)
	srvHandler.SetMFAVerifier(mfaHandler)
	srvHandler.SetActivePlanRail(&stubActivePlanRail{db: ts.DB})

	entCache := entitlements.NewCacheForInstance(ts.Redis, ts.DB, config.InstanceTypeSaaS)
	usrHandler := users.NewHandler(ts.DB, log, ts.Hub, nil, entCache, nil, nil)
	usrHandler.SetServerTierResolver(resolver)

	r := gin.New()
	protected := r.Group("/api/v1")
	protected.Use(middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil))
	{
		protected.PATCH("/servers/:id", srvHandler.UpdateServer)
		protected.DELETE("/servers/:id", srvHandler.DeleteServer)
		protected.PATCH("/users/me", usrHandler.UpdateMe)
	}

	return &serverTagFanoutHarness{
		ts:         ts,
		router:     r,
		resolver:   resolver,
		srvHandler: srvHandler,
	}
}

func readUserBadgeServerID(t *testing.T, db *sql.DB, userID string) sql.NullString {
	t.Helper()
	var badge sql.NullString
	err := db.QueryRow(`SELECT badge_server_id FROM users WHERE id = $1`, userID).Scan(&badge)
	require.NoError(t, err)
	return badge
}

func setUserBadgeServerID(t *testing.T, db *sql.DB, userID, serverID string) {
	t.Helper()
	_, err := db.Exec(`UPDATE users SET badge_server_id = $1 WHERE id = $2`, serverID, userID)
	require.NoError(t, err)
}

func dialFanoutWS(t *testing.T, ts *testhelpers.TestServer, token string) *websocket.Conn {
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

func readNextProfileUpdatedFor(t *testing.T, conn *websocket.Conn, targetUserID string) map[string]any {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	for {
		var frame map[string]any
		require.NoError(t, conn.ReadJSON(&frame))
		if frame["type"] == "profile_updated" {
			data := mustMapField(t, frame, "data")
			if data["user_id"] == targetUserID {
				return data
			}
		}
	}
}

func TestUpdateServer_ServerTagWearerFanout_EditAndClear(t *testing.T) {
	h := setupServerTagFanoutHarness(t)
	owner := h.ts.CreateTestUser(t, "fanoutown")
	wearer := h.ts.CreateTestUser(t, "fanoutwearer")
	friendObserver := h.ts.CreateTestUser(t, "fanoutobs")
	otherServerWearer := h.ts.CreateTestUser(t, "fanoutother")

	serverID := h.ts.CreateTestServer(t, owner.ID, "Fanout Tag Server")
	h.ts.AddMemberToServer(t, serverID, wearer.ID, "member")
	h.ts.CreateFriendship(t, wearer.ID, friendObserver.ID, "accepted")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	otherServerID := h.ts.CreateTestServer(t, owner.ID, "Unchanged Other Server")
	h.resolver.setTier(otherServerID, entitlements.TierMach2)
	h.ts.AddMemberToServer(t, otherServerID, otherServerWearer.ID, "member")

	// Set initial tag via UpdateServer.
	wInit := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "Fanout Tag Server",
		"server_tag": map[string]any{
			"text":  "APEX",
			"icon":  "shield",
			"color": "cobalt",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, wInit.Code, wInit.Body.String())

	wOtherInit := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+otherServerID, map[string]any{
		"name": "Unchanged Other Server",
		"server_tag": map[string]any{
			"text":  "KEEP",
			"icon":  "gem",
			"color": "sky",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, wOtherInit.Code, wOtherInit.Body.String())

	setUserBadgeServerID(t, h.ts.DB, wearer.ID, serverID)
	setUserBadgeServerID(t, h.ts.DB, otherServerWearer.ID, otherServerID)

	wearerWS := dialFanoutWS(t, h.ts, wearer.AccessToken)
	observerWS := dialFanoutWS(t, h.ts, friendObserver.AccessToken)

	t.Run("editing tag preserves badge_server_id and emits profile_updated with updated server_tag", func(t *testing.T) {
		w := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
			"name": "Fanout Tag Server",
			"server_tag": map[string]any{
				"text":  "CORE",
				"icon":  "crown",
				"color": "violet",
			},
		}, owner.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		kept := readUserBadgeServerID(t, h.ts.DB, wearer.ID)
		require.True(t, kept.Valid)
		assert.Equal(t, serverID, kept.String)

		selfData := readNextProfileUpdatedFor(t, wearerWS, wearer.ID)
		assert.Equal(t, serverID, selfData["badge_server_id"])
		selfTag := mustMapField(t, selfData, "server_tag")
		assert.Equal(t, "CORE", selfTag["text"])

		wsData := readNextProfileUpdatedFor(t, observerWS, wearer.ID)
		assert.Equal(t, wearer.Username, wsData["username"])
		_, peerHasBadge := wsData["badge_server_id"]
		assert.False(t, peerHasBadge, "peer fanout frame must never include badge_server_id")
		tag := mustMapField(t, wsData, "server_tag")
		assert.Equal(t, "CORE", tag["text"])
		assert.Equal(t, "crown", tag["icon"])
		assert.Equal(t, "violet", tag["color"])
	})

	t.Run("explicit null clear wipes wearers badge_server_id and emits profile_updated with null server_tag", func(t *testing.T) {
		w := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, `{"name":"Fanout Tag Server","server_tag":null}`, owner.AccessToken)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		assert.False(t, readUserBadgeServerID(t, h.ts.DB, wearer.ID).Valid, "cleared tag must wipe badge_server_id")

		otherBadge := readUserBadgeServerID(t, h.ts.DB, otherServerWearer.ID)
		require.True(t, otherBadge.Valid)
		assert.Equal(t, otherServerID, otherBadge.String, "wearers of other servers must stay untouched")

		selfData := readNextProfileUpdatedFor(t, wearerWS, wearer.ID)
		selfBadge, selfHasBadge := selfData["badge_server_id"]
		require.True(t, selfHasBadge, "self frame must explicitly carry badge_server_id: null")
		assert.Nil(t, selfBadge)

		wsData := readNextProfileUpdatedFor(t, observerWS, wearer.ID)
		_, peerHasBadge := wsData["badge_server_id"]
		assert.False(t, peerHasBadge, "peer frame must omit badge_server_id on clear")
		rawTag, hasTag := wsData["server_tag"]
		require.True(t, hasTag, "profile_updated must explicitly carry server_tag: null")
		assert.Nil(t, rawTag)
	})
}

func TestDeleteServer_ClearsWearersAndEmitsProfileUpdated(t *testing.T) {
	h := setupServerTagFanoutHarness(t)
	owner := h.ts.CreateTestUser(t, "delfanown")
	wearer := h.ts.CreateTestUser(t, "delfanwearer")
	friendObserver := h.ts.CreateTestUser(t, "delfanobs")
	h.ts.CreateFriendship(t, wearer.ID, friendObserver.ID, "accepted")

	serverID := h.ts.CreateTestServer(t, owner.ID, "Delete Fanout Server")
	h.ts.AddMemberToServer(t, serverID, wearer.ID, "member")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	wTag := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "Delete Fanout Server",
		"server_tag": map[string]any{
			"text":  "GONE",
			"icon":  "flame",
			"color": "ember",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, wTag.Code, wTag.Body.String())

	setUserBadgeServerID(t, h.ts.DB, wearer.ID, serverID)
	observerWS := dialFanoutWS(t, h.ts, friendObserver.AccessToken)

	wDel := doTagReq(t, h.router, http.MethodDelete, "/api/v1/servers/"+serverID, nil, owner.AccessToken)
	require.Equal(t, http.StatusOK, wDel.Code, wDel.Body.String())

	assert.False(t, readUserBadgeServerID(t, h.ts.DB, wearer.ID).Valid, "DeleteServer must clear wearers badge_server_id")

	wsData := readNextProfileUpdatedFor(t, observerWS, wearer.ID)
	assert.Equal(t, wearer.Username, wsData["username"])
	_, peerHasBadge := wsData["badge_server_id"]
	assert.False(t, peerHasBadge, "peer frame must omit badge_server_id on server deletion")
	rawTag, hasTag := wsData["server_tag"]
	require.True(t, hasTag, "profile_updated must explicitly carry server_tag: null on server deletion")
	assert.Nil(t, rawTag)
}

func TestDeleteServer_ConcurrentUpdateMeOptIn_NoDeadlockAndConsistentState(t *testing.T) {
	h := setupServerTagFanoutHarness(t)
	owner := h.ts.CreateTestUser(t, "raceown")
	wearer := h.ts.CreateTestUser(t, "racewearer")

	const rounds = 8
	for i := range rounds {
		serverID := h.ts.CreateTestServer(t, owner.ID, "Concurrent Tag Server")
		h.ts.AddMemberToServer(t, serverID, wearer.ID, "member")
		h.resolver.setTier(serverID, entitlements.TierMach2)

		wTag := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
			"name": "Concurrent Tag Server",
			"server_tag": map[string]any{
				"text":  "RACE",
				"icon":  "zap",
				"color": "amber",
			},
		}, owner.AccessToken)
		require.Equal(t, http.StatusOK, wTag.Code, "round %d tag setup failed: %s", i, wTag.Body.String())

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		var deleteCode int
		var deleteBody string
		var optInCode int
		var optInBody string

		go func() {
			defer wg.Done()
			<-start
			w := doTagReq(t, h.router, http.MethodDelete, "/api/v1/servers/"+serverID, nil, owner.AccessToken)
			deleteCode = w.Code
			deleteBody = w.Body.String()
		}()

		go func() {
			defer wg.Done()
			<-start
			w := doTagReq(t, h.router, http.MethodPatch, "/api/v1/users/me", map[string]any{
				"badge_server_id": serverID,
			}, wearer.AccessToken)
			optInCode = w.Code
			optInBody = w.Body.String()
		}()

		close(start)
		wg.Wait()

		require.Equal(t, http.StatusOK, deleteCode, "round %d DeleteServer unexpected error: %s", i, deleteBody)
		assert.Contains(t, []int{http.StatusOK, http.StatusForbidden}, optInCode,
			"round %d UpdateMe must commit cleanly or reject not_server_member, never deadlock/500: %s", i, optInBody)
		if optInCode == http.StatusForbidden {
			var errBody map[string]any
			require.NoError(t, json.Unmarshal([]byte(optInBody), &errBody))
			assert.Equal(t, "not_server_member", errBody["code"])
		}
		assert.False(t, readUserBadgeServerID(t, h.ts.DB, wearer.ID).Valid,
			"round %d final badge_server_id must be NULL after deleted server cleanup", i)
	}
}

func TestClearAndFetchServerTagWearers_FencedAgainstReconfiguredTag(t *testing.T) {
	h := setupServerTagFanoutHarness(t)
	owner := h.ts.CreateTestUser(t, "fenceown")
	wearer := h.ts.CreateTestUser(t, "fencewearer")

	serverID := h.ts.CreateTestServer(t, owner.ID, "Fenced Tag Server")
	h.ts.AddMemberToServer(t, serverID, wearer.ID, "member")
	h.resolver.setTier(serverID, entitlements.TierMach2)

	// Server has a newly configured tag and the member wears it.
	wTag := doTagReq(t, h.router, http.MethodPatch, "/api/v1/servers/"+serverID, map[string]any{
		"name": "Fenced Tag Server",
		"server_tag": map[string]any{
			"text":  "NEW",
			"icon":  "star",
			"color": "sky",
		},
	}, owner.AccessToken)
	require.Equal(t, http.StatusOK, wTag.Code, wTag.Body.String())
	setUserBadgeServerID(t, h.ts.DB, wearer.ID, serverID)

	// A stale post-commit clear running after a newer UpdateServer configured a tag
	// must be fenced off and preserve the newly valid badge selection.
	cleared, truncated, err := servers.ClearAndFetchServerTagWearersForTest(context.Background(), h.srvHandler, serverID)
	require.NoError(t, err)
	assert.False(t, truncated)
	assert.Empty(t, cleared)

	kept := readUserBadgeServerID(t, h.ts.DB, wearer.ID)
	require.True(t, kept.Valid, "fenced clear must preserve badge_server_id when server currently has a tag")
	assert.Equal(t, serverID, kept.String)

	// A stale post-commit edit fanout carrying an older tag tuple must return 0
	// wearers once the server holds a newer tag, while the current tuple matches.
	staleEdit, truncated, err := servers.FetchEditedServerTagWearersForTest(context.Background(), h.srvHandler, serverID, &models.ServerTag{
		Text:  "OLD",
		Icon:  "shield",
		Color: "cobalt",
	})
	require.NoError(t, err)
	assert.False(t, truncated)
	assert.Empty(t, staleEdit)

	currentEdit, truncated, err := servers.FetchEditedServerTagWearersForTest(context.Background(), h.srvHandler, serverID, &models.ServerTag{
		Text:  "NEW",
		Icon:  "star",
		Color: "sky",
	})
	require.NoError(t, err)
	assert.False(t, truncated)
	require.Len(t, currentEdit, 1)
	assert.Equal(t, wearer.ID, currentEdit[0].ID)

	// Once the tag is actually cleared in DB (tag_text IS NULL), cleanup clears the wearer.
	_, err = h.ts.DB.Exec(`UPDATE servers SET tag_text = NULL, tag_icon = NULL, tag_color = NULL WHERE id = $1`, serverID)
	require.NoError(t, err)

	cleared, truncated, err = servers.ClearAndFetchServerTagWearersForTest(context.Background(), h.srvHandler, serverID)
	require.NoError(t, err)
	assert.False(t, truncated)
	require.Len(t, cleared, 1)
	assert.Equal(t, wearer.ID, cleared[0].ID)
	assert.False(t, readUserBadgeServerID(t, h.ts.DB, wearer.ID).Valid)
}
