package invites_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createInviteCode(t *testing.T, ts *testhelpers.TestServer, ownerToken, serverID string) string {
	t.Helper()
	w := ts.DoRequest(http.MethodPost, "/api/v1/servers/"+serverID+"/invites", map[string]any{"max_uses": 0},
		testhelpers.AuthHeaders(ownerToken))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var body struct {
		Invite struct {
			Code string `json:"code"`
		} `json:"invite"`
	}
	testhelpers.ParseJSON(t, w, &body)
	require.NotEmpty(t, body.Invite.Code)
	return body.Invite.Code
}

func TestJoinRestoresTombstone(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "restowner")
	member := ts.CreateTestUser(t, "restmember")
	serverID := ts.CreateTestServer(t, owner.ID, "Restore Server")
	code := createInviteCode(t, ts, owner.AccessToken, serverID)

	future := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	_, err := ts.DB.Exec(
		`INSERT INTO server_member_restrictions (server_id, user_id, timed_out_until, server_muted, server_deafened)
		 VALUES ($1, $2, $3, true, true)`,
		serverID, member.ID, future,
	)
	require.NoError(t, err)

	w := ts.DoRequest(http.MethodPost, "/api/v1/invites/join", map[string]string{"code": code},
		testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var gotUntil *time.Time
	var gotMuted, gotDeafened bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT timed_out_until, server_muted, server_deafened FROM server_members WHERE server_id = $1 AND user_id = $2`,
		serverID, member.ID,
	).Scan(&gotUntil, &gotMuted, &gotDeafened))
	require.NotNil(t, gotUntil)
	assert.WithinDuration(t, future, *gotUntil, time.Second)
	assert.True(t, gotMuted)
	assert.True(t, gotDeafened)

	var remaining int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM server_member_restrictions WHERE server_id = $1 AND user_id = $2`,
		serverID, member.ID,
	).Scan(&remaining))
	assert.Zero(t, remaining)
}

func TestJoinDropsExpiredTimeout(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "expjoinowner")
	member := ts.CreateTestUser(t, "expjoinmember")
	serverID := ts.CreateTestServer(t, owner.ID, "Expired Join")
	code := createInviteCode(t, ts, owner.AccessToken, serverID)

	_, err := ts.DB.Exec(
		`INSERT INTO server_member_restrictions (server_id, user_id, timed_out_until, server_muted, server_deafened)
		 VALUES ($1, $2, NOW() - INTERVAL '2 minutes', true, false)`,
		serverID, member.ID,
	)
	require.NoError(t, err)

	w := ts.DoRequest(http.MethodPost, "/api/v1/invites/join", map[string]string{"code": code},
		testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var gotUntil *time.Time
	var gotMuted bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT timed_out_until, server_muted FROM server_members WHERE server_id = $1 AND user_id = $2`,
		serverID, member.ID,
	).Scan(&gotUntil, &gotMuted))
	assert.Nil(t, gotUntil)
	assert.True(t, gotMuted)
}

func TestJoinRetryConsumesNothing(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "retryowner")
	member := ts.CreateTestUser(t, "retrymember")
	serverID := ts.CreateTestServer(t, owner.ID, "Retry Join")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	code := createInviteCode(t, ts, owner.AccessToken, serverID)

	_, err := ts.DB.Exec(
		`INSERT INTO server_member_restrictions (server_id, user_id, server_muted) VALUES ($1, $2, true)`,
		serverID, member.ID,
	)
	require.NoError(t, err)

	w := ts.DoRequest(http.MethodPost, "/api/v1/invites/join", map[string]string{"code": code},
		testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())

	var remaining int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM server_member_restrictions WHERE server_id = $1 AND user_id = $2`,
		serverID, member.ID,
	).Scan(&remaining))
	assert.Equal(t, 1, remaining)
}

func TestLiftOnDepartedMemberIs404(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "liftdepowner")
	departed := ts.CreateTestUser(t, "liftdepuser")
	serverID := ts.CreateTestServer(t, owner.ID, "Lift Departed")
	code := createInviteCode(t, ts, owner.AccessToken, serverID)

	_, err := ts.DB.Exec(
		`INSERT INTO server_member_restrictions (server_id, user_id, server_muted) VALUES ($1, $2, true)`,
		serverID, departed.ID,
	)
	require.NoError(t, err)

	wUnmute := ts.DoRequest(http.MethodDelete, "/api/v1/servers/"+serverID+"/voice/"+departed.ID+"/mute", nil,
		testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusNotFound, wUnmute.Code)

	wTimeout := ts.DoRequest(http.MethodDelete, "/api/v1/servers/"+serverID+"/members/"+departed.ID+"/timeout", nil,
		testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusNotFound, wTimeout.Code)

	// Rejoining must still restore the mute.
	wJoin := ts.DoRequest(http.MethodPost, "/api/v1/invites/join", map[string]string{"code": code},
		testhelpers.AuthHeaders(departed.AccessToken))
	require.Equal(t, http.StatusOK, wJoin.Code, wJoin.Body.String())

	var gotMuted bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT server_muted FROM server_members WHERE server_id = $1 AND user_id = $2`,
		serverID, departed.ID,
	).Scan(&gotMuted))
	assert.True(t, gotMuted)
}

func TestJoinBroadcastsRestoredTimeout(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "bcastowner")
	member := ts.CreateTestUser(t, "bcastmember")
	serverID := ts.CreateTestServer(t, owner.ID, "Broadcast Timeout")
	code := createInviteCode(t, ts, owner.AccessToken, serverID)

	future := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	_, err := ts.DB.Exec(
		`INSERT INTO server_member_restrictions (server_id, user_id, timed_out_until) VALUES ($1, $2, $3)`,
		serverID, member.ID, future,
	)
	require.NoError(t, err)

	wsServer := httptest.NewServer(ts.Router)
	defer wsServer.Close()
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+owner.AccessToken)
	conn, _, dialErr := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(wsServer.URL, "http")+"/api/v1/ws", headers)
	require.NoError(t, dialErr)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	require.NoError(t, conn.WriteJSON(map[string]any{
		"type": "subscribe_server",
		"data": map[string]any{"server_id": serverID},
	}))
	// Barrier: send an invalid subscribe_server so the hub confirms the earlier valid one was processed.
	require.NoError(t, conn.WriteJSON(map[string]any{
		"type": "subscribe_server",
		"data": map[string]any{"server_id": "not-a-uuid"},
	}))
	for {
		_, subMsg, subErr := conn.ReadMessage()
		require.NoError(t, subErr, "did not receive barrier error frame")
		if strings.Contains(string(subMsg), `"type":"error"`) {
			break
		}
	}

	w := ts.DoRequest(http.MethodPost, "/api/v1/invites/join", map[string]string{"code": code},
		testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	for {
		_, msg, readErr := conn.ReadMessage()
		require.NoError(t, readErr, "did not receive member_timeout broadcast after rejoin")
		if strings.Contains(string(msg), `"type":"member_timeout"`) {
			assert.Contains(t, string(msg), `"server_id":"`+serverID+`"`)
			assert.Contains(t, string(msg), `"user_id":"`+member.ID+`"`)
			assert.Contains(t, string(msg), `"timed_out_until":"`+future.Format(time.RFC3339)+`"`)
			return
		}
	}
}
