package members_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createActiveInviteCode(t *testing.T, ts *testhelpers.TestServer, ownerToken, serverID string) string {
	t.Helper()
	w := ts.DoRequest(http.MethodPost, "/api/v1/servers/"+serverID+"/invites", map[string]any{}, testhelpers.AuthHeaders(ownerToken))
	require.Equal(t, http.StatusCreated, w.Code, "create invite failed: %s", w.Body.String())
	var body struct {
		Invite struct {
			Code string `json:"code"`
		} `json:"invite"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.NotEmpty(t, body.Invite.Code)
	return body.Invite.Code
}

func TestRejoinKeepsTimeoutVULN052(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "v052toowner")
	member := ts.CreateTestUser(t, "v052tomem")
	serverID := ts.CreateTestServer(t, owner.ID, "Timeout Rejoin Server")
	ts.AddMemberToServer(t, serverID, member.ID, "member")

	code := createActiveInviteCode(t, ts, owner.AccessToken, serverID)

	w := ts.DoRequest(http.MethodPost, timeoutPath(serverID, member.ID), map[string]any{
		"duration_seconds": 3600,
		"reason":           "cooldown",
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, "timeout failed: %s", w.Body.String())

	// Leave server.
	w = ts.DoRequest(http.MethodDelete, memberPath(serverID, member.ID), nil, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, "leave failed: %s", w.Body.String())

	// Rejoin via invite.
	w = ts.DoRequest(http.MethodPost, "/api/v1/invites/join", map[string]any{"code": code}, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, "rejoin failed: %s", w.Body.String())

	var until *time.Time
	require.NoError(t, ts.DB.QueryRow(
		`SELECT timed_out_until FROM server_members WHERE server_id = $1 AND user_id = $2`,
		serverID, member.ID,
	).Scan(&until))
	require.NotNil(t, until, "rejoining must preserve the active timeout")
	assert.True(t, until.After(time.Now().UTC()), "restored timeout must remain in the future")
}

func TestSelfLeaveKeepsServerMuteVULN052(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "v052mowner")
	member := ts.CreateTestUser(t, "v052mmem")
	serverID := ts.CreateTestServer(t, owner.ID, "Mute Rejoin Server")
	ts.AddMemberToServer(t, serverID, member.ID, "member")

	code := createActiveInviteCode(t, ts, owner.AccessToken, serverID)

	_, err := ts.DB.Exec(
		`UPDATE server_members SET server_muted = true WHERE server_id = $1 AND user_id = $2`,
		serverID, member.ID,
	)
	require.NoError(t, err)

	// Self-leave server.
	w := ts.DoRequest(http.MethodDelete, memberPath(serverID, member.ID), nil, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, "self-leave failed: %s", w.Body.String())

	// Rejoin via invite.
	w = ts.DoRequest(http.MethodPost, "/api/v1/invites/join", map[string]any{"code": code}, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, "rejoin failed: %s", w.Body.String())

	var muted bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT server_muted FROM server_members WHERE server_id = $1 AND user_id = $2`,
		serverID, member.ID,
	).Scan(&muted))
	assert.True(t, muted, "rejoining after self-leave must preserve server_muted")
}
