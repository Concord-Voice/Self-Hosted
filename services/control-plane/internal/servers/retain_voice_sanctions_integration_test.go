//go:build integration

package servers_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000212 keeps a server mute, deafen or running timeout when a
// membership row is deleted, except when the server goes too. DELETE
// /servers/:id deletes the servers row, so the cascade reaches every
// membership row with its server already gone: retain must skip them, and the
// kept row of a member who left earlier cascades away with the server.
func TestMigration000212_DeleteServerWithSanctionsSucceeds(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "rsDelOwner")
	muted := ts.CreateTestUser(t, "rsDelMuted")
	timedOut := ts.CreateTestUser(t, "rsDelTimedOut")
	departed := ts.CreateTestUser(t, "rsDelDeparted")
	serverID := ts.CreateTestServer(t, owner.ID, "RetainDelete")
	for _, u := range []testhelpers.TestUser{muted, timedOut, departed} {
		ts.AddMemberToServer(t, serverID, u.ID, "member")
	}
	auth := testhelpers.AuthHeaders(owner.AccessToken)
	voicePath := func(userID, action string) string {
		return fmt.Sprintf("/api/v1/servers/%s/voice/%s/%s", serverID, userID, action)
	}

	w := ts.DoRequest(http.MethodPost, voicePath(muted.ID, "mute"), nil, auth)
	require.True(t, w.Code >= 200 && w.Code < 300, "mute: status %d: %s", w.Code, w.Body.String())
	w = ts.DoRequest(http.MethodPost, voicePath(departed.ID, "deafen"), nil, auth)
	require.True(t, w.Code >= 200 && w.Code < 300, "deafen: status %d: %s", w.Code, w.Body.String())
	w = ts.DoRequest(http.MethodPost, fmt.Sprintf("/api/v1/servers/%s/members/%s/timeout", serverID, timedOut.ID),
		map[string]interface{}{"duration_seconds": 3600}, auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = ts.DoRequest(http.MethodDelete, fmt.Sprintf("/api/v1/servers/%s/members/%s", serverID, departed.ID), nil, auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var kept int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT count(*) FROM departed_server_member_sanctions WHERE server_id = $1`, serverID).Scan(&kept))
	require.Equal(t, 1, kept, "precondition: the kick kept the deafen")

	w = ts.DoRequest(http.MethodDelete, "/api/v1/servers/"+serverID, nil, auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var servers int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM servers WHERE id = $1`, serverID).Scan(&servers))
	require.Zero(t, servers)
	require.NoError(t, ts.DB.QueryRow(
		`SELECT count(*) FROM departed_server_member_sanctions WHERE server_id = $1 OR user_id IN ($2, $3, $4)`,
		serverID, muted.ID, timedOut.ID, departed.ID).Scan(&kept))
	assert.Zero(t, kept, "the server delete must leave no kept row")
}
