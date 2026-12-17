package invites_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// Once the owner's erasure is queued, the server's invites stop working, so
// no one joins a server the final erasure step deletes unconfirmed. Both
// invite previews agree with the join, so a preview cannot tell the queued
// erasure apart from an invalid invite.
func TestJoinServerRefusedOnceOwnerErasureQueued(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "joinerasedown")
	joiner := ts.CreateTestUser(t, "joinerasedjoin")
	serverID := ts.CreateTestServer(t, owner.ID, "Erasing Owner Server")
	code := createInvite(t, ts, serverID, owner.AccessToken)
	info := func() int {
		return ts.DoRequest("GET", invitesPath+code, nil, testhelpers.AuthHeaders(joiner.AccessToken)).Code
	}
	preview := func() string {
		return ts.DoRequest("GET", invitesPath+code+invitePreviewSuffix, nil, nil).Body.String()
	}

	require.Equal(t, http.StatusOK, info(), "the invite is valid before the erasure")
	require.NotContains(t, preview(), `"valid":false`)
	_, err := testhelpers.AdminDB(t).Exec(`INSERT INTO account_erasure_jobs (user_id) VALUES ($1)`, owner.ID)
	require.NoError(t, err)

	assert.Equal(t, http.StatusNotFound, info())
	assert.JSONEq(t, `{"valid":false}`, preview())
	w := ts.DoRequest("POST", pathInvitesJoin, map[string]interface{}{"code": code}, testhelpers.AuthHeaders(joiner.AccessToken))
	assert.Equal(t, http.StatusNotFound, w.Code)
	var member bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`, serverID, joiner.ID).Scan(&member))
	assert.False(t, member, "the refused join writes no membership")
}
