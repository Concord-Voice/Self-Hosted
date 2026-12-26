package members_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDirectMemberAddIsNotRouted(t *testing.T) {
	ts := setupTS(t)
	attacker := ts.CreateTestUser(t, "vuln051attacker")
	victim := ts.CreateTestUser(t, "vuln051victim")
	serverID := ts.CreateTestServer(t, attacker.ID, "Forced Add Test")

	// Tighten victim privacy gates to mutual-server only (dm_privacy_level=1 = friends/mutual servers).
	_, err := ts.DB.Exec(
		`INSERT INTO privacy_settings (user_id, dm_privacy_level, allow_friend_requests_from)
		 VALUES ($1, 1, 'mutual_servers')
		 ON CONFLICT (user_id) DO UPDATE
		 SET dm_privacy_level = 1, allow_friend_requests_from = 'mutual_servers'`,
		victim.ID,
	)
	require.NoError(t, err)

	w := ts.DoRequest(http.MethodPost, "/api/v1/servers/"+serverID+"/members",
		map[string]string{"user_id": victim.ID},
		testhelpers.AuthHeaders(attacker.AccessToken))
	assert.False(t, w.Code >= 200 && w.Code < 300, "direct add must not succeed (got %d: %s)", w.Code, w.Body.String())

	var count int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM server_members WHERE server_id = $1 AND user_id = $2`,
		serverID, victim.ID,
	).Scan(&count))
	assert.Zero(t, count, "victim must not be added to server_members")

	// DM and friend request gates must still refuse the attacker.
	dmResp := ts.DoRequest(http.MethodPost, "/api/v1/dm/conversations",
		map[string]string{"user_id": victim.ID},
		testhelpers.AuthHeaders(attacker.AccessToken))
	assert.Equal(t, http.StatusForbidden, dmResp.Code, "DM gate must refuse attacker: %s", dmResp.Body.String())

	frResp := ts.DoRequest(http.MethodPost, "/api/v1/friends/request",
		map[string]string{"username": victim.Username},
		testhelpers.AuthHeaders(attacker.AccessToken))
	assert.Equal(t, http.StatusForbidden, frResp.Code, "friend gate must refuse attacker: %s", frResp.Body.String())
}
