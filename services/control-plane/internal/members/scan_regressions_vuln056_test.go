package members_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTimeoutNULReasonVULN056(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "v056owner")
	member := ts.CreateTestUser(t, "v056mem")
	serverID := ts.CreateTestServer(t, owner.ID, "NUL Reason Server")
	ts.AddMemberToServer(t, serverID, member.ID, "member")

	w := ts.DoRequest(http.MethodPost, timeoutPath(serverID, member.ID), map[string]any{
		"duration_seconds": 600,
		"reason":           "bad\x00reason",
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusBadRequest, w.Code, "NUL in timeout reason must return 400, got: %s", w.Body.String())

	var until *time.Time
	require.NoError(t, ts.DB.QueryRow(
		`SELECT timed_out_until FROM server_members WHERE server_id = $1 AND user_id = $2`,
		serverID, member.ID,
	).Scan(&until))
	assert.Nil(t, until, "refused timeout must not modify timed_out_until")

	var auditCount int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM audit_log WHERE server_id = $1 AND action = 'member_timed_out'`,
		serverID,
	).Scan(&auditCount))
	assert.Zero(t, auditCount, "refused timeout must not write an audit row")
}
