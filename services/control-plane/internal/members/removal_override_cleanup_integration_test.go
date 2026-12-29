package members_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Departure must remove only the departing member's ordinary override and its
// system-owned move grant. Leaving either row behind can authorize a later
// rejoin; deleting a different member's row would be cross-member corruption.
func TestRemoveMemberCleansOnlyDepartingUserOverridesAndTemporaryGrant(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "removal-clean-owner")
	departing := ts.CreateTestUser(t, "removal-clean-departing")
	remaining := ts.CreateTestUser(t, "removal-clean-remaining")
	serverID := ts.CreateTestServer(t, owner.ID, "Removal Cleanup Server")
	ts.AddMemberToServer(t, serverID, departing.ID, "member")
	ts.AddMemberToServer(t, serverID, remaining.ID, "member")

	ordinaryChannel := ts.CreateVoiceChannel(t, serverID, "ordinary-override")
	temporaryChannel := ts.CreateVoiceChannel(t, serverID, "temporary-grant")
	ts.CreateChannelOverride(t, ordinaryChannel, "user", departing.ID, int64(rbac.PermViewVoiceChannels), 0)
	ts.CreateChannelOverride(t, ordinaryChannel, "user", remaining.ID, int64(rbac.PermViewVoiceChannels), 0)
	_, err := ts.DB.Exec(`
		INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
		VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`,
		uuid.NewString(), temporaryChannel, departing.ID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice))
	require.NoError(t, err)

	w := ts.DoRequest("DELETE", memberPath(serverID, departing.ID), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	countFor := func(userID string) int {
		t.Helper()
		var count int
		err := ts.DB.QueryRow(`
			SELECT COUNT(*)
			FROM channel_permission_overrides o
			JOIN channels c ON c.id = o.channel_id
			WHERE c.server_id = $1 AND o.target_type = 'user' AND o.target_id = $2`, serverID, userID).Scan(&count)
		require.NoError(t, err)
		return count
	}
	assert.Zero(t, countFor(departing.ID), "ordinary rows and move_granted rows are both removed on departure")
	assert.Equal(t, 1, countFor(remaining.ID), "removal must not clean another member's override")
}
