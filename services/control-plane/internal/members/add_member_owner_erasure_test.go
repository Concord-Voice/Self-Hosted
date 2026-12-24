package members_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// Once the owner's erasure is queued, no member can be added to the server
// the final erasure step deletes. The inviter's add before the erasure shows
// the later refusal comes from the fence, not from the inviter's permissions.
func TestAddMemberRefusedOnceOwnerErasureQueued(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "adderasedown")
	inviter := ts.CreateTestUser(t, "adderasedinv")
	before := ts.CreateTestUser(t, "adderasedbefore")
	after := ts.CreateTestUser(t, "adderasedafter")
	serverID := ts.CreateTestServer(t, owner.ID, "Erasing Owner Add Server")
	ts.AddMemberToServer(t, serverID, inviter.ID, "member")
	ts.AssignRoleToUser(t, serverID, inviter.ID, ts.CreateTestRole(t, serverID, "inviter", 10, int64(rbac.PermInvite)))
	add := func(userID string) int {
		return ts.DoRequest("POST", membersPath(serverID), map[string]interface{}{"user_id": userID},
			testhelpers.AuthHeaders(inviter.AccessToken)).Code
	}

	require.Equal(t, http.StatusCreated, add(before.ID), "the inviter can add members")
	_, err := testhelpers.AdminDB(t).Exec(`INSERT INTO account_erasure_jobs (user_id) VALUES ($1)`, owner.ID)
	require.NoError(t, err)

	assert.Equal(t, http.StatusForbidden, add(after.ID))
	var member bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`, serverID, after.ID).Scan(&member))
	assert.False(t, member, "the refused add writes no membership")
}
