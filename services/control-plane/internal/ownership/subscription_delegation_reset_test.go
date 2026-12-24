package ownership_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setRoleSubscriptionDelegation(t *testing.T, ts *testhelpers.TestServer, serverID string) {
	t.Helper()
	_, err := ts.DB.Exec(`UPDATE servers SET allow_role_subscription_management = TRUE WHERE id = $1`, serverID)
	require.NoError(t, err)
}

func roleSubscriptionDelegation(t *testing.T, ts *testhelpers.TestServer, serverID string) bool {
	t.Helper()
	var allowed bool
	require.NoError(t, ts.DB.QueryRow(`SELECT allow_role_subscription_management FROM servers WHERE id = $1`, serverID).Scan(&allowed))
	return allowed
}

// The Mach-boost delegation is an owner's grant: neither a completed transfer
// nor its reversal hands it to the incoming owner.
func TestOwnershipChangeResetsRoleSubscriptionDelegation(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "delegown")
	member := ts.CreateTestUser(t, "delegmem")
	serverID := ts.CreateTestServer(t, owner.ID, "Delegation Reset Server")
	ts.AddMemberToServer(t, serverID, member.ID, keyMember)
	setRoleSubscriptionDelegation(t, ts, serverID)

	w := ts.DoRequest("POST", pathServersPrefix+serverID+pathTransferOwnership, map[string]interface{}{
		keyTargetUserID: member.ID,
		keyPassword:     testhelpers.TestAuthPlaintext,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusCreated, w.Code)
	w = ts.DoRequest("POST", pathServersPrefix+serverID+pathTransferOwnershipConfirm, map[string]interface{}{keyPassword: testhelpers.TestAuthPlaintext}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code)

	assert.False(t, roleSubscriptionDelegation(t, ts, serverID), "the new owner does not inherit the previous owner's delegation")

	// The new owner enables it; reversing the transfer returns the server
	// without it.
	setRoleSubscriptionDelegation(t, ts, serverID)
	var reversalToken string
	require.NoError(t, ts.DB.QueryRow(`SELECT reversal_token FROM ownership_transfers WHERE server_id = $1 AND status = 'completed'`, serverID).Scan(&reversalToken))
	w = ts.DoRequest("POST", pathOwnershipReverse+reversalToken, map[string]interface{}{
		keyPassword: testhelpers.TestAuthPlaintext,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code)

	assert.False(t, roleSubscriptionDelegation(t, ts, serverID), "the restored owner does not inherit the interim owner's delegation")
}
