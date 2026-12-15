package ownership_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// queueErasureForTest writes the state the erasure request commits: the
// account is disabled for erasure and its job row exists.
func queueErasureForTest(t *testing.T, ts *testhelpers.TestServer, userID string) {
	t.Helper()
	_, err := ts.DB.Exec(`UPDATE users SET disabled = TRUE, disabled_reason = 'account_erasure', disabled_at = NOW() WHERE id = $1`, userID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO account_erasure_jobs (user_id) VALUES ($1)`, userID)
	require.NoError(t, err)
}

func initiateErasureFenceTransfer(t *testing.T, ts *testhelpers.TestServer, ownerToken, serverID, targetID string) {
	t.Helper()
	w := ts.DoRequest("POST", pathServersPrefix+serverID+pathTransferOwnership, map[string]interface{}{
		keyTargetUserID: targetID,
		keyPassword:     testhelpers.TestAuthPlaintext,
	}, testhelpers.AuthHeaders(ownerToken))
	require.Equal(t, http.StatusCreated, w.Code)
}

func requireErasureFenceKeptOwner(t *testing.T, ts *testhelpers.TestServer, serverID, ownerID, targetID string) {
	t.Helper()
	var currentOwner string
	require.NoError(t, ts.DB.QueryRow(`SELECT owner_id FROM servers WHERE id = $1`, serverID).Scan(&currentOwner))
	assert.Equal(t, ownerID, currentOwner)
	var status string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT status FROM ownership_transfers WHERE server_id = $1 ORDER BY requested_at DESC LIMIT 1`, serverID,
	).Scan(&status))
	assert.Equal(t, "cancelled", status)
	var ownerRole, targetRole string
	require.NoError(t, ts.DB.QueryRow(`SELECT role FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, ownerID).Scan(&ownerRole))
	require.NoError(t, ts.DB.QueryRow(`SELECT role FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, targetID).Scan(&targetRole))
	assert.Equal(t, keyOwner, ownerRole)
	assert.Equal(t, keyMember, targetRole)
}

// A transfer pending when its recipient queues erasure must not complete on
// expiry: the erasure would cascade-delete a server the recipient never
// confirmed deleting. The transfer is cancelled and the server stays put.
func TestExpiredTransferToErasingRecipientIsCancelled(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "erasefenceowner1")
	member := ts.CreateTestUser(t, "erasefencemem1")
	serverID := ts.CreateTestServer(t, owner.ID, "Erasure Fence Server")
	ts.AddMemberToServer(t, serverID, member.ID, keyMember)
	initiateErasureFenceTransfer(t, ts, owner.AccessToken, serverID, member.ID)

	queueErasureForTest(t, ts, member.ID)
	_, err := ts.DB.Exec(
		`UPDATE ownership_transfers SET expires_at = NOW() - INTERVAL '1 hour' WHERE server_id = $1 AND status = 'pending'`,
		serverID,
	)
	require.NoError(t, err)

	require.NotNil(t, ts.CompleteExpiredTransfers)
	ts.CompleteExpiredTransfers(context.Background())

	requireErasureFenceKeptOwner(t, ts, serverID, owner.ID, member.ID)
}

// The owner's confirmation takes the same fence as the expiry path.
func TestConfirmTransferToErasingRecipientIsCancelled(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "erasefenceowner2")
	member := ts.CreateTestUser(t, "erasefencemem2")
	serverID := ts.CreateTestServer(t, owner.ID, "Erasure Fence Confirm Server")
	ts.AddMemberToServer(t, serverID, member.ID, keyMember)
	initiateErasureFenceTransfer(t, ts, owner.AccessToken, serverID, member.ID)

	queueErasureForTest(t, ts, member.ID)
	w := ts.DoRequest("POST", pathServersPrefix+serverID+pathTransferOwnershipConfirm,
		map[string]interface{}{keyPassword: testhelpers.TestAuthPlaintext}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusConflict, w.Code)

	requireErasureFenceKeptOwner(t, ts, serverID, owner.ID, member.ID)
}

// A new transfer to an account with a queued erasure is refused.
func TestInitiateTransferToErasingRecipientIsRefused(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "erasefenceowner3")
	member := ts.CreateTestUser(t, "erasefencemem3")
	serverID := ts.CreateTestServer(t, owner.ID, "Erasure Fence Initiate Server")
	ts.AddMemberToServer(t, serverID, member.ID, keyMember)
	queueErasureForTest(t, ts, member.ID)

	w := ts.DoRequest("POST", pathServersPrefix+serverID+pathTransferOwnership, map[string]interface{}{
		keyTargetUserID: member.ID,
		keyPassword:     testhelpers.TestAuthPlaintext,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusConflict, w.Code)

	var transfers int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM ownership_transfers WHERE server_id = $1`, serverID).Scan(&transfers))
	assert.Zero(t, transfers)
}
