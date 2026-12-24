package ownership_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const bodyRecipientLeft = `{"error":"Target user is no longer a member of this server"}`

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

func confirmErasureFenceTransfer(ts *testhelpers.TestServer, ownerToken, serverID string) *httptest.ResponseRecorder {
	return ts.DoRequest("POST", pathServersPrefix+serverID+pathTransferOwnershipConfirm,
		map[string]interface{}{keyPassword: testhelpers.TestAuthPlaintext}, testhelpers.AuthHeaders(ownerToken))
}

// requireErasureFenceKeptOwner checks that the server still belongs to its
// owner and that its latest transfer is still pending, as it is when the
// recipient has left.
func requireErasureFenceKeptOwner(t *testing.T, ts *testhelpers.TestServer, serverID, ownerID string) {
	t.Helper()
	var currentOwner string
	require.NoError(t, ts.DB.QueryRow(`SELECT owner_id FROM servers WHERE id = $1`, serverID).Scan(&currentOwner))
	assert.Equal(t, ownerID, currentOwner)
	var status string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT status FROM ownership_transfers WHERE server_id = $1 ORDER BY requested_at DESC LIMIT 1`, serverID,
	).Scan(&status))
	assert.Equal(t, keyPending, status)
	var ownerRole string
	require.NoError(t, ts.DB.QueryRow(`SELECT role FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, ownerID).Scan(&ownerRole))
	assert.Equal(t, keyOwner, ownerRole)
}

func requireErasureFenceMemberRole(t *testing.T, ts *testhelpers.TestServer, serverID, userID string) {
	t.Helper()
	var role string
	require.NoError(t, ts.DB.QueryRow(`SELECT role FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, userID).Scan(&role))
	assert.Equal(t, keyMember, role)
}

// erasureFencePair is two servers with a pending transfer each: one to a
// member whose erasure is queued, one to a member who has left. Each has its
// own owner so repeated confirms stay inside the per-user rate limit.
type erasureFencePair struct {
	erasingOwnerID, erasingOwnerToken string
	leftOwnerID, leftOwnerToken       string
	erasingServer, leftServer         string
	erasingUserID, leaverUserID       string
}

func setupErasureFencePair(t *testing.T, ts *testhelpers.TestServer, suffix string) erasureFencePair {
	t.Helper()
	erasingOwner := ts.CreateTestUser(t, "efpownera"+suffix)
	leftOwner := ts.CreateTestUser(t, "efpownerb"+suffix)
	erasing := ts.CreateTestUser(t, "efperasing"+suffix)
	leaver := ts.CreateTestUser(t, "efpleaver"+suffix)
	p := erasureFencePair{
		erasingOwnerID:    erasingOwner.ID,
		erasingOwnerToken: erasingOwner.AccessToken,
		leftOwnerID:       leftOwner.ID,
		leftOwnerToken:    leftOwner.AccessToken,
		erasingServer:     ts.CreateTestServer(t, erasingOwner.ID, "Erasure Fence Pair A "+suffix),
		leftServer:        ts.CreateTestServer(t, leftOwner.ID, "Erasure Fence Pair B "+suffix),
		erasingUserID:     erasing.ID,
		leaverUserID:      leaver.ID,
	}
	ts.AddMemberToServer(t, p.erasingServer, erasing.ID, keyMember)
	ts.AddMemberToServer(t, p.leftServer, leaver.ID, keyMember)
	initiateErasureFenceTransfer(t, ts, erasingOwner.AccessToken, p.erasingServer, erasing.ID)
	initiateErasureFenceTransfer(t, ts, leftOwner.AccessToken, p.leftServer, leaver.ID)

	_, err := ts.DB.Exec(`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, p.leftServer, leaver.ID)
	require.NoError(t, err)
	queueErasureForTest(t, ts, erasing.ID)
	return p
}

// transferStatusView is what GET transfer-ownership shows, without the values
// that differ between any two transfers (ids and times).
type transferStatusView struct {
	code   int
	keys   []string
	status string
}

func readTransferStatusView(t *testing.T, ts *testhelpers.TestServer, token, serverID string) transferStatusView {
	t.Helper()
	w := ts.DoRequest("GET", pathServersPrefix+serverID+pathTransferOwnership, nil, testhelpers.AuthHeaders(token))
	var body struct {
		Transfer map[string]json.RawMessage `json:"transfer"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	view := transferStatusView{code: w.Code}
	for k := range body.Transfer {
		view.keys = append(view.keys, k)
	}
	sort.Strings(view.keys)
	if raw, ok := body.Transfer[keyStatus]; ok {
		require.NoError(t, json.Unmarshal(raw, &view.status))
	}
	return view
}

func requireSameTransferStatus(t *testing.T, ts *testhelpers.TestServer, p erasureFencePair) {
	t.Helper()
	left := readTransferStatusView(t, ts, p.leftOwnerToken, p.leftServer)
	erased := readTransferStatusView(t, ts, p.erasingOwnerToken, p.erasingServer)
	assert.Equal(t, http.StatusOK, left.code)
	assert.Equal(t, keyPending, left.status)
	assert.Equal(t, left, erased)
}

// A transfer pending when its recipient queues erasure must not complete on
// expiry: the erasure would delete a server the recipient never confirmed
// deleting. The worker treats it exactly as a transfer to a member who left:
// it stays pending, ownership stays put, and every later pass does the same.
func TestExpiredTransferErasingRecipientMatchesLeftRecipient(t *testing.T) {
	ts := setupTS(t)
	p := setupErasureFencePair(t, ts, "1")
	_, err := ts.DB.Exec(
		`UPDATE ownership_transfers SET expires_at = NOW() - INTERVAL '1 hour' WHERE server_id IN ($1, $2) AND status = 'pending'`,
		p.erasingServer, p.leftServer,
	)
	require.NoError(t, err)

	require.NotNil(t, ts.CompleteExpiredTransfers)
	for pass := 0; pass < 2; pass++ {
		ts.CompleteExpiredTransfers(context.Background())

		requireErasureFenceKeptOwner(t, ts, p.leftServer, p.leftOwnerID)
		requireErasureFenceKeptOwner(t, ts, p.erasingServer, p.erasingOwnerID)
		requireErasureFenceMemberRole(t, ts, p.erasingServer, p.erasingUserID)
		requireSameTransferStatus(t, ts, p)
	}
}

// A wrong password gets the same answer whatever the recipient's state, and
// leaves both transfers as they were.
func TestConfirmWrongPasswordErasingRecipientMatchesLeftRecipient(t *testing.T) {
	ts := setupTS(t)
	p := setupErasureFencePair(t, ts, "2")

	wrong := map[string]interface{}{keyPassword: "not-the-password-123"}
	left := ts.DoRequest("POST", pathServersPrefix+p.leftServer+pathTransferOwnershipConfirm, wrong, testhelpers.AuthHeaders(p.leftOwnerToken))
	erased := ts.DoRequest("POST", pathServersPrefix+p.erasingServer+pathTransferOwnershipConfirm, wrong, testhelpers.AuthHeaders(p.erasingOwnerToken))

	assert.Equal(t, http.StatusForbidden, left.Code)
	assert.Equal(t, `{"error":"Invalid password"}`, left.Body.String())
	assert.Equal(t, left.Code, erased.Code)
	assert.Equal(t, left.Body.String(), erased.Body.String())

	requireSameTransferStatus(t, ts, p)
	requireErasureFenceKeptOwner(t, ts, p.erasingServer, p.erasingOwnerID)
}

// A correct confirmation never completes a transfer to an account whose
// erasure is queued, and the owner sees what a member who left produces, on
// the first try and on every retry.
func TestConfirmErasingRecipientMatchesLeftRecipient(t *testing.T) {
	ts := setupTS(t)
	p := setupErasureFencePair(t, ts, "3")

	for attempt := 0; attempt < 2; attempt++ {
		left := confirmErasureFenceTransfer(ts, p.leftOwnerToken, p.leftServer)
		erased := confirmErasureFenceTransfer(ts, p.erasingOwnerToken, p.erasingServer)

		assert.Equal(t, http.StatusConflict, left.Code)
		assert.Equal(t, bodyRecipientLeft, left.Body.String())
		assert.Equal(t, left.Code, erased.Code)
		assert.Equal(t, left.Body.String(), erased.Body.String())

		requireSameTransferStatus(t, ts, p)
		requireErasureFenceKeptOwner(t, ts, p.leftServer, p.leftOwnerID)
		requireErasureFenceKeptOwner(t, ts, p.erasingServer, p.erasingOwnerID)
		requireErasureFenceMemberRole(t, ts, p.erasingServer, p.erasingUserID)
	}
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
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, `{"error":"Target user is not a member of this server"}`, w.Body.String())

	var transfers int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM ownership_transfers WHERE server_id = $1`, serverID).Scan(&transfers))
	assert.Zero(t, transfers)
}

// An owner must not be able to tell a member with a queued erasure from an
// account that is not a member: both get the same status and body.
func TestInitiateTransferErasingRecipientMatchesNonMember(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "erasefenceowner5")
	erasing := ts.CreateTestUser(t, "erasefencemem5")
	outsider := ts.CreateTestUser(t, "erasefenceoutsider5")
	serverID := ts.CreateTestServer(t, owner.ID, "Erasure Fence Non-member Server")
	ts.AddMemberToServer(t, serverID, erasing.ID, keyMember)
	queueErasureForTest(t, ts, erasing.ID)

	initiate := func(targetID string) *httptest.ResponseRecorder {
		return ts.DoRequest("POST", pathServersPrefix+serverID+pathTransferOwnership, map[string]interface{}{
			keyTargetUserID: targetID,
			keyPassword:     testhelpers.TestAuthPlaintext,
		}, testhelpers.AuthHeaders(owner.AccessToken))
	}
	nonMember := initiate(outsider.ID)
	erased := initiate(erasing.ID)

	assert.Equal(t, http.StatusBadRequest, nonMember.Code)
	assert.Equal(t, `{"error":"Target user is not a member of this server"}`, nonMember.Body.String())
	assert.Equal(t, nonMember.Code, erased.Code)
	assert.Equal(t, nonMember.Body.String(), erased.Body.String())
}
