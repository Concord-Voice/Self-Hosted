package privacy_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// eraseConcurrencyLimit bounds how long an erasure and a racing key or
// membership write may take together. A lock-order inversion would surface as
// a deadlock error or as a wait past this bound.
const eraseConcurrencyLimit = 5 * time.Second

func eraseOverHTTP(ts *testhelpers.TestServer, user testhelpers.TestUser) *httptest.ResponseRecorder {
	return ts.DoRequest(http.MethodPost, "/api/v1/privacy/erase-account",
		map[string]interface{}{"password": user.Password, "confirmed_owned_server_ids": []string{}},
		testhelpers.AuthHeaders(user.AccessToken))
}

// seedChannelKeys gives every user a wrapped key for channelID at epoch 1.
func seedChannelKeys(t *testing.T, ts *testhelpers.TestServer, channelID string, users ...testhelpers.TestUser) {
	t.Helper()
	for _, u := range users {
		_, err := ts.DB.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version)
			VALUES ($1, $2, 'wrapped', 1)`, channelID, u.ID)
		require.NoError(t, err)
	}
}

// raceRequests runs first, then second after a start signal, and returns both
// status codes. Either may win the database locks; the test asserts only on
// outcomes every ordering allows.
func raceRequests(t *testing.T, first, second func() int) (int, int) {
	t.Helper()
	firstDone, secondDone := make(chan int, 1), make(chan int, 1)
	started := make(chan struct{})
	go func() { close(started); firstDone <- first() }()
	<-started
	go func() { secondDone <- second() }()
	deadline := time.After(eraseConcurrencyLimit)
	var a, b int
	for i := 0; i < 2; i++ {
		select {
		case a = <-firstDone:
		case b = <-secondDone:
		case <-deadline:
			t.Fatal("erasure and the racing request did not both finish in time")
		}
	}
	return a, b
}

func TestEraseThenSendAtOldServerEpochIsRefused(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "erasefenceowner")
	erased := ts.CreateTestUser(t, "erasefencemember")
	serverID := ts.CreateTestServer(t, owner.ID, "Erase Fence Server")
	ts.AddMemberToServer(t, serverID, erased.ID, "member")
	channelID := ts.CreateTestChannel(t, serverID, "fenced")
	seedChannelKeys(t, ts, channelID, owner, erased)

	w := eraseOverHTTP(ts, erased)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

	w = ts.DoRequest(http.MethodPost, "/api/v1/messages", map[string]interface{}{
		"channel_id":  channelID,
		"content":     testhelpers.ValidCiphertext(),
		"key_version": 1,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	var body map[string]interface{}
	testhelpers.ParseJSON(t, w, &body)
	assert.Equal(t, "epoch_revoked", body["code"])
	assert.Equal(t, float64(2), body["current_epoch"])
}

func TestDeleteAccount_ConcurrentDMClaim_NoDeadlock(t *testing.T) {
	for i := 0; i < 2; i++ {
		erasureFirst := i == 0
		t.Run(fmt.Sprintf("erasure_first=%t", erasureFirst), func(t *testing.T) {
			ts := testhelpers.SetupTestServer(t)
			owner := ts.CreateTestUser(t, "eraseclaimowner")
			member := ts.CreateTestUser(t, "eraseclaimmember")
			erased := ts.CreateTestUser(t, "eraseclaimerased")
			convID := ts.CreateGroupDMConversation(t, owner.ID, member.ID, erased.ID)
			for _, u := range []testhelpers.TestUser{owner, member, erased} {
				ts.SeedDMKey(t, convID, u.ID, 1)
			}
			erase := func() int { return eraseOverHTTP(ts, erased).Code }
			claim := func() int {
				wrapped := map[string]string{}
				for _, u := range []testhelpers.TestUser{owner, member, erased} {
					wrapped[u.ID] = "wrapped-" + u.ID + "-v2"
				}
				return ts.DoRequest(http.MethodPost, "/api/v1/e2ee/keys/"+convID,
					ts.WithWrappedKeyVersions(t, map[string]interface{}{"wrapped_keys": wrapped, "key_version": 2}),
					testhelpers.AuthHeaders(owner.AccessToken)).Code
			}
			var eraseCode, claimCode int
			if erasureFirst {
				eraseCode, claimCode = raceRequests(t, erase, claim)
			} else {
				claimCode, eraseCode = raceRequests(t, claim, erase)
			}
			assert.Equal(t, http.StatusNoContent, eraseCode)
			assert.Less(t, claimCode, http.StatusInternalServerError, "the claim must not fail on a lock conflict")
			var users int
			require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM users WHERE id = $1`, erased.ID).Scan(&users))
			assert.Zero(t, users)
		})
	}
}

func TestDeleteAccount_ConcurrentMemberRemoval_NoDeadlock(t *testing.T) {
	for i := 0; i < 2; i++ {
		erasureFirst := i == 0
		t.Run(fmt.Sprintf("erasure_first=%t", erasureFirst), func(t *testing.T) {
			ts := testhelpers.SetupTestServer(t)
			owner := ts.CreateTestUser(t, "eraseremoveowner")
			removed := ts.CreateTestUser(t, "eraseremovetarget")
			erased := ts.CreateTestUser(t, "eraseremoveerased")
			serverID := ts.CreateTestServer(t, owner.ID, "Erase Remove Server")
			ts.AddMemberToServer(t, serverID, removed.ID, "member")
			ts.AddMemberToServer(t, serverID, erased.ID, "member")
			channelID := ts.CreateTestChannel(t, serverID, "shared")
			seedChannelKeys(t, ts, channelID, owner, removed, erased)

			erase := func() int { return eraseOverHTTP(ts, erased).Code }
			remove := func() int {
				return ts.DoRequest(http.MethodDelete, "/api/v1/servers/"+serverID+"/members/"+removed.ID, nil,
					testhelpers.AuthHeaders(owner.AccessToken)).Code
			}
			var eraseCode, removeCode int
			if erasureFirst {
				eraseCode, removeCode = raceRequests(t, erase, remove)
			} else {
				removeCode, eraseCode = raceRequests(t, remove, erase)
			}
			assert.Equal(t, http.StatusNoContent, eraseCode)
			assert.Equal(t, http.StatusOK, removeCode)
			var members int
			require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_members WHERE server_id = $1`, serverID).Scan(&members))
			assert.Equal(t, 1, members, "only the owner remains")
			var keyRows int
			require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id <> $2`,
				channelID, owner.ID).Scan(&keyRows))
			assert.Zero(t, keyRows, "neither departed member keeps a wrapped key")
		})
	}
}
