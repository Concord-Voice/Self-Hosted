package channels_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fullSizeWrap is as long as a real wrap: RSA-4096 output is 512 bytes.
func fullSizeWrap() string { return base64.StdEncoding.EncodeToString(make([]byte, 512)) }

// createFullGroup creates a group DM at the participant cap through the API.
func createFullGroup(t *testing.T, ts *testhelpers.TestServer) (convID string, members []testhelpers.TestUser) {
	t.Helper()
	members = make([]testhelpers.TestUser, dmlimits.MaxGroupParticipants)
	for i := range members {
		members[i] = ts.CreateTestUser(t, fmt.Sprintf("fullgroup%d", i))
	}
	otherIDs := make([]string, 0, len(members)-1)
	for _, m := range members[1:] {
		ts.CreateFriendship(t, members[0].ID, m.ID, "accepted")
		otherIDs = append(otherIDs, m.ID)
	}
	w := ts.DoRequest(http.MethodPost, "/api/v1/dm/conversations/group",
		map[string]interface{}{"user_ids": otherIDs}, testhelpers.AuthHeaders(members[0].AccessToken))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var body struct {
		Conversation struct {
			ID           string        `json:"id"`
			Participants []interface{} `json:"participants"`
		} `json:"conversation"`
	}
	testhelpers.ParseJSON(t, w, &body)
	require.Len(t, body.Conversation.Participants, dmlimits.MaxGroupParticipants)
	return body.Conversation.ID, members
}

func countDMKeys(t *testing.T, ts *testhelpers.TestServer, convID string, version int) (n int) {
	t.Helper()
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM dm_channel_keys WHERE conversation_id = $1 AND key_version = $2`,
		convID, version).Scan(&n))
	return n
}

// A group at the cap must be able to do everything a small one can: one holder
// answers every other member's pending request in one POST, the key rotates
// with one wrap per participant, a member leaves, and the group is deleted.
func TestFullGroupDMKeyLifecycle(t *testing.T) {
	ts := setupTS(t)
	convID, members := createFullGroup(t, ts)
	holder := members[0]
	headers := testhelpers.AuthHeaders(holder.AccessToken)
	ts.SeedDMKey(t, convID, holder.ID, 1)

	pending := make(map[string]string, len(members)-1)
	for _, m := range members[1:] {
		_, err := ts.DB.Exec(`INSERT INTO dm_pending_key_requests (conversation_id, user_id) VALUES ($1, $2)`, convID, m.ID)
		require.NoError(t, err)
		pending[m.ID] = fullSizeWrap()
	}
	w := ts.DoRequest(http.MethodPost, pathE2EEKeys+convID,
		ts.WithWrappedKeyVersions(t, map[string]interface{}{keyWrappedKeys: pending}), headers)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, dmlimits.MaxGroupParticipants, countDMKeys(t, ts, convID, 1))
	var left int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM dm_pending_key_requests WHERE conversation_id = $1`, convID).Scan(&left))
	assert.Zero(t, left, "one batch must answer every pending request")

	everyone := make(map[string]string, len(members))
	for _, m := range members {
		everyone[m.ID] = fullSizeWrap()
	}
	w = ts.DoRequest(http.MethodPost, pathDMConversationsPrefix+convID+pathRotateKey,
		ts.WithWrappedKeyVersions(t, map[string]interface{}{keyWrappedKeys: everyone, "key_version": 2}), headers)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, dmlimits.MaxGroupParticipants, countDMKeys(t, ts, convID, 2))

	w = ts.DoRequest(http.MethodDelete, pathDMConversationsPrefix+convID+"/members/"+members[1].ID, nil, headers)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	w = ts.DoRequest(http.MethodPost, "/api/v1/auth/step-up/password",
		map[string]string{"current_password": testhelpers.TestAuthPlaintext, "purpose": string(stepup.PurposeDMGroupDelete)}, headers)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var minted map[string]interface{}
	testhelpers.ParseJSON(t, w, &minted)
	w = ts.DoRequest(http.MethodDelete, pathDMConversationsPrefix+convID,
		map[string]string{"step_up_token": testhelpers.JSONField[string](t, minted, "step_up_token")}, headers)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

// A client reads one public key per participant to re-key a group, so the
// lookup limit must cover a few membership changes in a row at the cap.
func TestPublicKeyLimitCoversConsecutiveFullGroupRekeys(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "pkbudget")
	path := "/api/v1/users/" + user.ID + "/public-key"
	for i := range 3 * dmlimits.MaxGroupParticipants {
		w := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(user.AccessToken))
		require.NotEqual(t, http.StatusTooManyRequests, w.Code, "lookup %d", i+1)
	}
	w := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(user.AccessToken))
	assert.Equal(t, http.StatusTooManyRequests, w.Code, "the lookup must stay limited")
}
