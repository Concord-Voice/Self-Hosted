package channels_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// Every channel-key path must treat a member denied channel VIEW
// like a caller who has never heard of the channel. These tests pin the unified
// fetch and the epoch validator against that rule.

// denyViewForUser writes a user-level text VIEW deny on channelID and clears the
// permission cache, which the direct-DB override helper does not do.
func denyViewForUser(t *testing.T, ts *testhelpers.TestServer, serverID, channelID, userID string) {
	t.Helper()
	ts.CreateChannelOverride(t, channelID, "user", userID, 0, int64(rbac.PermViewTextChannels))
	require.NoError(t, rbac.NewPermissionCache(ts.Redis).InvalidateServer(context.Background(), serverID))
}

func TestGetUnifiedKeys_HiddenChannelMatchesUnknownContext(t *testing.T) {
	ts, owner, serverID, channelID := setupEncryptedChannel(t)
	denied := ts.CreateTestUser(t, "unifiedhiddendenied")
	ts.AddMemberToServer(t, serverID, denied.ID, roleMember)
	allowed := ts.CreateTestUser(t, "unifiedhiddenallowed")
	ts.AddMemberToServer(t, serverID, allowed.ID, roleMember)

	// Both members hold a key while they still have VIEW, so the VIEW gate is the
	// only thing that can explain a difference from an unknown context.
	dist := ts.DoRequest("POST", pathE2EEKeys+channelID, ts.WithWrappedKeyVersions(t, map[string]interface{}{
		keyWrappedKeys: map[string]string{
			denied.ID:  testhelpers.ValidCiphertext(),
			allowed.ID: testhelpers.ValidCiphertext(),
		},
	}), testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, dist.Code, dist.Body.String())
	denyViewForUser(t, ts, serverID, channelID, denied.ID)

	hidden := ts.DoRequest("GET", pathE2EEKeys+channelID, nil, testhelpers.AuthHeaders(denied.AccessToken))
	unknown := ts.DoRequest("GET", pathE2EEKeys+uuid.NewString(), nil, testhelpers.AuthHeaders(denied.AccessToken))

	assert.Equal(t, unknown.Code, hidden.Code, "status must match an unknown context")
	assert.NotEqual(t, http.StatusOK, hidden.Code, "a denied member must not receive keys")
	assert.Equal(t, unknown.Body.Bytes(), hidden.Body.Bytes(), "body bytes must match an unknown context")
	hiddenHeaders, unknownHeaders := hidden.Header().Clone(), unknown.Header().Clone()
	// Date, the request id and the rate-limit remainder differ on every request.
	// The rate-limit reset is now plus Redis's whole-second TTL, so two requests
	// either side of a second boundary get values one second apart.
	for _, name := range []string{"Date", "X-Request-Id", "X-Ratelimit-Remaining", "X-Ratelimit-Reset"} {
		hiddenHeaders.Del(name)
		unknownHeaders.Del(name)
	}
	assert.Equal(t, unknownHeaders, hiddenHeaders, "response headers must match an unknown context")

	assert.Equal(t, 0, rowCount(t, ts,
		`SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`, channelID, denied.ID),
		"a denied fetch must not enroll a pending request")

	control := ts.DoRequest("GET", pathE2EEKeys+channelID, nil, testhelpers.AuthHeaders(allowed.AccessToken))
	assert.Equal(t, http.StatusOK, control.Code, "a member with VIEW still fetches the key; body: %s", control.Body.String())
}

func TestValidateEpochs_HiddenChannelOnlyAccessLost(t *testing.T) {
	ts, owner, serverID, channelID := setupEncryptedChannel(t)
	denied := ts.CreateTestUser(t, "epochhiddendenied")
	ts.AddMemberToServer(t, serverID, denied.ID, roleMember)
	allowed := ts.CreateTestUser(t, "epochhiddenallowed")
	ts.AddMemberToServer(t, serverID, allowed.ID, roleMember)

	_, err := ts.DB.Exec(`INSERT INTO key_revocations (
			channel_id, revoked_epoch, successor_epoch, reason, revoked_by, rotation_distributor_id
		) VALUES ($1, 1, 2, 'member_removal', $2, $2)`, channelID, owner.ID)
	require.NoError(t, err)
	denyViewForUser(t, ts, serverID, channelID, denied.ID)

	random := uuid.NewString()
	w := ts.DoRequest("POST", pathValidateEpochs, map[string]interface{}{
		"epochs": map[string]int{channelID: 1, random: 1},
	}, testhelpers.AuthHeaders(denied.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var body struct {
		Revocations []map[string]interface{} `json:"revocations"`
		AccessLost  []string                 `json:"access_lost"`
	}
	testhelpers.ParseJSON(t, w, &body)
	assert.ElementsMatch(t, []string{channelID, random}, body.AccessLost,
		"the hidden channel and the unknown id are reported identically")
	assert.Empty(t, body.Revocations, "a denied member gets no revocation entry")
	for _, field := range []string{"revoked_epoch", "successor_epoch", "reason"} {
		assert.NotContains(t, w.Body.String(), field, "response must not carry %s for a hidden channel", field)
	}

	control := ts.DoRequest("POST", pathValidateEpochs, map[string]interface{}{
		"epochs": map[string]int{strings.ToUpper(channelID): 1},
	}, testhelpers.AuthHeaders(allowed.AccessToken))
	require.Equal(t, http.StatusOK, control.Code, control.Body.String())
	var controlBody struct {
		Revocations []map[string]interface{} `json:"revocations"`
		AccessLost  []string                 `json:"access_lost"`
	}
	testhelpers.ParseJSON(t, control, &controlBody)
	assert.Empty(t, controlBody.AccessLost, "a member with VIEW keeps access")
	require.Len(t, controlBody.Revocations, 1, "a member with VIEW gets the revocation entry")
	assert.Equal(t, channelID, controlBody.Revocations[0]["channel_id"])
	assert.EqualValues(t, 1, controlBody.Revocations[0]["revoked_epoch"])
}

// plantPendingRequest writes a pending row straight into the table, the state a
// denied requester could have left behind before this fix.
func plantPendingRequest(t *testing.T, ts *testhelpers.TestServer, channelID, userID string) string {
	t.Helper()
	var id string
	require.NoError(t, ts.DB.QueryRow(
		`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2) RETURNING id`,
		channelID, userID).Scan(&id))
	return id
}

func TestPendingKeys_PlantedDeniedRequesterHidden(t *testing.T) {
	ts, owner, serverID, channelID := setupEncryptedChannel(t)
	denied := ts.CreateTestUser(t, "plantedpendingdenied")
	ts.AddMemberToServer(t, serverID, denied.ID, roleMember)
	allowed := ts.CreateTestUser(t, "plantedpendingallowed")
	ts.AddMemberToServer(t, serverID, allowed.ID, roleMember)
	denyViewForUser(t, ts, serverID, channelID, denied.ID)

	plantedDenied := plantPendingRequest(t, ts, channelID, denied.ID)
	plantedAllowed := plantPendingRequest(t, ts, channelID, allowed.ID)

	// The owner holds the channel key and has VIEW, so the queue is theirs to see.
	ids := drainPending(t, ts, owner.AccessToken, 200)
	assert.Contains(t, ids, plantedAllowed, "control: a requester with VIEW is listed")
	assert.NotContains(t, ids, plantedDenied, "a planted row for a denied requester must not be listed")
}

func TestDistributeChannelKeys_PlantedDeniedRequesterSkipped(t *testing.T) {
	ts, owner, serverID, channelID := setupEncryptedChannel(t)
	denied := ts.CreateTestUser(t, "plantedcdenied")
	ts.AddMemberToServer(t, serverID, denied.ID, roleMember)
	allowed := ts.CreateTestUser(t, "plantedcallowed")
	ts.AddMemberToServer(t, serverID, allowed.ID, roleMember)
	denyViewForUser(t, ts, serverID, channelID, denied.ID)
	plantPendingRequest(t, ts, channelID, denied.ID)
	plantPendingRequest(t, ts, channelID, allowed.ID)

	w := ts.DoRequest("POST", pathChannelsPrefix+channelID+pathKeys, ts.WithWrappedKeyVersions(t, map[string]interface{}{
		keyWrappedKeys: map[string]string{
			denied.ID:  testhelpers.ValidCiphertext(),
			allowed.ID: testhelpers.ValidCiphertext(),
		},
	}), testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.Equal(t, 0, rowCount(t, ts,
		`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, channelID, denied.ID),
		"distribution must not wrap a key for a denied requester")
	assert.Equal(t, 1, rowCount(t, ts,
		`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, channelID, allowed.ID),
		"control: a requester with VIEW receives the key")
}
