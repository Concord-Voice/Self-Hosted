package channels_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCollectionReviewChannelsContinuePastHiddenCandidateWindow proves that a
// full candidate window that is invisible to a member advances safely to the
// next window instead of leaking rows or permanently hiding a later channel.
func TestCollectionReviewChannelsContinuePastHiddenCandidateWindow(t *testing.T) {
	ts, _, serverID := setupWithServer(t)
	member := ts.CreateTestUser(t, "collection-window-member")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)

	var visibleID string
	for position := 0; position <= 100; position++ {
		id := ts.CreateTestChannel(t, serverID, fmt.Sprintf("collection-window-%03d", position))
		_, err := ts.DB.Exec(`UPDATE channels SET position = $1 WHERE id = $2`, position, id)
		require.NoError(t, err)
		if position < 100 {
			ts.CreateChannelOverride(t, id, "user", member.ID, 0, int64(rbac.PermViewTextChannels))
		} else {
			visibleID = id
		}
	}

	path := pathServersPrefix + serverID + pathChannelsSuffix + "?page=v1&limit=1"
	first := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	var firstBody map[string]interface{}
	testhelpers.ParseJSON(t, first, &firstBody)
	channels, ok := firstBody["channels"].([]interface{})
	require.True(t, ok, "channel page must be an array: %v", firstBody)
	assert.Empty(t, channels, "the first candidate window is entirely hidden")
	cursor, ok := firstBody["next_cursor"].(string)
	require.True(t, ok, "hidden candidate window must still provide a continuation: %v", firstBody)

	second := ts.DoRequest(http.MethodGet, path+"&cursor="+cursor, nil, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, second.Code, second.Body.String())
	var secondBody map[string]interface{}
	testhelpers.ParseJSON(t, second, &secondBody)
	rows, ok := secondBody["channels"].([]interface{})
	require.True(t, ok)
	require.Len(t, rows, 1)
	channel, ok := rows[0].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, visibleID, channel["id"])
}

// TestCollectionReviewGroupLegacyOverflowKeepsLastRank accepts the historical
// writer behavior while negotiated writes can enforce the 500-group limit.
func TestCollectionReviewGroupLegacyOverflowKeepsLastRank(t *testing.T) {
	ts, owner, serverID := setupWithServer(t)
	_, err := ts.DB.Exec(`
		INSERT INTO channel_groups (id, server_id, name, position, created_at, updated_at)
		SELECT gen_random_uuid(), $1, 'legacy-' || n, n, NOW(), NOW()
		FROM generate_series(0, 499) AS n`, serverID)
	require.NoError(t, err)

	w := ts.DoRequest(http.MethodPost, groupsPath(serverID), map[string]string{"name": "legacy-overflow"}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var response map[string]interface{}
	testhelpers.ParseJSON(t, w, &response)
	group, ok := response["channel_group"].(map[string]interface{})
	require.True(t, ok, "create response must include the group: %v", response)
	createdID, ok := group["id"].(string)
	require.True(t, ok)

	var position, count int
	require.NoError(t, ts.DB.QueryRow(`SELECT position FROM channel_groups WHERE id = $1`, createdID).Scan(&position))
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM channel_groups WHERE server_id = $1`, serverID).Scan(&count))
	assert.Equal(t, 499, position)
	assert.Equal(t, 501, count)
}
