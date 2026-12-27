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

// TestCollectionReviewChannelsPageUsesAuthorizedOrder verifies that hidden
// rows do not create empty pages or change a visible member's continuation.
func TestCollectionReviewChannelsPageUsesAuthorizedOrder(t *testing.T) {
	ts, _, serverID := setupWithServer(t)
	member := ts.CreateTestUser(t, "collection-window-member")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)

	positions := []int{150, 320, 490}
	visible := make([]string, len(positions))
	for i, position := range positions {
		visible[i] = ts.CreateTestChannel(t, serverID, fmt.Sprintf("visible-%d", position))
		_, err := ts.DB.Exec(`UPDATE channels SET position=$1 WHERE id=$2`, position, visible[i])
		require.NoError(t, err)
	}
	path := pathServersPrefix + serverID + pathChannelsSuffix + "?page=v1&limit=2"
	read := func() {
		t.Helper()
		first := collectionReviewChannelPage(t, ts, path, member.AccessToken)
		assert.Equal(t, visible[:2], collectionReviewChannelIDs(t, first))
		cursor := testhelpers.JSONField[string](t, first, "next_cursor")
		require.NotEmpty(t, cursor)

		second := collectionReviewChannelPage(t, ts, path+"&cursor="+cursor, member.AccessToken)
		assert.Equal(t, visible[2:], collectionReviewChannelIDs(t, second))
		assert.Contains(t, second, "next_cursor")
		assert.Nil(t, second["next_cursor"])
	}
	read()
	// Fill every gap and the tail without changing the visible keys.
	fillHiddenChannels(t, ts, serverID, member.ID, 497)
	read()

	legacy := ts.DoRequest(http.MethodGet, pathServersPrefix+serverID+pathChannelsSuffix, nil, testhelpers.AuthHeaders(member.AccessToken))
	require.Equal(t, http.StatusOK, legacy.Code, legacy.Body.String())
	var legacyBody map[string]interface{}
	testhelpers.ParseJSON(t, legacy, &legacyBody)
	assert.Equal(t, visible, collectionReviewChannelIDs(t, legacyBody))
	_, hasCursor := legacyBody["next_cursor"]
	assert.False(t, hasCursor, "the legacy route must retain its original unpaged envelope")
}

func TestCollectionReviewAllHiddenChannelPageTerminates(t *testing.T) {
	ts, _, serverID := setupWithServer(t)
	member := ts.CreateTestUser(t, "collection-hidden-terminal")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	fillHiddenChannels(t, ts, serverID, member.ID, 500)

	body := collectionReviewChannelPage(t, ts, pathServersPrefix+serverID+pathChannelsSuffix+"?page=v1&limit=20", member.AccessToken)
	assert.Empty(t, collectionReviewChannelIDs(t, body))
	assert.Contains(t, body, "next_cursor")
	assert.Nil(t, body["next_cursor"], "an all-hidden collection has no authorized continuation")
}

func fillHiddenChannels(t *testing.T, ts *testhelpers.TestServer, serverID, memberID string, want int64) {
	t.Helper()
	result, err := ts.DB.Exec(`
        WITH added AS (
            INSERT INTO channels (server_id, name, type, position)
            SELECT $1, 'hidden-' || n, 'text', n
            FROM generate_series(0, 499) AS n
            WHERE NOT EXISTS (SELECT 1 FROM channels WHERE server_id=$1 AND position=n)
            RETURNING id
        )
        INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny)
        SELECT id, 'user', $2, 0, $3 FROM added`, serverID, memberID, int64(rbac.PermViewTextChannels))
	require.NoError(t, err)
	added, err := result.RowsAffected()
	require.NoError(t, err)
	require.Equal(t, want, added)
}

func collectionReviewChannelPage(t *testing.T, ts *testhelpers.TestServer, path, token string) map[string]interface{} {
	t.Helper()
	w := ts.DoRequest(http.MethodGet, path, nil, testhelpers.AuthHeaders(token))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body map[string]interface{}
	testhelpers.ParseJSON(t, w, &body)
	return body
}

func collectionReviewChannelIDs(t *testing.T, body map[string]interface{}) []string {
	t.Helper()
	rows := testhelpers.JSONField[[]interface{}](t, body, "channels")
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		channel, ok := row.(map[string]interface{})
		require.True(t, ok, "channel item must be an object: %v", row)
		ids = append(ids, testhelpers.JSONField[string](t, channel, "id"))
	}
	return ids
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
