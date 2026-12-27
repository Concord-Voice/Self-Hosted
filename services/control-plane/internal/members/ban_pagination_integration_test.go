package members_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The negotiated reader must preserve the legacy bare array while a cursor
// traversal sees each ban exactly once, including a timestamp tie.
func TestListBansNegotiatedPageTraversalPreservesLegacyShape(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "banpageowner")
	serverID := ts.CreateTestServer(t, owner.ID, "Ban Page Server")
	for i := 0; i < 3; i++ {
		banned := ts.CreateTestUser(t, fmt.Sprintf("banpage%d", i))
		_, err := ts.DB.Exec(`INSERT INTO server_bans (server_id, user_id, banned_by, reason) VALUES ($1, $2, $3, $4)`, serverID, banned.ID, owner.ID, fmt.Sprintf("reason %d", i))
		require.NoError(t, err)
	}
	// Tie the primary sort value to require the ID tie-breaker rather than
	// relying on the test database's insertion-clock granularity.
	_, err := ts.DB.Exec(`UPDATE server_bans SET created_at = $2 WHERE server_id = $1`, serverID, time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	legacy := ts.DoRequest("GET", bansPath(serverID), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, legacy.Code)
	var legacyRows []map[string]interface{}
	testhelpers.ParseJSON(t, legacy, &legacyRows)
	require.Len(t, legacyRows, 3, "unnegotiated callers keep the bare array")

	cursor := ""
	seen := make([]string, 0, 3)
	for page := 0; page < 3; page++ {
		path := bansPath(serverID) + "?page=v1&limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		w := ts.DoRequest("GET", path, nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code)
		var body map[string]interface{}
		testhelpers.ParseJSON(t, w, &body)
		rows, ok := body["bans"].([]interface{})
		require.True(t, ok, "negotiated response must wrap bans: %v", body)
		for _, raw := range rows {
			row, ok := raw.(map[string]interface{})
			require.True(t, ok, "ban row must be an object: %T", raw)
			id, ok := row["id"].(string)
			require.True(t, ok, "ban row id must be a string: %v", row)
			seen = append(seen, id)
		}
		next, present := body["next_cursor"]
		if !present || next == nil {
			break
		}
		cursor, ok = next.(string)
		require.True(t, ok)
		require.NotEmpty(t, cursor)
	}
	require.Len(t, seen, 3)
	assert.Len(t, uniqueStrings(seen), len(seen), "a tied-row traversal must not duplicate a ban")

	bad := ts.DoRequest("GET", bansPath(serverID)+"?page=v1&cursor=forged", nil, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusBadRequest, bad.Code)
}

func uniqueStrings(values []string) map[string]struct{} {
	unique := make(map[string]struct{}, len(values))
	for _, value := range values {
		unique[value] = struct{}{}
	}
	return unique
}
