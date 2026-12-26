package rbac_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A negotiated audit traversal uses a deterministic ID tie-breaker, while
// offset callers retain their established response shape and semantics.
func TestGetAuditLogNegotiatedPageTraversalPreservesLegacyOffset(t *testing.T) {
	ts, owner, _, serverID := setupOwnerAndMember(t)
	for i := 0; i < 3; i++ {
		createRoleViaAPI(t, ts, serverID, owner.AccessToken, fmt.Sprintf("audit-page-%d", i), 0)
	}
	_, err := ts.DB.Exec(`UPDATE audit_log SET created_at = $2 WHERE server_id = $1`, serverID, time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	legacy := ts.DoRequest("GET", auditLogPath(serverID)+"?limit=2&offset=0", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, legacy.Code)
	var legacyBody map[string]interface{}
	testhelpers.ParseJSON(t, legacy, &legacyBody)
	assert.Equal(t, float64(2), legacyBody["limit"])
	assert.Equal(t, float64(0), legacyBody["offset"])

	cursor := ""
	seen := make([]string, 0, 4)
	for page := 0; page < 8; page++ {
		path := auditLogPath(serverID) + "?page=v1&limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		w := ts.DoRequest("GET", path, nil, testhelpers.AuthHeaders(owner.AccessToken))
		require.Equal(t, http.StatusOK, w.Code)
		var body map[string]interface{}
		testhelpers.ParseJSON(t, w, &body)
		entries, ok := body["entries"].([]interface{})
		require.True(t, ok, "negotiated response must wrap audit entries: %v", body)
		for _, raw := range entries {
			entry, ok := raw.(map[string]interface{})
			require.True(t, ok, "audit entry must be an object: %T", raw)
			id, ok := entry["id"].(string)
			require.True(t, ok, "audit entry id must be a string: %v", entry)
			seen = append(seen, id)
		}
		next := body["next_cursor"]
		if next == nil {
			break
		}
		cursor, ok = next.(string)
		require.True(t, ok)
	}
	require.GreaterOrEqual(t, len(seen), 3)
	assert.Len(t, auditUniqueStrings(seen), len(seen), "a tied-row traversal must not repeat immutable audit entries")

	bad := ts.DoRequest("GET", auditLogPath(serverID)+"?page=v1&cursor=forged", nil, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusBadRequest, bad.Code)
}

func auditUniqueStrings(values []string) map[string]struct{} {
	unique := make(map[string]struct{}, len(values))
	for _, value := range values {
		unique[value] = struct{}{}
	}
	return unique
}

func TestCollectionReviewAuditPageRejectsNegotiatedOffset(t *testing.T) {
	ts, owner, _, serverID := setupOwnerAndMember(t)
	w := ts.DoRequest("GET", auditLogPath(serverID)+"?page=v1&offset=0", nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"Invalid collection page","code":"invalid_page"}`, w.Body.String())
}
