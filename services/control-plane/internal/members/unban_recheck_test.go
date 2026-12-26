package members_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func TestUnban_RefusedAfterDemotionWithFreshCacheEntry(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "unban_owner@example.com")
	mod := ts.CreateTestUser(t, "unban_mod@example.com")
	banned := ts.CreateTestUser(t, "unban_target@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "unban-recheck-srv")
	ts.AddMemberToServer(t, serverID, mod.ID, "member")

	_, err := ts.DB.Exec(
		`INSERT INTO server_bans (id, server_id, user_id, banned_by, reason) VALUES ($1, $2, $3, $4, 'test')`,
		uuid.NewString(), serverID, banned.ID, owner.ID,
	)
	require.NoError(t, err)

	// Plant a fresh cache entry granting PermBan even though mod holds NO role with PermBan in DB.
	testhelpers.PublishPermissionCache(t, ts.Redis, serverID, mod.ID, "", rbac.PermBan)

	w := ts.DoRequest("DELETE", fmt.Sprintf("/api/v1/servers/%s/bans/%s", serverID, banned.ID),
		nil, testhelpers.AuthHeaders(mod.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	var stillBanned bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM server_bans WHERE server_id = $1 AND user_id = $2)`,
		serverID, banned.ID,
	).Scan(&stillBanned))
	assert.True(t, stillBanned)
}

func TestAddMemberRoute_Absent(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "add_owner@example.com")
	target := ts.CreateTestUser(t, "add_target@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "add-absent-srv")

	w := ts.DoRequest("POST", fmt.Sprintf("/api/v1/servers/%s/members", serverID),
		map[string]any{"user_id": target.ID}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, w.Code, w.Body.String())
}
