package invites_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func TestInviteCreate_RefusedAfterDemotionWithFreshCacheEntry(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "inv_owner@example.com")
	mod := ts.CreateTestUser(t, "inv_mod@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "inv-recheck-srv")
	ts.AddMemberToServer(t, serverID, mod.ID, "member")

	// Demote default role by clearing PermInvite if present so DB lacks PermInvite.
	_, err := ts.DB.Exec(
		`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE server_id = $1`,
		serverID, int64(rbac.PermInvite),
	)
	require.NoError(t, err)

	// Plant a fresh cache entry granting PermInvite.
	testhelpers.PublishPermissionCache(t, ts.Redis, serverID, mod.ID, "", rbac.PermInvite)

	w := ts.DoRequest("POST", fmt.Sprintf("/api/v1/servers/%s/invites", serverID),
		map[string]any{}, testhelpers.AuthHeaders(mod.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	var count int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM server_invites WHERE server_id = $1`, serverID).Scan(&count))
	assert.Equal(t, 0, count)
}
