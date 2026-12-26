package rbac_test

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

func TestPermissionSyncEnable_CopiedAllowOutsideActor_403(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "u1_permission_sync_conferral_test@example.com")
	actor := ts.CreateTestUser(t, "u2_permission_sync_conferral_test@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "sync-copy-srv")
	ts.AddMemberToServer(t, serverID, actor.ID, "member")

	actorRole := insertRoleAt(t, ts, serverID, "ch-mgr", 10, rbac.PermManageChannels|rbac.PermViewTextChannels)
	targetRole := insertRoleAt(t, ts, serverID, "poster", 5, 0)
	assignMemberRole(t, ts, serverID, actor.ID, actorRole)

	catID := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'cat', 0)`, catID, serverID)
	require.NoError(t, err)
	chID := ts.CreateTestChannel(t, serverID, "general")
	_, err = ts.DB.Exec(`UPDATE channels SET group_id = $1, sync_permissions = FALSE WHERE id = $2`, catID, chID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
		 VALUES (gen_random_uuid(), $1, 'role', $2, $3, 0)`,
		catID, targetRole, int64(rbac.PermManageAllMessages),
	)
	require.NoError(t, err)

	w := ts.DoRequest("PUT", fmt.Sprintf("/api/v1/channels/%s/permission-sync", chID),
		map[string]any{"sync_permissions": true}, testhelpers.AuthHeaders(actor.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "Cannot grant permissions you do not have")

	var synced bool
	require.NoError(t, ts.DB.QueryRow(`SELECT sync_permissions FROM channels WHERE id = $1`, chID).Scan(&synced))
	assert.False(t, synced)

	// Owner (Administrator equivalent) can enable sync.
	wOwner := ts.DoRequest("PUT", fmt.Sprintf("/api/v1/channels/%s/permission-sync", chID),
		map[string]any{"sync_permissions": true}, testhelpers.AuthHeaders(owner.AccessToken))
	assert.Equal(t, http.StatusOK, wOwner.Code, wOwner.Body.String())
}
