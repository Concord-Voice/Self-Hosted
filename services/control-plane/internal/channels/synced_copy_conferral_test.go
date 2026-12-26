package channels_test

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

func setupSyncedCopyFixture(t *testing.T) (*testhelpers.TestServer, testhelpers.TestUser, testhelpers.TestUser, string, string, string) {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "u1_synced_copy_conferral_test@example.com")
	actor := ts.CreateTestUser(t, "u2_synced_copy_conferral_test@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "synced-copy-srv")
	ts.AddMemberToServer(t, serverID, actor.ID, "member")

	actorRole := uuid.NewString()
	targetRole := uuid.NewString()
	_, err := ts.DB.Exec(
		`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed)
		 VALUES ($1, $2, 'ch-mgr', 10, $3, FALSE, FALSE),
		        ($4, $2, 'poster', 5, 0, FALSE, FALSE)`,
		actorRole, serverID, int64(rbac.PermManageChannels|rbac.PermViewTextChannels), targetRole,
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, serverID, actor.ID, actorRole)
	require.NoError(t, err)

	catID := uuid.NewString()
	_, err = ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'dest', 0)`, catID, serverID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
		 VALUES (gen_random_uuid(), $1, 'role', $2, $3, 0)`,
		catID, targetRole, int64(rbac.PermManageAllMessages),
	)
	require.NoError(t, err)

	chID := ts.CreateTestChannel(t, serverID, "synced-ch")
	_, err = ts.DB.Exec(`UPDATE channels SET sync_permissions = TRUE WHERE id = $1`, chID)
	require.NoError(t, err)
	return ts, owner, actor, serverID, catID, chID
}

func TestSyncedMove_CopiedAllowOutsideActor_403(t *testing.T) {
	ts, _, actor, _, catID, chID := setupSyncedCopyFixture(t)
	w := ts.DoRequest("PATCH", fmt.Sprintf("/api/v1/channels/%s", chID),
		map[string]any{"name": "synced-ch", "type": "text", "group_id": catID}, testhelpers.AuthHeaders(actor.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "Cannot grant permissions you do not have")
}

func TestReorderIntoSyncedCategory_CopiedAllowOutsideActor_403(t *testing.T) {
	ts, _, actor, serverID, catID, chID := setupSyncedCopyFixture(t)
	w := ts.DoRequest("PUT", fmt.Sprintf("/api/v1/servers/%s/channels/reorder", serverID),
		map[string]any{
			"channels": []map[string]any{
				{"channel_id": chID, "group_id": catID, "position": 0},
			},
		}, testhelpers.AuthHeaders(actor.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "Cannot grant permissions you do not have")
}
