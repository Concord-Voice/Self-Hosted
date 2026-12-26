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

func insertRoleAt(t *testing.T, ts *testhelpers.TestServer, serverID, name string, pos int, perms rbac.Permission) string {
	t.Helper()
	roleID := uuid.NewString()
	_, err := ts.DB.Exec(
		`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed)
		 VALUES ($1, $2, $3, $4, $5, FALSE, FALSE)`,
		roleID, serverID, name, pos, int64(perms),
	)
	require.NoError(t, err)
	return roleID
}

func assignMemberRole(t *testing.T, ts *testhelpers.TestServer, serverID, userID, roleID string) {
	t.Helper()
	_, err := ts.DB.Exec(
		`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		serverID, userID, roleID,
	)
	require.NoError(t, err)
}

func roleMemberExists(t *testing.T, ts *testhelpers.TestServer, serverID, userID, roleID string) bool {
	t.Helper()
	var exists bool
	require.NoError(t, ts.DB.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM member_roles WHERE server_id = $1 AND user_id = $2 AND role_id = $3)`,
		serverID, userID, roleID,
	).Scan(&exists))
	return exists
}

func TestAssignRole_CategoryAllowOutsideActor_403(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "u1_role_conferral_integration_test@example.com")
	actor := ts.CreateTestUser(t, "u2_role_conferral_integration_test@example.com")
	target := ts.CreateTestUser(t, "u3_role_conferral_integration_test@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "cat-allow-srv")
	ts.AddMemberToServer(t, serverID, actor.ID, "member")
	ts.AddMemberToServer(t, serverID, target.ID, "member")

	actorRole := insertRoleAt(t, ts, serverID, "assigner", 10, rbac.PermManageRolesAssign|rbac.PermViewTextChannels)
	assignMemberRole(t, ts, serverID, actor.ID, actorRole)
	targetRole := insertRoleAt(t, ts, serverID, "cat-mod", 5, 0)

	catID := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'cat', 0)`, catID, serverID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
		 VALUES (gen_random_uuid(), $1, 'role', $2, $3, 0)`,
		catID, targetRole, int64(rbac.PermManageAllMessages),
	)
	require.NoError(t, err)

	w := ts.DoRequest("POST", fmt.Sprintf("/api/v1/servers/%s/members/%s/roles", serverID, target.ID),
		map[string]any{"role_id": targetRole}, testhelpers.AuthHeaders(actor.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "Cannot grant permissions you do not have")
	assert.False(t, roleMemberExists(t, ts, serverID, target.ID, targetRole))
}

func TestUnassignRole_LiftedDenyChecks(t *testing.T) {
	t.Run("self removal lifting channel deny actor lacks is 403", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		owner := ts.CreateTestUser(t, "u4_role_conferral_integration_test@example.com")
		actor := ts.CreateTestUser(t, "u5_role_conferral_integration_test@example.com")
		serverID := ts.CreateTestServer(t, owner.ID, "self-deny-srv")
		ts.AddMemberToServer(t, serverID, actor.ID, "member")
		chID := ts.CreateTestChannel(t, serverID, "general")

		actorRole := insertRoleAt(t, ts, serverID, "assigner", 10, rbac.PermManageRolesAssign|rbac.PermViewTextChannels|rbac.PermManageAllMessages)
		mutedRole := insertRoleAt(t, ts, serverID, "muted", 5, 0)
		assignMemberRole(t, ts, serverID, actor.ID, actorRole)
		assignMemberRole(t, ts, serverID, actor.ID, mutedRole)

		_, err := ts.DB.Exec(
			`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
			 VALUES (gen_random_uuid(), $1, 'role', $2, 0, $3)`,
			chID, mutedRole, int64(rbac.PermManageAllMessages),
		)
		require.NoError(t, err)

		w := ts.DoRequest("DELETE", fmt.Sprintf("/api/v1/servers/%s/members/%s/roles/%s", serverID, actor.ID, mutedRole),
			nil, testhelpers.AuthHeaders(actor.AccessToken))
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.True(t, roleMemberExists(t, ts, serverID, actor.ID, mutedRole))
	})

	t.Run("other member removal lifting channel deny actor lacks is 403", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		owner := ts.CreateTestUser(t, "u6_role_conferral_integration_test@example.com")
		actor := ts.CreateTestUser(t, "u7_role_conferral_integration_test@example.com")
		target := ts.CreateTestUser(t, "u8_role_conferral_integration_test@example.com")
		serverID := ts.CreateTestServer(t, owner.ID, "other-deny-srv")
		ts.AddMemberToServer(t, serverID, actor.ID, "member")
		ts.AddMemberToServer(t, serverID, target.ID, "member")
		chID := ts.CreateTestChannel(t, serverID, "general")

		actorRole := insertRoleAt(t, ts, serverID, "assigner", 10, rbac.PermManageRolesAssign|rbac.PermViewTextChannels)
		mutedRole := insertRoleAt(t, ts, serverID, "muted", 5, 0)
		assignMemberRole(t, ts, serverID, actor.ID, actorRole)
		assignMemberRole(t, ts, serverID, target.ID, mutedRole)

		_, err := ts.DB.Exec(
			`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
			 VALUES (gen_random_uuid(), $1, 'role', $2, 0, $3)`,
			chID, mutedRole, int64(rbac.PermManageAllMessages),
		)
		require.NoError(t, err)

		w := ts.DoRequest("DELETE", fmt.Sprintf("/api/v1/servers/%s/members/%s/roles/%s", serverID, target.ID, mutedRole),
			nil, testhelpers.AuthHeaders(actor.AccessToken))
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.True(t, roleMemberExists(t, ts, serverID, target.ID, mutedRole))
	})

	t.Run("removal when actor holds bit in channel is 200", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		owner := ts.CreateTestUser(t, "u9_role_conferral_integration_test@example.com")
		actor := ts.CreateTestUser(t, "u10_role_conferral_integration_test@example.com")
		target := ts.CreateTestUser(t, "u11_role_conferral_integration_test@example.com")
		serverID := ts.CreateTestServer(t, owner.ID, "ok-deny-srv")
		ts.AddMemberToServer(t, serverID, actor.ID, "member")
		ts.AddMemberToServer(t, serverID, target.ID, "member")
		chID := ts.CreateTestChannel(t, serverID, "general")

		actorRole := insertRoleAt(t, ts, serverID, "assigner", 10, rbac.PermManageRolesAssign|rbac.PermViewTextChannels|rbac.PermManageAllMessages)
		mutedRole := insertRoleAt(t, ts, serverID, "muted", 5, 0)
		assignMemberRole(t, ts, serverID, actor.ID, actorRole)
		assignMemberRole(t, ts, serverID, target.ID, mutedRole)

		_, err := ts.DB.Exec(
			`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
			 VALUES (gen_random_uuid(), $1, 'role', $2, 0, $3)`,
			chID, mutedRole, int64(rbac.PermManageAllMessages),
		)
		require.NoError(t, err)

		w := ts.DoRequest("DELETE", fmt.Sprintf("/api/v1/servers/%s/members/%s/roles/%s", serverID, target.ID, mutedRole),
			nil, testhelpers.AuthHeaders(actor.AccessToken))
		assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.False(t, roleMemberExists(t, ts, serverID, target.ID, mutedRole))
	})

	t.Run("unenrolled owner on enforcing server lifting dangerous deny requires enrollment", func(t *testing.T) {
		ts := testhelpers.SetupTestServer(t)
		owner := ts.CreateTestUser(t, "u12_role_conferral_integration_test@example.com")
		target := ts.CreateTestUser(t, "u13_role_conferral_integration_test@example.com")
		serverID := ts.CreateTestServer(t, owner.ID, "rs4-unassign-srv")
		ts.AddMemberToServer(t, serverID, target.ID, "member")
		chID := ts.CreateTestChannel(t, serverID, "general")

		_, err := ts.DB.Exec(`UPDATE servers SET enforce_mfa_dangerous_actions = TRUE WHERE id = $1`, serverID)
		require.NoError(t, err)

		dangerousRole := insertRoleAt(t, ts, serverID, "ban-deny", 5, 0)
		safeRole := insertRoleAt(t, ts, serverID, "send-deny", 4, 0)
		assignMemberRole(t, ts, serverID, target.ID, dangerousRole)
		assignMemberRole(t, ts, serverID, target.ID, safeRole)

		_, err = ts.DB.Exec(
			`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
			 VALUES (gen_random_uuid(), $1, 'role', $2, 0, $3),
			        (gen_random_uuid(), $1, 'role', $4, 0, $5)`,
			chID, dangerousRole, int64(rbac.PermManageChannels), safeRole, int64(rbac.PermSendMessages),
		)
		require.NoError(t, err)

		w := ts.DoRequest("DELETE", fmt.Sprintf("/api/v1/servers/%s/members/%s/roles/%s", serverID, target.ID, dangerousRole),
			nil, testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "mfa_enrollment_required")
		assert.True(t, roleMemberExists(t, ts, serverID, target.ID, dangerousRole))

		w2 := ts.DoRequest("DELETE", fmt.Sprintf("/api/v1/servers/%s/members/%s/roles/%s", serverID, target.ID, safeRole),
			nil, testhelpers.AuthHeaders(owner.AccessToken))
		assert.Equal(t, http.StatusOK, w2.Code, w2.Body.String())
		assert.False(t, roleMemberExists(t, ts, serverID, target.ID, safeRole))
	})
}

func TestDeleteRole_LiftedDenyZeroHolders_403(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "u14_role_conferral_integration_test@example.com")
	actor := ts.CreateTestUser(t, "u15_role_conferral_integration_test@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "del-deny-srv")
	ts.AddMemberToServer(t, serverID, actor.ID, "member")
	chID := ts.CreateTestChannel(t, serverID, "general")

	actorRole := insertRoleAt(t, ts, serverID, "manager", 10, rbac.PermManageRoles|rbac.PermViewTextChannels)
	denyRole := insertRoleAt(t, ts, serverID, "muted", 5, 0)
	assignMemberRole(t, ts, serverID, actor.ID, actorRole)

	_, err := ts.DB.Exec(
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES (gen_random_uuid(), $1, 'role', $2, 0, $3)`,
		chID, denyRole, int64(rbac.PermManageAllMessages),
	)
	require.NoError(t, err)

	w := ts.DoRequest("DELETE", fmt.Sprintf("/api/v1/servers/%s/roles/%s", serverID, denyRole),
		nil, testhelpers.AuthHeaders(actor.AccessToken))
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	var exists bool
	require.NoError(t, ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM roles WHERE id = $1)`, denyRole).Scan(&exists))
	assert.True(t, exists)
}

func TestOverrideRoute_ManageChannelsHolderCanLowerDenyThatBindsThem_200(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "u16_role_conferral_integration_test@example.com")
	actor := ts.CreateTestUser(t, "u17_role_conferral_integration_test@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "pin-deny-srv")
	ts.AddMemberToServer(t, serverID, actor.ID, "member")
	chID := ts.CreateTestChannel(t, serverID, "general")

	actorRole := insertRoleAt(t, ts, serverID, "ch-mgr", 10, rbac.PermManageChannels|rbac.PermViewTextChannels|rbac.PermSendMessages)
	assignMemberRole(t, ts, serverID, actor.ID, actorRole)
	_, err := ts.DB.Exec(
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES (gen_random_uuid(), $1, 'role', $2, 0, $3)`,
		chID, actorRole, int64(rbac.PermSendMessages),
	)
	require.NoError(t, err)

	w := ts.DoRequest("PUT", fmt.Sprintf("/api/v1/channels/%s/overrides", chID),
		map[string]any{"target_type": "role", "target_id": actorRole, "allow": "0", "deny": "0"}, testhelpers.AuthHeaders(actor.AccessToken))
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
}
