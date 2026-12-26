package rbac_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func TestFilterVisibleUserIDsForChannelsTx_MatchesSingleChannel(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	resolver := rbac.NewResolver(ts.DB, nil, logger.New("test"))
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "batch_view_owner_"+uuid.NewString()[:8]+"@example.com")
	admin := ts.CreateTestUser(t, "batch_view_admin_"+uuid.NewString()[:8]+"@example.com")
	member := ts.CreateTestUser(t, "batch_view_member_"+uuid.NewString()[:8]+"@example.com")
	outsider := ts.CreateTestUser(t, "batch_view_out_"+uuid.NewString()[:8]+"@example.com")

	serverID := ts.CreateTestServer(t, owner.ID, "batch-view-srv")
	ts.AddMemberToServer(t, serverID, admin.ID, "member")
	ts.AddMemberToServer(t, serverID, member.ID, "member")

	adminRole := ts.CreateTestRole(t, serverID, "admin", 10, int64(rbac.PermAdministrator))
	ts.AssignRoleToUser(t, serverID, admin.ID, adminRole)
	memberRole := ts.CreateTestRole(t, serverID, "regular", 1, int64(rbac.PermViewTextChannels))
	ts.AssignRoleToUser(t, serverID, member.ID, memberRole)

	chPublic := ts.CreateTestChannel(t, serverID, "public")
	chDeniedUser := ts.CreateTestChannel(t, serverID, "denied-user")
	chDeniedRole := ts.CreateTestChannel(t, serverID, "denied-role")

	_, err := ts.DB.Exec(
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES (gen_random_uuid(), $1, 'user', $2, 0, $3)`,
		chDeniedUser, member.ID, int64(rbac.PermViewTextChannels),
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES (gen_random_uuid(), $1, 'role', $2, 0, $3)`,
		chDeniedRole, memberRole, int64(rbac.PermViewTextChannels),
	)
	require.NoError(t, err)

	tx, err := ts.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	// Empty input returns empty/nil map without error.
	emptyGot, err := resolver.FilterVisibleUserIDsForChannelsTx(ctx, tx, serverID, nil)
	require.NoError(t, err)
	assert.Empty(t, emptyGot)

	candidates := []string{owner.ID, admin.ID, member.ID, outsider.ID}
	batch := []rbac.ChannelCandidates{
		{ChannelID: chPublic, UserIDs: candidates},
		{ChannelID: chDeniedUser, UserIDs: candidates},
		{ChannelID: chDeniedRole, UserIDs: candidates},
	}

	got, err := resolver.FilterVisibleUserIDsForChannelsTx(ctx, tx, serverID, batch)
	require.NoError(t, err)

	for _, item := range batch {
		want, singleErr := resolver.FilterVisibleUserIDsForChannelTx(ctx, tx, serverID, item.ChannelID, item.UserIDs)
		require.NoError(t, singleErr)
		assert.ElementsMatch(t, want, got[item.ChannelID], "channel %s mismatch", item.ChannelID)
	}
	assert.ElementsMatch(t, []string{owner.ID, admin.ID, member.ID}, got[chPublic])
	assert.ElementsMatch(t, []string{owner.ID, admin.ID}, got[chDeniedUser])
	assert.ElementsMatch(t, []string{owner.ID, admin.ID}, got[chDeniedRole])
}
