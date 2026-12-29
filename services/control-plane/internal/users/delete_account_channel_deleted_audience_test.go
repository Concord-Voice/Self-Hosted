package users

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNotifyErasureDeletedChannels_PassesViewersToBroadcaster(t *testing.T) {
	svc := NewAccountService(nil, logger.New("test"))
	var gotServer, gotChannel string
	var gotViewers []string
	svc.SetChannelDeletedBroadcaster(func(serverID, channelID string, viewerIDs []string) {
		gotServer = serverID
		gotChannel = channelID
		gotViewers = viewerIDs
	})

	serverID, channelID, viewerID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	svc.notifyErasureDeletedChannels([]erasureServerFence{
		{
			serverID: serverID,
			rotations: []keyrotation.Rotation{
				{
					ServerID:              serverID,
					DeletedChannelIDs:     []string{channelID},
					DeletedChannelViewers: map[string][]string{channelID: {viewerID}},
				},
			},
		},
	})

	assert.Equal(t, serverID, gotServer)
	assert.Equal(t, channelID, gotChannel)
	assert.Equal(t, []string{viewerID}, gotViewers)
}

func TestDeleteIncompleteChannelsTx_SnapshotsOnlyViewers(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	ownerID, viewerID, hiddenID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	for _, u := range []string{ownerID, viewerID, hiddenID} {
		_, err := db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'hash')`,
			u, "era_"+u[:8], "era_"+u[:8]+"@example.com")
		require.NoError(t, err)
	}
	serverID := uuid.NewString()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Erasure Snapshot', $2)`, serverID, ownerID)
	require.NoError(t, err)
	roleID := uuid.NewString()
	_, err = db.Exec(`INSERT INTO roles (id, server_id, name, permissions, is_default) VALUES ($1, $2, 'member', $3, TRUE)`,
		roleID, serverID, channelperm.ViewTextChannels)
	require.NoError(t, err)
	for _, u := range []string{ownerID, viewerID, hiddenID} {
		_, err = db.Exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2)`, serverID, u)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, serverID, u, roleID)
		require.NoError(t, err)
	}
	channelID := uuid.NewString()
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'incomplete', 'text')`, channelID, serverID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny) VALUES ($1, 'user', $2, 0, $3)`,
		channelID, hiddenID, channelperm.ViewTextChannels)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channel_initial_key_distributions (channel_id, creator_id, key_version) VALUES ($1, $2, 1)`,
		channelID, ownerID)
	require.NoError(t, err)

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	deletedIDs, deletedServers, viewers, err := deleteIncompleteChannelsTx(ctx, tx, ownerID, logger.New("test"))
	require.NoError(t, err)
	assert.Equal(t, []string{channelID}, []string(deletedIDs))
	assert.Equal(t, []string{serverID}, []string(deletedServers))
	assert.Contains(t, viewers[channelID], ownerID)
	assert.Contains(t, viewers[channelID], viewerID)
	assert.NotContains(t, viewers[channelID], hiddenID)
}
