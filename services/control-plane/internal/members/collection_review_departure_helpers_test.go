package members

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func collectionReviewDepartureUser(t *testing.T, db *sql.DB) string {
	t.Helper()
	id := uuid.NewString()
	_, err := db.Exec(`
		INSERT INTO users (id, email, username, password_hash, age_verified, email_verified)
		VALUES ($1, $2, $3, 'x', TRUE, TRUE)`, id, id+"@test.local", "review_"+id[:8])
	require.NoError(t, err)
	return id
}

func collectionReviewDepartureFixture(t *testing.T, db *sql.DB) (serverID, userID string) {
	t.Helper()
	ownerID := collectionReviewDepartureUser(t, db)
	userID = collectionReviewDepartureUser(t, db)
	serverID = uuid.NewString()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'review departure helpers', $2)`, serverID, ownerID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id, role, joined_at) VALUES ($1, $2, 'member', NOW())`, serverID, userID)
	require.NoError(t, err)
	ordinaryChannelID := uuid.NewString()
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'review departure ordinary', 'voice')`, ordinaryChannelID, serverID)
	require.NoError(t, err)
	temporaryChannelID := uuid.NewString()
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'review departure temporary', 'voice')`, temporaryChannelID, serverID)
	require.NoError(t, err)
	categoryID := uuid.NewString()
	_, err = db.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'review departure group', 0)`, categoryID, serverID)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
		VALUES ($1, $2, 'user', $3, $4, 0, FALSE, NULL, NOW())`,
		uuid.NewString(), ordinaryChannelID, userID, int64(rbac.PermViewVoiceChannels))
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
		VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`,
		uuid.NewString(), temporaryChannelID, userID, int64(rbac.PermViewVoiceChannels))
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, $4, 0)`, uuid.NewString(), categoryID, userID, int64(rbac.PermViewTextChannels))
	require.NoError(t, err)
	return serverID, userID
}

func collectionReviewDepartureRows(t *testing.T, queryer interface{ QueryRow(string, ...any) *sql.Row }, serverID, userID string) int {
	t.Helper()
	var count int
	require.NoError(t, queryer.QueryRow(`
		SELECT COUNT(*)
		FROM channel_permission_overrides o
		JOIN channels c ON c.id = o.channel_id
		WHERE c.server_id = $1 AND o.target_type = 'user' AND o.target_id = $2`, serverID, userID).Scan(&count))
	return count
}

func TestCollectionReviewClearDepartureOverridesTxRollbackPreservesRows(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	serverID, userID := collectionReviewDepartureFixture(t, db)

	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	require.NoError(t, clearDepartureOverridesTx(context.Background(), tx, serverID, userID))
	assert.Zero(t, collectionReviewDepartureRows(t, tx, serverID, userID))
	require.NoError(t, tx.Rollback())
	assert.Equal(t, 2, collectionReviewDepartureRows(t, db, serverID, userID), "rollback must restore ordinary and temporary channel rows")
	var categories int
	require.NoError(t, db.QueryRow(`
		SELECT COUNT(*) FROM category_permission_overrides o
		JOIN channel_groups g ON g.id = o.category_id
		WHERE g.server_id = $1 AND o.target_type = 'user' AND o.target_id = $2`, serverID, userID).Scan(&categories))
	assert.Equal(t, 1, categories, "rollback must restore the category row")
}

func TestCollectionReviewDepartureHelpersReturnTransactionFailures(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	serverID, userID := collectionReviewDepartureFixture(t, db)

	t.Run("clear departure rejects closed transaction without mutation", func(t *testing.T) {
		tx, err := db.BeginTx(context.Background(), nil)
		require.NoError(t, err)
		require.NoError(t, tx.Rollback())
		err = clearDepartureOverridesTx(context.Background(), tx, serverID, userID)
		require.Error(t, err)
		assert.ErrorContains(t, err, "remove departing member move grants")
		assert.Equal(t, 2, collectionReviewDepartureRows(t, db, serverID, userID))
	})

	t.Run("stale grant scan rejects closed transaction", func(t *testing.T) {
		tx, err := db.BeginTx(context.Background(), nil)
		require.NoError(t, err)
		require.NoError(t, tx.Rollback())
		h := &Handler{db: db, log: logger.New("collection-review")}
		fence := memberAuthorityFence{}
		err = h.lockStaleGrantsTx(context.Background(), tx, banFenceRequest{serverID: serverID, targetUserID: userID}, &fence)
		require.Error(t, err)
		assert.ErrorContains(t, err, "read stale move grants")
		assert.Empty(t, fence.channelIDs)
	})
}

func TestCollectionReviewLockStaleGrantsRequiresAuthorityAfterDiscovery(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	serverID, userID := collectionReviewDepartureFixture(t, db)
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })

	h := &Handler{db: db, log: logger.New("collection-review")}
	fence := memberAuthorityFence{}
	err = h.lockStaleGrantsTx(context.Background(), tx, banFenceRequest{serverID: serverID, targetUserID: userID}, &fence)
	require.Error(t, err)
	assert.ErrorContains(t, err, "member authority coordinator unavailable")
	assert.Empty(t, fence.channelIDs, "the helper must not publish a partial fence when authority is absent")
}
