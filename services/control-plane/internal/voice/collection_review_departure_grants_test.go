package voice_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func collectionReviewGrant(t *testing.T, db *sql.DB, channelID, userID string, temporary bool, reason string) {
	t.Helper()
	_, err := db.Exec(`
		INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
		VALUES ($1, $2, 'user', $3, $4, 0, $5, NULLIF($6, ''), NOW())`,
		uuid.NewString(), channelID, userID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice), temporary, reason,
	)
	require.NoError(t, err)
}

func collectionReviewGrantCount(t *testing.T, queryer interface{ QueryRow(string, ...any) *sql.Row }, channelID, userID string) int {
	t.Helper()
	var count int
	require.NoError(t, queryer.QueryRow(`
		SELECT COUNT(*) FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`, channelID, userID,
	).Scan(&count))
	return count
}

// Membership loss deletes only system-owned move grants for the departed user.
// The surrounding moderation transaction owns the commit, so rollback must leave
// the grants available until the membership change is actually committed.
func TestCollectionReviewDeleteMemberTemporaryGrantsTxScopesAndRollsBack(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "review-grants-owner")
	departing := ts.CreateTestUser(t, "review-grants-departing")
	other := ts.CreateTestUser(t, "review-grants-other")
	serverID := ts.CreateTestServer(t, owner.ID, "Review Grant Cleanup")
	otherServerID := ts.CreateTestServer(t, owner.ID, "Review Other Server")
	matching := ts.CreateVoiceChannel(t, serverID, "review-matching")
	otherUser := ts.CreateVoiceChannel(t, serverID, "review-other-user")
	nonTemporary := ts.CreateVoiceChannel(t, serverID, "review-non-temporary")
	otherServer := ts.CreateVoiceChannel(t, otherServerID, "review-other-server")

	collectionReviewGrant(t, ts.DB, matching, departing.ID, true, "move_granted")
	collectionReviewGrant(t, ts.DB, otherUser, other.ID, true, "move_granted")
	collectionReviewGrant(t, ts.DB, nonTemporary, departing.ID, false, "")
	collectionReviewGrant(t, ts.DB, otherServer, departing.ID, true, "move_granted")

	tx, err := ts.DB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	require.NoError(t, voice.DeleteMemberTemporaryGrantsTx(context.Background(), tx, serverID, departing.ID))
	assert.Zero(t, collectionReviewGrantCount(t, tx, matching, departing.ID))
	assert.Equal(t, 1, collectionReviewGrantCount(t, tx, otherUser, other.ID))
	assert.Equal(t, 1, collectionReviewGrantCount(t, tx, nonTemporary, departing.ID))
	assert.Equal(t, 1, collectionReviewGrantCount(t, tx, otherServer, departing.ID))
	require.NoError(t, tx.Rollback())

	assert.Equal(t, 1, collectionReviewGrantCount(t, ts.DB, matching, departing.ID), "rollback must restore the matching move grant")
	assert.Equal(t, 1, collectionReviewGrantCount(t, ts.DB, otherUser, other.ID))
	assert.Equal(t, 1, collectionReviewGrantCount(t, ts.DB, nonTemporary, departing.ID))
	assert.Equal(t, 1, collectionReviewGrantCount(t, ts.DB, otherServer, departing.ID))

	tx, err = ts.DB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	require.NoError(t, voice.DeleteMemberTemporaryGrantsTx(context.Background(), tx, serverID, departing.ID))
	require.NoError(t, tx.Commit())
	assert.Zero(t, collectionReviewGrantCount(t, ts.DB, matching, departing.ID))
	assert.Equal(t, 1, collectionReviewGrantCount(t, ts.DB, otherUser, other.ID))
	assert.Equal(t, 1, collectionReviewGrantCount(t, ts.DB, nonTemporary, departing.ID))
	assert.Equal(t, 1, collectionReviewGrantCount(t, ts.DB, otherServer, departing.ID))
}
