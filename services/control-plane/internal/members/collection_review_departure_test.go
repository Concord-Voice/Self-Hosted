package members_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A member departure must remove user-target category overrides as well as the
// ordinary channel entries. Leaving either category row behind would restore
// access if the user later rejoins.
func TestCollectionReviewRemoveMemberCleansCategoryUserOverride(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "review-category-owner")
	departing := ts.CreateTestUser(t, "review-category-departing")
	remaining := ts.CreateTestUser(t, "review-category-remaining")
	serverID := ts.CreateTestServer(t, owner.ID, "Review Category Cleanup")
	ts.AddMemberToServer(t, serverID, departing.ID, "member")
	ts.AddMemberToServer(t, serverID, remaining.ID, "member")

	categoryID := uuid.NewString()
	_, err := ts.DB.Exec(
		`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'review-cleanup', 0)`,
		categoryID, serverID,
	)
	require.NoError(t, err)
	for _, userID := range []string{departing.ID, remaining.ID} {
		_, err := ts.DB.Exec(`
			INSERT INTO category_permission_overrides
				(id, category_id, target_type, target_id, allow, deny)
			VALUES ($1, $2, 'user', $3, $4, 0)`,
			uuid.NewString(), categoryID, userID, int64(rbac.PermViewTextChannels),
		)
		require.NoError(t, err)
	}

	w := ts.DoRequest(http.MethodDelete, memberPath(serverID, departing.ID), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	countFor := func(userID string) int {
		t.Helper()
		var count int
		err := ts.DB.QueryRow(`
			SELECT COUNT(*)
			FROM category_permission_overrides o
			JOIN channel_groups g ON g.id = o.category_id
			WHERE g.server_id = $1 AND o.target_type = 'user' AND o.target_id = $2`, serverID, userID,
		).Scan(&count)
		require.NoError(t, err)
		return count
	}
	assert.Zero(t, countFor(departing.ID), "departure must remove the departing user's category override")
	assert.Equal(t, 1, countFor(remaining.ID), "departure must preserve another member's category override")
}

// A preemptive ban has no membership row, yet a stale move grant can survive
// a prior departure. It must be removed atomically with the durable ban.
func TestCollectionReviewPreemptiveBanCleansStaleTemporaryGrant(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "review-preemptive-owner")
	stranger := ts.CreateTestUser(t, "review-preemptive-stranger")
	serverID := ts.CreateTestServer(t, owner.ID, "Review Preemptive Ban")
	channelID := ts.CreateVoiceChannel(t, serverID, "review-stale-grant")

	_, err := ts.DB.Exec(`
		INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
		VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`,
		uuid.NewString(), channelID, stranger.ID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice),
	)
	require.NoError(t, err)

	w := ts.DoRequest(http.MethodPost, banPath(serverID, stranger.ID), nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var grants, bans, memberships int
	require.NoError(t, ts.DB.QueryRow(`
		SELECT COUNT(*) FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2 AND is_temporary`, channelID, stranger.ID,
	).Scan(&grants))
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM server_bans WHERE server_id = $1 AND user_id = $2`, serverID, stranger.ID,
	).Scan(&bans))
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, stranger.ID,
	).Scan(&memberships))
	assert.Zero(t, grants, "preemptive ban must remove stale temporary grants")
	assert.Equal(t, 1, bans, "preemptive ban must be durable")
	assert.Zero(t, memberships, "preemptive ban must not create membership")
}
