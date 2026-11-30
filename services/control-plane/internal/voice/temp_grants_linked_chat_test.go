//go:build integration

package voice_test

// #467 L8: a temporary move grant counts for the voice channel's linked chat,
// so removing it revokes the chat key of a member who no longer sees the voice
// channel (spec §6.8). A member who still sees it keeps the chat key.

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// tgCreateLinkedChat inserts the row createLinkedTextChannel writes for a new
// voice channel and returns the chat's ID.
func tgCreateLinkedChat(t *testing.T, ts *testhelpers.TestServer, serverID, voiceID string) string {
	t.Helper()
	chatID := uuid.NewString()
	_, err := ts.DB.Exec(`
		INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id, position)
		VALUES ($1, $2, 'tg-linked-chat', 'text', $3, 1)`,
		chatID, serverID, voiceID)
	require.NoError(t, err)
	return chatID
}

// TestTempGrantRevoke_RevokesChatKey: removing the move grant of a member the
// voice channel hides purges their wrapped key and pending request for the
// linked chat and records the chat's key revocation. A control member who
// also held a move grant but sees the voice channel through a role keeps the
// chat key, and removing their grant does not rotate the chat.
func TestTempGrantRevoke_RevokesChatKey(t *testing.T) {
	ts := setupTS(t)
	mgr := newTempGrantManager(t, ts)
	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "tg_chat_owner")
	mover := ts.CreateTestUser(t, "tg_chat_mover")
	control := ts.CreateTestUser(t, "tg_chat_control")
	serverID := ts.CreateTestServer(t, owner.ID, "TempGrant Linked Chat")
	ts.AddMemberToServer(t, serverID, mover.ID, roleMember)
	ts.AddMemberToServer(t, serverID, control.ID, roleMember)

	// @all shows no voice channel; the control member sees them through a role.
	_, err := ts.DB.Exec(
		`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE server_id = $1 AND is_default = TRUE`,
		serverID, int64(rbac.PermViewVoiceChannels))
	require.NoError(t, err)
	seerRoleID := ts.CreateTestRole(t, serverID, "voice-seer", 1, int64(rbac.PermViewVoiceChannels))
	ts.AssignRoleToUser(t, serverID, control.ID, seerRoleID)

	voiceID := ts.CreateVoiceChannel(t, serverID, "voice-tg-chat")
	chatID := tgCreateLinkedChat(t, ts, serverID, voiceID)

	chatViewers := func() []string {
		t.Helper()
		ids, err := resolver.FilterVisibleUserIDsForChannelFresh(ctx, serverID, chatID, []string{mover.ID, control.ID})
		require.NoError(t, err)
		return ids
	}
	require.NotContains(t, chatViewers(), mover.ID, "precondition: the mover sees neither the voice channel nor its chat")
	require.Contains(t, chatViewers(), control.ID, "precondition: the control member sees the chat through its role")

	for _, userID := range []string{mover.ID, control.ID} {
		require.NoError(t, mgr.Grant(ctx, serverID, voiceID, userID))
		tgSeedChannelKey(t, ts.DB, chatID, userID)
	}
	tgSeedPendingKeyRequest(t, ts.DB, chatID, mover.ID)
	require.Contains(t, chatViewers(), mover.ID, "precondition: the move grant opens the chat to the mover")

	// The control member still sees the voice channel, so the chat is theirs.
	require.NoError(t, mgr.Revoke(ctx, serverID, voiceID, control.ID, tgActorSystem))
	assert.True(t, tgChannelKeyExists(t, ts.DB, chatID, control.ID),
		"a member who still sees the voice channel keeps the chat key")
	assert.Zero(t, tgKeyRevocationCount(t, ts.DB, chatID),
		"removing a grant from a member who still sees the voice channel does not rotate the chat")

	require.NoError(t, mgr.Revoke(ctx, serverID, voiceID, mover.ID, tgActorSystem))
	assert.NotContains(t, chatViewers(), mover.ID, "the mover loses the chat with the voice channel")
	assert.False(t, tgChannelKeyExists(t, ts.DB, chatID, mover.ID),
		"the mover's wrapped chat key is purged")
	assert.False(t, tgPendingKeyRequestExists(t, ts.DB, chatID, mover.ID),
		"the mover's pending chat key request is purged")
	assert.Equal(t, 1, tgKeyRevocationCount(t, ts.DB, chatID), "the chat records one key revocation")
	assert.False(t, tgLatestRevokedBy(t, ts.DB, chatID).Valid,
		"a system cleanup records the chat revocation with revoked_by NULL")
	assert.True(t, tgChannelKeyExists(t, ts.DB, chatID, control.ID),
		"the control member's chat key survives the mover's revocation")
	assert.Equal(t, 2, tgKeyRevocationCount(t, ts.DB, voiceID), "each removed grant rotates the voice channel")
}
