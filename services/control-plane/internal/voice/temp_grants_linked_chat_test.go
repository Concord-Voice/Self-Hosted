//go:build integration

package voice_test

// #467 L8: a temporary move grant counts for the voice channel's linked chat,
// so removing it revokes the chat key of a member who no longer sees the voice
// channel (spec §6.8). A member who still sees it keeps the chat key.

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	gorillaWS "github.com/gorilla/websocket"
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

// tgHiddenVoiceWithChat builds a server whose @all role shows no voice channel,
// a voice channel with its linked chat, and a plain @all member.
func tgHiddenVoiceWithChat(t *testing.T, ts *testhelpers.TestServer, prefix string) (serverID, voiceID, chatID string, mover testhelpers.TestUser) {
	t.Helper()
	owner := ts.CreateTestUser(t, prefix+"_owner")
	mover = ts.CreateTestUser(t, prefix+"_mover")
	serverID = ts.CreateTestServer(t, owner.ID, "TempGrant "+prefix)
	ts.AddMemberToServer(t, serverID, mover.ID, roleMember)
	_, err := ts.DB.Exec(
		`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE server_id = $1 AND is_default = TRUE`,
		serverID, int64(rbac.PermViewVoiceChannels))
	require.NoError(t, err)
	voiceID = ts.CreateVoiceChannel(t, serverID, "voice-"+prefix)
	chatID = tgCreateLinkedChat(t, ts, serverID, voiceID)
	return serverID, voiceID, chatID, mover
}

// tgAssertChatKeyRevoked asserts the member's chat key and pending request are
// gone and the chat recorded exactly one system revocation.
func tgAssertChatKeyRevoked(t *testing.T, ts *testhelpers.TestServer, chatID, userID string) {
	t.Helper()
	assert.False(t, tgChannelKeyExists(t, ts.DB, chatID, userID), "the member's wrapped chat key is purged")
	assert.False(t, tgPendingKeyRequestExists(t, ts.DB, chatID, userID), "the member's pending chat key request is purged")
	assert.Equal(t, 1, tgKeyRevocationCount(t, ts.DB, chatID), "the chat records one key revocation")
	assert.False(t, tgLatestRevokedBy(t, ts.DB, chatID).Valid, "a system cleanup records revoked_by NULL")
}

// TestTempGrant_MovedMemberCanReadChat: a member the voice channel hides can
// read its linked chat once a move grant brings them in.
func TestTempGrant_MovedMemberCanReadChat(t *testing.T) {
	ts := setupTS(t)
	mgr := newTempGrantManager(t, ts)
	resolver := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
	ctx := context.Background()
	serverID, voiceID, chatID, mover := tgHiddenVoiceWithChat(t, ts, "tg_chat_read")

	before, err := resolver.HasPermission(ctx, serverID, mover.ID, chatID, rbac.PermViewTextChannels)
	require.NoError(t, err)
	require.False(t, before, "precondition: the hidden member cannot read the chat")

	require.NoError(t, mgr.Grant(ctx, serverID, voiceID, mover.ID))
	after, err := resolver.HasPermission(ctx, serverID, mover.ID, chatID, rbac.PermViewTextChannels)
	require.NoError(t, err)
	assert.True(t, after, "the move grant opens the linked chat to the moved member")
}

// TestTempGrantRevoke_KeepsChatKeyWhenStillVisible: a member who sees the voice
// channel through a role keeps the chat key when their move grant is removed.
func TestTempGrantRevoke_KeepsChatKeyWhenStillVisible(t *testing.T) {
	ts := setupTS(t)
	mgr := newTempGrantManager(t, ts)
	ctx := context.Background()
	serverID, voiceID, chatID, mover := tgHiddenVoiceWithChat(t, ts, "tg_chat_keep")
	seerRoleID := ts.CreateTestRole(t, serverID, "voice-seer", 1, int64(rbac.PermViewVoiceChannels))
	ts.AssignRoleToUser(t, serverID, mover.ID, seerRoleID)

	require.NoError(t, mgr.Grant(ctx, serverID, voiceID, mover.ID))
	tgSeedChannelKey(t, ts.DB, chatID, mover.ID)
	tgSeedPendingKeyRequest(t, ts.DB, chatID, mover.ID)

	require.NoError(t, mgr.Revoke(ctx, serverID, voiceID, mover.ID, tgActorSystem))
	assert.False(t, tempOverrideExists(t, ts.DB, voiceID, mover.ID), "the grant is removed")
	assert.Equal(t, 1, tgKeyRevocationCount(t, ts.DB, voiceID), "the voice channel still rotates")
	assert.True(t, tgChannelKeyExists(t, ts.DB, chatID, mover.ID), "the chat key stays")
	assert.True(t, tgPendingKeyRequestExists(t, ts.DB, chatID, mover.ID), "the pending chat key request stays")
	assert.Zero(t, tgKeyRevocationCount(t, ts.DB, chatID), "no chat revocation row is written")
}

// TestTempGrantFencedRevoke_RevokesChatKey: when the grant commit
// acknowledgement is lost, the exact-fence recovery removes the grant and
// revokes the chat key too.
func TestTempGrantFencedRevoke_RevokesChatKey(t *testing.T) {
	ts := setupTS(t)
	mgr := newTempGrantManager(t, ts)
	serverID, voiceID, chatID, mover := tgHiddenVoiceWithChat(t, ts, "tg_chat_fence")
	tgSeedChannelKey(t, ts.DB, chatID, mover.ID)
	tgSeedPendingKeyRequest(t, ts.DB, chatID, mover.ID)

	ackLoss := errors.New("temporary grant commit acknowledgement lost")
	mgr.SetGrantCommitForTest(func(tx *sql.Tx) error {
		require.NoError(t, tx.Commit()) // The durable grant is real.
		return ackLoss
	})
	err := mgr.Grant(context.Background(), serverID, voiceID, mover.ID)
	require.ErrorIs(t, err, ackLoss)

	assert.False(t, tempOverrideExists(t, ts.DB, voiceID, mover.ID), "the fenced recovery removes the grant")
	assert.Equal(t, 1, tgKeyRevocationCount(t, ts.DB, voiceID), "the voice channel rotates once")
	tgAssertChatKeyRevoked(t, ts, chatID, mover.ID)
}

// tgReadAccessRevoked reads conn for up to window and returns the channel IDs
// of every channel_access_revoked frame seen. With stopAfter > 0 it returns as
// soon as that many distinct channels were seen. Only the deadline may end a
// window: any other read error means the observer was closed and observed
// nothing.
func tgReadAccessRevoked(t *testing.T, conn *gorillaWS.Conn, window time.Duration, stopAfter int) map[string]bool {
	t.Helper()
	seen := map[string]bool{}
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(window)))
	for {
		var envelope voiceWireEnvelope
		if err := conn.ReadJSON(&envelope); err != nil {
			var netErr net.Error
			require.Truef(t, errors.As(err, &netErr) && netErr.Timeout(), "observer closed early: %v", err)
			return seen
		}
		if envelope.Type != "channel_access_revoked" {
			continue
		}
		if id, ok := envelope.Data["channel_id"].(string); ok {
			seen[id] = true
		}
		if stopAfter > 0 && len(seen) >= stopAfter {
			return seen
		}
	}
}

// tgConnectQuietObserver connects the user's socket and waits until it is
// ready, so the window that follows holds only the cleanup's own frames.
func tgConnectQuietObserver(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser) *gorillaWS.Conn {
	t.Helper()
	conn := connectVoiceWireClient(t, ts, user)
	// The ready probe can complete while the initial voice snapshot is still
	// being authorized. Wait for its counts frame before revoking access so
	// the observer sees the live revocation after bootstrap.
	waitForVoiceWireType(t, conn, "server_voice_counts")
	synchronizeVoiceWireClient(t, conn)
	return conn
}

// TestTerminalCleanup_RevokesChatKey: a voice.left terminal cleanup removes the
// move grant of a participant the voice channel hides, revokes the chat key,
// and announces channel_access_revoked for the voice channel and its chat to
// that member only.
func TestTerminalCleanup_RevokesChatKey(t *testing.T) {
	ts := setupTS(t)
	sub := newTestSubscriber(ts)
	serverID, voiceID, chatID, mover := tgHiddenVoiceWithChat(t, ts, "tg_chat_term")
	bystander := ts.CreateTestUser(t, "tg_chat_term_bystander")
	ts.AddMemberToServer(t, serverID, bystander.ID, roleMember)

	seedTempGrant(t, ts, serverID, voiceID, mover.ID)
	insertVoiceParticipant(t, ts.DB, voiceID, mover.ID)
	tgSeedChannelKey(t, ts.DB, chatID, mover.ID)
	tgSeedPendingKeyRequest(t, ts.DB, chatID, mover.ID)
	moverConn := tgConnectQuietObserver(t, ts, mover)
	bystanderConn := tgConnectQuietObserver(t, ts, bystander)

	sub.HandleLeft(mustJSON(t, map[string]interface{}{
		"channelId": voiceID, "userId": mover.ID, "timestamp": "2026-06-15T00:00:00Z",
	}))

	assert.False(t, voiceParticipantExists(t, ts.DB, voiceID, mover.ID), "the participant row is removed")
	assert.False(t, tempOverrideExists(t, ts.DB, voiceID, mover.ID), "the move grant is removed")
	assert.Equal(t, 1, tgKeyRevocationCount(t, ts.DB, voiceID), "the voice channel rotates once")
	tgAssertChatKeyRevoked(t, ts, chatID, mover.ID)

	revoked := tgReadAccessRevoked(t, moverConn, 3*time.Second, 2)
	assert.True(t, revoked[voiceID], "the mover is told the voice channel was revoked")
	assert.True(t, revoked[chatID], "the mover is told the linked chat was revoked")
	assert.Empty(t, tgReadAccessRevoked(t, bystanderConn, 500*time.Millisecond, 0),
		"another member receives no access-revoked frame")
}

// TestStaleParticipantCleanup_RevokesChatKey: the stale-participant reconciler
// reaps participants holding a move grant. The member the voice channel hides
// loses the chat key, pending request and chat access, and is told so; a member
// who sees the voice channel through a role keeps the chat key.
func TestStaleParticipantCleanup_RevokesChatKey(t *testing.T) {
	ts := setupTS(t)
	sub := newTestSubscriber(ts)
	serverID, voiceID, chatID, mover := tgHiddenVoiceWithChat(t, ts, "tg_chat_stale")
	control := ts.CreateTestUser(t, "tg_chat_stale_control")
	ts.AddMemberToServer(t, serverID, control.ID, roleMember)
	seerRoleID := ts.CreateTestRole(t, serverID, "voice-seer", 1, int64(rbac.PermViewVoiceChannels))
	ts.AssignRoleToUser(t, serverID, control.ID, seerRoleID)

	for _, u := range []testhelpers.TestUser{mover, control} {
		seedTempGrant(t, ts, serverID, voiceID, u.ID)
		insertVoiceParticipant(t, ts.DB, voiceID, u.ID)
		tgSeedChannelKey(t, ts.DB, chatID, u.ID)
	}
	tgSeedPendingKeyRequest(t, ts.DB, chatID, mover.ID)
	// A fresh grant survives the grant-to-join grace; a legacy NULL one does not.
	_, err := ts.DB.Exec(`UPDATE channel_permission_overrides SET granted_at = NULL
		WHERE channel_id = $1 AND is_temporary = TRUE`, voiceID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE voice_participants SET lifecycle_observed_at = $1 WHERE channel_id = $2`,
		time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), voiceID)
	require.NoError(t, err)
	moverConn := tgConnectQuietObserver(t, ts, mover)
	controlConn := tgConnectQuietObserver(t, ts, control)

	sub.CompleteServerVoiceCleanupGraceForTest()
	removed, err := sub.ReconcileStaleServerVoiceParticipants(context.Background(), 10)
	require.NoError(t, err)
	require.Equal(t, 2, removed, "both stale participants are reaped")

	assert.False(t, tempOverrideExists(t, ts.DB, voiceID, mover.ID), "the mover's grant is removed")
	assert.False(t, tgChannelKeyExists(t, ts.DB, chatID, mover.ID), "the mover's wrapped chat key is purged")
	assert.False(t, tgPendingKeyRequestExists(t, ts.DB, chatID, mover.ID), "the mover's pending chat key request is purged")
	assert.True(t, tgChannelKeyExists(t, ts.DB, chatID, control.ID), "the member who still sees the voice channel keeps the chat key")
	assert.Equal(t, 1, tgKeyRevocationCount(t, ts.DB, chatID), "only the mover's loss rotates the chat")
	assert.False(t, tgLatestRevokedBy(t, ts.DB, chatID).Valid, "a system cleanup records revoked_by NULL")
	assert.Equal(t, 2, tgKeyRevocationCount(t, ts.DB, voiceID), "each removed grant rotates the voice channel")

	revoked := tgReadAccessRevoked(t, moverConn, 3*time.Second, 2)
	assert.True(t, revoked[voiceID], "the mover is told the voice channel was revoked")
	assert.True(t, revoked[chatID], "the mover is told the linked chat was revoked")
	controlRevoked := tgReadAccessRevoked(t, controlConn, 3*time.Second, 0)
	assert.True(t, controlRevoked[voiceID], "positive control: the control member is told about the voice channel")
	assert.False(t, controlRevoked[chatID], "the control member is not told the chat was revoked")
}
