//go:build integration

package channels_test

// #467 key-revocation fence (spec §6.7, D6) at the channel and category
// writers in this package. A voice channel's linked chat has no audience of its
// own, so a synced move, a synced reorder and a category delete that take the
// voice channel from a member must take the chat's key too.

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// chatFenceFixture is a server whose @all role lacks View Voice Channels, with
// a voice channel and its linked chat. The control member sees the voice
// channel through a server role. Both members hold a chat key, and the losing
// member a pending request.
type chatFenceFixture struct {
	ts              *testhelpers.TestServer
	owner           testhelpers.TestUser
	member, control testhelpers.TestUser
	serverID        string
	voiceID, chatID string
	viewerRole      string
	res             *rbac.Resolver
	ownerHeaders    http.Header
}

func newChatFenceFixture(t *testing.T) *chatFenceFixture {
	t.Helper()
	ts, owner, serverID := setupWithServer(t)
	member := ts.CreateTestUser(t, "fence-member-"+uuid.NewString()[:6])
	control := ts.CreateTestUser(t, "fence-control-"+uuid.NewString()[:6])
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	ts.AddMemberToServer(t, serverID, control.ID, roleMember)
	_, err := ts.DB.Exec(
		`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE server_id = $1 AND is_default`,
		serverID, int64(rbac.PermViewVoiceChannels))
	require.NoError(t, err)
	f := &chatFenceFixture{
		ts: ts, owner: owner, member: member, control: control, serverID: serverID,
		ownerHeaders: testhelpers.AuthHeaders(owner.AccessToken),
	}
	f.viewerRole = ts.CreateTestRole(t, serverID, "fence-viewer", 1, int64(rbac.PermViewVoiceChannels))
	ts.AssignRoleToUser(t, serverID, control.ID, f.viewerRole)
	f.voiceID = ts.CreateVoiceChannel(t, serverID, "fence-voice")
	f.chatID = uuid.NewString()
	// The same row createLinkedTextChannel inserts for a new voice channel.
	_, err = ts.DB.Exec(`
		INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id, position)
		VALUES ($1, $2, 'fence-voice', 'text', $3, 1)`, f.chatID, serverID, f.voiceID)
	require.NoError(t, err)
	for _, userID := range []string{member.ID, control.ID} {
		_, err := ts.DB.Exec(
			`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'wrapped', 1)`,
			f.chatID, userID)
		require.NoError(t, err)
	}
	_, err = ts.DB.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, f.chatID, member.ID)
	require.NoError(t, err)
	f.res = rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
	return f
}

// group makes a category.
func (f *chatFenceFixture) group(t *testing.T, name string) string {
	t.Helper()
	return createGroup(t, f.ts, f.serverID, name, f.owner.AccessToken)
}

// place puts the voice channel (synced) and its chat in groupID.
func (f *chatFenceFixture) place(t *testing.T, groupID string) {
	t.Helper()
	assignChannelToCategory(t, f.ts, f.voiceID, groupID, true)
	_, err := f.ts.DB.Exec(`UPDATE channels SET group_id = $1 WHERE id = $2`, groupID, f.chatID)
	require.NoError(t, err)
}

// categoryRow plants a user row on a category, and mirrors it onto the voice
// channel when mirror is true, as a synced channel holds it.
func (f *chatFenceFixture) categoryRow(t *testing.T, groupID, userID string, allow, deny rbac.Permission, mirror bool) {
	t.Helper()
	_, err := f.ts.DB.Exec(`
		INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
		VALUES (gen_random_uuid(), $1, 'user', $2, $3, $4)`, groupID, userID, int64(allow), int64(deny))
	require.NoError(t, err)
	if mirror {
		_, err = f.ts.DB.Exec(`
			INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
			VALUES (gen_random_uuid(), $1, 'user', $2, $3, $4)`, f.voiceID, userID, int64(allow), int64(deny))
		require.NoError(t, err)
	}
}

func (f *chatFenceFixture) chatVisible(t *testing.T, userID string) bool {
	t.Helper()
	perms, err := f.res.ResolveEffectivePermissionsUncached(context.Background(), f.serverID, userID, f.chatID)
	require.NoError(t, err)
	return perms.Has(rbac.PermViewTextChannels)
}

func (f *chatFenceFixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, f.ts.DB.QueryRow(query, args...).Scan(&n))
	return n
}

// requireVisible asserts, before the write, that both members see the chat.
func (f *chatFenceFixture) requireVisible(t *testing.T) {
	t.Helper()
	require.True(t, f.chatVisible(t, f.member.ID), "the member sees the chat before the write")
	require.True(t, f.chatVisible(t, f.control.ID), "the control member sees the chat before the write")
}

func (f *chatFenceFixture) assertChatFenced(t *testing.T) {
	t.Helper()
	assert.False(t, f.chatVisible(t, f.member.ID), "the member no longer sees the chat")
	assert.True(t, f.chatVisible(t, f.control.ID), "the control member still sees the chat")
	assert.Zero(t, f.count(t, `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, f.chatID, f.member.ID),
		"the member keeps no chat key")
	assert.Zero(t, f.count(t, `SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`, f.chatID, f.member.ID),
		"the member keeps no pending chat key request")
	assert.Equal(t, 1, f.count(t, `SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, f.chatID),
		"the chat records one key revocation")
	assert.Equal(t, 1, f.count(t, `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, f.chatID, f.control.ID),
		"the control member keeps the chat key")
}

// movePrelude is the fixture a synced move and a synced reorder share: the
// member sees the voice channel through a server role in the source category,
// and the destination category denies it to the member.
func (f *chatFenceFixture) movePrelude(t *testing.T) (sourceID, destinationID string) {
	t.Helper()
	f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, f.viewerRole)
	sourceID = f.group(t, "fence-source")
	destinationID = f.group(t, "fence-destination")
	f.place(t, sourceID)
	f.categoryRow(t, destinationID, f.member.ID, 0, rbac.PermViewVoiceChannels, false)
	f.requireVisible(t)
	return sourceID, destinationID
}

// TestSyncedMove_RevokesChatKey: moving a synced voice channel into a category
// that denies it to the member takes the member's chat key.
func TestSyncedMove_RevokesChatKey(t *testing.T) {
	f := newChatFenceFixture(t)
	_, destinationID := f.movePrelude(t)

	w := f.ts.DoRequest("PATCH", pathChannelsPrefix+f.voiceID, map[string]interface{}{
		"name": "fence-voice", "type": "voice", "group_id": destinationID,
	}, f.ownerHeaders)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	f.assertChatFenced(t)
}

// TestReorder_RevokesChatKey: a reorder that moves a synced voice channel into
// a category that denies it to the member takes the member's chat key.
func TestReorder_RevokesChatKey(t *testing.T) {
	f := newChatFenceFixture(t)
	_, destinationID := f.movePrelude(t)

	w := f.ts.DoRequest("PUT", reorderPath(f.serverID), map[string]interface{}{"channels": []map[string]interface{}{{
		"channel_id": f.voiceID, "group_id": destinationID, "position": 0,
	}}}, f.ownerHeaders)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	f.assertChatFenced(t)
}

// TestGroupDelete_RevokesChatKey: deleting the category whose allow gave the
// member the synced voice channel takes the member's chat key.
func TestGroupDelete_RevokesChatKey(t *testing.T) {
	f := newChatFenceFixture(t)
	groupID := f.group(t, "fence-delete")
	f.place(t, groupID)
	f.categoryRow(t, groupID, f.member.ID, rbac.PermViewVoiceChannels, 0, true)
	f.requireVisible(t)

	w := f.ts.DoRequest("DELETE", groupPath(f.serverID, groupID), nil, f.ownerHeaders)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	f.assertChatFenced(t)
}
