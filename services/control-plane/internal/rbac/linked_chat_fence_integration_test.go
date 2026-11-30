//go:build integration

package rbac_test

// #467 key-revocation fence (spec §6.7, D6). A voice channel's linked chat has
// no audience of its own: a member who loses the voice channel loses the chat,
// so every fenced write on the voice channel also revokes the chat's key.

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

// TestVoiceOverrideDeny9_RevokesChatKey: a user override that denies View
// Voice Channels (bit 9) to a member on a voice channel purges that member's
// wrapped key and pending request for the linked chat and records the chat's
// key revocation. A control member who keeps the voice channel keeps the chat
// key.
func TestVoiceOverrideDeny9_RevokesChatKey(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	control := ts.CreateTestUser(t, "hcontrol"+uuid.NewString()[:6])
	ts.AddMemberToServer(t, serverID, control.ID, "member")

	voiceID := ts.CreateVoiceChannel(t, serverID, "fence-deny9-voice")
	// The same row createLinkedTextChannel inserts for a new voice channel.
	chatID := uuid.NewString()
	_, err := ts.DB.Exec(`
		INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id, position)
		VALUES ($1, $2, 'fence-deny9-voice', 'text', $3, 1)`,
		chatID, serverID, voiceID)
	require.NoError(t, err)
	for _, userID := range []string{member.ID, control.ID} {
		_, err := ts.DB.Exec(
			`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'wrapped', 1)`,
			chatID, userID)
		require.NoError(t, err)
	}
	_, err = ts.DB.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, chatID, member.ID)
	require.NoError(t, err)

	w := ts.DoRequest("PUT", channelOverridesPath(voiceID), map[string]interface{}{
		"target_type": "user",
		"target_id":   member.ID,
		"allow":       "0",
		"deny":        bitsJSON(int64(rbac.PermViewVoiceChannels)),
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		require.NoError(t, ts.DB.QueryRow(query, args...).Scan(&n))
		return n
	}
	assert.Zero(t, count(`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, chatID, member.ID),
		"the member who lost the voice channel keeps no chat key")
	assert.Zero(t, count(`SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`, chatID, member.ID),
		"the member who lost the voice channel keeps no pending chat key request")
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, chatID),
		"the chat records one key revocation")
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, chatID, control.ID),
		"the control member keeps the voice channel and its chat key")
}

// TestRevokeDenied_SkipsChatDeletedWithItsVoice_ChatIDSortsFirst: the voice
// channel's initial key distribution is incomplete and its only distributor
// loses View Voice Channels in the fenced write, so the voice channel's
// rotation deletes it and, by cascade, its chat (#467, D13). The chat's id
// sorts before the voice channel's, so in plain id order the chat would be
// rotated first and the call would return a rotation for a channel it then
// deleted. In the D16 order the voice channel is rotated first and the chat is
// skipped.
func TestRevokeDenied_SkipsChatDeletedWithItsVoice_ChatIDSortsFirst(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	chatID, voiceID := uuid.NewString(), uuid.NewString()
	if chatID > voiceID {
		chatID, voiceID = voiceID, chatID
	}
	require.Less(t, chatID, voiceID, "the fixture needs the chat's id to sort first")
	_, err := ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'fence-d13-voice', 'voice')`,
		voiceID, serverID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`
		INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id, position)
		VALUES ($1, $2, 'fence-d13-voice', 'text', $3, 1)`,
		chatID, serverID, voiceID)
	require.NoError(t, err)
	// The member is the voice channel's only initial distributor.
	_, err = ts.DB.Exec(`INSERT INTO channel_initial_key_distributions (channel_id, creator_id, key_version) VALUES ($1, $2, 1)`,
		voiceID, member.ID)
	require.NoError(t, err)

	cache := rbac.NewPermissionCache(ts.Redis)
	h := rbac.NewHandler(ts.DB, logger.New("test"), ts.Redis, ts.Hub, rbac.NewResolver(ts.DB, cache, logger.New("test")), cache, nil)
	ctx := context.Background()
	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })

	rotations, _, err := h.FencePostStateLossTx(ctx, tx, serverID, owner.ID, []string{voiceID, chatID}, func() error {
		_, writeErr := tx.ExecContext(ctx, `
			INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
			VALUES ($1, $2, 'user', $3, 0, $4)`,
			uuid.NewString(), voiceID, member.ID, int64(rbac.PermViewVoiceChannels))
		return writeErr
	})
	require.NoError(t, err, "the fenced write succeeds although its rotation deleted both channels")

	deleted := map[string]struct{}{}
	for _, rotation := range rotations {
		for _, id := range rotation.DeletedChannelIDs {
			deleted[id] = struct{}{}
		}
	}
	assert.Contains(t, deleted, voiceID, "the voice channel is deleted")
	assert.Contains(t, deleted, chatID, "its chat is deleted with it")
	for _, rotation := range rotations {
		if len(rotation.DeletedChannelIDs) > 0 {
			continue
		}
		assert.NotContains(t, deleted, rotation.ChannelID,
			"no rotation is returned for a channel the same call deleted")
	}
	require.Len(t, rotations, 1, "only the voice channel's deleting rotation is returned")
	assert.Equal(t, voiceID, rotations[0].ChannelID)

	var remaining int
	require.NoError(t, tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM channels WHERE id = ANY($1::uuid[])`, "{"+voiceID+","+chatID+"}",
	).Scan(&remaining))
	assert.Zero(t, remaining, "both channel rows are gone in the transaction")
}
