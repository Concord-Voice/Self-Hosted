package channels_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// voiceOnlyOverrideBits are override bits in C_voice and outside C_text.
const voiceOnlyOverrideBits = int64(rbac.PermViewVoiceChannels | rbac.PermJoinVoice | rbac.PermSpeak)

// A synced voice channel that becomes text without a category change is not
// re-copied from its category, so the type change itself must mask its rows to
// C_text (#452 D-M11, I9). Before fix round 1 the strip ran only for unsynced
// channels, and this channel kept its voice-only bits.
func TestUpdateChannel_SyncedVoiceToTextInPlaceMasksOverridesToTextSet(t *testing.T) {
	ts, owner, serverID, channelID := setupWithChannel(t)
	groupID := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'synced-category', 0)`, groupID, serverID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE channels SET type = 'voice', group_id = $1, sync_permissions = TRUE WHERE id = $2`, groupID, channelID)
	require.NoError(t, err)

	var everyoneRoleID string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverID,
	).Scan(&everyoneRoleID))
	ts.CreateChannelOverride(t, channelID, "role", everyoneRoleID,
		int64(rbac.PermViewTextChannels)|voiceOnlyOverrideBits, int64(rbac.PermScreenShare))

	w := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, map[string]interface{}{
		"name": "synced-now-text", "type": "text",
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.Equal(t, 1, rowCount(t, ts,
		`SELECT COUNT(*) FROM channels WHERE id = $1 AND type = 'text' AND group_id = $2 AND sync_permissions`,
		channelID, groupID), "the channel stays synced in its category")
	assert.Equal(t, 1, rowCount(t, ts,
		`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1`, channelID),
		"the strip keeps the row")
	assert.Equal(t, 0, rowCount(t, ts,
		`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND ((allow | deny) & ~$2::bigint) <> 0`,
		channelID, int64(rbac.TextChannelOverridablePermissions)),
		"no override bit outside C_text may remain on a text channel")
	assert.Equal(t, 1, rowCount(t, ts,
		`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND allow = $2 AND deny = 0`,
		channelID, int64(rbac.PermViewTextChannels)),
		"the C_text bits survive and only the voice-only bits go")
}

// A text channel that becomes voice keeps no text-only bit: bit 10 (View Text
// Channels) is outside C_voice since D-M12, so the type change masks both the
// allow and the deny that hold it to C_voice, and keeps every other C_voice bit.
func TestUpdateChannel_TextToVoiceMasksBit10AndKeepsVoiceBits(t *testing.T) {
	ts, owner, serverID, channelID := setupWithChannel(t)
	member := ts.CreateTestUser(t, "text-to-voice-bit10")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	var everyoneRoleID string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverID,
	).Scan(&everyoneRoleID))
	viewText := int64(rbac.PermViewTextChannels)
	require.Zero(t, viewText&int64(rbac.VoiceChannelOverridablePermissions),
		"precondition: bit 10 is outside C_voice (D-M12)")
	ts.CreateChannelOverride(t, channelID, "role", everyoneRoleID, viewText|voiceOnlyOverrideBits, 0)
	ts.CreateChannelOverride(t, channelID, "user", member.ID, 0, viewText|int64(rbac.PermScreenShare))

	w := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, map[string]interface{}{
		"name": "now-voice", "type": "voice",
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.Equal(t, 0, rowCount(t, ts,
		`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND ((allow | deny) & $2::bigint) <> 0`,
		channelID, viewText), "bit 10 must be cleared from every row of a voice channel")
	var roleAllow, roleDeny, userAllow, userDeny int64
	require.NoError(t, ts.DB.QueryRow(
		`SELECT allow, deny FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = 'role'`, channelID,
	).Scan(&roleAllow, &roleDeny))
	require.NoError(t, ts.DB.QueryRow(
		`SELECT allow, deny FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = 'user'`, channelID,
	).Scan(&userAllow, &userDeny))
	assert.Equal(t, voiceOnlyOverrideBits, roleAllow, "the role row keeps its C_voice allow bits")
	assert.Zero(t, roleDeny)
	assert.Zero(t, userAllow)
	assert.Equal(t, int64(rbac.PermScreenShare), userDeny, "the user row keeps its C_voice deny bit")
}

// Control: a non-voice to non-voice change (text to bulletin) issues no
// override UPDATE, even when a row holds bits outside C_text.
func TestUpdateChannel_TextToBulletinLeavesOverridesUntouched(t *testing.T) {
	ts, owner, serverID, channelID := setupWithChannel(t)
	var everyoneRoleID string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverID,
	).Scan(&everyoneRoleID))
	allow := int64(rbac.PermViewTextChannels) | voiceOnlyOverrideBits
	deny := int64(rbac.PermScreenShare)
	ts.CreateChannelOverride(t, channelID, "role", everyoneRoleID, allow, deny)

	var before time.Time
	require.NoError(t, ts.DB.QueryRow(
		`SELECT updated_at FROM channel_permission_overrides WHERE channel_id = $1`, channelID,
	).Scan(&before))

	w := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, map[string]interface{}{
		"name": "now-bulletin", "type": "bulletin",
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var gotAllow, gotDeny int64
	var after time.Time
	require.NoError(t, ts.DB.QueryRow(
		`SELECT allow, deny, updated_at FROM channel_permission_overrides WHERE channel_id = $1`, channelID,
	).Scan(&gotAllow, &gotDeny, &after))
	assert.Equal(t, allow, gotAllow)
	assert.Equal(t, deny, gotDeny)
	assert.True(t, after.Equal(before), "a text-to-bulletin change must not rewrite the override row")
}
