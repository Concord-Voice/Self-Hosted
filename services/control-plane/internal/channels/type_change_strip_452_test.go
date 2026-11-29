package channels_test

import (
	"context"
	"fmt"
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

// Catalog literals from the #452 spec (D-M11, D-M12), pinned here by value so a
// type-change assertion never derives its expectation from the code under test.
const (
	typeChangeCText         = int64(0x4D40FC08) // C_text
	typeChangeCVoice        = int64(0x5D7FFA08) // C_voice
	typeChangeC             = int64(0x5D7FFE08) // C = C_text | C_voice
	typeChangeTextOnly      = int64(0x400)      // bit 10, View Text Channels
	typeChangeVoiceOnly     = int64(0x103F0200) // C_voice &^ C_text
	typeChangeAdministrator = int64(4611686018427387904)
)

// typeChangeOverride is one channel_permission_overrides row as stored.
type typeChangeOverride struct {
	allow, deny int64
	updatedAt   time.Time
}

func readTypeChangeOverride(t *testing.T, ts *testhelpers.TestServer, id string) typeChangeOverride {
	t.Helper()
	var o typeChangeOverride
	require.NoError(t, ts.DB.QueryRow(
		`SELECT allow, deny, updated_at FROM channel_permission_overrides WHERE id = $1`, id,
	).Scan(&o.allow, &o.deny, &o.updatedAt))
	return o
}

// insertTypeChangeOverride inserts an ordinary row through the constraints and
// returns its id.
func insertTypeChangeOverride(t *testing.T, ts *testhelpers.TestServer, channelID, targetType, targetID string, allow, deny int64) string {
	t.Helper()
	id := uuid.NewString()
	_, err := ts.DB.Exec(
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES ($1, $2, $3, $4, $5, $6)`, id, channelID, targetType, targetID, allow, deny)
	require.NoError(t, err)
	return id
}

// insertTypeChangeLegacyOverride seeds a bit-62 row through
// testhelpers.CreateLegacyChannelOverride and returns its id.
func insertTypeChangeLegacyOverride(t *testing.T, ts *testhelpers.TestServer, channelID, targetType, targetID string, allow, deny int64) string {
	t.Helper()
	ts.CreateLegacyChannelOverride(t, channelID, targetType, targetID, allow, deny)
	var id string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = $2 AND target_id = $3`,
		channelID, targetType, targetID).Scan(&id))
	return id
}

// insertTypeChangeMoveGrant seeds a protected move_granted temporary user row.
func insertTypeChangeMoveGrant(t *testing.T, ts *testhelpers.TestServer, channelID, userID string, allow int64) string {
	t.Helper()
	id := uuid.NewString()
	_, err := ts.DB.Exec(`
		INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
		VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`, id, channelID, userID, allow)
	require.NoError(t, err)
	return id
}

func holdTypeChangeKey(t *testing.T, ts *testhelpers.TestServer, channelID, userID string) {
	t.Helper()
	_, err := ts.DB.Exec(
		`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'a2V5', 1)`,
		channelID, userID)
	require.NoError(t, err)
}

func typeChangeKeyHolders(t *testing.T, ts *testhelpers.TestServer, channelID string) []string {
	t.Helper()
	rows, err := ts.DB.Query(`SELECT user_id::text FROM channel_keys WHERE channel_id = $1 ORDER BY user_id`, channelID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	out := []string{}
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		out = append(out, id)
	}
	require.NoError(t, rows.Err())
	return out
}

func sortedPair(a, b string) []string {
	if a < b {
		return []string{a, b}
	}
	return []string{b, a}
}

func everyoneRoleID(t *testing.T, ts *testhelpers.TestServer, serverID string) string {
	t.Helper()
	var id string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT id FROM roles WHERE server_id = $1 AND is_default = TRUE`, serverID,
	).Scan(&id))
	return id
}

func patchChannelType(t *testing.T, ts *testhelpers.TestServer, owner testhelpers.TestUser, channelID, name, newType string) int {
	t.Helper()
	w := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, map[string]interface{}{
		"name": name, "type": newType,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	return w.Code
}

// The literals the tests below assert against agree with the Go consts.
func TestTypeChangeCatalogLiterals(t *testing.T) {
	assert.Equal(t, typeChangeCText, int64(rbac.TextChannelOverridablePermissions))
	assert.Equal(t, typeChangeCVoice, int64(rbac.VoiceChannelOverridablePermissions))
	assert.Equal(t, typeChangeC, int64(rbac.ChannelOverridablePermissions))
	assert.Equal(t, typeChangeTextOnly, typeChangeC&^typeChangeCVoice)
	assert.Equal(t, typeChangeVoiceOnly, typeChangeC&^typeChangeCText)
	assert.Equal(t, typeChangeAdministrator, int64(rbac.PermAdministrator))
}

// A synced voice channel that becomes text or bulletin without a category
// change is not re-copied from its category, so the type change itself must
// mask its rows to C_text (#452 D-M11, I9). Before fix round 1 the strip ran
// only for unsynced channels, and this channel kept its voice-only bits.
// Bulletin uses C_text too, so voice to bulletin strips the same bits.
func TestUpdateChannel_SyncedVoiceToTextInPlaceMasksOverridesToTextSet(t *testing.T) {
	for _, newType := range []string{"text", "bulletin"} {
		t.Run("voice to "+newType, func(t *testing.T) {
			ts, owner, serverID, channelID := setupWithChannel(t)
			groupID := uuid.NewString()
			_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'synced-category', 0)`, groupID, serverID)
			require.NoError(t, err)
			_, err = ts.DB.Exec(`UPDATE channels SET type = 'voice', group_id = $1, sync_permissions = TRUE WHERE id = $2`, groupID, channelID)
			require.NoError(t, err)

			everyone := everyoneRoleID(t, ts, serverID)
			ts.CreateChannelOverride(t, channelID, "role", everyone,
				int64(rbac.PermViewTextChannels)|voiceOnlyOverrideBits, int64(rbac.PermScreenShare))

			require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "synced-now-"+newType, newType))

			assert.Equal(t, 1, rowCount(t, ts,
				`SELECT COUNT(*) FROM channels WHERE id = $1 AND type = $2 AND group_id = $3 AND sync_permissions`,
				channelID, newType, groupID), "the channel stays synced in its category")
			assert.Equal(t, 1, rowCount(t, ts,
				`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1`, channelID),
				"the strip keeps the row")
			assert.Equal(t, 0, rowCount(t, ts,
				`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND ((allow | deny) & ~$2::bigint) <> 0`,
				channelID, typeChangeCText),
				"no override bit outside C_text may remain on a %s channel", newType)
			assert.Equal(t, 1, rowCount(t, ts,
				`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND allow = $2 AND deny = 0`,
				channelID, int64(rbac.PermViewTextChannels)),
				"the C_text bits survive and only the voice-only bits go")
		})
	}
}

// A text or bulletin channel that becomes voice keeps no text-only bit: bit 10
// (View Text Channels) is outside C_voice since D-M12, so the type change
// masks both the allow and the deny that hold it to C_voice, and keeps every
// other C_voice bit. A row holding the whole union C loses bit 10 and nothing
// else.
func TestUpdateChannel_TextToVoiceMasksBit10AndKeepsVoiceBits(t *testing.T) {
	for _, oldType := range []string{"text", "bulletin"} {
		t.Run(oldType+" to voice", func(t *testing.T) {
			ts, owner, serverID, channelID := setupWithChannel(t)
			_, err := ts.DB.Exec(`UPDATE channels SET type = $1 WHERE id = $2`, oldType, channelID)
			require.NoError(t, err)
			member := ts.CreateTestUser(t, "text-to-voice-bit10")
			ts.AddMemberToServer(t, serverID, member.ID, roleMember)
			everyone := everyoneRoleID(t, ts, serverID)
			viewText := int64(rbac.PermViewTextChannels)
			require.Zero(t, viewText&typeChangeCVoice, "precondition: bit 10 is outside C_voice (D-M12)")
			roleRow := insertTypeChangeOverride(t, ts, channelID, "role", everyone, viewText|voiceOnlyOverrideBits, 0)
			userRow := insertTypeChangeOverride(t, ts, channelID, "user", member.ID, 0, viewText|int64(rbac.PermScreenShare))
			// A role nobody holds, carrying the whole union in both columns.
			unheld := ts.CreateTestRole(t, serverID, "full-catalog", 1, 0)
			fullRow := insertTypeChangeOverride(t, ts, channelID, "role", unheld, typeChangeC, typeChangeC)

			require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "now-voice", "voice"))

			assert.Equal(t, 0, rowCount(t, ts,
				`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND ((allow | deny) & $2::bigint) <> 0`,
				channelID, viewText), "bit 10 must be cleared from every row of a voice channel")
			role := readTypeChangeOverride(t, ts, roleRow)
			assert.Equal(t, voiceOnlyOverrideBits, role.allow, "the role row keeps its C_voice allow bits")
			assert.Zero(t, role.deny)
			user := readTypeChangeOverride(t, ts, userRow)
			assert.Zero(t, user.allow)
			assert.Equal(t, int64(rbac.PermScreenShare), user.deny, "the user row keeps its C_voice deny bit")
			full := readTypeChangeOverride(t, ts, fullRow)
			assert.Equal(t, typeChangeCVoice, full.allow, "C loses bit 10 only: allow is C_voice")
			assert.Equal(t, typeChangeCVoice, full.deny, "C loses bit 10 only: deny is C_voice")
			assert.Equal(t, typeChangeC&^typeChangeTextOnly, full.allow)
		})
	}
}

// Control: a non-voice to non-voice change (text to bulletin, bulletin to
// text) issues no override UPDATE, even when a row holds bits outside C_text:
// both types use C_text, so the change is ordinary and strips nothing.
func TestUpdateChannel_TextToBulletinLeavesOverridesUntouched(t *testing.T) {
	for _, tc := range []struct{ from, to string }{{"text", "bulletin"}, {"bulletin", "text"}} {
		t.Run(tc.from+" to "+tc.to, func(t *testing.T) {
			ts, owner, serverID, channelID := setupWithChannel(t)
			_, err := ts.DB.Exec(`UPDATE channels SET type = $1 WHERE id = $2`, tc.from, channelID)
			require.NoError(t, err)
			allow := int64(rbac.PermViewTextChannels) | voiceOnlyOverrideBits
			deny := int64(rbac.PermScreenShare)
			id := insertTypeChangeOverride(t, ts, channelID, "role", everyoneRoleID(t, ts, serverID), allow, deny)
			before := readTypeChangeOverride(t, ts, id)

			require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "now-"+tc.to, tc.to))

			assert.Equal(t, 1, rowCount(t, ts, `SELECT COUNT(*) FROM channels WHERE id = $1 AND type = $2`, channelID, tc.to))
			after := readTypeChangeOverride(t, ts, id)
			assert.Equal(t, allow, after.allow)
			assert.Equal(t, deny, after.deny)
			assert.True(t, after.updatedAt.Equal(before.updatedAt),
				"a %s-to-%s change must not rewrite the override row", tc.from, tc.to)
		})
	}
}

// typeChangeRevocations lists a channel's key_revocations rows as
// "revoked->successor reason revoked_by".
func typeChangeRevocations(t *testing.T, ts *testhelpers.TestServer, channelID string) []string {
	t.Helper()
	rows, err := ts.DB.Query(`
		SELECT revoked_epoch, successor_epoch, reason, COALESCE(revoked_by::text, 'NULL')
		FROM key_revocations WHERE channel_id = $1 ORDER BY revoked_epoch`, channelID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	out := []string{}
	for rows.Next() {
		var revoked, successor int
		var reason, by string
		require.NoError(t, rows.Scan(&revoked, &successor, &reason, &by))
		out = append(out, fmt.Sprintf("%d->%d %s %s", revoked, successor, reason, by))
	}
	require.NoError(t, rows.Err())
	return out
}

// Voice to text strips the voice-only bits from every ordinary row (#452 §7.1
// "Type change") and records no key revocation the type change itself did not
// cause. A voice-to-text change always records its own single rotation through
// RevokeDeniedChannelKeyCandidatesTx, even with no override row (the baseline
// below), as every authority mutation does. The strip adds nothing to it:
// every bit it drops is inert on a text channel (I9), so no key holder loses
// VIEW and no key is purged. The control proves the purge path is live: a key
// holder who loses VIEW because the channel became text (a user deny of bit
// 10, inert while the channel was voice) is purged by that same rotation.
func TestTypeChange_VoiceToText_StripsVoiceOnlyNoKeyRevocation(t *testing.T) {
	setup := func(t *testing.T, name string) (*testhelpers.TestServer, testhelpers.TestUser, testhelpers.TestUser, string, string) {
		t.Helper()
		ts, owner, serverID, _ := setupWithChannel(t)
		voiceID := ts.CreateVoiceChannel(t, serverID, name)
		member := ts.CreateTestUser(t, name+"-member")
		ts.AddMemberToServer(t, serverID, member.ID, roleMember)
		holdTypeChangeKey(t, ts, voiceID, owner.ID)
		holdTypeChangeKey(t, ts, voiceID, member.ID)
		return ts, owner, member, serverID, voiceID
	}
	ownRotation := func(owner testhelpers.TestUser) []string {
		return []string{"1->2 permission_revocation " + owner.ID}
	}

	t.Run("baseline: the type change records one rotation of its own", func(t *testing.T) {
		ts, owner, member, _, voiceID := setup(t, "v2t-baseline")

		require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, voiceID, "now-text", "text"))

		assert.Equal(t, ownRotation(owner), typeChangeRevocations(t, ts, voiceID))
		assert.Equal(t, sortedPair(owner.ID, member.ID), typeChangeKeyHolders(t, ts, voiceID))
	})

	t.Run("the strip adds no revocation and purges no key", func(t *testing.T) {
		ts, owner, member, serverID, voiceID := setup(t, "v2t-strip")
		send := int64(rbac.PermSendMessages)
		attach := int64(rbac.PermAttachFiles)
		pin := int64(rbac.PermPinMessages)
		mute := int64(rbac.PermMuteMembers)
		deafen := int64(rbac.PermDeafenMembers)
		video := int64(rbac.PermVideo)
		screen := int64(rbac.PermScreenShare)
		roleRow := insertTypeChangeOverride(t, ts, voiceID, "role", everyoneRoleID(t, ts, serverID),
			voiceOnlyOverrideBits|send, mute|deafen)
		userRow := insertTypeChangeOverride(t, ts, voiceID, "user", member.ID, video|attach, screen|pin)

		require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, voiceID, "now-text", "text"))

		role := readTypeChangeOverride(t, ts, roleRow)
		assert.Equal(t, send, role.allow, "View Voice, Join Voice and Speak leave the allow")
		assert.Zero(t, role.deny, "Mute and Deafen leave the deny; the row is kept at zero")
		user := readTypeChangeOverride(t, ts, userRow)
		assert.Equal(t, attach, user.allow, "Video leaves the allow")
		assert.Equal(t, pin, user.deny, "Screen Share leaves the deny")
		assert.Equal(t, ownRotation(owner), typeChangeRevocations(t, ts, voiceID),
			"only the type change's own rotation, exactly as in the baseline")
		assert.Equal(t, sortedPair(owner.ID, member.ID), typeChangeKeyHolders(t, ts, voiceID),
			"no key holder loses a key")
	})

	t.Run("control: a VIEW loss the type change causes is purged", func(t *testing.T) {
		ts, owner, member, _, voiceID := setup(t, "v2t-control")
		viewText := int64(rbac.PermViewTextChannels)
		userRow := insertTypeChangeOverride(t, ts, voiceID, "user", member.ID, 0, viewText)

		require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, voiceID, "now-text", "text"))

		user := readTypeChangeOverride(t, ts, userRow)
		assert.Equal(t, [2]int64{0, viewText}, [2]int64{user.allow, user.deny}, "bit 10 is in C_text and stays")
		assert.Equal(t, ownRotation(owner), typeChangeRevocations(t, ts, voiceID))
		assert.Equal(t, []string{owner.ID}, typeChangeKeyHolders(t, ts, voiceID), "the member's key is purged")
	})
}

// The type-change strip skips two kinds of row (#452 §7.1 "Type change"): a
// row carrying bit 62, because the NOT VALID CHECK refuses an UPDATE that keeps
// it (the cleanup runner masks those rows), and a protected move_granted row.
// Through the API a move grant refuses the whole type change, so the helper's
// own skip is driven directly as well.
func TestTypeChange_SkipsBit62AndMoveGrantRows(t *testing.T) {
	join := int64(rbac.PermJoinVoice)
	send := int64(rbac.PermSendMessages)

	t.Run("voice to text keeps the bit-62 row as it is", func(t *testing.T) {
		ts, owner, serverID, _ := setupWithChannel(t)
		voiceID := ts.CreateVoiceChannel(t, serverID, "v2t-legacy")
		unheld := ts.CreateTestRole(t, serverID, "legacy-admin", 1, 0)
		legacyRow := insertTypeChangeLegacyOverride(t, ts, voiceID, "role", unheld, typeChangeAdministrator|join, 0)
		ordinaryRow := insertTypeChangeOverride(t, ts, voiceID, "role", everyoneRoleID(t, ts, serverID), join|send, 0)
		legacyBefore := readTypeChangeOverride(t, ts, legacyRow)

		require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, voiceID, "now-text", "text"))

		legacyAfter := readTypeChangeOverride(t, ts, legacyRow)
		assert.Equal(t, typeChangeAdministrator|join, legacyAfter.allow, "the bit-62 row keeps every bit")
		assert.Zero(t, legacyAfter.deny)
		assert.True(t, legacyAfter.updatedAt.Equal(legacyBefore.updatedAt), "the bit-62 row is not rewritten")
		ordinary := readTypeChangeOverride(t, ts, ordinaryRow)
		assert.Equal(t, send, ordinary.allow, "CONTROL: the ordinary row loses Join Voice")
	})

	t.Run("a move grant refuses the type change and nothing changes", func(t *testing.T) {
		ts, owner, serverID, _ := setupWithChannel(t)
		voiceID := ts.CreateVoiceChannel(t, serverID, "v2t-grant")
		member := ts.CreateTestUser(t, "v2t-grantee")
		ts.AddMemberToServer(t, serverID, member.ID, roleMember)
		grantRow := insertTypeChangeMoveGrant(t, ts, voiceID, member.ID, voiceOnlyOverrideBits)
		ordinaryRow := insertTypeChangeOverride(t, ts, voiceID, "role", everyoneRoleID(t, ts, serverID), join|send, 0)

		require.Equal(t, http.StatusConflict, patchChannelType(t, ts, owner, voiceID, "now-text", "text"))

		assert.Equal(t, 1, rowCount(t, ts, `SELECT COUNT(*) FROM channels WHERE id = $1 AND type = 'voice'`, voiceID))
		assert.Equal(t, voiceOnlyOverrideBits, readTypeChangeOverride(t, ts, grantRow).allow)
		assert.Equal(t, join|send, readTypeChangeOverride(t, ts, ordinaryRow).allow)
	})

	t.Run("StripChannelOverridesToTypeTx skips both and strips the rest", func(t *testing.T) {
		ts, _, serverID, _ := setupWithChannel(t)
		voiceID := ts.CreateVoiceChannel(t, serverID, "v2t-direct")
		member := ts.CreateTestUser(t, "v2t-direct-grantee")
		ts.AddMemberToServer(t, serverID, member.ID, roleMember)
		unheld := ts.CreateTestRole(t, serverID, "legacy-admin-direct", 1, 0)
		legacyRow := insertTypeChangeLegacyOverride(t, ts, voiceID, "role", unheld, typeChangeAdministrator|join, join)
		grantRow := insertTypeChangeMoveGrant(t, ts, voiceID, member.ID, voiceOnlyOverrideBits)
		ordinaryRow := insertTypeChangeOverride(t, ts, voiceID, "role", everyoneRoleID(t, ts, serverID), join|send, join)

		tx, err := ts.DB.Begin()
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		stripped, err := rbac.StripChannelOverridesToTypeTx(context.Background(), tx, voiceID, "text")
		require.NoError(t, err)
		require.NoError(t, tx.Commit())

		assert.Equal(t, int64(1), stripped, "only the ordinary row is stripped")
		legacy := readTypeChangeOverride(t, ts, legacyRow)
		assert.Equal(t, [2]int64{typeChangeAdministrator | join, join}, [2]int64{legacy.allow, legacy.deny})
		grant := readTypeChangeOverride(t, ts, grantRow)
		assert.Equal(t, [2]int64{voiceOnlyOverrideBits, 0}, [2]int64{grant.allow, grant.deny})
		ordinary := readTypeChangeOverride(t, ts, ordinaryRow)
		assert.Equal(t, [2]int64{send, 0}, [2]int64{ordinary.allow, ordinary.deny})
	})
}
