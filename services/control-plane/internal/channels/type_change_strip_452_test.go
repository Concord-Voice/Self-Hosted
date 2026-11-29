package channels_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net/http"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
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

// A synced channel that changes type in place follows its category: its rows
// are re-copied as category & C_new (#452 I9), in both directions and for
// bulletin, which uses C_text. The category is seeded and the child is built
// through the production copy, so the fixture holds only rows that copy can
// produce. The category is private: @everyone is denied View Voice (9) and
// View Text (10), and the child must carry that deny for its new type. A role
// is allowed the whole union C, so the child's allow must equal C_new.
func TestUpdateChannel_SyncedInPlaceTypeChangeRecopiesCategoryForNewType(t *testing.T) {
	private := int64(rbac.PermViewTextChannels | rbac.PermViewVoiceChannels)
	for _, tc := range []struct{ from, to string }{
		{"voice", "text"}, {"voice", "bulletin"}, {"text", "voice"}, {"bulletin", "voice"},
	} {
		t.Run(tc.from+" to "+tc.to, func(t *testing.T) {
			var everyone, roleID string
			ts, owner, _, groupID, channelID := newSyncedChild(t, tc.from, func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
				everyone = everyoneRoleID(t, ts, serverID)
				roleID = ts.CreateTestRole(t, serverID, "synced-all-bits", 1, int64(rbac.BasePermissions))
				return []syncedCategoryRow{{"role", everyone, 0, private}, {"role", roleID, typeChangeC, 0}}
			})
			mask := typeChangeCText
			if tc.to == "voice" {
				mask = typeChangeCVoice
			}

			require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "synced-now-"+tc.to, tc.to))
			requireStillSynced(t, ts, channelID, tc.to, groupID)

			assertFollowsCategory(t, ts, channelID, groupID, mask)
			_, deny := syncedChannelRow(t, ts, channelID, "role", everyone)
			assert.Equal(t, private&mask, deny, "the private category's deny must hold for the new type")
			assert.NotZero(t, deny, "the channel must stay private")
			allow, _ := syncedChannelRow(t, ts, channelID, "role", roleID)
			assert.Equal(t, mask, allow, "the role's allow must be the whole new type set")
		})
	}
}

// A text or bulletin channel that becomes voice keeps no text-only bit: bit 10
// (View Text Channels) is outside C_voice since D-M12, so the type change
// masks both the allow and the deny that hold it to C_voice, and keeps every
// other C_voice bit. Bit 10 is first translated to bit 9 (D-P20): a deny of
// bit 10 becomes a deny of bit 9, and an allow of bit 10 an allow of bit 9. A
// row holding the whole union C loses bit 10 and nothing else.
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
			assert.Equal(t, voiceOnlyOverrideBits, role.allow, "the role row keeps its C_voice allow bits; bit 10 becomes bit 9, which it already held")
			assert.Zero(t, role.deny)
			user := readTypeChangeOverride(t, ts, userRow)
			assert.Zero(t, user.allow)
			assert.Equal(t, int64(rbac.PermScreenShare|rbac.PermViewVoiceChannels), user.deny,
				"the user row keeps its C_voice deny bit, and its bit-10 deny becomes a bit-9 deny (D-P20)")
			full := readTypeChangeOverride(t, ts, fullRow)
			assert.Equal(t, typeChangeCVoice, full.allow, "C loses bit 10 only: allow is C_voice")
			assert.Equal(t, typeChangeCVoice, full.deny, "C loses bit 10 only: deny is C_voice")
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
// below), as every authority mutation does. The rewrite adds nothing to it: it
// carries the view bit (an allow of bit 9 becomes an allow of bit 10, D-P20)
// and drops only bits that are inert on a text channel (I9), so no key holder
// loses VIEW and no key is purged. The control proves the purge path is live:
// a key holder who loses VIEW because the channel became text (a user deny of
// bit 10, inert while the channel was voice, which the rewrite keeps) is
// purged by that same rotation.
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
		assert.Equal(t, send|int64(rbac.PermViewTextChannels), role.allow,
			"Join Voice and Speak leave the allow, and View Voice becomes View Text (D-P20)")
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

// The type-change rewrite (#452 §7.1 "Type change", D-P20) clears bit 62 from
// every row in the same statement as every other row, so no bit-62 allow loses
// its paired deny alone (D-P1, I7), and it skips a protected move_granted row.
// Through the API a move grant refuses the whole type change, so the helper's
// own skip is driven directly as well.
func TestTypeChange_RewritesBit62AndSkipsMoveGrantRows(t *testing.T) {
	join := int64(rbac.PermJoinVoice)
	send := int64(rbac.PermSendMessages)

	t.Run("voice to text clears bit 62 with the rest of the row", func(t *testing.T) {
		ts, owner, serverID, _ := setupWithChannel(t)
		voiceID := ts.CreateVoiceChannel(t, serverID, "v2t-legacy")
		unheld := ts.CreateTestRole(t, serverID, "legacy-admin", 1, 0)
		legacyRow := insertTypeChangeLegacyOverride(t, ts, voiceID, "role", unheld, typeChangeAdministrator|join, 0)
		ordinaryRow := insertTypeChangeOverride(t, ts, voiceID, "role", everyoneRoleID(t, ts, serverID), join|send, 0)

		require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, voiceID, "now-text", "text"))

		legacyAfter := readTypeChangeOverride(t, ts, legacyRow)
		assert.Equal(t, [2]int64{0, 0}, [2]int64{legacyAfter.allow, legacyAfter.deny}, "bit 62 and Join Voice leave the row")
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

	t.Run("RewriteChannelOverridesToTypeTx rewrites the bit-62 row and skips the move grant", func(t *testing.T) {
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
		grantBefore := readTypeChangeOverride(t, ts, grantRow)
		stripped, err := rbac.RewriteChannelOverridesToTypeTx(context.Background(), tx, voiceID, "text", nil)
		require.NoError(t, err)
		require.NoError(t, tx.Commit())

		assert.Equal(t, int64(2), stripped.Changed, "the bit-62 row and the ordinary row are rewritten")
		assert.Equal(t, 1, stripped.AdministratorRows(), "one rewritten row held bit 62 and is audited")
		legacy := readTypeChangeOverride(t, ts, legacyRow)
		assert.Equal(t, [2]int64{0, 0}, [2]int64{legacy.allow, legacy.deny}, "bit 62 and Join Voice leave both columns together")
		grant := readTypeChangeOverride(t, ts, grantRow)
		assert.Equal(t, [2]int64{voiceOnlyOverrideBits, 0}, [2]int64{grant.allow, grant.deny})
		assert.True(t, grant.updatedAt.Equal(grantBefore.updatedAt), "the move_granted row is not rewritten")
		ordinary := readTypeChangeOverride(t, ts, ordinaryRow)
		assert.Equal(t, [2]int64{send, 0}, [2]int64{ordinary.allow, ordinary.deny})
	})
}

// --- Synced in-place type change (fix round 4) ---
//
// A synced channel follows its category for its current type: its rows are
// always category & C_type. On a type change that stays in the category, a
// strip of the old masked copy can never produce the category's bits for the
// new type, so the channel must be re-copied. These tests seed the category
// and materialize the child through the production copy, so the fixture holds
// only rows that copy can produce.

type syncedCategoryRow struct {
	targetType, targetID string
	allow, deny          int64
}

// newSyncedChild creates a category holding rows, a synced child of childType
// in it, and the child's rows through rbac.ReplaceCategoryOverridesForChannelsTx.
func newSyncedChild(t *testing.T, childType string, rows func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow) (ts *testhelpers.TestServer, owner testhelpers.TestUser, serverID, groupID, channelID string) {
	t.Helper()
	ts, owner, serverID, channelID = setupWithChannel(t)
	groupID = uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'synced-category', 0)`, groupID, serverID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE channels SET type = $1, group_id = $2, sync_permissions = TRUE WHERE id = $3`, childType, groupID, channelID)
	require.NoError(t, err)
	for _, r := range rows(ts, serverID) {
		_, err = ts.DB.Exec(`
			INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
			VALUES (gen_random_uuid(), $1, $2, $3, $4, $5)`, groupID, r.targetType, r.targetID, r.allow, r.deny)
		require.NoError(t, err)
	}
	tx, err := ts.DB.Begin()
	require.NoError(t, err)
	require.NoError(t, rbac.ReplaceCategoryOverridesForChannelsTx(context.Background(), tx, groupID, []string{channelID}))
	require.NoError(t, tx.Commit())
	return ts, owner, serverID, groupID, channelID
}

func syncedChannelRow(t *testing.T, ts *testhelpers.TestServer, channelID, targetType, targetID string) (allow, deny int64) {
	t.Helper()
	require.NoError(t, ts.DB.QueryRow(`
		SELECT allow, deny FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = $2 AND target_id = $3`, channelID, targetType, targetID,
	).Scan(&allow, &deny))
	return allow, deny
}

// overrideRowSet renders rows of (target_type, target_id, allow, deny) as
// sorted lines, so two row sets compare with assert.Equal.
func overrideRowSet(t *testing.T, ts *testhelpers.TestServer, query string, args ...any) []string {
	t.Helper()
	rows, err := ts.DB.Query(query, args...)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	out := []string{}
	for rows.Next() {
		var targetType, targetID string
		var allow, deny int64
		require.NoError(t, rows.Scan(&targetType, &targetID, &allow, &deny))
		out = append(out, fmt.Sprintf("%s:%s allow=%#x deny=%#x", targetType, targetID, allow, deny))
	}
	require.NoError(t, rows.Err())
	sort.Strings(out)
	return out
}

// assertFollowsCategory requires the channel's rows to equal the category's
// rows masked to mask, the set of the channel's current type.
func assertFollowsCategory(t *testing.T, ts *testhelpers.TestServer, channelID, groupID string, mask int64) {
	t.Helper()
	want := overrideRowSet(t, ts, `
		SELECT target_type, target_id::text, allow & $2::bigint, deny & $2::bigint
		FROM category_permission_overrides WHERE category_id = $1`, groupID, mask)
	got := overrideRowSet(t, ts, `
		SELECT target_type, target_id::text, allow, deny
		FROM channel_permission_overrides WHERE channel_id = $1`, channelID)
	assert.Equal(t, want, got, "a synced channel's rows must equal its category's rows masked to its type")
}

func requireStillSynced(t *testing.T, ts *testhelpers.TestServer, channelID, newType, groupID string) {
	t.Helper()
	require.Equal(t, 1, rowCount(t, ts,
		`SELECT COUNT(*) FROM channels WHERE id = $1 AND type = $2 AND group_id = $3 AND sync_permissions`,
		channelID, newType, groupID), "the channel stays synced in its category")
}

func uncachedResolver(ts *testhelpers.TestServer) *rbac.Resolver {
	return rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.NewWithWriter(io.Discard))
}

// A private category denies View Voice (9) and View Text (10) to @everyone. Its
// synced voice child holds only the bit-9 deny, because bit 10 is outside
// C_voice. Changed to text in place, the child must carry the category's
// bit-10 deny and stay hidden from a plain member. A strip alone left deny 0
// and made the channel visible to every member.
func TestSyncedTypeChange_VoiceToTextInPlaceFollowsPrivateCategory(t *testing.T) {
	private := int64(rbac.PermViewTextChannels | rbac.PermViewVoiceChannels)
	var everyone string
	ts, owner, serverID, groupID, channelID := newSyncedChild(t, "voice", func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		everyone = everyoneRoleID(t, ts, serverID)
		return []syncedCategoryRow{{"role", everyone, 0, private}}
	})
	member := ts.CreateTestUser(t, "synced-private-member")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	resolver := uncachedResolver(ts)
	ctx := context.Background()

	serverPerms, err := resolver.ResolveEffectivePermissionsUncached(ctx, serverID, member.ID, "")
	require.NoError(t, err)
	require.True(t, serverPerms.Has(rbac.PermViewTextChannels), "precondition: the member holds bit 10 at server scope")
	_, deny := syncedChannelRow(t, ts, channelID, "role", everyone)
	require.Equal(t, int64(rbac.PermViewVoiceChannels), deny, "precondition: the voice child holds only bit 9 of the category deny")
	visible, err := resolver.GetVisibleChannelIDs(ctx, serverID, member.ID)
	require.NoError(t, err)
	require.NotContains(t, visible, channelID, "precondition: the private voice child is hidden")

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "synced-private-now-text", "text"))
	requireStillSynced(t, ts, channelID, "text", groupID)

	_, deny = syncedChannelRow(t, ts, channelID, "role", everyone)
	assert.NotZero(t, deny&typeChangeTextOnly, "the text child's @everyone row must deny bit 10, as its category does")
	assertFollowsCategory(t, ts, channelID, groupID, typeChangeCText)
	perms, err := resolver.ResolveEffectivePermissionsUncached(ctx, serverID, member.ID, channelID)
	require.NoError(t, err)
	assert.False(t, perms.Has(rbac.PermViewTextChannels), "a plain member must not hold View Text Channels on the private text child")
	visible, err = resolver.GetVisibleChannelIDs(ctx, serverID, member.ID)
	require.NoError(t, err)
	assert.NotContains(t, visible, channelID, "the private category's text child must stay hidden from a plain member")
}

// The same private category, the other direction. Its synced text child holds
// only the bit-10 deny, because bit 9 is outside C_text. Changed to voice in
// place, it must carry the category's bit-9 deny and stay hidden.
func TestSyncedTypeChange_TextToVoiceInPlaceFollowsPrivateCategory(t *testing.T) {
	private := int64(rbac.PermViewTextChannels | rbac.PermViewVoiceChannels)
	var everyone string
	ts, owner, serverID, groupID, channelID := newSyncedChild(t, "text", func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		everyone = everyoneRoleID(t, ts, serverID)
		return []syncedCategoryRow{{"role", everyone, 0, private}}
	})
	member := ts.CreateTestUser(t, "synced-private-voice-member")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	_, deny := syncedChannelRow(t, ts, channelID, "role", everyone)
	require.Equal(t, typeChangeTextOnly, deny, "precondition: the text child holds only bit 10 of the category deny")

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "synced-private-now-voice", "voice"))
	requireStillSynced(t, ts, channelID, "voice", groupID)

	_, deny = syncedChannelRow(t, ts, channelID, "role", everyone)
	assert.Equal(t, int64(rbac.PermViewVoiceChannels), deny, "the voice child's @everyone row must deny bit 9, as its category does")
	assertFollowsCategory(t, ts, channelID, groupID, typeChangeCVoice)
	visible, err := uncachedResolver(ts).GetVisibleChannelIDs(context.Background(), serverID, member.ID)
	require.NoError(t, err)
	assert.NotContains(t, visible, channelID, "the private category's voice child must stay hidden from a plain member")
}

// A category allows Mute Members (18) and Move Members (20) to a role. Its
// synced text child holds neither, because both are outside C_text. Changed to
// voice in place, the child must allow both, as its category does.
func TestSyncedTypeChange_TextToVoiceInPlaceRestoresCategoryVoiceAllows(t *testing.T) {
	voiceAllow := int64(rbac.PermMuteMembers | rbac.PermMoveMembers)
	send := int64(rbac.PermSendMessages)
	var roleID string
	ts, owner, serverID, groupID, channelID := newSyncedChild(t, "text", func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		roleID = ts.CreateTestRole(t, serverID, "synced-mods", 1, int64(rbac.BasePermissions))
		return []syncedCategoryRow{{"role", roleID, voiceAllow | send, 0}}
	})
	member := ts.CreateTestUser(t, "synced-mod")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	ts.AssignRoleToUser(t, serverID, member.ID, roleID)
	allow, _ := syncedChannelRow(t, ts, channelID, "role", roleID)
	require.Equal(t, send, allow, "precondition: the text child holds no voice-only allow")

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "synced-mods-now-voice", "voice"))
	requireStillSynced(t, ts, channelID, "voice", groupID)

	allow, _ = syncedChannelRow(t, ts, channelID, "role", roleID)
	assert.Equal(t, voiceAllow, allow&voiceAllow, "the voice child's role row must allow bits 18 and 20, as its category does")
	assertFollowsCategory(t, ts, channelID, groupID, typeChangeCVoice)
	perms, err := uncachedResolver(ts).ResolveEffectivePermissionsUncached(context.Background(), serverID, member.ID, channelID)
	require.NoError(t, err)
	assert.True(t, perms.Has(rbac.PermMuteMembers), "the role's members must hold Mute Members on the voice child")
	assert.True(t, perms.Has(rbac.PermMoveMembers), "the role's members must hold Move Members on the voice child")
}

// A synced voice child of a category that allows bit 18 goes voice, text,
// voice in place. Bit 18 leaves with the text type and must come back with the
// voice type, because the category still allows it.
func TestSyncedTypeChange_VoiceTextVoiceRoundTripRestoresCategoryAllow(t *testing.T) {
	mute := int64(rbac.PermMuteMembers)
	send := int64(rbac.PermSendMessages)
	var roleID string
	ts, owner, _, groupID, channelID := newSyncedChild(t, "voice", func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		roleID = ts.CreateTestRole(t, serverID, "synced-round-trip", 1, int64(rbac.BasePermissions))
		return []syncedCategoryRow{{"role", roleID, mute | send, 0}}
	})
	allow, _ := syncedChannelRow(t, ts, channelID, "role", roleID)
	require.Equal(t, mute|send, allow, "precondition: the voice child allows bit 18")

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "synced-round-trip-text", "text"))
	allow, _ = syncedChannelRow(t, ts, channelID, "role", roleID)
	assert.Zero(t, allow&mute, "bit 18 is outside C_text and leaves the text channel")
	assertFollowsCategory(t, ts, channelID, groupID, typeChangeCText)

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "synced-round-trip-voice", "voice"))
	requireStillSynced(t, ts, channelID, "voice", groupID)
	allow, _ = syncedChannelRow(t, ts, channelID, "role", roleID)
	assert.Equal(t, mute, allow&mute, "bit 18 must be allowed again once the channel is voice, as its category allows it")
	assertFollowsCategory(t, ts, channelID, groupID, typeChangeCVoice)
}

// Guard: a synced channel with no category (its category was deleted, ON
// DELETE SET NULL) has nothing to copy from. A type change must keep its rows
// and strip them to the new type, never delete them without a re-copy.
func TestSyncedTypeChange_NullGroupKeepsStrip(t *testing.T) {
	ts, owner, serverID, channelID := setupWithChannel(t)
	_, err := ts.DB.Exec(`UPDATE channels SET type = 'voice', group_id = NULL, sync_permissions = TRUE WHERE id = $1`, channelID)
	require.NoError(t, err)
	everyone := everyoneRoleID(t, ts, serverID)
	join := int64(rbac.PermJoinVoice)
	send := int64(rbac.PermSendMessages)
	rowID := insertTypeChangeOverride(t, ts, channelID, "role", everyone, join|send, 0)

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "synced-no-category-text", "text"))

	assert.Equal(t, 1, rowCount(t, ts, `SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1`, channelID),
		"the row is kept")
	assert.Equal(t, send, readTypeChangeOverride(t, ts, rowID).allow, "the row is stripped to C_text")
}

// --- Type change keeps the override-derived audience (#452 D-P20, final review C1) ---
//
// A channel's own rows hold only its current type's view bit: bit 9 on voice,
// bit 10 on text (D-M11, D-M12). A synced channel whose sync was disabled keeps
// the masked copy as its own rows, and 000209 leaves an unsynced row with only
// its current type's view bit. A type change across the voice boundary must
// translate the view bit on those rows (allow replaced, deny OR'd), or a
// private channel becomes visible to everyone its overrides hid.

const (
	typeChangeViewVoice = int64(rbac.PermViewVoiceChannels) // bit 9, 512
	typeChangeViewText  = int64(rbac.PermViewTextChannels)  // bit 10, 1024
	typeChangeViewBoth  = typeChangeViewVoice | typeChangeViewText
)

// typeChangeViewBit is the bit that decides visibility on a channel of the type.
func typeChangeViewBit(channelType string) int64 {
	if channelType == "voice" {
		return typeChangeViewVoice
	}
	return typeChangeViewText
}

// typeChangeAudience reports, for each user, whether the user can see the
// channel. It asks both engines, the SQL viewer filter
// (FilterVisibleUserIDsForChannelFresh) and the Go resolver
// (ResolveEffectivePermissionsUncached, read at the type's view bit), and fails
// the test when they disagree.
func typeChangeAudience(t *testing.T, ts *testhelpers.TestServer, serverID, channelID, channelType string, userIDs ...string) map[string]bool {
	t.Helper()
	resolver := uncachedResolver(ts)
	ctx := context.Background()
	viewers, err := resolver.FilterVisibleUserIDsForChannelFresh(ctx, serverID, channelID, userIDs)
	require.NoError(t, err)
	sqlVisible := make(map[string]bool, len(viewers))
	for _, id := range viewers {
		sqlVisible[id] = true
	}
	out := make(map[string]bool, len(userIDs))
	for _, id := range userIDs {
		perms, err := resolver.ResolveEffectivePermissionsUncached(ctx, serverID, id, channelID)
		require.NoError(t, err)
		goVisible := int64(perms)&typeChangeViewBit(channelType) != 0
		require.Equal(t, sqlVisible[id], goVisible, "the SQL and Go engines must agree on whether %s sees the channel", id)
		out[id] = goVisible
	}
	return out
}

func setChannelPermissionSync(t *testing.T, ts *testhelpers.TestServer, owner testhelpers.TestUser, channelID string, sync bool) {
	t.Helper()
	w := ts.DoRequest(http.MethodPut, pathChannelsPrefix+channelID+"/permission-sync",
		map[string]interface{}{"sync_permissions": sync}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, "permission-sync: %s", w.Body.String())
}

// privateTypeChangeFixture is a private channel's audience. Every member holds
// the base permissions, which include bits 9 and 10. The channel's rows deny
// both view bits to @everyone, allow both to a Mods role and allow both to one
// user, the insider. In this resolver a role deny beats a role allow
// ((base | role_allow) &^ role_deny), and a user allow beats a role deny, so
// the plain member and the Mods member are hidden and the insider sees the
// channel. The Mods row is still asserted by value: its allow is a row whose
// view bit the change must carry.
type privateTypeChangeFixture struct {
	ts                         *testhelpers.TestServer
	plain, mod, insider        testhelpers.TestUser
	serverID, everyone, modsID string
}

func newPrivateTypeChangeFixture(t *testing.T, ts *testhelpers.TestServer, serverID, label string) privateTypeChangeFixture {
	t.Helper()
	f := privateTypeChangeFixture{ts: ts, serverID: serverID, everyone: everyoneRoleID(t, ts, serverID)}
	f.modsID = ts.CreateTestRole(t, serverID, label+"-mods", 1, int64(rbac.BasePermissions))
	f.plain = ts.CreateTestUser(t, label+"-plain")
	ts.AddMemberToServer(t, serverID, f.plain.ID, roleMember)
	f.mod = ts.CreateTestUser(t, label+"-mod")
	ts.AddMemberToServer(t, serverID, f.mod.ID, roleMember)
	ts.AssignRoleToUser(t, serverID, f.mod.ID, f.modsID)
	f.insider = ts.CreateTestUser(t, label+"-insider")
	ts.AddMemberToServer(t, serverID, f.insider.ID, roleMember)
	return f
}

// rows are the private rows, each holding both view bits.
func (f privateTypeChangeFixture) rows() []syncedCategoryRow {
	return []syncedCategoryRow{
		{"role", f.everyone, 0, typeChangeViewBoth},
		{"role", f.modsID, typeChangeViewBoth, 0},
		{"user", f.insider.ID, typeChangeViewBoth, 0},
	}
}

func (f privateTypeChangeFixture) audience(t *testing.T, channelID, channelType string) map[string]bool {
	t.Helper()
	return typeChangeAudience(t, f.ts, f.serverID, channelID, channelType, f.plain.ID, f.mod.ID, f.insider.ID)
}

func (f privateTypeChangeFixture) privateAudience() map[string]bool {
	return map[string]bool{f.plain.ID: false, f.mod.ID: false, f.insider.ID: true}
}

// assertRowsHoldOnlyView requires every private row to hold exactly view, in
// the column that held both view bits.
func (f privateTypeChangeFixture) assertRowsHoldOnlyView(t *testing.T, channelID string, view int64, msg string) {
	t.Helper()
	for _, r := range f.rows() {
		allow, deny := syncedChannelRow(t, f.ts, channelID, r.targetType, r.targetID)
		want := [2]int64{0, view}
		if r.allow != 0 {
			want = [2]int64{view, 0}
		}
		assert.Equal(t, want, [2]int64{allow, deny}, "%s: %s row %s", msg, r.targetType, r.targetID)
	}
}

// assertPrivateAfterTypeChange requires each row to hold exactly the new
// type's view bit, and the audience to be unchanged in both engines.
func (f privateTypeChangeFixture) assertPrivateAfterTypeChange(t *testing.T, channelID, newType string) {
	t.Helper()
	f.assertRowsHoldOnlyView(t, channelID, typeChangeViewBit(newType), "after the change to "+newType)
	audience := f.audience(t, channelID, newType)
	assert.False(t, audience[f.plain.ID], "a plain member must stay hidden from the private channel")
	assert.False(t, audience[f.mod.ID], "the Mods member stays hidden: the @everyone deny beats its role allow, before and after")
	assert.True(t, audience[f.insider.ID], "the insider must keep seeing the private channel")
}

// runSyncDisabledTypeChange builds a private category, a synced child of
// fromType holding its masked copy, disables sync, and changes the child's
// type in place. The owner and the insider hold keys, and both keep them: the
// change removes VIEW from nobody who had it.
func runSyncDisabledTypeChange(t *testing.T, fromType, toType string) {
	t.Helper()
	var f privateTypeChangeFixture
	ts, owner, _, groupID, channelID := newSyncedChild(t, fromType, func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		f = newPrivateTypeChangeFixture(t, ts, serverID, "unsync-"+fromType)
		return f.rows()
	})
	f.assertRowsHoldOnlyView(t, channelID, typeChangeViewBit(fromType), "precondition: the synced child holds only its own view bit")
	setChannelPermissionSync(t, ts, owner, channelID, false)
	require.Equal(t, 1, rowCount(t, ts, `SELECT COUNT(*) FROM channels WHERE id = $1 AND group_id = $2 AND NOT sync_permissions`, channelID, groupID))
	holdTypeChangeKey(t, ts, channelID, owner.ID)
	holdTypeChangeKey(t, ts, channelID, f.insider.ID)
	require.Equal(t, f.privateAudience(), f.audience(t, channelID, fromType), "precondition: the channel is private")

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "unsynced-now-"+toType, toType))

	f.assertPrivateAfterTypeChange(t, channelID, toType)
	assert.Equal(t, sortedPair(owner.ID, f.insider.ID), typeChangeKeyHolders(t, ts, channelID), "no key holder loses VIEW, so no key is purged")
}

func TestTypeChange452_SyncDisabledVoiceToTextStaysPrivate(t *testing.T) {
	runSyncDisabledTypeChange(t, "voice", "text")
}

func TestTypeChange452_SyncDisabledTextToVoiceStaysPrivate(t *testing.T) {
	runSyncDisabledTypeChange(t, "text", "voice")
}

// typeChangeMigrationFiles reads the 000209 up and down migrations.
func typeChangeMigrationFiles(t *testing.T) (up, down string) {
	t.Helper()
	read := func(name string) string {
		// #nosec G304 -- fixed, test-owned migration filenames relative to the package directory.
		b, err := os.ReadFile("../../migrations/" + name)
		require.NoError(t, err)
		return string(b)
	}
	return read("000209_channel_override_catalog.up.sql"), read("000209_channel_override_catalog.down.sql")
}

func typeChangeCatalogApplied(t *testing.T, ts *testhelpers.TestServer) bool {
	t.Helper()
	var n int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM pg_constraint WHERE conname = 'channel_permission_overrides_allow_catalog'`).Scan(&n))
	return n == 1
}

// Rows written before 000209 could hold both view bits. The migration keeps
// only the channel's current type's view bit, and a later type change must
// translate it. The test runs the 000209 down, seeds those rows on an unsynced
// voice channel and an unsynced text channel, runs the up, and changes both.
func TestTypeChange452_Migrated000209RowsStayPrivate(t *testing.T) {
	ts, owner, serverID, _ := setupWithChannel(t)
	up, down := typeChangeMigrationFiles(t)
	require.True(t, typeChangeCatalogApplied(t, ts), "the test database must be on the 000209 schema")
	t.Cleanup(func() {
		if !typeChangeCatalogApplied(t, ts) {
			_, err := ts.DB.Exec(up)
			require.NoError(t, err)
		}
	})
	f := newPrivateTypeChangeFixture(t, ts, serverID, "m209")
	voiceID := ts.CreateVoiceChannel(t, serverID, "m209-private-voice")
	textID := ts.CreateTestChannel(t, serverID, "m209-private-text")

	_, err := ts.DB.Exec(down)
	require.NoError(t, err)
	for _, channelID := range []string{voiceID, textID} {
		for _, r := range f.rows() {
			insertTypeChangeOverride(t, ts, channelID, r.targetType, r.targetID, r.allow, r.deny)
		}
	}
	_, err = ts.DB.Exec(up)
	require.NoError(t, err)
	f.assertRowsHoldOnlyView(t, voiceID, typeChangeViewVoice, "precondition: 000209 keeps bit 9 on the voice rows")
	f.assertRowsHoldOnlyView(t, textID, typeChangeViewText, "precondition: 000209 keeps bit 10 on the text rows")
	require.Equal(t, f.privateAudience(), f.audience(t, voiceID, "voice"), "precondition: the voice channel is private")
	require.Equal(t, f.privateAudience(), f.audience(t, textID, "text"), "precondition: the text channel is private")

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, voiceID, "m209-now-text", "text"))
	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, textID, "m209-now-voice", "voice"))

	f.assertPrivateAfterTypeChange(t, voiceID, "text")
	f.assertPrivateAfterTypeChange(t, textID, "voice")
}

// typeChangeAdministratorAudits lists the channel_override_administrator_revoked
// rows for a channel as "override_id actor".
func typeChangeAdministratorAudits(t *testing.T, ts *testhelpers.TestServer, serverID, channelID string) []string {
	t.Helper()
	rows, err := ts.DB.Query(`
		SELECT metadata->>'override_id', COALESCE(actor_id::text, 'NULL')
		FROM audit_log
		WHERE server_id = $1 AND action = 'channel_override_administrator_revoked' AND target_id = $2
		ORDER BY 1`, serverID, channelID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	out := []string{}
	for rows.Next() {
		var overrideID, actor string
		require.NoError(t, rows.Scan(&overrideID, &actor))
		out = append(out, overrideID+" "+actor)
	}
	require.NoError(t, rows.Err())
	return out
}

// A voice channel holds a legacy pair: a role allows 62|9 and a user of that
// role is denied 62|9. The type change to text clears bit 62 from both rows in
// the same rewrite that translates their view bit (D-P20, D-P1): the allow
// becomes 1024, the deny becomes 1024, one audit row per bit-62 row names the
// acting user, and the user is never a superuser on the channel, before or
// after.
func TestTypeChange452_AdministratorRowsClearedWithTranslation(t *testing.T) {
	ts, owner, serverID, _ := setupWithChannel(t)
	voiceID := ts.CreateVoiceChannel(t, serverID, "v2t-admin-pair")
	roleID := ts.CreateTestRole(t, serverID, "legacy-admin-pair", 1, int64(rbac.BasePermissions))
	member := ts.CreateTestUser(t, "v2t-admin-pair-member")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	ts.AssignRoleToUser(t, serverID, member.ID, roleID)
	pair := typeChangeAdministrator | typeChangeViewVoice
	roleRow := insertTypeChangeLegacyOverride(t, ts, voiceID, "role", roleID, pair, 0)
	userRow := insertTypeChangeLegacyOverride(t, ts, voiceID, "user", member.ID, 0, pair)
	resolver := uncachedResolver(ts)
	ctx := context.Background()
	before, err := resolver.ResolveEffectivePermissionsUncached(ctx, serverID, member.ID, voiceID)
	require.NoError(t, err)
	require.False(t, before.Has(rbac.PermAdministrator), "precondition: the user's bit-62 deny masks the role's bit-62 allow")

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, voiceID, "admin-pair-now-text", "text"))

	assert.Equal(t, 0, rowCount(t, ts,
		`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND ((allow | deny) & $2::bigint) <> 0`,
		voiceID, typeChangeAdministrator), "no row on the channel keeps bit 62")
	role := readTypeChangeOverride(t, ts, roleRow)
	assert.Equal(t, [2]int64{typeChangeViewText, 0}, [2]int64{role.allow, role.deny})
	user := readTypeChangeOverride(t, ts, userRow)
	assert.Equal(t, [2]int64{0, typeChangeViewText}, [2]int64{user.allow, user.deny})
	assert.Equal(t, []string{
		minString(roleRow, userRow) + " " + owner.ID,
		maxString(roleRow, userRow) + " " + owner.ID,
	}, typeChangeAdministratorAudits(t, ts, serverID, voiceID), "one audit row per bit-62 row, naming the acting user")
	after, err := resolver.ResolveEffectivePermissionsUncached(ctx, serverID, member.ID, voiceID)
	require.NoError(t, err)
	assert.False(t, after.Has(rbac.PermAdministrator), "the user is never a superuser on the channel")
	assert.False(t, typeChangeAudience(t, ts, serverID, voiceID, "text", member.ID)[member.ID],
		"the user's translated deny still hides the channel from them")
}

func minString(a, b string) string {
	if a < b {
		return a
	}
	return b
}

func maxString(a, b string) string {
	if a < b {
		return b
	}
	return a
}

// An allow of the new type's view bit that was inert on the old type is not
// activated (D-P20 replaces the allow's new view bit). A voice channel denies
// bit 9 to @everyone; a user holds an allow of bit 10, which a voice channel
// never reads, so the user is hidden. After the change to text the user must
// stay hidden: the allow of bit 10 is dropped, and @everyone denies bit 10.
func TestTypeChange452_InertNewViewAllowIsDropped(t *testing.T) {
	ts, owner, serverID, _ := setupWithChannel(t)
	voiceID := ts.CreateVoiceChannel(t, serverID, "v2t-inert-allow")
	member := ts.CreateTestUser(t, "v2t-inert-allow-member")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	everyone := everyoneRoleID(t, ts, serverID)
	everyoneRow := insertTypeChangeOverride(t, ts, voiceID, "role", everyone, 0, typeChangeViewVoice)
	userRow := insertTypeChangeOverride(t, ts, voiceID, "user", member.ID, typeChangeViewText, 0)
	require.False(t, typeChangeAudience(t, ts, serverID, voiceID, "voice", member.ID)[member.ID], "precondition: the user is hidden on voice")

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, voiceID, "inert-allow-now-text", "text"))

	e := readTypeChangeOverride(t, ts, everyoneRow)
	assert.Equal(t, [2]int64{0, typeChangeViewText}, [2]int64{e.allow, e.deny})
	u := readTypeChangeOverride(t, ts, userRow)
	assert.Equal(t, [2]int64{0, 0}, [2]int64{u.allow, u.deny}, "the inert allow of bit 10 is dropped, not activated")
	assert.False(t, typeChangeAudience(t, ts, serverID, voiceID, "text", member.ID)[member.ID], "the user stays hidden on text")
}

// D-P21: a voice-to-text-to-voice round trip on an unsynced channel resets its
// voice-only overrides. The view bit survives the round trip; a voice-only
// deny such as Speak (17) does not come back.
func TestTypeChange452_RoundTripResetsVoiceOnlyOverrides(t *testing.T) {
	ts, owner, serverID, _ := setupWithChannel(t)
	voiceID := ts.CreateVoiceChannel(t, serverID, "round-trip")
	speak := int64(rbac.PermSpeak)
	row := insertTypeChangeOverride(t, ts, voiceID, "role", everyoneRoleID(t, ts, serverID), 0, speak|typeChangeViewVoice)

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, voiceID, "round-trip-text", "text"))
	mid := readTypeChangeOverride(t, ts, row)
	assert.Equal(t, [2]int64{0, typeChangeViewText}, [2]int64{mid.allow, mid.deny}, "on text the deny is bit 10 only")
	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, voiceID, "round-trip-voice", "voice"))

	after := readTypeChangeOverride(t, ts, row)
	assert.Equal(t, [2]int64{0, typeChangeViewVoice}, [2]int64{after.allow, after.deny},
		"the view deny survives the round trip; the Speak deny does not (D-P21)")
}

// typeChangePropertyBits are the bits the property test draws rows from: both
// view bits, a bit both types hold (11) and two voice-only bits (16, 17).
var typeChangePropertyBits = []int64{
	typeChangeViewVoice, typeChangeViewText,
	int64(rbac.PermSendMessages), int64(rbac.PermJoinVoice), int64(rbac.PermSpeak),
}

func randomTypeChangeBits(r *mathrand.Rand) int64 {
	var v int64
	for _, bit := range typeChangePropertyBits {
		if r.IntN(2) == 0 {
			v |= bit
		}
	}
	return v
}

// The D-P20 rewrite never widens a channel's audience, in either direction
// and in both engines. Every member holds both view bits at server scope (the
// @everyone base), so the base-role difference between bits 9 and 10 (D-P15)
// is out of the picture. Each case seeds random role and user rows over bits
// {9, 10, 11, 16, 17}, records the audience on the old type, changes the type
// through RewriteChannelOverridesToTypeTx, and requires the new audience to be a
// subset of the old one, and equal to it when no row held the new type's view
// bit. The seed is fixed, so the cases are the same on every run.
func TestTypeChange452_TranslationNeverWidensAudience(t *testing.T) {
	ts, _, serverID, channelID := setupWithChannel(t)
	r1 := ts.CreateTestRole(t, serverID, "property-r1", 1, 0)
	r2 := ts.CreateTestRole(t, serverID, "property-r2", 2, 0)
	members := make([]string, 4)
	for i := range members {
		u := ts.CreateTestUser(t, fmt.Sprintf("property-m%d", i))
		ts.AddMemberToServer(t, serverID, u.ID, roleMember)
		members[i] = u.ID
	}
	ts.AssignRoleToUser(t, serverID, members[1], r1)
	ts.AssignRoleToUser(t, serverID, members[2], r2)
	ts.AssignRoleToUser(t, serverID, members[3], r1)
	ts.AssignRoleToUser(t, serverID, members[3], r2)
	type target struct{ targetType, targetID string }
	targets := make([]target, 0, 3+len(members))
	targets = append(targets, target{"role", everyoneRoleID(t, ts, serverID)}, target{"role", r1}, target{"role", r2})
	for _, m := range members {
		targets = append(targets, target{"user", m})
	}
	// A fixed-seed generator, so the cases are reproducible; not a secret.
	rng := mathrand.New(mathrand.NewPCG(452, 20)) //nolint:gosec // deterministic test case generator, not a security use
	const casesPerDirection = 200
	for _, dir := range []struct{ from, to string }{{"voice", "text"}, {"text", "voice"}} {
		vNew := typeChangeViewBit(dir.to)
		equalCases := 0
		for i := 0; i < casesPerDirection; i++ {
			_, err := ts.DB.Exec(`DELETE FROM channel_permission_overrides WHERE channel_id = $1`, channelID)
			require.NoError(t, err)
			_, err = ts.DB.Exec(`UPDATE channels SET type = $1 WHERE id = $2`, dir.from, channelID)
			require.NoError(t, err)
			heldNew := false
			var seeded []string
			for _, tg := range targets {
				if rng.IntN(2) == 0 {
					continue
				}
				allow, deny := randomTypeChangeBits(rng), randomTypeChangeBits(rng)
				heldNew = heldNew || (allow|deny)&vNew != 0
				insertTypeChangeOverride(t, ts, channelID, tg.targetType, tg.targetID, allow, deny)
				seeded = append(seeded, fmt.Sprintf("%s:%s allow=%d deny=%d", tg.targetType, tg.targetID, allow, deny))
			}
			pre := typeChangeAudience(t, ts, serverID, channelID, dir.from, members...)

			tx, err := ts.DB.Begin()
			require.NoError(t, err)
			_, err = tx.Exec(`UPDATE channels SET type = $1 WHERE id = $2`, dir.to, channelID)
			require.NoError(t, err)
			_, err = rbac.RewriteChannelOverridesToTypeTx(context.Background(), tx, channelID, dir.to, nil)
			require.NoError(t, errors.Join(err, rollbackOnError(tx, err)))
			require.NoError(t, tx.Commit())

			post := typeChangeAudience(t, ts, serverID, channelID, dir.to, members...)
			for _, m := range members {
				if post[m] && !pre[m] {
					t.Fatalf("%s to %s case %d widened the audience: %s now sees the channel\nrows: %v", dir.from, dir.to, i, m, seeded)
				}
			}
			if !heldNew {
				equalCases++
				require.Equal(t, pre, post, "%s to %s case %d: with no row holding the new view bit the audience must not change\nrows: %v", dir.from, dir.to, i, seeded)
			}
		}
		require.Positive(t, equalCases, "the cases must include some with no row holding the new view bit")
	}
}

func rollbackOnError(tx interface{ Rollback() error }, err error) error {
	if err == nil {
		return nil
	}
	return tx.Rollback()
}
