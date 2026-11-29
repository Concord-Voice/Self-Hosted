package channels_test

// #452 Phase 4 (architect ruling 2026-11-29): an in-place type change on a
// synced channel merges per target and deletes no row (D-P24), and every
// writer in this package that deletes a channel's rows audits the bit-62 rows
// it deleted (Phase 4 M4). The first two tests are the red-team PoC
// (zz_redteam452_synced_typechange_test.go) and its control, inverted: the
// local denies must survive.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const synced452Muted = int64(rbac.PermSendMessages | rbac.PermReadMessageHistory)

type synced452Fixture struct {
	ts                           *testhelpers.TestServer
	owner, muted, hidden         testhelpers.TestUser
	serverID, groupID, channelID string
	resolver                     *rbac.Resolver
}

// synced452Setup is the red-team fixture: a public category with one benign
// row for @all, a text channel in it, synced through the real permission-sync
// route when synced is true, and two local per-user denies the owner writes
// through the real override PUT route.
func synced452Setup(t *testing.T, synced bool) synced452Fixture {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	f := synced452Fixture{ts: ts}
	f.owner = ts.CreateTestUser(t, "rt452owner")
	f.muted = ts.CreateTestUser(t, "rt452muted")
	f.hidden = ts.CreateTestUser(t, "rt452hidden")
	f.serverID = ts.CreateTestServer(t, f.owner.ID, "rt452")
	ts.AddMemberToServer(t, f.serverID, f.muted.ID, roleMember)
	ts.AddMemberToServer(t, f.serverID, f.hidden.ID, roleMember)
	f.channelID = ts.CreateTestChannel(t, f.serverID, "rt452-general")
	f.groupID = uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'rt452-cat', 0)`, f.groupID, f.serverID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
		VALUES (gen_random_uuid(), $1, 'role', $2, 0, $3)`, f.groupID, everyoneRoleID(t, ts, f.serverID), int64(rbac.PermMentionEveryone))
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE channels SET group_id = $1 WHERE id = $2`, f.groupID, f.channelID)
	require.NoError(t, err)
	if synced {
		setChannelPermissionSync(t, ts, f.owner, f.channelID, true)
	}
	putChannelOverride(t, ts, f.owner, f.channelID, "user", f.muted.ID, 0, synced452Muted)
	putChannelOverride(t, ts, f.owner, f.channelID, "user", f.hidden.ID, 0, int64(rbac.PermViewTextChannels))
	var stillSynced bool
	require.NoError(t, ts.DB.QueryRow(`SELECT sync_permissions FROM channels WHERE id = $1`, f.channelID).Scan(&stillSynced))
	require.Equal(t, synced, stillSynced, "the override PUT does not change sync_permissions")
	f.resolver = uncachedResolver(ts)
	return f
}

// putChannelOverride writes one override through the real PUT route.
func putChannelOverride(t *testing.T, ts *testhelpers.TestServer, owner testhelpers.TestUser, channelID, targetType, targetID string, allow, deny int64) {
	t.Helper()
	w := ts.DoRequest(http.MethodPut, pathChannelsPrefix+channelID+"/overrides", map[string]interface{}{
		"target_type": targetType, "target_id": targetID,
		"allow": strconv.FormatInt(allow, 10), "deny": strconv.FormatInt(deny, 10),
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, "override PUT: %s", w.Body.String())
}

func (f synced452Fixture) perms(t *testing.T, userID string) rbac.Permission {
	t.Helper()
	p, err := f.resolver.ResolveEffectivePermissionsUncached(context.Background(), f.serverID, userID, f.channelID)
	require.NoError(t, err)
	return p
}

func (f synced452Fixture) userRows(t *testing.T) int {
	t.Helper()
	return rowCount(t, f.ts, `SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = 'user'`, f.channelID)
}

func (f synced452Fixture) requireDeniesSurvive(t *testing.T) {
	t.Helper()
	require.Equal(t, http.StatusOK, patchChannelType(t, f.ts, f.owner, f.channelID, "rt452-general", "voice"))
	after := f.perms(t, f.muted.ID)
	assert.False(t, after.Has(rbac.PermSendMessages), "the per-channel Send Messages deny survives")
	assert.False(t, after.Has(rbac.PermReadMessageHistory), "the per-channel Read Message History deny survives")
	assert.False(t, f.perms(t, f.hidden.ID).Has(rbac.PermViewVoiceChannels), "the hidden member does not hold View Voice in the Go resolver")
	assert.False(t, typeChangeAudience(t, f.ts, f.serverID, f.channelID, "voice", f.hidden.ID)[f.hidden.ID],
		"the hidden member is absent from the SQL audience too")
	assert.Equal(t, 2, f.userRows(t), "no local row is deleted")
	_, deny := syncedChannelRow(t, f.ts, f.channelID, "user", f.hidden.ID)
	assert.Equal(t, int64(rbac.PermViewVoiceChannels), deny, "the hidden member's deny is translated to the voice view bit")
}

// The red-team PoC, inverted (D-P24): a synced channel's local per-user denies
// survive an in-place text-to-voice change.
func TestSyncedInPlaceTypeChange_KeepsLocalDenies(t *testing.T) {
	f := synced452Setup(t, true)
	before := f.perms(t, f.muted.ID)
	require.False(t, before.Has(rbac.PermSendMessages), "precondition: muted member cannot send")
	require.False(t, before.Has(rbac.PermReadMessageHistory), "precondition: muted member cannot read history")
	require.False(t, f.perms(t, f.hidden.ID).Has(rbac.PermViewTextChannels), "precondition: hidden member cannot view")
	f.requireDeniesSurvive(t)
	requireStillSynced(t, f.ts, f.channelID, "voice", f.groupID)
}

// The red-team control: the same edits on an unsynced channel survive the
// same change (D-P20 translation).
func TestUnsyncedInPlaceTypeChange_KeepsLocalDenies(t *testing.T) {
	f := synced452Setup(t, false)
	f.requireDeniesSurvive(t)
}

// The asymmetric-view category of the Phase 4 ruling: @all is denied View
// Text (10) only, so text children are private and voice children public, and
// staff are allowed bit 10. Bit 10 is inert on voice, so the voice child's
// copies are (0, 0). With one local user row beside them, the copies must
// still follow the category on a change to text: a whole-channel exact-copy
// test would translate them to (0, 0) and show the new text channel to every
// member. The staff ROLE row is asserted as the ruling gives it; staff
// visibility is asserted through a staff USER row, because a role deny beats
// a role allow in this resolver (the C1 fixture ruling), so the @all deny
// hides a role allow of bit 10 on any channel.
func TestSyncedVoiceToText_UneditedCopyFollowsCategoryBesideLocalRow(t *testing.T) {
	viewText := int64(rbac.PermViewTextChannels)
	var everyone, staffRole string
	var staff, member, local testhelpers.TestUser
	ts, owner, serverID, groupID, channelID := newSyncedChild(t, "voice", func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		everyone = everyoneRoleID(t, ts, serverID)
		staffRole = ts.CreateTestRole(t, serverID, "asym-staff", 1, int64(rbac.BasePermissions))
		staff = ts.CreateTestUser(t, "asym-staff-user")
		ts.AddMemberToServer(t, serverID, staff.ID, roleMember)
		ts.AssignRoleToUser(t, serverID, staff.ID, staffRole)
		return []syncedCategoryRow{{"role", everyone, 0, viewText}, {"role", staffRole, viewText, 0}, {"user", staff.ID, viewText, 0}}
	})
	member = ts.CreateTestUser(t, "asym-member")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	local = ts.CreateTestUser(t, "asym-local")
	ts.AddMemberToServer(t, serverID, local.ID, roleMember)
	everyoneAllow, everyoneDeny := syncedChannelRow(t, ts, channelID, "role", everyone)
	require.Equal(t, [2]int64{0, 0}, [2]int64{everyoneAllow, everyoneDeny}, "precondition: bit 10 is inert on voice, so the @all copy is (0, 0)")
	putChannelOverride(t, ts, owner, channelID, "user", local.ID, 0, int64(rbac.PermSpeak))

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "asym-now-text", "text"))
	requireStillSynced(t, ts, channelID, "text", groupID)

	audience := typeChangeAudience(t, ts, serverID, channelID, "text", member.ID, staff.ID)
	assert.False(t, audience[member.ID], "a plain member is hidden in both engines")
	assert.True(t, audience[staff.ID], "staff are visible in both engines")
	everyoneAllow, everyoneDeny = syncedChannelRow(t, ts, channelID, "role", everyone)
	assert.Equal(t, [2]int64{0, viewText}, [2]int64{everyoneAllow, everyoneDeny}, "the @all copy follows the category")
	staffAllow, staffDeny := syncedChannelRow(t, ts, channelID, "role", staffRole)
	assert.Equal(t, [2]int64{viewText, 0}, [2]int64{staffAllow, staffDeny}, "the staff copy follows the category")
	assert.Equal(t, 1, rowCount(t, ts,
		`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2`,
		channelID, local.ID), "the local row is kept")
}

// syncedTextChildWithLocalRow builds a synced text child of a category whose
// @all row denies Speak (voice only, so the text copy is (0, 0)), plus one
// local user row written through the PUT route.
func syncedTextChildWithLocalRow(t *testing.T) (ts *testhelpers.TestServer, owner testhelpers.TestUser, serverID, groupID, channelID, everyone string) {
	t.Helper()
	ts, owner, serverID, groupID, channelID = newSyncedChild(t, "text", func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		everyone = everyoneRoleID(t, ts, serverID)
		return []syncedCategoryRow{{"role", everyone, 0, int64(rbac.PermSpeak)}}
	})
	local := ts.CreateTestUser(t, "speak-local")
	ts.AddMemberToServer(t, serverID, local.ID, roleMember)
	putChannelOverride(t, ts, owner, channelID, "user", local.ID, 0, int64(rbac.PermSendMessages))
	return ts, owner, serverID, groupID, channelID, everyone
}

// An unedited copy takes the category's deny of a bit the new type adds: the
// category's deny of Speak, inert on text, holds on the voice channel, even
// though a local row sits beside the copy.
func TestSyncedTextToVoice_UneditedCopyTakesCategoryVoiceDeny(t *testing.T) {
	ts, owner, serverID, _, channelID, everyone := syncedTextChildWithLocalRow(t)
	member := ts.CreateTestUser(t, "speak-member")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "speak-now-voice", "voice"))

	allow, deny := syncedChannelRow(t, ts, channelID, "role", everyone)
	assert.Equal(t, [2]int64{0, int64(rbac.PermSpeak)}, [2]int64{allow, deny}, "the @all row is its category row masked to voice")
	perms, err := uncachedResolver(ts).ResolveEffectivePermissionsUncached(context.Background(), serverID, member.ID, channelID)
	require.NoError(t, err)
	assert.False(t, perms.Has(rbac.PermSpeak), "a plain member cannot Speak")
}

// An edited copy keeps its edit and adds the category's deny of a bit the new
// type adds.
func TestSyncedTextToVoice_EditedCopyKeepsEditAndAddsCategoryDeny(t *testing.T) {
	ts, owner, _, _, channelID, everyone := syncedTextChildWithLocalRow(t)
	putChannelOverride(t, ts, owner, channelID, "role", everyone, 0, int64(rbac.PermSendMessages))

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "edited-now-voice", "voice"))

	allow, deny := syncedChannelRow(t, ts, channelID, "role", everyone)
	assert.Equal(t, [2]int64{0, int64(rbac.PermSendMessages | rbac.PermSpeak)}, [2]int64{allow, deny})
}

// An edited copy does not get the category's allows of the bits the new type
// adds: merging them would undo a local view removal (trade-off 1).
func TestSyncedTextToVoice_EditedCopyGetsNoCategoryAllow(t *testing.T) {
	grant := int64(rbac.PermViewVoiceChannels | rbac.PermViewTextChannels | rbac.PermSpeak)
	var roleID string
	ts, owner, _, _, channelID := newSyncedChild(t, "text", func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		roleID = ts.CreateTestRole(t, serverID, "no-allow-merge", 1, int64(rbac.BasePermissions))
		return []syncedCategoryRow{{"role", roleID, grant, 0}}
	})
	allow, _ := syncedChannelRow(t, ts, channelID, "role", roleID)
	require.Equal(t, int64(rbac.PermViewTextChannels), allow, "precondition: the text copy allows bit 10 only")
	putChannelOverride(t, ts, owner, channelID, "role", roleID, 0, 0)

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "no-allow-now-voice", "voice"))

	allow, _ = syncedChannelRow(t, ts, channelID, "role", roleID)
	assert.Zero(t, allow, "the edited copy's allow stays 0")
}

// A category row whose channel copy was deleted is not re-created.
func TestSyncedTypeChange_DeletedCopyNotRecreated(t *testing.T) {
	var roleID string
	ts, owner, _, _, channelID := newSyncedChild(t, "text", func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		roleID = ts.CreateTestRole(t, serverID, "deleted-copy", 1, int64(rbac.BasePermissions))
		return []syncedCategoryRow{{"role", roleID, int64(rbac.PermSendMessages), 0}}
	})
	var copyID string
	require.NoError(t, ts.DB.QueryRow(`SELECT id FROM channel_permission_overrides WHERE channel_id = $1 AND target_id = $2`,
		channelID, roleID).Scan(&copyID))
	w := ts.DoRequest(http.MethodDelete, pathChannelsPrefix+channelID+"/overrides/"+copyID, nil, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "deleted-copy-voice", "voice"))

	assert.Zero(t, rowCount(t, ts, `SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND target_id = $2`,
		channelID, roleID), "no row for that role after the change")
}

// administratorAuditRow is one channel_override_administrator_revoked row.
type administratorAuditRow struct {
	actor    string
	metadata map[string]any
}

func administratorAuditRows(t *testing.T, ts *testhelpers.TestServer, serverID string) []administratorAuditRow {
	t.Helper()
	rows, err := ts.DB.Query(`
		SELECT COALESCE(actor_id::text, 'NULL'), metadata FROM audit_log
		WHERE server_id = $1 AND action = 'channel_override_administrator_revoked'
		ORDER BY metadata->>'override_id'`, serverID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []administratorAuditRow
	for rows.Next() {
		var r administratorAuditRow
		var raw []byte
		require.NoError(t, rows.Scan(&r.actor, &raw))
		require.NoError(t, json.Unmarshal(raw, &r.metadata))
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

// A synced channel's legacy bit-62 copy is an edited copy: the type change
// translates and strips it, and audits it with the acting user and cause
// type_change.
func TestSyncedTypeChange_AuditsAdministratorRows(t *testing.T) {
	var roleID string
	ts, owner, serverID, _, channelID := newSyncedChild(t, "voice", func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		roleID = ts.CreateTestRole(t, serverID, "legacy-copy", 1, int64(rbac.BasePermissions))
		return []syncedCategoryRow{{"role", roleID, int64(rbac.PermSendMessages), 0}}
	})
	_, err := ts.DB.Exec(`DELETE FROM channel_permission_overrides WHERE channel_id = $1 AND target_id = $2`, channelID, roleID)
	require.NoError(t, err)
	legacyRow := insertTypeChangeLegacyOverride(t, ts, channelID, "role", roleID, typeChangeAdministrator|int64(rbac.PermSendMessages), 0)

	require.Equal(t, http.StatusOK, patchChannelType(t, ts, owner, channelID, "legacy-copy-text", "text"))

	assert.Zero(t, rowCount(t, ts,
		`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1 AND ((allow | deny) & $2::bigint) <> 0`,
		channelID, typeChangeAdministrator), "no row keeps bit 62")
	send := int64(rbac.PermSendMessages)
	allow, deny := syncedChannelRow(t, ts, channelID, "role", roleID)
	assert.Equal(t, [2]int64{send, 0}, [2]int64{allow, deny}, "the edited copy keeps its translation without bit 62")
	audit := administratorAuditRows(t, ts, serverID)
	require.Len(t, audit, 1)
	assert.Equal(t, owner.ID, audit[0].actor)
	assert.Equal(t, map[string]any{
		"override_id":      legacyRow,
		"target_type":      "role",
		"target_id":        roleID,
		"allow_before":     strconv.FormatInt(typeChangeAdministrator|send, 10),
		"deny_before":      "0",
		"allow":            strconv.FormatInt(send, 10),
		"deny":             "0",
		"channel_deleted":  false,
		"override_deleted": false,
		"cause":            "type_change",
	}, audit[0].metadata)
}

// installTypeChangeCommitFailure makes the next COMMIT that updated channelID's
// channels row fail, through a deferred constraint trigger, and removes the
// trigger when the test ends.
func installTypeChangeCommitFailure(t *testing.T, ts *testhelpers.TestServer, channelID string) {
	t.Helper()
	t.Cleanup(func() {
		for _, q := range []string{
			`DROP TRIGGER IF EXISTS type_change_452_commit_trigger ON channels`,
			`DROP FUNCTION IF EXISTS type_change_452_commit_fail()`,
			`DROP TABLE IF EXISTS type_change_452_commit_control`,
		} {
			if _, err := ts.DB.Exec(q); err != nil {
				t.Errorf("cleanup %q: %v", q, err)
			}
		}
	})
	_, err := ts.DB.Exec(`
CREATE TABLE type_change_452_commit_control (scope_id UUID PRIMARY KEY);
CREATE OR REPLACE FUNCTION type_change_452_commit_fail() RETURNS trigger AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM type_change_452_commit_control WHERE scope_id = NEW.id) THEN
    RAISE EXCEPTION 'type change commit failure';
  END IF;
  RETURN NEW;
END; $$ LANGUAGE plpgsql;
CREATE CONSTRAINT TRIGGER type_change_452_commit_trigger
AFTER UPDATE ON channels DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION type_change_452_commit_fail()`)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO type_change_452_commit_control (scope_id) VALUES ($1)`, channelID)
	require.NoError(t, err)
}

// An ambiguous type-change commit writes no audit row; one
// administrator_override_strip_unconfirmed line with the server, channel and
// override ids is the trace (Phase 4 M5). The commit is refused by a deferred
// trigger, so the driver reports a COMMIT failure the coordinator cannot
// distinguish from a lost acknowledgement.
func TestTypeChange_AmbiguousCommitLogsUnconfirmedStrip(t *testing.T) {
	ts, owner, serverID, channelID := setupWithChannel(t)
	legacyRow := insertTypeChangeLegacyOverride(t, ts, channelID, "role", everyoneRoleID(t, ts, serverID), typeChangeAdministrator, 0)
	installTypeChangeCommitFailure(t, ts, channelID)
	logs := ts.CaptureLogs(t)

	code := patchChannelType(t, ts, owner, channelID, "ambiguous-voice", "voice")

	assert.Equal(t, http.StatusInternalServerError, code, "the ambiguous commit is not a success")
	assert.Empty(t, administratorAuditRows(t, ts, serverID), "no audit row after an unconfirmed commit")
	var lines []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "administrator_override_strip_unconfirmed") {
			lines = append(lines, line)
		}
	}
	require.Len(t, lines, 1, "one unconfirmed-strip line")
	assert.Contains(t, lines[0], serverID)
	assert.Contains(t, lines[0], channelID)
	assert.Contains(t, lines[0], legacyRow)
	assert.Contains(t, lines[0], "type_change")
	for _, key := range []string{"allow", "deny", "allow_before", "deny_before"} {
		assert.NotContains(t, lines[0], key, "no bitfield in the line")
	}
}

// --- Phase 4 M4: the delete-all writers in this package audit the bit-62
// rows they delete, with the acting user and their cause.

// syncedChildWithDeleteWriterRows is a synced text child holding one bit-62
// row (a role nobody holds, allow 62|Send) and one ordinary row (a member,
// deny Send), and a second category to move it to.
func syncedChildWithDeleteWriterRows(t *testing.T) (ts *testhelpers.TestServer, owner testhelpers.TestUser, serverID, groupID, otherGroupID, channelID, roleID, legacyRow string) {
	t.Helper()
	ts, owner, serverID, groupID, channelID = newSyncedChild(t, "text", func(ts *testhelpers.TestServer, serverID string) []syncedCategoryRow {
		return []syncedCategoryRow{{"role", everyoneRoleID(t, ts, serverID), 0, int64(rbac.PermMentionEveryone)}}
	})
	roleID = ts.CreateTestRole(t, serverID, "legacy-delete-writer", 1, 0)
	legacyRow = insertTypeChangeLegacyOverride(t, ts, channelID, "role", roleID, typeChangeAdministrator|int64(rbac.PermSendMessages), 0)
	member := ts.CreateTestUser(t, "delete-writer-member")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	insertTypeChangeOverride(t, ts, channelID, "user", member.ID, 0, int64(rbac.PermSendMessages))
	otherGroupID = uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'other-category', 1)`, otherGroupID, serverID)
	require.NoError(t, err)
	return ts, owner, serverID, groupID, otherGroupID, channelID, roleID, legacyRow
}

// requireOneDeletedAdministratorAudit asserts exactly one audit row, for the
// planted bit-62 row, naming the acting user and cause.
func requireOneDeletedAdministratorAudit(t *testing.T, ts *testhelpers.TestServer, serverID, ownerID, cause, roleID, legacyRow string) {
	t.Helper()
	assert.Zero(t, rowCount(t, ts, `SELECT COUNT(*) FROM channel_permission_overrides WHERE id = $1`, legacyRow), "the bit-62 row is deleted")
	audit := administratorAuditRows(t, ts, serverID)
	require.Len(t, audit, 1, "one audit row, for the bit-62 override only")
	assert.Equal(t, ownerID, audit[0].actor)
	assert.Equal(t, map[string]any{
		"override_id":      legacyRow,
		"target_type":      "role",
		"target_id":        roleID,
		"allow_before":     strconv.FormatInt(typeChangeAdministrator|int64(rbac.PermSendMessages), 10),
		"deny_before":      "0",
		"allow":            "0",
		"deny":             "0",
		"channel_deleted":  false,
		"override_deleted": true,
		"cause":            cause,
	}, audit[0].metadata)
}

func TestSyncedChannelMove_AuditsDeletedAdministratorRows(t *testing.T) {
	ts, owner, serverID, _, otherGroupID, channelID, roleID, legacyRow := syncedChildWithDeleteWriterRows(t)

	w := ts.DoRequest(http.MethodPatch, pathChannelsPrefix+channelID, map[string]interface{}{
		"name": "moved-synced", "type": "text", "group_id": otherGroupID,
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	requireStillSynced(t, ts, channelID, "text", otherGroupID)
	requireOneDeletedAdministratorAudit(t, ts, serverID, owner.ID, "synced_channel_move", roleID, legacyRow)
}

func TestReorderSyncedChannel_AuditsDeletedAdministratorRows(t *testing.T) {
	ts, owner, serverID, _, otherGroupID, channelID, roleID, legacyRow := syncedChildWithDeleteWriterRows(t)

	w := ts.DoRequest(http.MethodPut, "/api/v1/servers/"+serverID+"/channels/reorder", map[string]interface{}{
		"channels": []map[string]interface{}{{"channel_id": channelID, "group_id": otherGroupID, "position": 0}},
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	requireStillSynced(t, ts, channelID, "text", otherGroupID)
	requireOneDeletedAdministratorAudit(t, ts, serverID, owner.ID, "channel_reorder", roleID, legacyRow)
}

func TestDeleteChannelGroup_AuditsDeletedAdministratorRows(t *testing.T) {
	ts, owner, serverID, groupID, _, channelID, roleID, legacyRow := syncedChildWithDeleteWriterRows(t)

	w := ts.DoRequest(http.MethodDelete, "/api/v1/servers/"+serverID+"/channel-groups/"+groupID, nil,
		testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.Equal(t, 1, rowCount(t, ts, `SELECT COUNT(*) FROM channels WHERE id = $1 AND group_id IS NULL`, channelID),
		"the channel survives the group delete")
	requireOneDeletedAdministratorAudit(t, ts, serverID, owner.ID, "channel_group_delete", roleID, legacyRow)
}
