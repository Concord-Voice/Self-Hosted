//go:build integration

package rbac_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
)

// lccCaptureBound is the row budget the fenced writers pass to
// CaptureChannelKeyCandidatesTx (maxChannelAuthorityChannels in
// authority_tx.go).
const lccCaptureBound = 500

// lccLastUserID sorts after every random user ID, so it is the last row of
// the chat's key index as well as the last row inserted.
const lccLastUserID = "ffffffff-ffff-4fff-bfff-ffffffffffff"

// #467 §6.10, D12. The upgrade narrows a linked chat's audience to its voice
// channel's, and no writer runs for that, so a member who was handed the chat
// key before the upgrade and cannot see the voice channel keeps it until the
// cleanup runner's linked-chat step purges it. One pass purges it with a
// system revocation, and a member who sees the voice channel keeps theirs.
func TestLinkedChatCleanup_PurgesPreUpgradeChatKey(t *testing.T) {
	f := newCleanupFixture(t)
	voiceID := f.ts.CreateVoiceChannel(t, f.serverID, "lcc-voice")
	chatID := lcInsertChat(t, f.ts, f.serverID, voiceID)
	hidden := f.ts.CreateTestUser(t, "lcchidden")
	f.ts.AddMemberToServer(t, f.serverID, hidden.ID, roleMember)
	f.ts.CreateChannelOverride(t, voiceID, "user", hidden.ID, 0, int64(rbac.PermViewVoiceChannels))
	// Both keys predate the upgrade: before #467 the chat ignored the voice deny.
	f.holdKey(t, chatID, hidden.ID)
	f.holdKey(t, chatID, f.member.ID)
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	viewers, err := r.resolver.FilterVisibleUserIDsForChannelFresh(context.Background(), f.serverID, chatID,
		[]string{hidden.ID, f.member.ID})
	require.NoError(t, err)
	require.Equal(t, []string{f.member.ID}, viewers, "PRECONDITION: only the member sees the chat")

	outcome := r.runPass(t)
	requirePassCounts(t, outcome, 0, 0, 0)
	assert.EqualValues(t, 1, outcome["linked_chats_found"], "linked_chats_found")
	assert.EqualValues(t, 1, outcome["linked_chats_cleaned"], "linked_chats_cleaned")
	assert.EqualValues(t, 0, outcome["linked_chats_failed"], "linked_chats_failed")

	assert.Equal(t, []string{f.member.ID}, keyHolders(t, f.ts.DB, chatID),
		"the hidden member's chat key is purged and the member keeps theirs")
	assert.Equal(t, []revocationRecord{{revokedEpoch: 1, successorEpoch: 2, reason: "permission_revocation"}},
		revocations(t, f.ts.DB, chatID), "one system revocation (revoked_by NULL) on the chat")
	assert.Empty(t, revocations(t, f.ts.DB, voiceID), "the voice channel is not rotated")
	assert.Empty(t, r.failureClasses(t))

	assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"],
		"the next pass finds nothing in either step, so the runner completes")
}

// The fenced writers capture at most lccCaptureBound key rows per call, which
// is safe for them because they rotate unconditionally. The linked-chat step
// rolls back when it finds no denied holder, so it must read every holder: a
// hidden member past the bound would otherwise keep a key to the current
// epoch, and every pass would find the chat again and never complete. Here the
// hidden member's row comes after more than lccCaptureBound visible members'
// rows in both insert order and index order.
func TestLinkedChatCleanup_PurgesHolderPastCaptureBound(t *testing.T) {
	f := newCleanupFixture(t)
	voiceID := f.ts.CreateVoiceChannel(t, f.serverID, "lcc-bound-voice")
	chatID := lcInsertChat(t, f.ts, f.serverID, voiceID)
	visible := make([]string, lccCaptureBound+10)
	for i := range visible {
		visible[i] = uuid.NewString()
	}
	lccAddKeyHolders(t, f, chatID, visible, "lccvisible")
	lccAddKeyHolders(t, f, chatID, []string{lccLastUserID}, "lcchidden")
	f.ts.CreateChannelOverride(t, voiceID, "user", lccLastUserID, 0, int64(rbac.PermViewVoiceChannels))

	tx, err := f.ts.DB.Begin()
	require.NoError(t, err)
	captured, captureErr := rbac.CaptureChannelKeyCandidatesTx(context.Background(), tx, []string{chatID}, lccCaptureBound)
	require.NoError(t, tx.Rollback())
	require.NoError(t, captureErr)
	require.Len(t, captured[chatID], lccCaptureBound)
	require.NotContains(t, captured[chatID], lccLastUserID,
		"PRECONDITION: the fenced writers' bounded capture misses the hidden member")

	r := newCleanupRunner(t, f.ts, f.ts.DB)
	started := time.Now()
	outcome := r.runPass(t)
	t.Logf("one pass over %d chat key holders took %s", len(visible)+1, time.Since(started))
	requirePassCounts(t, outcome, 0, 0, 0)
	assert.EqualValues(t, 1, outcome["linked_chats_found"], "linked_chats_found")
	assert.EqualValues(t, 1, outcome["linked_chats_cleaned"], "linked_chats_cleaned")
	assert.EqualValues(t, 0, outcome["linked_chats_failed"], "linked_chats_failed")

	holders := keyHolders(t, f.ts.DB, chatID)
	assert.NotContains(t, holders, lccLastUserID, "the hidden member's chat key is purged")
	assert.Len(t, holders, len(visible), "every visible member keeps theirs")
	assert.Equal(t, []revocationRecord{{revokedEpoch: 1, successorEpoch: 2, reason: "permission_revocation"}},
		revocations(t, f.ts.DB, chatID), "one system revocation on the chat")
	assert.Empty(t, r.failureClasses(t))

	assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"],
		"the next pass finds nothing in either step, so the runner completes")
}

// lccReceipt is one linked_chat_override_receipts row.
type lccReceipt struct {
	id          string
	targetType  string
	targetID    string
	allow, deny int64
}

func lccReceipts(t *testing.T, db *sql.DB, chatID string) []lccReceipt {
	t.Helper()
	rows, err := db.Query(`SELECT id::text, target_type, target_id::text, allow, deny
		FROM linked_chat_override_receipts WHERE channel_id = $1`, chatID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []lccReceipt
	for rows.Next() {
		var r lccReceipt
		require.NoError(t, rows.Scan(&r.id, &r.targetType, &r.targetID, &r.allow, &r.deny))
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	sort.Slice(out, func(i, j int) bool { return out[i].targetType < out[j].targetType })
	return out
}

func lccOverrideCount(t *testing.T, db *sql.DB, chatID string) int {
	t.Helper()
	return rowCountOf(t, db, `SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1`, chatID)
}

func lccOverrideCountByID(t *testing.T, db *sql.DB, id string) int {
	t.Helper()
	return rowCountOf(t, db, `SELECT COUNT(*) FROM channel_permission_overrides WHERE id = $1`, id)
}

// lccFailureSteps returns the step field of every log line that carries a
// failure_class.
func lccFailureSteps(t *testing.T, r *cleanupRunner) []any {
	t.Helper()
	var out []any
	for _, e := range r.entries(t) {
		if _, ok := e["failure_class"]; ok {
			out = append(out, e["step"])
		}
	}
	return out
}

// lccChat is a linked chat whose key holders are the fixture's owner and
// member, both of whom see the voice channel.
func lccChat(t *testing.T, f *cleanupFixture, name string) (voiceID, chatID string) {
	t.Helper()
	voiceID = f.ts.CreateVoiceChannel(t, f.serverID, name)
	chatID = lcInsertChat(t, f.ts, f.serverID, voiceID)
	f.holdKey(t, chatID, f.owner.ID)
	f.holdKey(t, chatID, f.member.ID)
	return voiceID, chatID
}

// D11. A chat's bit-62 rows are deleted into receipts with bit 62 cleared from
// both columns, and audited as channel_override_administrator_revoked with a
// NULL actor, cause linked_chat_cleanup and override_deleted true.
func TestLinkedChatCleanup_DeletesBit62ChatRowsWithAudit(t *testing.T) {
	f := newCleanupFixture(t)
	_, chatID := lccChat(t, f, "lcc-audit-voice")
	roleID := f.ts.CreateTestRole(t, f.serverID, "lcc-role", 10, 0)
	userRow := f.legacyRow(t, chatID, "user", f.member.ID, cleanupBit62|cleanupViewText, cleanupBit62)
	roleRow := f.legacyRow(t, chatID, "role", roleID, 0, cleanupBit62|cleanupViewText)
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	outcome := r.runPass(t)
	requirePassCounts(t, outcome, 0, 0, 0)
	assert.EqualValues(t, 1, outcome["linked_chats_found"])
	assert.EqualValues(t, 1, outcome["linked_chats_cleaned"])
	assert.EqualValues(t, 0, outcome["linked_chats_failed"])

	assert.Zero(t, lccOverrideCount(t, f.ts.DB, chatID), "every chat row is deleted")
	assert.Equal(t, []lccReceipt{
		{id: roleRow, targetType: "role", targetID: roleID, allow: 0, deny: cleanupViewText},
		{id: userRow, targetType: "user", targetID: f.member.ID, allow: cleanupViewText, deny: 0},
	}, lccReceipts(t, f.ts.DB, chatID), "receipts hold the rows with bit 62 cleared in both columns")

	require.Len(t, adminAuditRows(t, f.ts.DB, f.serverID), 2, "one audit row per deleted bit-62 row")
	byID := adminAuditByOverride(t, f.ts.DB, f.serverID)
	requireAdminAuditDeletedBy(t, byID[userRow], nil, string(rbac.StripCauseLinkedChatCleanup),
		userRow, chatID, "user", f.member.ID, cleanupBit62|cleanupViewText, cleanupBit62)
	requireAdminAuditDeletedBy(t, byID[roleRow], nil, "linked_chat_cleanup",
		roleRow, chatID, "role", roleID, 0, cleanupBit62|cleanupViewText)
	assert.Empty(t, r.failureClasses(t))
	assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"], "nothing is left for either step")
}

// 000210 deleted every chat row without bit 62. An old binary can still write
// one afterwards, and the step deletes it into a receipt. No audit row: only a
// bit-62 row is an administrator revocation.
func TestLinkedChatCleanup_DeletesNonBit62RowsWithoutAudit(t *testing.T) {
	f := newCleanupFixture(t)
	_, chatID := lccChat(t, f, "lcc-plain-voice")
	plain := uuid.NewString()
	_, err := f.ts.DB.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, $4, $5)`, plain, chatID, f.member.ID, cleanupViewText, int64(rbac.PermSendMessages))
	require.NoError(t, err)
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	outcome := r.runPass(t)
	requirePassCounts(t, outcome, 0, 0, 0)
	assert.EqualValues(t, 1, outcome["linked_chats_cleaned"])
	assert.Zero(t, lccOverrideCount(t, f.ts.DB, chatID))
	assert.Equal(t, []lccReceipt{{id: plain, targetType: "user", targetID: f.member.ID,
		allow: cleanupViewText, deny: int64(rbac.PermSendMessages)}}, lccReceipts(t, f.ts.DB, chatID),
		"the receipt holds the row unchanged: it carried no bit 62")
	assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID), "a row without bit 62 is not audited")
	assert.Empty(t, r.failureClasses(t))
	assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"])
}

// A user receipt keeps a user ID with no FK. Each pass ends by deleting the
// receipts of users that no longer exist; a receipt of a live user, and a role
// receipt, stay. The scrub does not make the pass count as work.
func TestLinkedChatCleanup_ScrubsErasedUserReceipts(t *testing.T) {
	f := newCleanupFixture(t)
	erased, kept, role, goneChannel := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	for _, r := range []struct{ id, channelID, targetType, targetID string }{
		{erased, f.channelID, "user", uuid.NewString()},
		{kept, f.channelID, "user", f.member.ID},
		{role, f.channelID, "role", uuid.NewString()},
		{goneChannel, uuid.NewString(), "role", uuid.NewString()},
	} {
		_, err := f.ts.DB.Exec(`INSERT INTO linked_chat_override_receipts (id, channel_id, target_type, target_id, allow, deny)
			VALUES ($1, $2, $3, $4, 0, 0)`, r.id, r.channelID, r.targetType, r.targetID)
		require.NoError(t, err)
	}
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"], "a scrub alone is not work")
	var left []string
	require.NoError(t, f.ts.DB.QueryRow(`SELECT COALESCE(array_agg(id::text ORDER BY id), ARRAY[]::text[])
		FROM linked_chat_override_receipts WHERE id = ANY($1::uuid[])`,
		pq.Array([]string{erased, kept, role, goneChannel})).Scan((*pq.StringArray)(&left)))
	assert.ElementsMatch(t, []string{kept, role}, left,
		"the erased user's receipt and the deleted channel's receipt are gone")
	assert.Empty(t, r.failureClasses(t))
}

// A failed receipt scrub logs the write failure_class with step linked_chat
// and counts as found and failed, so the pass is not empty and the runner
// passes again; the next pass scrubs.
func TestLinkedChatCleanup_ScrubFailureIsNotAnEmptyPass(t *testing.T) {
	f := newCleanupFixture(t)
	orphan := uuid.NewString()
	_, err := f.ts.DB.Exec(`INSERT INTO linked_chat_override_receipts (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, 0, 0)`, orphan, uuid.NewString(), uuid.NewString())
	require.NoError(t, err)
	hook, hookDB := stmthook.Open(t)
	r := newCleanupRunner(t, f.ts, hookDB)
	hook.Arm([]string{"DELETE FROM linked_chat_override_receipts r"}, nil, errors.New("injected scrub failure"))

	outcome := r.runPass(t)
	seen, _ := hook.Report()
	require.Equal(t, 1, seen, "the fault fired")
	requirePassCounts(t, outcome, 0, 0, 0)
	assert.EqualValues(t, 1, outcome["linked_chats_found"], "a failed scrub counts as found")
	assert.EqualValues(t, 1, outcome["linked_chats_failed"])
	assert.Equal(t, []string{"admin_override_cleanup_write"}, r.failureClasses(t))
	assert.Equal(t, []any{"linked_chat"}, lccFailureSteps(t, r))
	assert.Empty(t, r.withMsg(t, msgCleanupComplete), "a failed scrub is not an empty pass")

	assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"], "the next pass scrubs and completes")
	var n int
	require.NoError(t, f.ts.DB.QueryRow(`SELECT COUNT(*) FROM linked_chat_override_receipts WHERE id = $1`, orphan).Scan(&n))
	assert.Zero(t, n, "the orphan receipt is gone")
}

// A shutdown during the receipt scrub is a cancelled pass: no failure_class
// and no pass outcome (D-P23).
func TestLinkedChatCleanup_ScrubStopsOnShutdown(t *testing.T) {
	f := newCleanupFixture(t)
	hook, hookDB := stmthook.Open(t)
	r := newCleanupRunner(t, f.ts, hookDB)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hook.Arm([]string{"DELETE FROM linked_chat_override_receipts r"},
		func() error { cancel(); return nil }, context.Canceled)

	wait := rbac.StartAdministratorOverrideCleanupAfter(ctx, r.h, 0, time.Hour)
	require.Eventually(t, func() bool { seen, _ := hook.Report(); return seen == 1 },
		cleanupPassTimeout, 20*time.Millisecond, "the scrub ran")
	wait()
	assert.Empty(t, r.failureClasses(t), "a cancelled scrub logs no failure")
	assert.Zero(t, r.outcomeCount(), "and no pass outcome")
}

// A chat with no override row whose every key holder sees the voice channel
// has no work: no rotation, no receipt, and the pass is empty.
func TestLinkedChatCleanup_NoWorkNoRotation(t *testing.T) {
	f := newCleanupFixture(t)
	voiceID, chatID := lccChat(t, f, "lcc-nowork-voice")
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"], "neither step found anything")
	assert.Empty(t, revocations(t, f.ts.DB, chatID), "no rotation of the chat")
	assert.Empty(t, revocations(t, f.ts.DB, voiceID))
	assert.Empty(t, lccReceipts(t, f.ts.DB, chatID), "no receipt")
	assert.ElementsMatch(t, []string{f.owner.ID, f.member.ID}, keyHolders(t, f.ts.DB, chatID), "every key stays")
	assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID))
	assert.Empty(t, r.failureClasses(t))
}

// A7: the bit-62 step skips linked chats, so the two steps never touch the
// same rows. The chat's bit-62 row is deleted by the chat step alone, with its
// audit cause; an unlinked channel's row is the control and is stripped, not
// deleted, by the bit-62 step.
func TestAdministratorCleanupDiscovery_SkipsLinkedChats(t *testing.T) {
	f := newCleanupFixture(t)
	_, chatID := lccChat(t, f, "lcc-discovery-voice")
	chatRow := f.legacyRow(t, chatID, "user", f.member.ID, cleanupBit62, cleanupViewText)
	plainRow := f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText)
	r := newCleanupRunner(t, f.ts, f.ts.DB)

	outcome := r.runPass(t)
	requirePassCounts(t, outcome, 1, 1, 0)
	assert.EqualValues(t, 1, outcome["linked_chats_found"])
	assert.EqualValues(t, 1, outcome["linked_chats_cleaned"])

	byID := adminAuditByOverride(t, f.ts.DB, f.serverID)
	require.Len(t, byID, 2)
	assert.Equal(t, string(rbac.StripCauseLinkedChatCleanup), byID[chatRow].metadata["cause"],
		"the chat's row is audited by the chat step, not stripped by the bit-62 step")
	assert.Equal(t, true, byID[chatRow].metadata["override_deleted"])
	assert.Equal(t, string(rbac.StripCauseCleanupRunner), byID[plainRow].metadata["cause"])
	assert.Equal(t, 1, lccOverrideCountByID(t, f.ts.DB, plainRow), "CONTROL: the unlinked row is stripped, not deleted")
	assert.Equal(t, []lccReceipt{{id: chatRow, targetType: "user", targetID: f.member.ID, allow: 0, deny: cleanupViewText}},
		lccReceipts(t, f.ts.DB, chatID), "the chat's row went to a receipt")
	assert.Empty(t, r.failureClasses(t))
}

// The runner completes only when both steps find nothing. A pass in which
// only one step found work is not empty, and the next pass completes.
func TestCleanupPass_EmptyOnlyWhenBothStepsFindNothing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		seed     func(t *testing.T, f *cleanupFixture)
		channels int
		chats    int
	}{
		{name: "only the chat step found work", chats: 1, seed: func(t *testing.T, f *cleanupFixture) {
			_, chatID := lccChat(t, f, "lcc-empty-chat")
			f.legacyRow(t, chatID, "user", f.member.ID, cleanupBit62, cleanupViewText)
		}},
		{name: "only the bit-62 step found work", channels: 1, seed: func(t *testing.T, f *cleanupFixture) {
			f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText)
		}},
		{name: "both steps found work", channels: 1, chats: 1, seed: func(t *testing.T, f *cleanupFixture) {
			_, chatID := lccChat(t, f, "lcc-empty-both")
			f.legacyRow(t, chatID, "user", f.member.ID, cleanupBit62, cleanupViewText)
			f.legacyRow(t, f.channelID, "user", f.member.ID, cleanupBit62, cleanupViewText)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCleanupFixture(t)
			tc.seed(t, f)
			r := newCleanupRunner(t, f.ts, f.ts.DB)

			first := r.runPass(t)
			requirePassCounts(t, first, tc.channels, tc.channels, 0)
			assert.EqualValues(t, tc.chats, first["linked_chats_found"])
			assert.Empty(t, r.withMsg(t, msgCleanupComplete), "a pass that found work is not empty")

			assert.Equal(t, msgCleanupComplete, r.runPass(t)["msg"], "the next pass finds nothing in either step")
			assert.Len(t, r.withMsg(t, msgCleanupComplete), 1)
		})
	}
}

// A chat whose transaction fails logs its failure_class with step linked_chat,
// counts as failed, is left as it was, and the next pass retries it.
func TestLinkedChatCleanup_FailedChatLogsStepAndRetries(t *testing.T) {
	f := newCleanupFixture(t)
	voiceID := f.ts.CreateVoiceChannel(t, f.serverID, "lcc-fail-voice")
	chatID := lcInsertChat(t, f.ts, f.serverID, voiceID)
	hidden := f.ts.CreateTestUser(t, "lccfailhidden")
	f.ts.AddMemberToServer(t, f.serverID, hidden.ID, roleMember)
	f.ts.CreateChannelOverride(t, voiceID, "user", hidden.ID, 0, int64(rbac.PermViewVoiceChannels))
	f.holdKey(t, chatID, hidden.ID)
	f.holdKey(t, chatID, f.member.ID)
	row := f.legacyRow(t, chatID, "user", f.member.ID, cleanupBit62, cleanupViewText)
	r := newCleanupRunner(t, f.ts, f.ts.DB)
	admin := testhelpers.AdminDB(t) // DDL needs the owner (#220)
	_, err := admin.Exec(`
		CREATE FUNCTION concord_test_452_refuse_key_revocation() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected key revocation failure'; END $$`)
	require.NoError(t, err)
	t.Cleanup(func() { dropCleanupFaultTrigger(admin) })
	_, err = admin.Exec(`
		CREATE TRIGGER concord_test_452_refuse_key_revocation BEFORE INSERT ON key_revocations
		FOR EACH ROW EXECUTE FUNCTION concord_test_452_refuse_key_revocation()`)
	require.NoError(t, err)

	outcome := r.runPass(t)
	requirePassCounts(t, outcome, 0, 0, 0)
	assert.EqualValues(t, 1, outcome["linked_chats_found"])
	assert.EqualValues(t, 0, outcome["linked_chats_cleaned"])
	assert.EqualValues(t, 1, outcome["linked_chats_failed"])
	assert.Equal(t, []string{"admin_override_cleanup_write"}, r.failureClasses(t))
	assert.Equal(t, []any{"linked_chat"}, lccFailureSteps(t, r))
	assert.Equal(t, 1, lccOverrideCountByID(t, f.ts.DB, row), "the delete rolled back")
	assert.Empty(t, lccReceipts(t, f.ts.DB, chatID), "and so did its receipt")
	assert.ElementsMatch(t, []string{hidden.ID, f.member.ID}, keyHolders(t, f.ts.DB, chatID), "no key purged")
	assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID))

	dropCleanupFaultTrigger(admin)
	retry := r.runPass(t)
	assert.EqualValues(t, 1, retry["linked_chats_cleaned"], "the next pass retries the chat")
	assert.EqualValues(t, 0, retry["linked_chats_failed"])
	assert.Zero(t, lccOverrideCount(t, f.ts.DB, chatID))
	assert.Equal(t, []string{f.member.ID}, keyHolders(t, f.ts.DB, chatID))
	assert.Len(t, adminAuditRows(t, f.ts.DB, f.serverID), 1)
	assert.Len(t, revocations(t, f.ts.DB, chatID), 1)
}

// A chat whose pre-check read fails counts as found and failed, so the runner
// never logs complete on a pass it could not check. stmthook fails the
// pre-check's first statement (the override EXISTS read) for that one chat
// before it is sent; the fault fires once, so the next pass checks and cleans.
func TestLinkedChatCleanup_PreCheckFailureIsNotAnEmptyPass(t *testing.T) {
	f := newCleanupFixture(t)
	_, chatID := lccChat(t, f, "lcc-precheck-voice")
	row := f.legacyRow(t, chatID, "user", f.member.ID, cleanupBit62, cleanupViewText)
	hook, hookDB := stmthook.Open(t)
	r := newCleanupRunner(t, f.ts, hookDB)
	hook.Arm([]string{"SELECT EXISTS (SELECT 1 FROM channel_permission_overrides WHERE channel_id"},
		nil, errors.New("injected pre-check failure"))

	outcome := r.runPass(t)
	seen, _ := hook.Report()
	require.Equal(t, 1, seen, "the fault fired")
	requirePassCounts(t, outcome, 0, 0, 0)
	assert.EqualValues(t, 1, outcome["linked_chats_found"], "a chat that could not be checked counts as found")
	assert.EqualValues(t, 0, outcome["linked_chats_cleaned"])
	assert.EqualValues(t, 1, outcome["linked_chats_failed"])
	assert.Equal(t, []string{"admin_override_cleanup_discovery"}, r.failureClasses(t))
	assert.Equal(t, []any{"linked_chat"}, lccFailureSteps(t, r))
	assert.Empty(t, r.withMsg(t, msgCleanupComplete), "an unchecked pass is not an empty pass")
	assert.Equal(t, 1, lccOverrideCountByID(t, f.ts.DB, row), "the chat is untouched")

	next := r.runPass(t)
	assert.EqualValues(t, 1, next["linked_chats_cleaned"], "the next pass checks and cleans the chat")
	assert.EqualValues(t, 0, next["linked_chats_failed"])
	assert.Zero(t, lccOverrideCount(t, f.ts.DB, chatID))
	assert.Len(t, adminAuditRows(t, f.ts.DB, f.serverID), 1)
}

// #452 D-P23 for this step. Another session holds the server visibility lock,
// so the chat's transaction waits on it. Cancelling the runner returns within
// 2 s with nothing written, no failure_class, no completion line and no pass
// outcome; a later pass cleans the chat.
func TestLinkedChatCleanup_StopsOnShutdown(t *testing.T) {
	f := newCleanupFixture(t)
	_, chatID := lccChat(t, f, "lcc-stop-voice")
	row := f.legacyRow(t, chatID, "user", f.member.ID, cleanupBit62, cleanupViewText)
	r := newCleanupRunner(t, f.ts, f.ts.DB)
	key, err := rbac.ServerVisibilityCaptureAdvisoryKey(f.serverID)
	require.NoError(t, err)
	blocker, err := f.ts.DB.Begin()
	require.NoError(t, err)
	defer func() { _ = blocker.Rollback() }()
	_, err = blocker.Exec(`SELECT pg_advisory_xact_lock($1)`, key)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := rbac.StartAdministratorOverrideCleanupAfter(ctx, r.h, 0, time.Hour)
	waitForLockWaiter(t, f.ts.DB, "pg_advisory_xact_lock")
	cancel()
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "the runner did not stop within 2 s while the chat waited on the visibility lock")
	}
	require.NoError(t, blocker.Rollback())

	assert.Equal(t, 1, lccOverrideCountByID(t, f.ts.DB, row), "the chat row is not deleted")
	assert.Empty(t, lccReceipts(t, f.ts.DB, chatID))
	assert.Empty(t, revocations(t, f.ts.DB, chatID))
	assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID))
	assert.Empty(t, r.failureClasses(t), "a shutdown stop logs no failure_class")
	assert.Empty(t, r.withMsg(t, msgCleanupComplete))
	assert.Empty(t, r.outcomes(t), "and logs no outcome")

	outcome := r.runPass(t)
	assert.EqualValues(t, 1, outcome["linked_chats_cleaned"], "CONTROL: a later pass cleans the chat")
	assert.Zero(t, lccOverrideCount(t, f.ts.DB, chatID))
	assert.Len(t, adminAuditRows(t, f.ts.DB, f.serverID), 1)
}

// A lost COMMIT acknowledgement takes the ambiguous path for the chat step:
// failure_class admin_override_cleanup_commit_ambiguous with step linked_chat,
// the chat counts as failed, no audit row is written, and the next pass
// retries a chat that rolled back (and finds nothing for one that committed).
func TestLinkedChatCleanup_AmbiguousCommitFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		commits bool
	}{
		{name: "committed, acknowledgement lost", commits: true},
		{name: "rolled back, acknowledgement lost", commits: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCleanupFixture(t)
			_, chatID := lccChat(t, f, "lcc-ambig-voice")
			row := f.legacyRow(t, chatID, "user", f.member.ID, cleanupBit62, cleanupViewText)
			r := newCleanupRunner(t, f.ts, f.ts.DB)
			rbac.SetAuthorityCommitForTest(r.h, func(tx *sql.Tx) error {
				if tc.commits {
					if err := tx.Commit(); err != nil {
						return err
					}
				} else if err := tx.Rollback(); err != nil {
					return err
				}
				return errors.New("authority commit acknowledgement lost")
			})

			outcome := r.runPass(t)
			assert.EqualValues(t, 1, outcome["linked_chats_found"])
			assert.EqualValues(t, 0, outcome["linked_chats_cleaned"])
			assert.EqualValues(t, 1, outcome["linked_chats_failed"])
			assert.Equal(t, []string{"admin_override_cleanup_commit_ambiguous"}, r.failureClasses(t))
			assert.Equal(t, []any{"linked_chat"}, lccFailureSteps(t, r))
			assert.Empty(t, adminAuditRows(t, f.ts.DB, f.serverID), "no audit row for an unconfirmed commit")
			if tc.commits {
				assert.Zero(t, lccOverrideCount(t, f.ts.DB, chatID))
				assert.Len(t, lccReceipts(t, f.ts.DB, chatID), 1)
			} else {
				assert.Equal(t, 1, lccOverrideCountByID(t, f.ts.DB, row))
				assert.Empty(t, lccReceipts(t, f.ts.DB, chatID))
			}

			rbac.SetAuthorityCommitForTest(r.h, nil)
			next := r.runPass(t)
			if tc.commits {
				assert.Equal(t, msgCleanupComplete, next["msg"], "the committed delete leaves nothing to retry")
				return
			}
			assert.EqualValues(t, 1, next["linked_chats_cleaned"], "the retry cleans the chat")
			assert.Zero(t, lccOverrideCount(t, f.ts.DB, chatID))
			assert.Len(t, adminAuditRows(t, f.ts.DB, f.serverID), 1, "and audits it")
		})
	}
}

// lccAddKeyHolders creates one user per ID, makes each a member holding @all,
// and gives each a chat key, inserted in the order given. It uses one
// statement per table, since CreateTestUser per user would take minutes.
func lccAddKeyHolders(t *testing.T, f *cleanupFixture, chatID string, userIDs []string, prefix string) {
	t.Helper()
	names := make([]string, len(userIDs))
	for i := range userIDs {
		names[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	tx, err := f.ts.DB.Begin()
	require.NoError(t, err)
	for _, stmt := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO users (id, email, username, password_hash)
			SELECT v.id, v.name || '@example.test', v.name, 'test-hash'
			FROM unnest($1::uuid[], $2::text[]) AS v(id, name)`, []any{pq.Array(userIDs), pq.Array(names)}},
		{`INSERT INTO server_members (server_id, user_id, role)
			SELECT $1, v.id, 'member' FROM unnest($2::uuid[]) AS v(id)`, []any{f.serverID, pq.Array(userIDs)}},
		{`INSERT INTO member_roles (server_id, user_id, role_id)
			SELECT $1, v.id, r.id FROM unnest($2::uuid[]) AS v(id)
			JOIN roles r ON r.server_id = $1 AND r.is_default`, []any{f.serverID, pq.Array(userIDs)}},
		{`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version)
			SELECT $1, v.id, 'a2V5', 1 FROM unnest($2::uuid[]) WITH ORDINALITY AS v(id, n)
			ORDER BY v.n`, []any{chatID, pq.Array(userIDs)}},
	} {
		if _, err := tx.Exec(stmt.query, stmt.args...); err != nil {
			require.NoError(t, tx.Rollback())
			require.NoError(t, err)
		}
	}
	require.NoError(t, tx.Commit())
}
