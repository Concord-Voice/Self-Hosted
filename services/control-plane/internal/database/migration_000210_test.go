//go:build integration

package database_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000210 (#467) makes a linked voice chat take its permissions from
// its voice channel. The up clears sync_permissions on every linked chat, deletes
// the chat's override rows that carry no bit 62, and records both in two receipt
// tables. The down restores them from the receipts and drops the tables.
//
// Every test starts from the pre-000210 schema (the down is run first when the
// shared database is already on 000210), seeds rows, runs the up and asserts.
// Each strip assertion sits next to a row that must survive, so an up that
// deleted too much fails as well as one that deleted too little.

const (
	m210Bit62    = int64(rbac.PermAdministrator)
	m210Send     = int64(rbac.PermSendMessages)
	m210Mention  = int64(rbac.PermMentionUsers)
	m210ReadHist = int64(rbac.PermReadMessageHistory)
	m210ViewText = int64(rbac.PermViewTextChannels)
)

type migration210Fixture struct {
	ts     *testhelpers.TestServer
	ctx    context.Context
	up     string
	down   string
	server string
	wasUp  bool
}

func newMigration210Fixture(t *testing.T, label string) *migration210Fixture {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	f := &migration210Fixture{
		ts:   ts,
		ctx:  context.Background(),
		up:   migrationReadFile(t, "../../migrations/000210_linked_chat_voice_authority.up.sql"),
		down: migrationReadFile(t, "../../migrations/000210_linked_chat_voice_authority.down.sql"),
	}
	f.wasUp = f.applied(t)
	if f.wasUp {
		f.exec(t, f.down)
	}
	require.False(t, f.applied(t), "the test must start on the pre-000210 schema")

	owner := ts.CreateTestUser(t, "m210"+label)
	f.server = ts.CreateTestServer(t, owner.ID, "Migration 000210 "+label)
	// Remove this fixture's rows, then put the shared database back on the schema
	// it had when the test started, even when an assertion failed partway.
	t.Cleanup(func() {
		f.exec(t, `DELETE FROM channels WHERE server_id = $1 AND linked_voice_channel_id IS NOT NULL`, f.server)
		f.exec(t, `DELETE FROM channels WHERE server_id = $1`, f.server)
		if f.applied(t) {
			f.exec(t, f.down)
		}
		if f.wasUp {
			f.exec(t, f.up)
		}
	})
	return f
}

func (f *migration210Fixture) applied(t *testing.T) bool {
	t.Helper()
	var n int
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT COUNT(*) FROM pg_tables WHERE schemaname = current_schema() AND tablename = 'linked_chat_override_receipts'`).Scan(&n))
	return n == 1
}

func (f *migration210Fixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	_, err := f.ts.DB.ExecContext(f.ctx, q, args...)
	require.NoError(t, err)
}

func (f *migration210Fixture) goUp(t *testing.T) {
	t.Helper()
	f.exec(t, f.up)
	require.True(t, f.applied(t))
}

func (f *migration210Fixture) goDown(t *testing.T) {
	t.Helper()
	f.exec(t, f.down)
	require.False(t, f.applied(t), "down must drop the receipt tables")
}

func (f *migration210Fixture) channel(t *testing.T, name, channelType string) string {
	t.Helper()
	id := uuid.New().String()
	f.exec(t, `INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, $3, $4)`, id, f.server, name, channelType)
	return id
}

// chat inserts a text channel linked to voice, with sync_permissions as given.
func (f *migration210Fixture) chat(t *testing.T, name, voice string, sync bool) string {
	t.Helper()
	id := uuid.New().String()
	f.exec(t, `INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id, sync_permissions)
	           VALUES ($1, $2, $3, 'text', $4, $5)`, id, f.server, name, voice, sync)
	return id
}

func (f *migration210Fixture) override(t *testing.T, channel, targetType, target string, allow, deny int64) string {
	t.Helper()
	var id string
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny)
		 VALUES ($1, $2, $3, $4, $5) RETURNING id`, channel, targetType, target, allow, deny).Scan(&id))
	return id
}

// bit62Override seeds a row carrying bit 62, which the 000209 CHECKs refuse.
func (f *migration210Fixture) bit62Override(t *testing.T, channel string, allow, deny int64) string {
	t.Helper()
	id := uuid.New().String()
	f.ts.WithNoAdminChecksDropped(t, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
			VALUES ($1, $2, 'role', $3, $4, $5)`, id, channel, uuid.New().String(), allow, deny)
		return err
	})
	return id
}

func (f *migration210Fixture) exists(t *testing.T, id string) bool {
	t.Helper()
	var n int
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT COUNT(*) FROM channel_permission_overrides WHERE id = $1`, id).Scan(&n))
	return n == 1
}

// rowText returns the whole row as text, so equality is column-for-column. It
// returns "" when the row does not exist.
func (f *migration210Fixture) rowText(t *testing.T, id string) string {
	t.Helper()
	var s string
	err := f.ts.DB.QueryRowContext(f.ctx,
		`SELECT o::text FROM channel_permission_overrides o WHERE id = $1`, id).Scan(&s)
	if errors.Is(err, sql.ErrNoRows) {
		return ""
	}
	require.NoError(t, err)
	return s
}

func (f *migration210Fixture) bits(t *testing.T, id string) (allow, deny int64) {
	t.Helper()
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT allow, deny FROM channel_permission_overrides WHERE id = $1`, id).Scan(&allow, &deny))
	return allow, deny
}

func (f *migration210Fixture) sync(t *testing.T, channel string) bool {
	t.Helper()
	var s bool
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT sync_permissions FROM channels WHERE id = $1`, channel).Scan(&s))
	return s
}

func (f *migration210Fixture) receiptCount(t *testing.T, id string) int {
	t.Helper()
	var n int
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT COUNT(*) FROM linked_chat_override_receipts WHERE id = $1`, id).Scan(&n))
	return n
}

func TestMigration000210_DeletesChatRowsKeepsBit62Rows(t *testing.T) {
	f := newMigration210Fixture(t, "delete")
	voice := f.channel(t, "m210-del-voice", "voice")
	chat := f.chat(t, "m210-del-chat", voice, false)

	roleRow := f.override(t, chat, "role", uuid.New().String(), m210Send, m210Mention)
	userRow := f.override(t, chat, "user", f.ts.CreateTestUser(t, "m210deluser").ID, m210ReadHist, 0)
	allow62 := f.bit62Override(t, chat, m210Bit62|m210Send, 0)
	deny62 := f.bit62Override(t, chat, 0, m210Bit62|m210Mention)

	f.goUp(t)

	assert.False(t, f.exists(t, roleRow), "a linked chat role row without bit 62 is deleted")
	assert.False(t, f.exists(t, userRow), "a linked chat user row without bit 62 is deleted")
	assert.Equal(t, 1, f.receiptCount(t, roleRow), "a deleted row has a receipt")
	assert.Equal(t, 1, f.receiptCount(t, userRow), "a deleted row has a receipt")

	assert.True(t, f.exists(t, allow62), "CONTROL: a bit 62 allow row is left for the Go cleanup step")
	assert.True(t, f.exists(t, deny62), "CONTROL: a bit 62 deny row is left for the Go cleanup step")
	assert.Equal(t, 0, f.receiptCount(t, allow62), "a kept row has no receipt")
	assert.Equal(t, 0, f.receiptCount(t, deny62), "a kept row has no receipt")
}

func TestMigration000210_ClearsChatSyncOnly(t *testing.T) {
	f := newMigration210Fixture(t, "sync")
	voice := f.channel(t, "m210-sync-voice", "voice")
	chat := f.chat(t, "m210-sync-chat", voice, true)
	unsyncedVoice := f.channel(t, "m210-sync-voice2", "voice")
	unsyncedChat := f.chat(t, "m210-sync-chat2", unsyncedVoice, false)
	syncedText := f.channel(t, "m210-sync-text", "text")
	syncedVoice := f.channel(t, "m210-sync-voice3", "voice")
	f.exec(t, `UPDATE channels SET sync_permissions = TRUE WHERE id IN ($1, $2)`, syncedText, syncedVoice)

	f.goUp(t)

	assert.False(t, f.sync(t, chat), "a synced linked chat loses sync_permissions")
	assert.False(t, f.sync(t, unsyncedChat), "an unsynced linked chat stays FALSE")
	assert.True(t, f.sync(t, syncedText), "CONTROL: a synced text channel keeps TRUE")
	assert.True(t, f.sync(t, syncedVoice), "CONTROL: a synced voice channel keeps TRUE")

	var receipts int
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT COUNT(*) FROM linked_chat_sync_receipts WHERE channel_id IN ($1, $2, $3, $4)`,
		chat, unsyncedChat, syncedText, syncedVoice).Scan(&receipts))
	assert.Equal(t, 1, receipts, "only the chat the up cleared has a sync receipt")
}

func TestMigration000210_LeavesVoiceAndTextRows(t *testing.T) {
	f := newMigration210Fixture(t, "leave")
	voice := f.channel(t, "m210-leave-voice", "voice")
	chat := f.chat(t, "m210-leave-chat", voice, false)
	text := f.channel(t, "m210-leave-text", "text")

	voiceRow := f.override(t, voice, "role", uuid.New().String(), m210Send, m210Mention)
	textRow := f.override(t, text, "role", uuid.New().String(), m210ReadHist, m210Send)
	chatRow := f.override(t, chat, "role", uuid.New().String(), m210Send, 0)
	voiceBefore, textBefore := f.rowText(t, voiceRow), f.rowText(t, textRow)
	require.NotEmpty(t, voiceBefore)
	require.NotEmpty(t, textBefore)

	f.goUp(t)

	assert.Equal(t, voiceBefore, f.rowText(t, voiceRow), "a voice channel row is untouched")
	assert.Equal(t, textBefore, f.rowText(t, textRow), "an unlinked text channel row is untouched")
	assert.False(t, f.exists(t, chatRow), "CONTROL: the linked chat row is deleted")
}

func TestMigration000210_DownRestoresRowsAndSync(t *testing.T) {
	f := newMigration210Fixture(t, "restore")
	voice := f.channel(t, "m210-rest-voice", "voice")
	chat := f.chat(t, "m210-rest-chat", voice, true)
	user := f.ts.CreateTestUser(t, "m210restoreuser")

	roleRow := f.override(t, chat, "role", uuid.New().String(), m210Send|m210ReadHist, m210Mention)
	userRow := f.override(t, chat, "user", user.ID, 0, m210ViewText)
	f.exec(t, `UPDATE channel_permission_overrides
	              SET is_temporary = TRUE, temporary_reason = 'm210', granted_at = now() - interval '1 hour',
	                  created_at = now() - interval '2 hours', updated_at = now() - interval '90 minutes'
	            WHERE id = $1`, userRow)
	before := map[string]string{roleRow: f.rowText(t, roleRow), userRow: f.rowText(t, userRow)}
	for id, text := range before {
		require.NotEmpty(t, text, id)
	}

	f.goUp(t)
	require.False(t, f.exists(t, roleRow))
	require.False(t, f.exists(t, userRow))
	require.False(t, f.sync(t, chat))

	f.goDown(t)

	for id, want := range before {
		assert.Equal(t, want, f.rowText(t, id), "a restored row equals the pre-up row, column for column")
	}
	assert.True(t, f.sync(t, chat), "down puts sync_permissions back to TRUE")
}

// A move grant's voice session is over by the time anyone runs the down, so
// restoring it would grant the chat until the old binary's sweeper found it.
func TestMigration000210_DownSkipsMoveGrants(t *testing.T) {
	f := newMigration210Fixture(t, "movegrant")
	voice := f.channel(t, "m210-move-voice", "voice")
	chat := f.chat(t, "m210-move-chat", voice, false)
	user := f.ts.CreateTestUser(t, "m210moveuser")
	other := f.ts.CreateTestUser(t, "m210moveother")

	grant := f.override(t, chat, "user", user.ID, m210Send, 0)
	kept := f.override(t, chat, "user", other.ID, m210Send, 0)
	f.exec(t, `UPDATE channel_permission_overrides
	              SET is_temporary = TRUE, temporary_reason = 'move_granted', granted_at = now()
	            WHERE id = $1`, grant)

	f.goUp(t)
	require.False(t, f.exists(t, grant))
	f.goDown(t)

	assert.False(t, f.exists(t, grant), "down does not restore a temporary move grant")
	assert.True(t, f.exists(t, kept), "down still restores an ordinary user row")
}

func TestMigration000210_DownRestoresCleanupRowsWithoutBit62(t *testing.T) {
	f := newMigration210Fixture(t, "cleanup")
	voice := f.channel(t, "m210-clean-voice", "voice")
	chat := f.chat(t, "m210-clean-chat", voice, false)
	f.goUp(t)

	// The Go cleanup step writes the receipt with bit 62 already cleared and the
	// rest of the deny kept. The second row has bit 62 left in, to prove the down
	// masks it so the restore cannot fail the 000209 no_admin CHECKs.
	goRow, maskedRow := uuid.New().String(), uuid.New().String()
	f.exec(t, `INSERT INTO linked_chat_override_receipts (id, channel_id, target_type, target_id, allow, deny)
	           VALUES ($1, $3, 'role', $4, $5, $6), ($2, $3, 'role', $7, $8, $9)`,
		goRow, maskedRow, chat, uuid.New().String(), m210Send, m210ViewText,
		uuid.New().String(), m210Bit62|m210Send, m210Bit62|m210ViewText)

	f.goDown(t)

	allow, deny := f.bits(t, goRow)
	assert.Equal(t, m210Send, allow, "the cleanup row comes back with its allow")
	assert.Equal(t, int64(1024), deny, "the cleanup row comes back with deny bit 10 and no bit 62")
	allow, deny = f.bits(t, maskedRow)
	assert.Equal(t, m210Send, allow, "bit 62 is masked out of the allow")
	assert.Equal(t, int64(1024), deny, "bit 62 is masked out of the deny")
}

func TestMigration000210_DownSkipsDeletedChannelAndErasedUser(t *testing.T) {
	f := newMigration210Fixture(t, "skip")
	voice := f.channel(t, "m210-skip-voice", "voice")
	keptChat := f.chat(t, "m210-skip-kept", voice, false)
	goneVoice := f.channel(t, "m210-skip-voice2", "voice")
	goneChat := f.chat(t, "m210-skip-gone", goneVoice, false)
	erased := f.ts.CreateTestUser(t, "m210erased")
	live := f.ts.CreateTestUser(t, "m210live")

	goneRow := f.override(t, goneChat, "role", uuid.New().String(), m210Send, 0)
	erasedRow := f.override(t, keptChat, "user", erased.ID, m210Send, 0)
	liveRow := f.override(t, keptChat, "user", live.ID, m210ReadHist, 0)
	roleRow := f.override(t, keptChat, "role", uuid.New().String(), m210Mention, 0)

	f.goUp(t)
	f.exec(t, `DELETE FROM channels WHERE id = $1`, goneChat)
	f.exec(t, `DELETE FROM users WHERE id = $1`, erased.ID)
	f.goDown(t)

	assert.False(t, f.exists(t, goneRow), "a row whose channel was deleted is not restored")
	assert.False(t, f.exists(t, erasedRow), "a user row whose user was erased is not restored")
	assert.True(t, f.exists(t, liveRow), "CONTROL: a user row for an existing user is restored")
	assert.True(t, f.exists(t, roleRow), "CONTROL: a role row is restored")
}

// When one target has two receipts (an old process wrote the chat override
// again during a blue-green overlap and the cleanup step deleted it), the down
// restores the newest. The older receipt is inserted first, so a down that
// kept the first row it met would restore it and fail here.
func TestMigration000210_DownRestoresNewestReceiptPerTarget(t *testing.T) {
	f := newMigration210Fixture(t, "newest")
	voice := f.channel(t, "m210-newest-voice", "voice")
	chat := f.chat(t, "m210-newest-chat", voice, false)
	f.goUp(t)

	target := uuid.New().String()
	older, newer := uuid.New().String(), uuid.New().String()
	f.exec(t, `INSERT INTO linked_chat_override_receipts
	             (id, channel_id, target_type, target_id, allow, deny, created_at, updated_at)
	           VALUES ($1, $3, 'role', $4, $5, 0, NOW() - INTERVAL '2 hours', NOW() - INTERVAL '2 hours'),
	                  ($2, $3, 'role', $4, 0, $6, NOW() - INTERVAL '1 hour', NOW())`,
		older, newer, chat, target, m210ViewText, m210ViewText)

	f.goDown(t)

	assert.True(t, f.exists(t, newer), "the newest receipt for the target is restored")
	assert.False(t, f.exists(t, older), "the older receipt for the same target is not")
}

// A second down after the tables are gone succeeds: every step is guarded.
func TestMigration000210_DownRunsTwice(t *testing.T) {
	f := newMigration210Fixture(t, "twice")
	f.goUp(t)
	f.goDown(t)
	f.goDown(t)
}

// up, down, up leaves the receipt tables with the same columns and indexes.
func TestMigration000210_UpDownUpSchemaParity(t *testing.T) {
	f := newMigration210Fixture(t, "parity")
	shape := func() string {
		var s string
		require.NoError(t, f.ts.DB.QueryRowContext(f.ctx, `
			SELECT COALESCE(string_agg(x, ';' ORDER BY x), '') FROM (
			  SELECT c.relname || '.' || a.attname || ':' || format_type(a.atttypid, a.atttypmod)
			         || ':' || a.attnotnull AS x
			    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
			   WHERE c.relname IN ('linked_chat_override_receipts', 'linked_chat_sync_receipts')
			     AND c.relnamespace = current_schema()::regnamespace
			     AND a.attnum > 0 AND NOT a.attisdropped
			  UNION ALL
			  SELECT indexdef FROM pg_indexes
			   WHERE schemaname = current_schema()
			     AND tablename IN ('linked_chat_override_receipts', 'linked_chat_sync_receipts')
			) s`).Scan(&s))
		return s
	}
	f.goUp(t)
	first := shape()
	require.Contains(t, first, "linked_chat_override_receipts_user_target_idx", "the up creates the user-target index")
	f.goDown(t)
	f.goUp(t)
	assert.Equal(t, first, shape())
}

// A chat whose parent is not a voice channel (D15) is still cleared by the up:
// its overrides move to the receipts and its sync flag is turned off.
func TestMigration000210_ClearsChatUnderNonVoiceParent(t *testing.T) {
	f := newMigration210Fixture(t, "orphan")
	parent := f.channel(t, "m210-orphan-parent", "text")
	chat := f.chat(t, "m210-orphan-chat", parent, true)
	row := f.override(t, chat, "role", uuid.New().String(), m210Send, 0)

	f.goUp(t)

	assert.False(t, f.exists(t, row), "the orphan chat's override is deleted")
	assert.Equal(t, 1, f.receiptCount(t, row), "and recorded in the receipts")
	assert.False(t, f.sync(t, chat), "the orphan chat's sync is cleared")
}
