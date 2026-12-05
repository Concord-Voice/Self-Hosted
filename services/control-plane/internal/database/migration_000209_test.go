package database_test

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000209 (#452, PR 1) closes the channel/category override permission
// catalog. It strips every override bit that is not in the channel's catalog,
// keeps bit 62 on channel rows (the Go cleanup runner removes those), strips bit
// 30 from roles, and adds six CHECKs.
//
// The strip tests run the down migration to rebuild the pre-000209 schema, seed
// legacy rows, run the up migration and assert (the migration_000144 pattern).
// Every refusal is paired with a CONTROL that must succeed, so a constraint that
// rejected everything cannot pass. Every strip test seeds a row that survives
// next to the rows that change, so a mask that stripped too much fails too.

// Bit values used by the tests. They come from the rbac constants, never from a
// second copy of the number, so a catalog change moves the tests with it.
const (
	m209Bit3      = int64(rbac.PermManageChannels)
	m209Bit30     = int64(rbac.PermManageChannelPermissions)
	m209Bit62     = int64(rbac.PermAdministrator)
	m209Kick      = int64(rbac.PermKick)               // server-only, never in a catalog
	m209Ban       = int64(rbac.PermBan)                // server-only
	m209Send      = int64(rbac.PermSendMessages)       // text and voice
	m209ReadHist  = int64(rbac.PermReadMessageHistory) // text and voice
	m209Mention   = int64(rbac.PermMentionUsers)       // text and voice
	m209Speak     = int64(rbac.PermSpeak)              // voice-only
	m209Mute      = int64(rbac.PermMuteMembers)        // voice-only
	m209VoiceView = int64(rbac.PermViewVoiceChannels)  // voice-only
	m209Video     = int64(rbac.PermVideo)              // voice-only
	m209ViewText  = int64(rbac.PermViewTextChannels)   // text-only
	m209VoiceOnly = m209Speak | m209Mute | m209VoiceView | m209Video
)

type migration209Fixture struct {
	ts     *testhelpers.TestServer
	ctx    context.Context
	up     string
	down   string
	server string
}

func newMigration209Fixture(t *testing.T, label string) *migration209Fixture {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	f := &migration209Fixture{
		ts:   ts,
		ctx:  context.Background(),
		up:   migrationReadFile(t, "../../migrations/000209_channel_override_catalog.up.sql"),
		down: migrationReadFile(t, "../../migrations/000209_channel_override_catalog.down.sql"),
	}
	migration211Lifted(t, ts)
	require.True(t, f.applied(t), "the test database must be on the 000209 schema before the test starts")
	owner := ts.CreateTestUser(t, "m209"+label)
	f.server = ts.CreateTestServer(t, owner.ID, "Migration 000209 "+label)
	// Leave the shared database on the 000209 schema even when an assertion
	// fails partway: delete this fixture's rows (a legacy row would otherwise
	// make the up migration's six constraints behave differently for the next
	// test), then re-apply the up migration if the test ended on the down schema.
	t.Cleanup(func() {
		f.exec(t, `DELETE FROM channel_permission_overrides WHERE channel_id IN (SELECT id FROM channels WHERE server_id = $1)`, f.server)
		f.exec(t, `DELETE FROM category_permission_overrides WHERE category_id IN (SELECT id FROM channel_groups WHERE server_id = $1)`, f.server)
		if !f.applied(t) {
			f.exec(t, f.up)
		}
	})
	return f
}

func (f *migration209Fixture) applied(t *testing.T) bool {
	t.Helper()
	var n int
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT COUNT(*) FROM pg_constraint WHERE conname = 'channel_permission_overrides_allow_catalog'`).Scan(&n))
	return n == 1
}

func (f *migration209Fixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	_, err := f.ts.DB.ExecContext(f.ctx, q, args...)
	require.NoError(t, err)
}

func (f *migration209Fixture) goDown(t *testing.T) {
	t.Helper()
	f.exec(t, f.down)
	require.False(t, f.applied(t), "down must remove the catalog constraints")
}

func (f *migration209Fixture) goUp(t *testing.T) {
	t.Helper()
	f.exec(t, f.up)
	require.True(t, f.applied(t))
}

func (f *migration209Fixture) channel(t *testing.T, name, channelType string) string {
	t.Helper()
	id := uuid.New().String()
	f.exec(t, `INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, $3, $4)`, id, f.server, name, channelType)
	return id
}

func (f *migration209Fixture) category(t *testing.T, name string) string {
	t.Helper()
	var id string
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`INSERT INTO channel_groups (server_id, name) VALUES ($1, $2) RETURNING id`, f.server, name).Scan(&id))
	return id
}

// channelOverride inserts a role override. It runs on the pre-000209 schema (no
// CHECKs) for strip seeds, and on the migrated schema for the control rows.
func (f *migration209Fixture) channelOverride(t *testing.T, channel string, allow, deny int64) string {
	t.Helper()
	var id string
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny)
		 VALUES ($1, 'role', $2, $3, $4) RETURNING id`, channel, uuid.New().String(), allow, deny).Scan(&id))
	return id
}

func (f *migration209Fixture) categoryOverride(t *testing.T, category string, allow, deny int64) string {
	t.Helper()
	var id string
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`INSERT INTO category_permission_overrides (category_id, target_type, target_id, allow, deny)
		 VALUES ($1, 'role', $2, $3, $4) RETURNING id`, category, uuid.New().String(), allow, deny).Scan(&id))
	return id
}

func (f *migration209Fixture) channelBits(t *testing.T, id string) (allow, deny int64) {
	t.Helper()
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT allow, deny FROM channel_permission_overrides WHERE id = $1`, id).Scan(&allow, &deny))
	return allow, deny
}

func (f *migration209Fixture) categoryBits(t *testing.T, id string) (allow, deny int64) {
	t.Helper()
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT allow, deny FROM category_permission_overrides WHERE id = $1`, id).Scan(&allow, &deny))
	return allow, deny
}

func (f *migration209Fixture) roleBits(t *testing.T, id string) int64 {
	t.Helper()
	var p int64
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx, `SELECT permissions FROM roles WHERE id = $1`, id).Scan(&p))
	return p
}

func (f *migration209Fixture) receipts(t *testing.T, table, rowID string) int {
	t.Helper()
	var n int
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT COUNT(*) FROM permission_override_strip_receipts WHERE override_table = $1 AND row_id = $2`, table, rowID).Scan(&n))
	return n
}

func requireBits(t *testing.T, wantAllow, wantDeny, gotAllow, gotDeny int64, msg string) {
	t.Helper()
	assert.Equal(t, wantAllow, gotAllow, msg+": allow")
	assert.Equal(t, wantDeny, gotDeny, msg+": deny")
}

func TestMigrationStrip_InertBitsBit3AllowsBit3DeniesKept_ControlUntouched(t *testing.T) {
	f := newMigration209Fixture(t, "inert")
	f.goDown(t)

	text := f.channel(t, "m209-inert-text", "text")
	voice := f.channel(t, "m209-inert-voice", "voice")
	cat := f.category(t, "m209-inert-cat")
	control := f.channel(t, "m209-inert-control", "text")

	// Server-only bits (kick, ban) are inert on a channel. An ALLOW of bit 3 is
	// inert too; a DENY of bit 3 is a real restriction and must survive.
	textRow := f.channelOverride(t, text, m209Send|m209Bit3|m209Kick, m209Send|m209Bit3|m209Kick|m209Ban)
	voiceRow := f.channelOverride(t, voice, m209Speak|m209Bit3|m209Kick, m209Speak|m209Bit3|m209Ban)
	catRow := f.categoryOverride(t, cat, m209Send|m209Bit3|m209Kick, m209Send|m209Bit3|m209Ban)
	// A catalog-clean row: allow has no bit 3, deny has bit 3.
	controlRow := f.channelOverride(t, control, m209Send|m209ReadHist, m209Mention|m209Bit3)

	f.goUp(t)

	a, d := f.channelBits(t, textRow)
	requireBits(t, m209Send, m209Send|m209Bit3, a, d, "text channel: bit 3 allow and server-only bits stripped, bit 3 deny kept")
	a, d = f.channelBits(t, voiceRow)
	requireBits(t, m209Speak, m209Speak|m209Bit3, a, d, "voice channel: bit 3 allow stripped, bit 3 deny kept")
	a, d = f.categoryBits(t, catRow)
	requireBits(t, m209Send, m209Send|m209Bit3, a, d, "category: bit 3 allow stripped, bit 3 deny kept")

	a, d = f.channelBits(t, controlRow)
	requireBits(t, m209Send|m209ReadHist, m209Mention|m209Bit3, a, d, "CONTROL: a row already inside the catalog is untouched")
	assert.Equal(t, 0, f.receipts(t, "channel", controlRow), "CONTROL: an untouched row has no receipt")
	assert.Equal(t, 1, f.receipts(t, "channel", textRow), "a stripped row has a receipt")
}

func TestMigrationStrip_PreexistingBit30NotPromoted(t *testing.T) {
	f := newMigration209Fixture(t, "bit30")
	f.goDown(t)

	text := f.channel(t, "m209-b30-text", "text")
	voice := f.channel(t, "m209-b30-voice", "voice")
	cat := f.category(t, "m209-b30-cat")
	// Seed on the down schema, where bit 30 is just another inert bit.
	textRow := f.channelOverride(t, text, m209Send|m209Bit30, m209Mention|m209Bit30)
	voiceRow := f.channelOverride(t, voice, m209Speak|m209Bit30, m209Speak|m209Bit30)
	catRow := f.categoryOverride(t, cat, m209Send|m209Bit30, m209Send|m209Bit30)
	roleWith := f.ts.CreateTestRole(t, f.server, "m209 bit30", 5, m209Bit30|m209Kick)
	roleWithout := f.ts.CreateTestRole(t, f.server, "m209 no bit30", 6, m209Kick|m209Ban)

	f.goUp(t)

	a, d := f.channelBits(t, textRow)
	requireBits(t, m209Send, m209Mention, a, d, "text channel override loses bit 30, keeps the rest")
	a, d = f.channelBits(t, voiceRow)
	requireBits(t, m209Speak, m209Speak, a, d, "voice channel override loses bit 30, keeps the rest")
	a, d = f.categoryBits(t, catRow)
	requireBits(t, m209Send, m209Send, a, d, "category override loses bit 30, keeps the rest")
	assert.Equal(t, m209Kick, f.roleBits(t, roleWith), "a role holding bit 30 loses only bit 30")
	assert.Equal(t, 1, f.receipts(t, "role", roleWith))

	assert.Equal(t, m209Kick|m209Ban, f.roleBits(t, roleWithout), "CONTROL: a role without bit 30 is untouched")
	assert.Equal(t, 0, f.receipts(t, "role", roleWithout), "CONTROL: an untouched role has no receipt")
}

func TestMigrationStrip_ChannelBit62AllowAndDenySurvive(t *testing.T) {
	f := newMigration209Fixture(t, "bit62")
	f.goDown(t)

	text := f.channel(t, "m209-b62-text", "text")
	voice := f.channel(t, "m209-b62-voice", "voice")
	cat := f.category(t, "m209-b62-cat")
	// Bit 62 stays in BOTH columns so the Go cleanup runner can remove an allow
	// and its paired deny together; stripping one side here would let a user
	// deny of bit 62 vanish while a role allow survives.
	textRow := f.channelOverride(t, text, m209Bit62|m209Send|m209Kick, m209Bit62|m209Mention|m209Kick)
	voiceRow := f.channelOverride(t, voice, m209Bit62|m209Speak|m209Kick, m209Bit62|m209Speak|m209Kick)
	catRow := f.categoryOverride(t, cat, m209Bit62|m209Send, m209Bit62|m209Send)

	f.goUp(t)

	a, d := f.channelBits(t, textRow)
	requireBits(t, m209Bit62|m209Send, m209Bit62|m209Mention, a, d, "text channel keeps bit 62 in allow and deny, loses the server-only bit")
	a, d = f.channelBits(t, voiceRow)
	requireBits(t, m209Bit62|m209Speak, m209Bit62|m209Speak, a, d, "voice channel keeps bit 62 in allow and deny")
	// Categories have no bit-62 carve-out: the category CHECKs admit C only.
	a, d = f.categoryBits(t, catRow)
	requireBits(t, m209Send, m209Send, a, d, "CONTROL: a category row does lose bit 62")
}

func TestMigrationStrip_CategoryFullyStrippedValid(t *testing.T) {
	f := newMigration209Fixture(t, "catstrip")
	f.goDown(t)

	cat := f.category(t, "m209-catstrip")
	other := f.category(t, "m209-catstrip-keep")
	stripped := f.categoryOverride(t, cat, m209Kick|m209Ban, m209Kick|m209Ban|m209Bit62)
	kept := f.categoryOverride(t, other, m209Send|m209VoiceOnly, m209Mention)

	f.goUp(t)

	a, d := f.categoryBits(t, stripped)
	requireBits(t, 0, 0, a, d, "a category row made only of non-catalog bits ends at zero")
	a, d = f.categoryBits(t, kept)
	requireBits(t, m209Send|m209VoiceOnly, m209Mention, a, d, "CONTROL: a category keeps the union catalog, voice-only bits included")

	for _, name := range []string{
		"channel_permission_overrides_allow_catalog", "channel_permission_overrides_deny_catalog",
		"category_permission_overrides_allow_catalog", "category_permission_overrides_deny_catalog",
	} {
		var validated bool
		require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
			`SELECT convalidated FROM pg_constraint WHERE conname = $1`, name).Scan(&validated))
		assert.True(t, validated, name+" is added VALID: the strip leaves no violating row")
	}
}

func TestMigrationStrip_TextChannelVoiceBitsStripped_VoiceChannelKept(t *testing.T) {
	f := newMigration209Fixture(t, "pertype")
	f.goDown(t)

	voiceOnlyAndText := m209Send | m209VoiceOnly
	text := f.channel(t, "m209-pt-text", "text")
	bulletin := f.channel(t, "m209-pt-bulletin", "bulletin")
	voice := f.channel(t, "m209-pt-voice", "voice")
	textRow := f.channelOverride(t, text, voiceOnlyAndText, voiceOnlyAndText|m209Mention)
	bulletinRow := f.channelOverride(t, bulletin, voiceOnlyAndText, voiceOnlyAndText|m209Mention)
	voiceRow := f.channelOverride(t, voice, voiceOnlyAndText, voiceOnlyAndText|m209Mention)

	f.goUp(t)

	a, d := f.channelBits(t, textRow)
	requireBits(t, m209Send, m209Send|m209Mention, a, d, "a text channel loses every voice-only bit, allow and deny")
	a, d = f.channelBits(t, bulletinRow)
	requireBits(t, m209Send, m209Send|m209Mention, a, d, "a non-voice type takes the text masks")
	a, d = f.channelBits(t, voiceRow)
	requireBits(t, voiceOnlyAndText, voiceOnlyAndText|m209Mention, a, d, "CONTROL: a voice channel keeps the voice-only bits and the text bits")
	assert.Equal(t, 1, f.receipts(t, "channel", textRow))
	assert.Equal(t, 0, f.receipts(t, "channel", voiceRow), "CONTROL: nothing stripped on the voice channel, so no receipt")
}

// The two catalog CHECK families, by name, on the migrated schema.
func TestChecksRefuseNonCatalogWrite_WithControl(t *testing.T) {
	f := newMigration209Fixture(t, "checks")
	text := f.channel(t, "m209-chk-text", "text")
	cat := f.category(t, "m209-chk-cat")

	insertChannel := func(allow, deny int64) error {
		_, err := f.ts.DB.ExecContext(f.ctx,
			`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny)
			 VALUES ($1, 'role', $2, $3, $4)`, text, uuid.New().String(), allow, deny)
		return err
	}
	insertCategory := func(allow, deny int64) error {
		_, err := f.ts.DB.ExecContext(f.ctx,
			`INSERT INTO category_permission_overrides (category_id, target_type, target_id, allow, deny)
			 VALUES ($1, 'role', $2, $3, $4)`, cat, uuid.New().String(), allow, deny)
		return err
	}

	// CONTROLS first: the same statements with catalog bits are accepted. The
	// database admits the UNION catalog, bit 30 and a voice-only bit on a text
	// channel included; the per-type and PR-1 bit-30 refusals are Go's job.
	require.NoError(t, insertChannel(m209Send|m209Bit3, m209Mention|m209Bit30), "CONTROL: catalog bits on a channel")
	require.NoError(t, insertChannel(m209Speak, m209Speak), "CONTROL: the union admits a voice-only bit")
	require.NoError(t, insertCategory(m209Send|m209Bit3, m209Mention|m209Bit30), "CONTROL: catalog bits on a category")

	for _, tc := range []struct {
		name       string
		err        error
		constraint string
	}{
		{"channel allow server-only", insertChannel(m209Kick, 0), "channel_permission_overrides_allow_catalog"},
		{"channel deny server-only", insertChannel(0, m209Ban), "channel_permission_overrides_deny_catalog"},
		{"channel allow mixed valid and invalid", insertChannel(m209Send|m209Kick, 0), "channel_permission_overrides_allow_catalog"},
		{"channel allow bit 62", insertChannel(m209Bit62, 0), "channel_permission_overrides_allow_no_admin"},
		{"channel deny bit 62", insertChannel(0, m209Bit62), "channel_permission_overrides_deny_no_admin"},
		{"category allow server-only", insertCategory(m209Kick, 0), "category_permission_overrides_allow_catalog"},
		{"category deny server-only", insertCategory(0, m209Ban), "category_permission_overrides_deny_catalog"},
		{"category allow bit 62", insertCategory(m209Bit62, 0), "category_permission_overrides_allow_catalog"},
		{"category deny bit 62", insertCategory(0, m209Bit62), "category_permission_overrides_deny_catalog"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			migrationRequirePQError(t, tc.err, "23514", tc.constraint)
		})
	}

	t.Run("an UPDATE into a non-catalog value is refused, a catalog one accepted", func(t *testing.T) {
		id := f.channelOverride(t, text, m209Send, 0)
		_, err := f.ts.DB.ExecContext(f.ctx, `UPDATE channel_permission_overrides SET allow = $1 WHERE id = $2`, m209Kick, id)
		migrationRequirePQError(t, err, "23514", "channel_permission_overrides_allow_catalog")
		_, err = f.ts.DB.ExecContext(f.ctx, `UPDATE channel_permission_overrides SET allow = $1 WHERE id = $2`, m209ReadHist, id)
		require.NoError(t, err, "CONTROL: the same UPDATE with a catalog value")
	})
}

func TestNotValidBit62BlocksNewRowToleratesLegacy(t *testing.T) {
	f := newMigration209Fixture(t, "notvalid")
	f.goDown(t)
	text := f.channel(t, "m209-nv-text", "text")
	legacy := f.channelOverride(t, text, m209Bit62|m209Send, m209Bit62)
	f.goUp(t)

	for _, name := range []string{"channel_permission_overrides_allow_no_admin", "channel_permission_overrides_deny_no_admin"} {
		var validated bool
		require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
			`SELECT convalidated FROM pg_constraint WHERE conname = $1`, name).Scan(&validated))
		assert.False(t, validated, name+" is NOT VALID: legacy rows are removed later by the cleanup runner")
	}

	a, d := f.channelBits(t, legacy)
	requireBits(t, m209Bit62|m209Send, m209Bit62, a, d, "the migration tolerated the legacy bit-62 row")

	_, err := f.ts.DB.ExecContext(f.ctx,
		`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny) VALUES ($1, 'role', $2, $3, 0)`,
		text, uuid.New().String(), m209Bit62)
	migrationRequirePQError(t, err, "23514", "channel_permission_overrides_allow_no_admin")
	_, err = f.ts.DB.ExecContext(f.ctx,
		`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny) VALUES ($1, 'role', $2, 0, $3)`,
		text, uuid.New().String(), m209Bit62)
	migrationRequirePQError(t, err, "23514", "channel_permission_overrides_deny_no_admin")

	// The NOT VALID hazard the migration header documents: a NOT VALID CHECK is
	// evaluated on every new row version, so even a metadata-only UPDATE of a
	// surviving bit-62 row is refused. Every current writer overwrites allow and
	// deny or deletes the row; this pins that the hazard is real.
	_, err = f.ts.DB.ExecContext(f.ctx, `UPDATE channel_permission_overrides SET updated_at = NOW() WHERE id = $1`, legacy)
	migrationRequirePQError(t, err, "23514", "channel_permission_overrides_allow_no_admin")

	_, err = f.ts.DB.ExecContext(f.ctx, `UPDATE channel_permission_overrides SET allow = $1, deny = 0 WHERE id = $2`, m209Send, legacy)
	require.NoError(t, err, "CONTROL: clearing bit 62 from the legacy row is accepted")
	_, err = f.ts.DB.ExecContext(f.ctx,
		`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny) VALUES ($1, 'role', $2, $3, 0)`,
		text, uuid.New().String(), m209Send)
	require.NoError(t, err, "CONTROL: a new row without bit 62 is accepted")
}

func TestMigrationDown_RestoresBitsAndPgConstraintParity(t *testing.T) {
	f := newMigration209Fixture(t, "restore")

	constraints := func() string {
		rows, err := f.ts.DB.QueryContext(f.ctx, `
			SELECT conrelid::regclass::text || ' ' || conname || ' ' || convalidated::text || ' ' || pg_get_constraintdef(oid)
			FROM pg_constraint
			WHERE conrelid::regclass::text IN ('roles', 'channel_permission_overrides', 'category_permission_overrides')
			ORDER BY 1`)
		require.NoError(t, err)
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var c string
			require.NoError(t, rows.Scan(&c))
			out = append(out, c)
		}
		require.NoError(t, rows.Err())
		return strings.Join(out, "\n")
	}
	migrated := constraints()

	f.goDown(t)
	preMigration := constraints()
	for _, name := range []string{"_allow_catalog", "_deny_catalog", "_allow_no_admin", "_deny_no_admin"} {
		assert.NotContains(t, preMigration, name, "down removes every 000209 constraint")
	}

	text := f.channel(t, "m209-rs-text", "text")
	voice := f.channel(t, "m209-rs-voice", "voice")
	cat := f.category(t, "m209-rs-cat")
	textRow := f.channelOverride(t, text, m209Send|m209Speak|m209Kick|m209Bit3, m209Mention|m209Mute|m209Ban)
	voiceRow := f.channelOverride(t, voice, m209Send|m209Speak|m209Kick|m209Bit3, m209Mention|m209Ban)
	catRow := f.categoryOverride(t, cat, m209Send|m209Kick|m209Bit3, m209Mention|m209Ban)

	f.goUp(t)
	assert.Equal(t, migrated, constraints(), "up rebuilds exactly the constraints the migrated schema has")
	a, d := f.channelBits(t, textRow)
	requireBits(t, m209Send, m209Mention, a, d, "setup: the text row was stripped")

	f.goDown(t)
	assert.Equal(t, preMigration, constraints(), "down restores exactly the pre-000209 constraints")
	var receiptTable *string
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx, `SELECT to_regclass('permission_override_strip_receipts')::text`).Scan(&receiptTable))
	assert.Nil(t, receiptTable, "down drops the receipt table")

	a, d = f.channelBits(t, textRow)
	requireBits(t, m209Send|m209Kick|m209Bit3, m209Mention|m209Mute|m209Ban, a, d, "text channel: stripped bits are back, except a voice-only allow (the allow restore uses the voice keep-mask on every row)")
	a, d = f.channelBits(t, voiceRow)
	requireBits(t, m209Send|m209Speak|m209Kick|m209Bit3, m209Mention|m209Ban, a, d, "voice channel: the bits the strip removed are back, kept ones not doubled")
	a, d = f.categoryBits(t, catRow)
	requireBits(t, m209Send|m209Kick|m209Bit3, m209Mention|m209Ban, a, d, "category: every stripped bit is back")

	// A value changed since the up migration is never overwritten: the restore is
	// an OR of the stripped bits only.
	f.goUp(t)
	f.exec(t, `UPDATE channel_permission_overrides SET allow = $1 WHERE id = $2`, m209ReadHist, textRow)
	f.goDown(t)
	a, _ = f.channelBits(t, textRow)
	assert.Equal(t, m209ReadHist|m209Kick|m209Bit3, a, "an edit made after the up survives; only stripped bits are OR-ed back")
}

func TestMigrationDown_PerTypeRestore_NeverRestoresBit30(t *testing.T) {
	f := newMigration209Fixture(t, "downtype")
	f.goDown(t)

	voice := f.channel(t, "m209-dt-voice", "voice")
	text := f.channel(t, "m209-dt-text", "text")
	becomesText := f.channel(t, "m209-dt-v2t", "voice")
	cat := f.category(t, "m209-dt-cat")
	cat62 := f.category(t, "m209-dt-cat62")
	seed := m209Send | m209Speak | m209Kick | m209Bit30
	voiceRow := f.channelOverride(t, voice, seed, seed)
	textRow := f.channelOverride(t, text, seed, seed)
	v2tRow := f.channelOverride(t, becomesText, seed, seed)
	catRow := f.categoryOverride(t, cat, seed, seed)
	cat62Row := f.categoryOverride(t, cat62, m209Bit62|m209Send|m209Kick, m209Bit62|m209Send|m209Kick)
	role := f.ts.CreateTestRole(t, f.server, "m209 downtype role", 7, m209Bit30|m209Kick)

	f.goUp(t)
	// Between up and down a voice channel turns into text. The restore does not
	// read the channel type: allow comes back against the voice keep-mask and deny
	// against the text keep-mask on every row, so an allow the up KEPT is never
	// re-added and a deny the up stripped is. Clear Speak from both columns of the
	// row first, so a restore that wrongly used the current (text) type for the
	// allow would put Speak back and fail the allow assertion below.
	f.exec(t, `UPDATE channel_permission_overrides SET allow = allow & ~$1::bigint, deny = deny & ~$1::bigint WHERE id = $2`, m209Speak, v2tRow)
	f.exec(t, `UPDATE channels SET type = 'text' WHERE id = $1`, becomesText)
	f.goDown(t)

	for _, tc := range []struct {
		name        string
		row         string
		wantAllow   int64
		wantDeny    int64
		viaCategory bool
	}{
		{"voice channel: kept Speak stays, Kick restored in both", voiceRow,
			m209Send | m209Speak | m209Kick, m209Send | m209Speak | m209Kick, false},
		{"text channel: Kick restored; the voice-only allow the up stripped is not, the voice-only deny is", textRow,
			m209Send | m209Kick, m209Send | m209Speak | m209Kick, false},
		{"voice that became text: a kept voice-only allow is NOT re-added, a stripped deny IS", v2tRow,
			m209Send | m209Kick, m209Send | m209Speak | m209Kick, false},
		{"category: Kick restored, bit 30 not", catRow,
			m209Send | m209Speak | m209Kick, m209Send | m209Speak | m209Kick, true},
		{"category: bit 62 is stripped by the up and never restored", cat62Row,
			m209Send | m209Kick, m209Send | m209Kick, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a, d int64
			if tc.viaCategory {
				a, d = f.categoryBits(t, tc.row)
			} else {
				a, d = f.channelBits(t, tc.row)
			}
			assert.Zero(t, a&m209Bit30, "bit 30 is never restored in allow")
			assert.Zero(t, d&m209Bit30, "bit 30 is never restored in deny")
			assert.Zero(t, a&m209Bit62, "bit 62 is not restored in allow")
			assert.Zero(t, d&m209Bit62, "bit 62 is not restored in deny")
			assert.Equal(t, tc.wantAllow, a, "allow")
			assert.Equal(t, tc.wantDeny, d, "deny")
		})
	}
	assert.Equal(t, m209Kick, f.roleBits(t, role), "a role whose bit 30 was stripped stays without it after down")
}

// Bit 10 (View Text Channels) is in C_text and the category union but not in
// C_voice: the up strips it from a voice channel and keeps it on text and
// category rows. The down restores a stripped deny but never the allow.
func TestMigrationStrip_ViewTextBitOnVoiceChannelOnly_DownRestoresDenyNotAllow(t *testing.T) {
	f := newMigration209Fixture(t, "viewtext")
	f.goDown(t)

	voice := f.channel(t, "m209-vt-voice", "voice")
	text := f.channel(t, "m209-vt-text", "text")
	cat := f.category(t, "m209-vt-cat")
	seed := m209ViewText | m209ReadHist
	voiceRow := f.channelOverride(t, voice, seed, seed)
	textRow := f.channelOverride(t, text, seed, seed)
	catRow := f.categoryOverride(t, cat, seed, seed)

	f.goUp(t)
	a, d := f.channelBits(t, voiceRow)
	requireBits(t, m209ReadHist, m209ReadHist, a, d, "a voice channel loses bit 10 in allow and deny, keeps the other bit")
	a, d = f.channelBits(t, textRow)
	requireBits(t, seed, seed, a, d, "CONTROL: a text channel keeps bit 10")
	a, d = f.categoryBits(t, catRow)
	requireBits(t, seed, seed, a, d, "CONTROL: a category keeps bit 10")

	f.goDown(t)
	a, d = f.channelBits(t, voiceRow)
	// The restore uses the voice keep-mask for allow (which contains bit 10, so it
	// is not re-added) and the text keep-mask for deny (which excludes it).
	requireBits(t, m209ReadHist, seed, a, d, "down restores the stripped bit-10 deny, never the allow")
	a, d = f.channelBits(t, textRow)
	requireBits(t, seed, seed, a, d, "down leaves the text row, which lost nothing, exactly as it was")
	a, d = f.categoryBits(t, catRow)
	requireBits(t, seed, seed, a, d, "down leaves the category row, which lost nothing, exactly as it was")
}

var m209Number = regexp.MustCompile(`\d+`)

func m209Numbers(def string) []string {
	return m209Number.FindAllString(def, -1)
}

// The constraint definitions must carry exactly the Go catalog constant and bit
// 62, and the strip masks in the migration text must equal the values derived
// from the rbac constants. Neither side hard-codes the literal.
func TestCheckLiteralMatchesGoConst(t *testing.T) {
	f := newMigration209Fixture(t, "literal")
	// 000209's literal is historical (D-P24): C without the any-rank bits that
	// 000211 added. 000211's widened literal is pinned in migration_000211_test.go.
	historicalC := rbac.ChannelOverridablePermissions &^ rbac.AnyRankPermissions
	catalog := fmt.Sprint(int64(historicalC))
	admin := fmt.Sprint(int64(rbac.PermAdministrator))

	for _, tc := range []struct {
		name string
		want []string
	}{
		{"channel_permission_overrides_allow_catalog", []string{catalog, admin, "0"}},
		{"channel_permission_overrides_deny_catalog", []string{catalog, admin, "0"}},
		{"category_permission_overrides_allow_catalog", []string{catalog, "0"}},
		{"category_permission_overrides_deny_catalog", []string{catalog, "0"}},
		{"channel_permission_overrides_allow_no_admin", []string{admin, "0"}},
		{"channel_permission_overrides_deny_no_admin", []string{admin, "0"}},
	} {
		var def string
		require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
			`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = $1`, tc.name).Scan(&def))
		assert.ElementsMatch(t, tc.want, m209Numbers(def), tc.name+" must embed exactly the Go constants: "+def)
	}

	// Strip masks, as they appear in the up migration text.
	const bit3 = rbac.PermManageChannels
	acceptedC := historicalC &^ rbac.PermManageChannelPermissions
	textKeep := rbac.TextChannelOverridablePermissions &^ rbac.PermManageChannelPermissions
	for _, lit := range []int64{
		int64(acceptedC),              // category/voice deny keep (C0)
		int64(acceptedC &^ bit3),      // voice and category allow keep
		int64(textKeep),               // text deny keep
		int64(textKeep &^ bit3),       // text allow keep
		int64(rbac.PermAdministrator), // bit 62 kept on channel rows
		int64(rbac.PermManageChannelPermissions),
	} {
		assert.Contains(t, f.up, fmt.Sprint(lit)+"::bigint", "the up migration must use the mask %d derived from the rbac constants", lit)
	}
	assert.Equal(t, int64(0x1D7FFE08), int64(acceptedC), "sanity: C0 is the documented value")
}

// An old binary has no knowledge of the catalog and writes the way the previous
// handler did: a raw upsert with whatever bits the client sent. The database
// must refuse a non-catalog value with a constraint error (23514) so the old
// binary's write fails closed instead of storing an inert bit.
func TestOldBinaryNonCatalogWriteFailsClosed(t *testing.T) {
	f := newMigration209Fixture(t, "oldbinary")
	text := f.channel(t, "m209-old-text", "text")
	target := uuid.New().String()
	const upsert = `INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny)
		VALUES ($1, 'role', $2, $3, $4)
		ON CONFLICT (channel_id, target_type, target_id)
		DO UPDATE SET allow = EXCLUDED.allow, deny = EXCLUDED.deny, updated_at = NOW()`

	_, err := f.ts.DB.ExecContext(f.ctx, upsert, text, target, m209Send, int64(0))
	require.NoError(t, err, "CONTROL: the old binary's upsert with catalog bits still works")

	_, err = f.ts.DB.ExecContext(f.ctx, upsert, text, target, m209Send|m209Kick, int64(0))
	migrationRequirePQError(t, err, "23514", "channel_permission_overrides_allow_catalog")
	_, err = f.ts.DB.ExecContext(f.ctx, upsert, text, target, m209Send, m209Bit62)
	migrationRequirePQError(t, err, "23514", "channel_permission_overrides_deny_no_admin")

	var allow, deny int64
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT allow, deny FROM channel_permission_overrides WHERE channel_id = $1 AND target_id = $2`, text, target).Scan(&allow, &deny))
	requireBits(t, m209Send, 0, allow, deny, "the refused upserts left the stored row as the control wrote it")
}

// Bit 62 stays on channel rows through the up (the Go cleanup runner removes it
// later). Once the runner has removed it, the down must not bring it back: the
// receipt still holds it, so only the bit-62 term in the channel restore masks
// stops that. Dropping that term from either mask fails this test.
func TestMigrationDown_ChannelBit62RemovedByCleanupIsNeverRestored(t *testing.T) {
	f := newMigration209Fixture(t, "down62")
	f.goDown(t)

	text := f.channel(t, "m209-d62-text", "text")
	voice := f.channel(t, "m209-d62-voice", "voice")
	// Kick is stripped by the up, so each row has a receipt and the down has
	// something to restore besides bit 62.
	seed := m209Bit62 | m209Send | m209Kick
	textRow := f.channelOverride(t, text, seed, seed)
	voiceRow := f.channelOverride(t, voice, seed, seed)

	f.goUp(t)
	for _, row := range []string{textRow, voiceRow} {
		a, d := f.channelBits(t, row)
		assert.NotZero(t, a&m209Bit62, "setup: the up keeps bit 62 in allow")
		assert.NotZero(t, d&m209Bit62, "setup: the up keeps bit 62 in deny")
		// What the cleanup runner does: zero bit 62 and nothing else.
		f.exec(t, `UPDATE channel_permission_overrides SET allow = allow & ~$1::bigint, deny = deny & ~$1::bigint WHERE id = $2`, m209Bit62, row)
	}
	f.goDown(t)

	for _, row := range []string{textRow, voiceRow} {
		a, d := f.channelBits(t, row)
		assert.Zero(t, a&m209Bit62, "bit 62 must not come back in allow")
		assert.Zero(t, d&m209Bit62, "bit 62 must not come back in deny")
		assert.NotZero(t, a&m209Kick, "CONTROL: the stripped Kick is restored in allow")
		assert.NotZero(t, d&m209Kick, "CONTROL: the stripped Kick is restored in deny")
	}
}

// The helper that seeds legacy bit-62 rows must put back exactly the 000209
// definitions, NOT VALID state included.
func TestCreateLegacyChannelOverrideRestoresConstraints(t *testing.T) {
	f := newMigration209Fixture(t, "legacyhelper")
	snapshot := func() string {
		rows, err := f.ts.DB.QueryContext(f.ctx, `
			SELECT conname || ' ' || convalidated::text || ' ' || pg_get_constraintdef(oid)
			FROM pg_constraint WHERE conrelid = 'channel_permission_overrides'::regclass ORDER BY 1`)
		require.NoError(t, err)
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var c string
			require.NoError(t, rows.Scan(&c))
			out = append(out, c)
		}
		require.NoError(t, rows.Err())
		return strings.Join(out, "\n")
	}
	before := snapshot()
	require.Contains(t, before, "channel_permission_overrides_allow_no_admin false")

	ch := f.channel(t, "m209-legacyhelper", "text")
	f.ts.CreateLegacyChannelOverride(t, ch, "role", uuid.New().String(), m209Bit62|m209Send, m209Bit62)
	assert.Equal(t, before, snapshot(), "the helper restores the constraints exactly as the migration defines them")

	_, err := f.ts.DB.ExecContext(f.ctx,
		`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny) VALUES ($1, 'role', $2, $3, 0)`,
		ch, uuid.New().String(), m209Bit62)
	migrationRequirePQError(t, err, "23514", "channel_permission_overrides_allow_no_admin")
}
