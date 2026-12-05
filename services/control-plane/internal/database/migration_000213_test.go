//go:build integration

package database_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000213 keeps server_muted, server_deafened and a running server
// timeout across a gap in membership. An AFTER DELETE trigger on server_members
// and on dm_participants copies a set flag (and, for servers, a timeout that
// has not passed) into a departed_* table. When the deleted row has neither, it
// deletes the matching kept row instead. A BEFORE INSERT trigger puts a kept
// row back on the next membership row and deletes it. Cascades from a parent
// delete keep nothing.
//
// Every test reinstalls 000213 from the files on disk (down, then up), so the
// assertions run against the SQL in this tree and not against whatever an
// earlier binary left in the shared database. Cleanup puts the database back on
// the schema it had when the test started.

type migration212Fixture struct {
	ts    *testhelpers.TestServer
	ctx   context.Context
	up    string
	down  string
	wasUp bool
}

func newMigration212Fixture(t *testing.T) *migration212Fixture {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	f := &migration212Fixture{
		ts:   ts,
		ctx:  context.Background(),
		up:   migrationReadFile(t, "../../migrations/000213_retain_voice_sanctions_across_membership.up.sql"),
		down: migrationReadFile(t, "../../migrations/000213_retain_voice_sanctions_across_membership.down.sql"),
	}
	f.wasUp = f.applied(t)
	if f.wasUp {
		f.exec(t, f.down)
	}
	f.exec(t, f.up)
	require.True(t, f.applied(t))
	t.Cleanup(func() {
		if f.applied(t) {
			f.exec(t, f.down)
		}
		if f.wasUp {
			f.exec(t, f.up)
		}
	})
	return f
}

func (f *migration212Fixture) applied(t *testing.T) bool {
	t.Helper()
	var present bool
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT to_regclass('departed_server_member_sanctions') IS NOT NULL`).Scan(&present))
	return present
}

func (f *migration212Fixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	_, err := f.ts.DB.ExecContext(f.ctx, q, args...)
	require.NoError(t, err)
}

func (f *migration212Fixture) user(t *testing.T) string {
	t.Helper()
	return testdb.CreateUser(t, f.ts.DB).String()
}

func (f *migration212Fixture) server(t *testing.T, owner string) string {
	t.Helper()
	return f.ts.CreateTestServer(t, owner, "Migration 000213")
}

// member adds user to server, then sets the flags with an UPDATE, the way the
// mute and deafen endpoints set them.
func (f *migration212Fixture) member(t *testing.T, server, user string, muted, deafened bool) {
	t.Helper()
	f.ts.AddMemberToServer(t, server, user, "member")
	f.exec(t, `UPDATE server_members SET server_muted = $3, server_deafened = $4 WHERE server_id = $1 AND user_id = $2`,
		server, user, muted, deafened)
}

func (f *migration212Fixture) memberFlags(t *testing.T, server, user string) (muted, deafened bool) {
	t.Helper()
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT server_muted, server_deafened FROM server_members WHERE server_id = $1 AND user_id = $2`,
		server, user).Scan(&muted, &deafened))
	return muted, deafened
}

func (f *migration212Fixture) keptServer(t *testing.T, server, user string) (muted, deafened, found bool) {
	t.Helper()
	err := f.ts.DB.QueryRowContext(f.ctx,
		`SELECT server_muted, server_deafened FROM departed_server_member_sanctions WHERE server_id = $1 AND user_id = $2`,
		server, user).Scan(&muted, &deafened)
	if err == sql.ErrNoRows {
		return false, false, false
	}
	require.NoError(t, err)
	return muted, deafened, true
}

// timeOut sets the member's timeout to now() plus offset (a negative offset
// gives an expired timeout) and returns the stored value.
func (f *migration212Fixture) timeOut(t *testing.T, server, user, offset string) time.Time {
	t.Helper()
	var until time.Time
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`UPDATE server_members SET timed_out_until = now() + $3::interval
		 WHERE server_id = $1 AND user_id = $2 RETURNING timed_out_until`,
		server, user, offset).Scan(&until))
	return until
}

func (f *migration212Fixture) memberTimeout(t *testing.T, server, user string) sql.NullTime {
	t.Helper()
	var until sql.NullTime
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT timed_out_until FROM server_members WHERE server_id = $1 AND user_id = $2`,
		server, user).Scan(&until))
	return until
}

// keptTimeout reads timed_out_until on the kept row. The row must exist.
func (f *migration212Fixture) keptTimeout(t *testing.T, server, user string) sql.NullTime {
	t.Helper()
	var until sql.NullTime
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT timed_out_until FROM departed_server_member_sanctions WHERE server_id = $1 AND user_id = $2`,
		server, user).Scan(&until))
	return until
}

func requireSameInstant(t *testing.T, want time.Time, got sql.NullTime, msgAndArgs ...any) {
	t.Helper()
	require.True(t, got.Valid, msgAndArgs...)
	require.True(t, want.Equal(got.Time), "want %s, got %s", want, got.Time)
}

func (f *migration212Fixture) keptDM(t *testing.T, conversation, user string) (muted, deafened, found bool) {
	t.Helper()
	err := f.ts.DB.QueryRowContext(f.ctx,
		`SELECT server_muted, server_deafened FROM departed_dm_participant_sanctions WHERE conversation_id = $1 AND user_id = $2`,
		conversation, user).Scan(&muted, &deafened)
	if err == sql.ErrNoRows {
		return false, false, false
	}
	require.NoError(t, err)
	return muted, deafened, true
}

func (f *migration212Fixture) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx, q, args...).Scan(&n))
	return n
}

func (f *migration212Fixture) group(t *testing.T, members ...string) string {
	t.Helper()
	return f.ts.CreateGroupDMConversation(t, members...)
}

func (f *migration212Fixture) participantFlags(t *testing.T, conversation, user string) (muted, deafened bool) {
	t.Helper()
	require.NoError(t, f.ts.DB.QueryRowContext(f.ctx,
		`SELECT server_muted, server_deafened FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`,
		conversation, user).Scan(&muted, &deafened))
	return muted, deafened
}

// The schema the up creates and the down removes.
func TestMigration000213_UpDownUp(t *testing.T) {
	f := newMigration212Fixture(t)

	requireShape := func(t *testing.T) {
		t.Helper()
		// ON DELETE CASCADE on all four FKs (kills RESTRICT or NO ACTION).
		for _, name := range []string{
			"departed_server_member_sanctions_user_id_fkey",
			"departed_server_member_sanctions_server_id_fkey",
			"departed_dm_participant_sanctions_user_id_fkey",
			"departed_dm_participant_sanctions_conversation_id_fkey",
		} {
			var delType string
			require.NoError(t, f.ts.DB.QueryRow(
				`SELECT confdeltype::text FROM pg_constraint WHERE conname = $1 AND contype = 'f'`, name).Scan(&delType), name)
			assert.Equal(t, "c", delType, "%s must cascade", name)
		}
		// The user_id indexes serve the users cascade.
		assert.Equal(t, 2, f.count(t, `SELECT count(*) FROM pg_indexes
			WHERE schemaname = current_schema()
			  AND indexname IN ('idx_departed_server_member_sanctions_user', 'idx_departed_dm_participant_sanctions_user')`))
		// Four row triggers, enabled, with the right timing and event.
		// tgtype bits: 1 = ROW, 2 = BEFORE, 4 = INSERT, 8 = DELETE. Retain has
		// no WHEN clause: it must run for every deleted row, because an
		// unflagged delete drops a kept row and a WHEN clause cannot see it.
		for _, tc := range []struct {
			name, table string
			tgtype      int
			qual        bool
		}{
			{"retain_server_member_sanctions", "server_members", 1 | 8, false},
			{"restore_server_member_sanctions", "server_members", 1 | 2 | 4, false},
			{"retain_dm_participant_sanctions", "dm_participants", 1 | 8, false},
			{"restore_dm_participant_sanctions", "dm_participants", 1 | 2 | 4, false},
		} {
			var tgtype int
			var enabled string
			var hasQual bool
			require.NoError(t, f.ts.DB.QueryRow(`
				SELECT tg.tgtype::int, tg.tgenabled::text, tg.tgqual IS NOT NULL
				FROM pg_trigger tg
				JOIN pg_class c ON c.oid = tg.tgrelid
				JOIN pg_namespace n ON n.oid = c.relnamespace
				WHERE tg.tgname = $1 AND c.relname = $2 AND n.nspname = current_schema()`,
				tc.name, tc.table).Scan(&tgtype, &enabled, &hasQual), tc.name)
			assert.Equal(t, tc.tgtype, tgtype, "%s timing and event", tc.name)
			assert.Equal(t, "O", enabled, "%s enabled", tc.name)
			assert.Equal(t, tc.qual, hasQual, "%s WHEN clause", tc.name)
		}
		// Same-event row triggers fire in name order, so the block guard must
		// sort first.
		var order []string
		rows, err := f.ts.DB.Query(`
			SELECT tg.tgname FROM pg_trigger tg
			JOIN pg_class c ON c.oid = tg.tgrelid
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relname = 'dm_participants' AND n.nspname = current_schema()
			  AND tg.tgname IN ('reject_blocked_dm_participant', 'restore_dm_participant_sanctions')
			ORDER BY tg.tgname COLLATE "C"`)
		require.NoError(t, err)
		defer func() { assert.NoError(t, rows.Close()) }()
		for rows.Next() {
			var name string
			require.NoError(t, rows.Scan(&name))
			order = append(order, name)
		}
		require.NoError(t, rows.Err())
		assert.Equal(t, []string{"reject_blocked_dm_participant", "restore_dm_participant_sanctions"}, order)

		// The columns, in order. No departure time is stored (nothing reads
		// it), and only the server table keeps a timeout: group DMs have none.
		for table, want := range map[string][]string{
			"departed_server_member_sanctions":  {"user_id", "server_id", "server_muted", "server_deafened", "timed_out_until"},
			"departed_dm_participant_sanctions": {"user_id", "conversation_id", "server_muted", "server_deafened"},
		} {
			var columns []string
			colRows, colErr := f.ts.DB.Query(`SELECT column_name FROM information_schema.columns
				WHERE table_schema = current_schema() AND table_name = $1 ORDER BY ordinal_position`, table)
			require.NoError(t, colErr)
			for colRows.Next() {
				var name string
				require.NoError(t, colRows.Scan(&name))
				columns = append(columns, name)
			}
			require.NoError(t, colRows.Err())
			require.NoError(t, colRows.Close())
			assert.Equal(t, want, columns, table)
		}

		// Both CHECKs refuse a row that keeps nothing. The server CHECK admits
		// a row that keeps only a timeout.
		owner := f.user(t)
		server := f.server(t, owner)
		conversation := f.group(t, owner)
		_, err = f.ts.DB.Exec(`INSERT INTO departed_server_member_sanctions (user_id, server_id, server_muted, server_deafened)
			VALUES ($1, $2, false, false)`, owner, server)
		assert.ErrorContains(t, err, "departed_server_member_sanctions_set")
		_, err = f.ts.DB.Exec(`INSERT INTO departed_dm_participant_sanctions (user_id, conversation_id, server_muted, server_deafened)
			VALUES ($1, $2, false, false)`, owner, conversation)
		assert.ErrorContains(t, err, "departed_dm_participant_sanctions_set")
		_, err = f.ts.DB.Exec(`INSERT INTO departed_server_member_sanctions (user_id, server_id, server_muted, server_deafened, timed_out_until)
			VALUES ($1, $2, false, false, now() + interval '1 day')`, owner, server)
		require.NoError(t, err, "a running timeout alone is worth keeping")
		f.exec(t, `DELETE FROM departed_server_member_sanctions WHERE server_id = $1 AND user_id = $2`, server, owner)
	}

	requireShape(t)

	f.exec(t, f.down)
	assert.False(t, f.applied(t))
	assert.Zero(t, f.count(t, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema() AND c.relname LIKE 'departed\_%'`), "the down leaves no departed_* relation")
	assert.Zero(t, f.count(t, `SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = current_schema() AND p.proname IN (
			'retain_server_member_sanctions', 'restore_server_member_sanctions',
			'retain_dm_participant_sanctions', 'restore_dm_participant_sanctions')`), "the down drops every function")
	assert.Zero(t, f.count(t, `SELECT count(*) FROM pg_trigger WHERE tgname IN (
			'retain_server_member_sanctions', 'restore_server_member_sanctions',
			'retain_dm_participant_sanctions', 'restore_dm_participant_sanctions')`), "the down drops every trigger")

	// A down that left a function behind makes this up fail with "already exists".
	f.exec(t, f.up)
	requireShape(t)
}

// Retain copies each flag into its own column, restore puts each back and
// consumes the kept row, an unflagged delete keeps nothing, and a moderator's
// clear is final.
func TestMigration000213_ServerMemberRetainAndRestore(t *testing.T) {
	f := newMigration212Fixture(t)
	owner := f.user(t)
	server := f.server(t, owner)
	deafOnly, muteOnly, plain := f.user(t), f.user(t), f.user(t)
	// Deafened without muted is not a state the endpoints write, which is the
	// point: it tells the two columns apart.
	f.member(t, server, deafOnly, false, true)
	f.member(t, server, muteOnly, true, false)
	f.member(t, server, plain, false, false)

	for _, u := range []string{deafOnly, muteOnly, plain} {
		f.exec(t, `DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, server, u)
	}
	m, d, found := f.keptServer(t, server, deafOnly)
	require.True(t, found, "a set flag is kept when the row is deleted")
	assert.Equal(t, [2]bool{false, true}, [2]bool{m, d})
	m, d, found = f.keptServer(t, server, muteOnly)
	require.True(t, found)
	assert.Equal(t, [2]bool{true, false}, [2]bool{m, d})
	_, _, found = f.keptServer(t, server, plain)
	assert.False(t, found, "an unflagged delete keeps nothing")

	for _, u := range []string{deafOnly, muteOnly, plain} {
		f.ts.AddMemberToServer(t, server, u, "member")
	}
	m, d = f.memberFlags(t, server, deafOnly)
	assert.Equal(t, [2]bool{false, true}, [2]bool{m, d}, "rejoin restores deafened, and only deafened")
	m, d = f.memberFlags(t, server, muteOnly)
	assert.Equal(t, [2]bool{true, false}, [2]bool{m, d}, "rejoin restores muted, and only muted")
	m, d = f.memberFlags(t, server, plain)
	assert.Equal(t, [2]bool{false, false}, [2]bool{m, d})
	assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_server_member_sanctions WHERE server_id = $1`, server),
		"restore consumes the kept row")

	// A moderator clears the flag; the next leave and rejoin stay clear.
	f.exec(t, `UPDATE server_members SET server_muted = false WHERE server_id = $1 AND user_id = $2`, server, muteOnly)
	f.exec(t, `DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, server, muteOnly)
	_, _, found = f.keptServer(t, server, muteOnly)
	assert.False(t, found)
	f.ts.AddMemberToServer(t, server, muteOnly, "member")
	m, d = f.memberFlags(t, server, muteOnly)
	assert.Equal(t, [2]bool{false, false}, [2]bool{m, d}, "a moderator's clear is final")
}

func TestMigration000213_DMParticipantRetainAndRestore(t *testing.T) {
	f := newMigration212Fixture(t)
	admin, deafOnly, muteOnly, plain := f.user(t), f.user(t), f.user(t), f.user(t)
	conversation := f.group(t, admin, deafOnly, muteOnly, plain)
	f.exec(t, `UPDATE dm_participants SET server_deafened = true WHERE conversation_id = $1 AND user_id = $2`, conversation, deafOnly)
	f.exec(t, `UPDATE dm_participants SET server_muted = true WHERE conversation_id = $1 AND user_id = $2`, conversation, muteOnly)

	for _, u := range []string{deafOnly, muteOnly, plain} {
		f.exec(t, `DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, conversation, u)
	}
	m, d, found := f.keptDM(t, conversation, deafOnly)
	require.True(t, found)
	assert.Equal(t, [2]bool{false, true}, [2]bool{m, d})
	m, d, found = f.keptDM(t, conversation, muteOnly)
	require.True(t, found)
	assert.Equal(t, [2]bool{true, false}, [2]bool{m, d})
	_, _, found = f.keptDM(t, conversation, plain)
	assert.False(t, found)

	for _, u := range []string{deafOnly, muteOnly, plain} {
		f.exec(t, `INSERT INTO dm_participants (conversation_id, user_id, role) VALUES ($1, $2, 'member')`, conversation, u)
	}
	m, d = f.participantFlags(t, conversation, deafOnly)
	assert.Equal(t, [2]bool{false, true}, [2]bool{m, d})
	m, d = f.participantFlags(t, conversation, muteOnly)
	assert.Equal(t, [2]bool{true, false}, [2]bool{m, d})
	m, d = f.participantFlags(t, conversation, plain)
	assert.Equal(t, [2]bool{false, false}, [2]bool{m, d})
	assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_dm_participant_sanctions WHERE conversation_id = $1`, conversation))
}

// A running timeout is kept and comes back, to the same instant, with the
// member. An expired timeout is dropped, both when the member leaves and when
// it runs out while they are away. A timeout and a mute travel in one kept row.
func TestMigration000213_ServerMemberTimeoutRetainAndRestore(t *testing.T) {
	f := newMigration212Fixture(t)
	owner := f.user(t)
	server := f.server(t, owner)
	running, expired, mutedRunning, mutedExpired := f.user(t), f.user(t), f.user(t), f.user(t)
	f.member(t, server, running, false, false)
	f.member(t, server, expired, false, false)
	f.member(t, server, mutedRunning, true, false)
	f.member(t, server, mutedExpired, true, false)
	runningUntil := f.timeOut(t, server, running, "7 days")
	f.timeOut(t, server, expired, "-1 minute")
	mutedUntil := f.timeOut(t, server, mutedRunning, "1 day")
	f.timeOut(t, server, mutedExpired, "-1 minute")

	members := []string{running, expired, mutedRunning, mutedExpired}
	for _, u := range members {
		f.exec(t, `DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, server, u)
	}
	m, d, found := f.keptServer(t, server, running)
	require.True(t, found, "a running timeout is kept on its own")
	assert.Equal(t, [2]bool{false, false}, [2]bool{m, d})
	requireSameInstant(t, runningUntil, f.keptTimeout(t, server, running))
	_, _, found = f.keptServer(t, server, expired)
	assert.False(t, found, "an expired timeout with no flag keeps nothing")
	m, d, found = f.keptServer(t, server, mutedRunning)
	require.True(t, found)
	assert.Equal(t, [2]bool{true, false}, [2]bool{m, d})
	requireSameInstant(t, mutedUntil, f.keptTimeout(t, server, mutedRunning))
	m, d, found = f.keptServer(t, server, mutedExpired)
	require.True(t, found, "the mute is kept")
	assert.Equal(t, [2]bool{true, false}, [2]bool{m, d})
	assert.False(t, f.keptTimeout(t, server, mutedExpired).Valid, "an expired timeout is stored as NULL")

	for _, u := range members {
		f.ts.AddMemberToServer(t, server, u, "member")
	}
	requireSameInstant(t, runningUntil, f.memberTimeout(t, server, running), "rejoin restores the running timeout")
	m, d = f.memberFlags(t, server, running)
	assert.Equal(t, [2]bool{false, false}, [2]bool{m, d}, "a timeout must not become a mute")
	assert.False(t, f.memberTimeout(t, server, expired).Valid)
	m, d = f.memberFlags(t, server, mutedRunning)
	assert.Equal(t, [2]bool{true, false}, [2]bool{m, d})
	requireSameInstant(t, mutedUntil, f.memberTimeout(t, server, mutedRunning), "the timeout comes back with the mute")
	m, d = f.memberFlags(t, server, mutedExpired)
	assert.Equal(t, [2]bool{true, false}, [2]bool{m, d})
	assert.False(t, f.memberTimeout(t, server, mutedExpired).Valid)
	assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_server_member_sanctions WHERE server_id = $1`, server),
		"restore consumes every kept row")

	// A kept timeout that ran out while the member was away is not applied.
	lapsed := f.user(t)
	f.exec(t, `INSERT INTO departed_server_member_sanctions (user_id, server_id, server_muted, server_deafened, timed_out_until)
		VALUES ($1, $2, false, false, now() - interval '1 minute')`, lapsed, server)
	f.ts.AddMemberToServer(t, server, lapsed, "member")
	assert.False(t, f.memberTimeout(t, server, lapsed).Valid, "a lapsed kept timeout is not applied")
	_, _, found = f.keptServer(t, server, lapsed)
	assert.False(t, found, "restore consumes a lapsed kept row too")

	// Restore keeps the later of the kept timeout and the new row's own.
	later, earlier := f.user(t), f.user(t)
	var kept time.Time
	require.NoError(t, f.ts.DB.QueryRow(`INSERT INTO departed_server_member_sanctions
		(user_id, server_id, server_muted, server_deafened, timed_out_until)
		VALUES ($1, $3, false, false, now() + interval '1 day'), ($2, $3, false, false, now() + interval '1 day')
		RETURNING timed_out_until`, later, earlier, server).Scan(&kept))
	insertTimedOut := `INSERT INTO server_members (server_id, user_id, role, timed_out_until)
		VALUES ($1, $2, 'member', $3) RETURNING timed_out_until`
	var got sql.NullTime
	require.NoError(t, f.ts.DB.QueryRow(insertTimedOut, server, later, kept.Add(24*time.Hour)).Scan(&got))
	requireSameInstant(t, kept.Add(24*time.Hour), got, "a later new timeout stands")
	require.NoError(t, f.ts.DB.QueryRow(insertTimedOut, server, earlier, kept.Add(-time.Hour)).Scan(&got))
	requireSameInstant(t, kept, got, "an earlier new timeout gives way to the kept one")
}

// A kept row left beside a live row (written with the triggers off, for
// example by a data-only restore) is overwritten when that live row is
// deleted: the live row's values win, timeout included.
func TestMigration000213_RedepartureLiveValuesWin(t *testing.T) {
	t.Run("server member", func(t *testing.T) {
		f := newMigration212Fixture(t)
		owner, deafened, timedOut := f.user(t), f.user(t), f.user(t)
		server := f.server(t, owner)
		f.member(t, server, deafened, false, true)
		f.member(t, server, timedOut, false, false)
		liveUntil := f.timeOut(t, server, timedOut, "2 hours")
		f.exec(t, `INSERT INTO departed_server_member_sanctions (user_id, server_id, server_muted, server_deafened, timed_out_until)
			VALUES ($1, $3, true, false, now() + interval '30 days'), ($2, $3, true, true, now() + interval '30 days')`,
			deafened, timedOut, server)

		for _, u := range []string{deafened, timedOut} {
			f.exec(t, `DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, server, u)
		}
		m, d, found := f.keptServer(t, server, deafened)
		require.True(t, found)
		assert.Equal(t, [2]bool{false, true}, [2]bool{m, d}, "the live flags replace the stale kept flags")
		assert.False(t, f.keptTimeout(t, server, deafened).Valid, "the live row had no timeout, so none is kept")
		m, d, found = f.keptServer(t, server, timedOut)
		require.True(t, found)
		assert.Equal(t, [2]bool{false, false}, [2]bool{m, d})
		requireSameInstant(t, liveUntil, f.keptTimeout(t, server, timedOut), "the live timeout replaces a later stale one")
	})

	t.Run("group participant", func(t *testing.T) {
		f := newMigration212Fixture(t)
		admin, deafened := f.user(t), f.user(t)
		conversation := f.group(t, admin, deafened)
		f.exec(t, `UPDATE dm_participants SET server_deafened = true WHERE conversation_id = $1 AND user_id = $2`, conversation, deafened)
		f.exec(t, `INSERT INTO departed_dm_participant_sanctions (user_id, conversation_id, server_muted, server_deafened)
			VALUES ($1, $2, true, false)`, deafened, conversation)

		f.exec(t, `DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, conversation, deafened)
		m, d, found := f.keptDM(t, conversation, deafened)
		require.True(t, found)
		assert.Equal(t, [2]bool{false, true}, [2]bool{m, d}, "the live flags replace the stale kept flags")
	})
}

// The live row wins even when it has nothing to keep. A sanction cleared on the
// live row must stay cleared when a stale kept row sits beside it. Deleting a
// row with no flag and no running timeout deletes the matching kept row and
// keeps nothing, so rejoin brings nothing back. Where there is no kept row the
// delete changes nothing, and another member's kept row is never touched.
func TestMigration000213_ClearedDepartureDropsKeptRow(t *testing.T) {
	t.Run("server member", func(t *testing.T) {
		f := newMigration212Fixture(t)
		owner, cleared, lapsed, plain, departed := f.user(t), f.user(t), f.user(t), f.user(t), f.user(t)
		server := f.server(t, owner)
		f.member(t, server, departed, true, false)
		f.exec(t, `DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, server, departed)
		_, _, found := f.keptServer(t, server, departed)
		require.True(t, found, "precondition: another member's kept row in the same server")

		// A moderator cleared every sanction on cleared. lapsed holds only a
		// timeout that has run out, which is no sanction. plain was never
		// sanctioned and has no kept row.
		f.member(t, server, cleared, true, true)
		f.timeOut(t, server, cleared, "1 day")
		f.exec(t, `UPDATE server_members SET server_muted = false, server_deafened = false, timed_out_until = NULL
			WHERE server_id = $1 AND user_id = $2`, server, cleared)
		f.member(t, server, lapsed, false, false)
		f.timeOut(t, server, lapsed, "-1 minute")
		f.member(t, server, plain, false, false)
		f.exec(t, `INSERT INTO departed_server_member_sanctions (user_id, server_id, server_muted, server_deafened, timed_out_until)
			VALUES ($1, $3, true, true, now() + interval '30 days'), ($2, $3, true, false, now() + interval '30 days')`,
			cleared, lapsed, server)
		// cleared also has a kept row in another server. The delete must keep it.
		elsewhere := f.server(t, owner)
		f.member(t, elsewhere, cleared, true, false)
		f.exec(t, `DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, elsewhere, cleared)

		members := map[string]string{"cleared": cleared, "lapsed": lapsed, "plain": plain}
		for _, u := range members {
			f.exec(t, `DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, server, u)
		}
		for name, u := range members {
			_, _, found = f.keptServer(t, server, u)
			assert.False(t, found, "%s: a delete with nothing to keep leaves no kept row", name)
		}
		m, d, found := f.keptServer(t, server, departed)
		require.True(t, found, "the delete drops only the departing member's kept row")
		assert.Equal(t, [2]bool{true, false}, [2]bool{m, d})
		m, d, found = f.keptServer(t, elsewhere, cleared)
		require.True(t, found, "an unflagged delete in one server keeps the member's kept row in another")
		assert.Equal(t, [2]bool{true, false}, [2]bool{m, d})

		for name, u := range members {
			f.ts.AddMemberToServer(t, server, u, "member")
			m, d = f.memberFlags(t, server, u)
			assert.Equal(t, [2]bool{false, false}, [2]bool{m, d}, "%s: rejoin brings back no cleared flag", name)
			assert.False(t, f.memberTimeout(t, server, u).Valid, "%s: rejoin brings back no timeout", name)
		}
		assert.Equal(t, 1, f.count(t, `SELECT count(*) FROM departed_server_member_sanctions WHERE server_id = $1`, server),
			"only the departed member's kept row remains")
	})

	t.Run("group participant", func(t *testing.T) {
		f := newMigration212Fixture(t)
		admin, cleared, plain, departed := f.user(t), f.user(t), f.user(t), f.user(t)
		conversation := f.group(t, admin, cleared, plain, departed)
		f.exec(t, `UPDATE dm_participants SET server_muted = true WHERE conversation_id = $1 AND user_id = $2`, conversation, departed)
		f.exec(t, `DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, conversation, departed)
		_, _, found := f.keptDM(t, conversation, departed)
		require.True(t, found, "precondition: another participant's kept row in the same group")

		// An admin cleared both sanctions on cleared. plain has no kept row.
		f.exec(t, `UPDATE dm_participants SET server_muted = true, server_deafened = true
			WHERE conversation_id = $1 AND user_id = $2`, conversation, cleared)
		f.exec(t, `UPDATE dm_participants SET server_muted = false, server_deafened = false
			WHERE conversation_id = $1 AND user_id = $2`, conversation, cleared)
		f.exec(t, `INSERT INTO departed_dm_participant_sanctions (user_id, conversation_id, server_muted, server_deafened)
			VALUES ($1, $2, true, true)`, cleared, conversation)
		// cleared also has a kept row in another group. The delete must keep it.
		other := f.group(t, admin, cleared, plain)
		f.exec(t, `UPDATE dm_participants SET server_muted = true WHERE conversation_id = $1 AND user_id = $2`, other, cleared)
		f.exec(t, `DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, other, cleared)

		participants := map[string]string{"cleared": cleared, "plain": plain}
		for _, u := range participants {
			f.exec(t, `DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, conversation, u)
		}
		for name, u := range participants {
			_, _, found = f.keptDM(t, conversation, u)
			assert.False(t, found, "%s: a delete with nothing to keep leaves no kept row", name)
		}
		m, d, found := f.keptDM(t, conversation, departed)
		require.True(t, found, "the delete drops only the departing participant's kept row")
		assert.Equal(t, [2]bool{true, false}, [2]bool{m, d})
		m, d, found = f.keptDM(t, other, cleared)
		require.True(t, found, "an unflagged delete in one group keeps the participant's kept row in another")
		assert.Equal(t, [2]bool{true, false}, [2]bool{m, d})

		for name, u := range participants {
			f.exec(t, `INSERT INTO dm_participants (conversation_id, user_id, role) VALUES ($1, $2, 'member')`, conversation, u)
			m, d = f.participantFlags(t, conversation, u)
			assert.Equal(t, [2]bool{false, false}, [2]bool{m, d}, "%s: re-add brings back no cleared flag", name)
		}
		assert.Equal(t, 1, f.count(t, `SELECT count(*) FROM departed_dm_participant_sanctions WHERE conversation_id = $1`, conversation),
			"only the departed participant's kept row remains")
	})
}

// A cascade from a parent delete must neither fail nor keep a row. Without the
// parent-gone skip, retain inserts a row whose FK points at the deleted parent
// and the whole delete fails with 23503. Each case also has an unsanctioned
// row beside a stale kept row. Retain returns at the parent-gone check for
// that row too, and the parent's own cascade removes the kept row.
func TestMigration000213_CascadesKeepNothing(t *testing.T) {
	t.Run("server delete", func(t *testing.T) {
		f := newMigration212Fixture(t)
		owner, live, left, timedOut, cleared := f.user(t), f.user(t), f.user(t), f.user(t), f.user(t)
		server := f.server(t, owner)
		f.member(t, server, live, true, false)
		f.member(t, server, left, true, true)
		f.member(t, server, timedOut, false, false)
		f.timeOut(t, server, timedOut, "1 day")
		f.member(t, server, cleared, false, false)
		f.exec(t, `INSERT INTO departed_server_member_sanctions (user_id, server_id, server_muted, server_deafened)
			VALUES ($1, $2, true, false)`, cleared, server)
		f.exec(t, `DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, server, left)
		_, _, found := f.keptServer(t, server, left)
		require.True(t, found, "precondition: a kept row for the server")

		f.exec(t, `DELETE FROM servers WHERE id = $1`, server)
		assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_server_member_sanctions WHERE server_id = $1`, server))
	})

	t.Run("erasure of a muted member", func(t *testing.T) {
		f := newMigration212Fixture(t)
		owner, victim := f.user(t), f.user(t)
		server, other, cleared := f.server(t, owner), f.server(t, owner), f.server(t, owner)
		f.member(t, server, victim, true, false)
		f.member(t, other, victim, true, false)
		f.exec(t, `DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, other, victim)
		f.member(t, cleared, victim, false, false)
		f.exec(t, `INSERT INTO departed_server_member_sanctions (user_id, server_id, server_muted, server_deafened)
			VALUES ($1, $2, true, false)`, victim, cleared)
		conversation, quiet := f.group(t, owner, victim), f.group(t, owner, victim)
		f.exec(t, `UPDATE dm_participants SET server_muted = true WHERE conversation_id = $1 AND user_id = $2`, conversation, victim)
		f.exec(t, `INSERT INTO departed_dm_participant_sanctions (user_id, conversation_id, server_muted, server_deafened)
			VALUES ($1, $2, true, false)`, victim, quiet)

		f.exec(t, `DELETE FROM users WHERE id = $1`, victim)
		assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_server_member_sanctions WHERE user_id = $1`, victim))
		assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_dm_participant_sanctions WHERE user_id = $1`, victim))
	})

	t.Run("erasure of an owner cascades a muted other member", func(t *testing.T) {
		f := newMigration212Fixture(t)
		owner, other, timedOut, cleared := f.user(t), f.user(t), f.user(t), f.user(t)
		server := f.server(t, owner)
		f.member(t, server, other, true, false)
		f.member(t, server, timedOut, false, false)
		f.timeOut(t, server, timedOut, "1 day")
		f.member(t, server, cleared, false, false)
		conversation := f.group(t, owner, other, cleared)
		f.exec(t, `UPDATE dm_participants SET server_muted = true WHERE conversation_id = $1 AND user_id = $2`, conversation, other)
		f.exec(t, `INSERT INTO departed_server_member_sanctions (user_id, server_id, server_muted, server_deafened)
			VALUES ($1, $2, true, false)`, cleared, server)
		f.exec(t, `INSERT INTO departed_dm_participant_sanctions (user_id, conversation_id, server_muted, server_deafened)
			VALUES ($1, $2, true, false)`, cleared, conversation)

		// The other members are alive, so only the server or conversation
		// check can skip these rows.
		f.exec(t, `DELETE FROM users WHERE id = $1`, owner)
		assert.Equal(t, 2, f.count(t, `SELECT count(*) FROM users WHERE id IN ($1, $2)`, other, cleared))
		assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_server_member_sanctions WHERE user_id IN ($1, $2, $3)`,
			other, timedOut, cleared))
		assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_dm_participant_sanctions WHERE user_id IN ($1, $2)`, other, cleared))
	})

	t.Run("conversation delete", func(t *testing.T) {
		f := newMigration212Fixture(t)
		admin, live, left, cleared := f.user(t), f.user(t), f.user(t), f.user(t)
		conversation := f.group(t, admin, live, left, cleared)
		f.exec(t, `UPDATE dm_participants SET server_muted = true WHERE conversation_id = $1 AND user_id IN ($2, $3)`,
			conversation, live, left)
		f.exec(t, `INSERT INTO departed_dm_participant_sanctions (user_id, conversation_id, server_muted, server_deafened)
			VALUES ($1, $2, true, false)`, cleared, conversation)
		f.exec(t, `DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, conversation, left)
		_, _, found := f.keptDM(t, conversation, left)
		require.True(t, found, "precondition: a kept row for the conversation")

		f.exec(t, `DELETE FROM dm_conversations WHERE id = $1`, conversation)
		assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_dm_participant_sanctions WHERE conversation_id = $1`, conversation))
	})

	t.Run("participants then conversation in one transaction", func(t *testing.T) {
		// The DeleteGroup and empty-conversation shape: the explicit participant
		// delete keeps rows, and the conversation delete cascades them away.
		f := newMigration212Fixture(t)
		admin, muted := f.user(t), f.user(t)
		conversation := f.group(t, admin, muted)
		f.exec(t, `UPDATE dm_participants SET server_muted = true WHERE conversation_id = $1 AND user_id = $2`, conversation, muted)
		tx, err := f.ts.DB.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)
		_, err = tx.Exec(`DELETE FROM dm_participants WHERE conversation_id = $1`, conversation)
		require.NoError(t, err)
		_, err = tx.Exec(`DELETE FROM dm_conversations WHERE id = $1`, conversation)
		require.NoError(t, err)
		require.NoError(t, tx.Commit())
		assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_dm_participant_sanctions WHERE conversation_id = $1`, conversation))
	})
}

// The parent-gone check must be a plain read. Inside an owner's erasure the
// cascade reaches a surviving member's row; a locking read would wait on that
// member's users row, which another transaction may hold. Owner erasure does
// not lock a group co-participant who is not in a call, so the DM check needs
// the same pin as the server one. The unflagged path runs the same check first,
// so the cleared cases pin it too.
func TestMigration000213_CascadeSkipTakesNoSurvivingParentLock(t *testing.T) {
	for _, tc := range []struct {
		name string
		// seed gives owner a server or group with a sanctioned other member, or
		// an unsanctioned one beside a stale kept row, and returns a count
		// query, on that container's id, that the cascade empties.
		seed func(t *testing.T, f *migration212Fixture, owner, other string) (container, remaining string)
	}{
		{"server member", func(t *testing.T, f *migration212Fixture, owner, other string) (string, string) {
			server := f.server(t, owner)
			f.member(t, server, other, true, false)
			return server, `SELECT count(*) FROM server_members WHERE server_id = $1`
		}},
		{"group participant", func(t *testing.T, f *migration212Fixture, owner, other string) (string, string) {
			conversation := f.group(t, owner, other) // created_by = owner, ON DELETE CASCADE
			f.exec(t, `UPDATE dm_participants SET server_muted = true WHERE conversation_id = $1 AND user_id = $2`,
				conversation, other)
			return conversation, `SELECT count(*) FROM dm_participants WHERE conversation_id = $1`
		}},
		{"server member, cleared beside a kept row", func(t *testing.T, f *migration212Fixture, owner, other string) (string, string) {
			server := f.server(t, owner)
			f.member(t, server, other, false, false)
			f.exec(t, `INSERT INTO departed_server_member_sanctions (user_id, server_id, server_muted, server_deafened)
				VALUES ($1, $2, true, false)`, other, server)
			return server, `SELECT count(*) FROM server_members WHERE server_id = $1`
		}},
		{"group participant, cleared beside a kept row", func(t *testing.T, f *migration212Fixture, owner, other string) (string, string) {
			conversation := f.group(t, owner, other)
			f.exec(t, `INSERT INTO departed_dm_participant_sanctions (user_id, conversation_id, server_muted, server_deafened)
				VALUES ($1, $2, true, false)`, other, conversation)
			return conversation, `SELECT count(*) FROM dm_participants WHERE conversation_id = $1`
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMigration212Fixture(t)
			owner, other := f.user(t), f.user(t)
			container, remaining := tc.seed(t, f, owner, other)

			holder, err := f.ts.DB.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, holder)
			_, err = holder.Exec(`SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, other)
			require.NoError(t, err)

			eraser, err := f.ts.DB.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, eraser)
			_, err = eraser.Exec(`SET LOCAL lock_timeout = '2s'`)
			require.NoError(t, err)
			_, err = eraser.Exec(`DELETE FROM users WHERE id = $1`, owner)
			require.NoError(t, err, "the owner's erasure must not wait on a surviving member's users row")
			var left int
			require.NoError(t, eraser.QueryRow(remaining, container).Scan(&left))
			require.Zero(t, left, "precondition: the cascade reached the sanctioned row")
			require.NoError(t, eraser.Rollback())
			require.NoError(t, holder.Rollback())
		})
	}
}

// Retain checks for a gone parent before it looks at the flags, so a cascade
// returns before the unflagged path's kept-row delete. Without that order a
// cascade still keeps nothing, because the parent's own cascade removes the
// same kept rows, and no row count can tell. The cost shows instead: one
// kept-table lookup for each deleted membership row. This test counts the
// lookups a parent delete makes, from the stats of its own transaction.
func TestMigration000213_CascadeSkipsKeptRowLookup(t *testing.T) {
	const members = 6
	for _, tc := range []struct {
		name, kept string
		// seed gives owner a server or group with unsanctioned members and
		// returns the parent delete and the parent id.
		seed func(t *testing.T, f *migration212Fixture, owner string, users []string) (parentDelete, id string)
	}{
		{"server delete", "departed_server_member_sanctions",
			func(t *testing.T, f *migration212Fixture, owner string, users []string) (string, string) {
				server := f.server(t, owner)
				for _, u := range users {
					f.member(t, server, u, false, false)
				}
				return `DELETE FROM servers WHERE id = $1`, server
			}},
		{"conversation delete", "departed_dm_participant_sanctions",
			func(t *testing.T, f *migration212Fixture, owner string, users []string) (string, string) {
				return `DELETE FROM dm_conversations WHERE id = $1`, f.group(t, append([]string{owner}, users...)...)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMigration212Fixture(t)
			owner := f.user(t)
			users := make([]string, members)
			for i := range users {
				users[i] = f.user(t)
			}
			parentDelete, id := tc.seed(t, f, owner, users)

			// Stats are flushed only between transactions, so both reads see
			// the same counters and the difference is this delete's own.
			tx, err := f.ts.DB.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			lookups := func() int64 {
				var n int64
				require.NoError(t, tx.QueryRow(`SELECT seq_scan + COALESCE(idx_scan, 0) FROM pg_stat_xact_user_tables
					WHERE schemaname = current_schema() AND relname = $1`, tc.kept).Scan(&n))
				return n
			}
			before := lookups()
			_, err = tx.Exec(parentDelete, id)
			require.NoError(t, err)
			// The parent's own ON DELETE CASCADE into the kept table is one lookup.
			delta := lookups() - before
			t.Logf("%s lookups during the parent delete: %d", tc.kept, delta)
			require.GreaterOrEqual(t, delta, int64(1), "the parent's own cascade into %s must be counted, or this test proves nothing", tc.kept)
			assert.Less(t, delta, int64(members), "a cascade must not look up a kept row for each member")
			require.NoError(t, tx.Rollback())
		})
	}
}

// Restore locks the users row and the parent before it deletes the kept row,
// so the kept row is the last lock in the chain, as in a parent delete's
// cascade. While the insert waits on a parent, the kept row stays free.
//
// The DM cases switch off 000146's reject_blocked_dm_participant inside the
// inserter's own transaction (its rollback switches it back on, even if the
// test dies). That guard sorts first and itself locks the users rows and the
// conversation, so with it on the insert would wait inside the guard, before
// restore starts, and the case would pass whatever order restore used. With it
// off, restore's own PERFORMs are what wait. The name order that keeps the
// guard first is pinned in TestMigration000213_UpDownUp.
func TestMigration000213_RestoreLocksParentsBeforeDepartedRow(t *testing.T) {
	serverInsert := `INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`
	serverProbe := `SELECT 1 FROM departed_server_member_sanctions WHERE server_id = $1 AND user_id = $2 FOR UPDATE NOWAIT`
	dmInsert := `INSERT INTO dm_participants (conversation_id, user_id, role) VALUES ($1, $2, 'member')`
	dmProbe := `SELECT 1 FROM departed_dm_participant_sanctions WHERE conversation_id = $1 AND user_id = $2 FOR UPDATE NOWAIT`
	for _, tc := range []struct {
		name   string
		hold   string // locks the parent row; $1 is its id
		parent func(server, conversation, user string) string
		insert string
		probe  string
		dm     bool
	}{
		{"server row", `SELECT 1 FROM servers WHERE id = $1 FOR UPDATE`,
			func(s, _, _ string) string { return s }, serverInsert, serverProbe, false},
		{"users row, server member", `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`,
			func(_, _, u string) string { return u }, serverInsert, serverProbe, false},
		{"conversation row", `SELECT 1 FROM dm_conversations WHERE id = $1 FOR UPDATE`,
			func(_, c, _ string) string { return c }, dmInsert, dmProbe, true},
		{"users row, group participant", `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`,
			func(_, _, u string) string { return u }, dmInsert, dmProbe, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMigration212Fixture(t)
			owner, target := f.user(t), f.user(t)
			server := f.server(t, owner)
			f.member(t, server, target, true, false)
			f.exec(t, `DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, server, target)
			conversation := f.group(t, owner, target)
			f.exec(t, `UPDATE dm_participants SET server_muted = true WHERE conversation_id = $1 AND user_id = $2`, conversation, target)
			f.exec(t, `DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, conversation, target)
			container := server
			if tc.dm {
				container = conversation
			}

			probe, err := sql.Open("postgres", testdb.DatabaseURL())
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, probe.Close()) })

			holder, err := f.ts.DB.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, holder)
			_, err = holder.Exec(tc.hold, tc.parent(server, conversation, target))
			require.NoError(t, err)
			var holderTxID int64
			require.NoError(t, holder.QueryRow(`SELECT txid_current()`).Scan(&holderTxID))

			inserter, err := f.ts.DB.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, inserter)
			if tc.dm {
				_, err = inserter.Exec(`ALTER TABLE dm_participants DISABLE TRIGGER reject_blocked_dm_participant`)
				require.NoError(t, err)
			}
			result := make(chan error, 1)
			go func() {
				_, execErr := inserter.Exec(tc.insert, container, target)
				result <- execErr
			}()
			testdb.WaitForRowLockWaiter(t, probe, holderTxID)

			checker, err := f.ts.DB.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, checker)
			_, err = checker.Exec(tc.probe, container, target)
			assert.NoError(t, err, "the waiting insert must not hold the kept row yet")
			require.NoError(t, checker.Rollback())

			require.NoError(t, holder.Rollback())
			require.NoError(t, <-result)
			require.NoError(t, inserter.Rollback())
		})
	}
}

// A removal that first takes the lock in the writer rule makes a concurrent
// rejoin wait until the removal commits, so restore reads the kept row. On a
// server, restore's FOR KEY SHARE on servers waits for the removal's FOR
// UPDATE. In a group DM, the 000146 block guard's FOR NO KEY UPDATE on the
// conversation waits for the removal's FOR NO KEY UPDATE, before restore runs.
func TestMigration000213_RemovalLockMakesRejoinSeeKeptRow(t *testing.T) {
	t.Run("server row", func(t *testing.T) {
		f := newMigration212Fixture(t)
		owner, target := f.user(t), f.user(t)
		server := f.server(t, owner)
		f.member(t, server, target, true, false)
		until := f.timeOut(t, server, target, "1 hour")

		f.removeUnderLockWhileRejoining(t,
			`SELECT 1 FROM servers WHERE id = $1 FOR UPDATE`,
			`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`,
			`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member') ON CONFLICT DO NOTHING`,
			server, target)

		muted, deafened := f.memberFlags(t, server, target)
		assert.True(t, muted, "the rejoin must wait for the removal and get the mute back")
		assert.False(t, deafened)
		requireSameInstant(t, until, f.memberTimeout(t, server, target), "the rejoin must get the kept timeout back")
		assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_server_member_sanctions WHERE server_id = $1 AND user_id = $2`,
			server, target), "the rejoin must consume the kept row")
	})
	t.Run("group DM", func(t *testing.T) {
		f := newMigration212Fixture(t)
		owner, target := f.user(t), f.user(t)
		conversation := f.group(t, owner, target)
		f.exec(t, `UPDATE dm_participants SET server_muted = true WHERE conversation_id = $1 AND user_id = $2`, conversation, target)

		f.removeUnderLockWhileRejoining(t,
			`SELECT 1 FROM dm_conversations WHERE id = $1 FOR NO KEY UPDATE`,
			`DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`,
			`INSERT INTO dm_participants (conversation_id, user_id, role) VALUES ($1, $2, 'member')`,
			conversation, target)

		muted, deafened := f.participantFlags(t, conversation, target)
		assert.True(t, muted, "the re-add must wait for the removal and get the mute back")
		assert.False(t, deafened)
		assert.Zero(t, f.count(t, `SELECT count(*) FROM departed_dm_participant_sanctions WHERE conversation_id = $1 AND user_id = $2`,
			conversation, target), "the re-add must consume the kept row")
	})
}

// removeUnderLockWhileRejoining runs lockSQL (on container) and removeSQL (on
// container, user) in one transaction. It then starts insertSQL (on container,
// user) on the pool, waits until that insert waits on the removal, and commits
// the removal.
func (f *migration212Fixture) removeUnderLockWhileRejoining(t *testing.T, lockSQL, removeSQL, insertSQL, container, user string) {
	t.Helper()
	probe, err := sql.Open("postgres", testdb.DatabaseURL())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, probe.Close()) })

	remover, err := f.ts.DB.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, remover)
	var removerTxID int64
	require.NoError(t, remover.QueryRow(`SELECT txid_current()`).Scan(&removerTxID))
	_, err = remover.Exec(lockSQL, container)
	require.NoError(t, err)
	_, err = remover.Exec(removeSQL, container, user)
	require.NoError(t, err)

	result := make(chan error, 1)
	go func() {
		_, execErr := f.ts.DB.Exec(insertSQL, container, user)
		result <- execErr
	}()
	testdb.WaitForRowLockWaiter(t, probe, removerTxID)
	require.NoError(t, remover.Commit())
	require.NoError(t, <-result)
}
