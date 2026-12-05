package database_test

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4/source"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// Migration 000211 (Security#71): the voice any-rank permission bits 33-35.
// The up strips stored bits 33 and 34 from roles, backfills "Move any rank"
// onto every role holding Move, swaps the override catalog CHECKs and adds the
// parent, deny and inactive-flag constraints. The down saves every flag in
// any_rank_rollback_state (in current_schema()) and leaves the table; the next
// up puts the flags back by saved row id.
//
// Every test runs on a transaction that is always rolled back: it runs the down
// FILE TEXT, drops any_rank_rollback_state (a first upgrade), seeds legacy
// rows, then runs the up FILE TEXT. testhelpers.SetupTestDB is called BEFORE the
// transaction so the rollback runs before SetupTestDB's TRUNCATE cleanup.

const (
	m211Mute     = int64(1) << 18
	m211Deafen   = int64(1) << 19
	m211Move     = int64(1) << 20
	m211AnyMute  = int64(1) << 33
	m211AnyDeaf  = int64(1) << 34
	m211AnyMove  = int64(1) << 35
	m211Bit36    = int64(1) << 36
	m211AnyRank  = int64(60129542144) // S
	m211OldC     = "1568669192"       // main's catalog literal (000209)
	m211MoveFull = int64(34360786944) // Move | Move any rank
	m211VoiceRow = int64(8590196736)  // Mute | Mute any rank
	m211TextMask = int64(1296104456)
)

var (
	m211OverrideTables = []string{"channel_permission_overrides", "category_permission_overrides"}
	m211AllTables      = []string{"roles", "channel_permission_overrides", "category_permission_overrides"}
	m211CatalogNames   = []string{
		"channel_permission_overrides_allow_catalog", "channel_permission_overrides_deny_catalog",
		"category_permission_overrides_allow_catalog", "category_permission_overrides_deny_catalog",
	}
)

type m211Env struct {
	t      *testing.T
	db     *sql.DB
	tx     *sql.Tx
	server uuid.UUID
	pos    int
	upSQL  string
	dnSQL  string
}

func m211Read(t *testing.T, direction string) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000211_voice_any_rank_permissions."+direction+".sql")
}

// newM211 leaves the transaction on the pre-000211 schema with no rollback state.
func newM211(t *testing.T) *m211Env {
	t.Helper()
	e := newM211Raw(t)
	e.down()
	e.exec(`DROP TABLE any_rank_rollback_state`)
	return e
}

// newM211Raw leaves the transaction on the migrated (000211) schema.
func newM211Raw(t *testing.T) *m211Env {
	t.Helper()
	// Read the files first so a missing migration fails before any setup.
	upSQL, dnSQL := m211Read(t, "up"), m211Read(t, "down")
	db, _ := testhelpers.SetupTestDB(t)
	e := &m211Env{t: t, db: db, upSQL: upSQL, dnSQL: dnSQL, pos: 100}
	owner := testhelpers.CreateUser(t, db)
	e.server = testhelpers.CreateServer(t, db, owner)
	tx, err := db.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { migrationRollback(t, tx) })
	e.tx = tx
	return e
}

func (e *m211Env) exec(q string, args ...any) {
	e.t.Helper()
	_, err := e.tx.Exec(q, args...)
	require.NoError(e.t, err)
}

func (e *m211Env) up()   { e.t.Helper(); e.exec(e.upSQL) }
func (e *m211Env) down() { e.t.Helper(); e.exec(e.dnSQL) }

func (e *m211Env) int64Of(q string, args ...any) int64 {
	e.t.Helper()
	var v int64
	require.NoError(e.t, e.tx.QueryRow(q, args...).Scan(&v))
	return v
}

func (e *m211Env) boolOf(q string, args ...any) bool {
	e.t.Helper()
	var v bool
	require.NoError(e.t, e.tx.QueryRow(q, args...).Scan(&v))
	return v
}

func (e *m211Env) role(perm int64) uuid.UUID {
	e.t.Helper()
	e.pos++
	id := uuid.New()
	e.exec(`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed)
		VALUES ($1, $2, $3, $4, $5, FALSE, FALSE)`, id, e.server, "r-"+id.String(), e.pos, perm)
	return id
}

// roleI inserts a role with an inactive_any_rank value (after the up).
func (e *m211Env) roleI(perm, inactive int64) uuid.UUID {
	e.t.Helper()
	id := e.role(perm)
	e.exec(`UPDATE roles SET inactive_any_rank = $2 WHERE id = $1`, id, inactive)
	return id
}

func (e *m211Env) roleErr(perm, inactive int64) error {
	e.pos++
	id := uuid.New()
	_, err := e.tx.Exec(`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed, inactive_any_rank)
		VALUES ($1, $2, $3, $4, $5, FALSE, FALSE, $6)`, id, e.server, "r-"+id.String(), e.pos, perm, inactive)
	return err
}

func (e *m211Env) channel(chType string, group *uuid.UUID, synced bool) uuid.UUID {
	e.t.Helper()
	id := uuid.New()
	e.exec(`INSERT INTO channels (id, server_id, name, type, group_id, sync_permissions) VALUES ($1, $2, $3, $4, $5, $6)`,
		id, e.server, "c-"+id.String()[:8], chType, group, synced)
	return id
}

func (e *m211Env) category() uuid.UUID {
	e.t.Helper()
	id := uuid.New()
	e.exec(`INSERT INTO channel_groups (id, server_id, name) VALUES ($1, $2, $3)`, id, e.server, "g-"+id.String()[:8])
	return id
}

func (e *m211Env) chOv(ch, target uuid.UUID, allow, deny int64) uuid.UUID {
	e.t.Helper()
	id := uuid.New()
	e.exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'role', $3, $4, $5)`, id, ch, target, allow, deny)
	return id
}

func (e *m211Env) catOv(cat, target uuid.UUID, allow, deny int64) uuid.UUID {
	e.t.Helper()
	id := uuid.New()
	e.exec(`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'role', $3, $4, $5)`, id, cat, target, allow, deny)
	return id
}

// ovErr inserts an override into table with an inactive value (after the up).
func (e *m211Env) ovErr(table string, parent uuid.UUID, allow, deny, inactive int64) error {
	col := "channel_id"
	if table == "category_permission_overrides" {
		col = "category_id"
	}
	_, err := e.tx.Exec(fmt.Sprintf(`INSERT INTO %s (id, %s, target_type, target_id, allow, deny, inactive_any_rank)
		VALUES ($1, $2, 'role', $3, $4, $5, $6)`, table, col), uuid.New(), parent, uuid.New(), allow, deny, inactive)
	return err
}

// parentFor returns a fresh parent row (channel or category) for an override table.
func (e *m211Env) parentFor(table string) uuid.UUID {
	if table == "category_permission_overrides" {
		return e.category()
	}
	return e.channel("voice", nil, false)
}

// refuse runs fn in a savepoint and requires a PostgreSQL error code/constraint.
func (e *m211Env) refuse(code, constraint string, fn func() error) {
	e.t.Helper()
	e.exec(`SAVEPOINT m211`)
	migrationRequirePQError(e.t, fn(), code, constraint)
	e.exec(`ROLLBACK TO SAVEPOINT m211`)
}

func (e *m211Env) accept(fn func() error) {
	e.t.Helper()
	e.exec(`SAVEPOINT m211`)
	require.NoError(e.t, fn())
	e.exec(`RELEASE SAVEPOINT m211`)
}

// snapshot returns "id allow deny" lines for an override table.
func (e *m211Env) snapshot(table string) []string {
	e.t.Helper()
	rows, err := e.tx.Query(fmt.Sprintf(`SELECT id::text || ' ' || allow || ' ' || deny FROM %s ORDER BY id`, table))
	require.NoError(e.t, err)
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		require.NoError(e.t, rows.Scan(&s))
		out = append(out, s)
	}
	require.NoError(e.t, rows.Err())
	return out
}

func (e *m211Env) rolePerm(id uuid.UUID) int64 {
	e.t.Helper()
	return e.int64Of(`SELECT permissions FROM roles WHERE id = $1`, id)
}

func (e *m211Env) roleLiveInactive(id uuid.UUID) [2]int64 {
	e.t.Helper()
	var r [2]int64
	require.NoError(e.t, e.tx.QueryRow(`SELECT permissions, inactive_any_rank FROM roles WHERE id = $1`, id).Scan(&r[0], &r[1]))
	return r
}

func (e *m211Env) ovLiveInactive(table string, id uuid.UUID) [2]int64 {
	e.t.Helper()
	var r [2]int64
	require.NoError(e.t, e.tx.QueryRow(fmt.Sprintf(`SELECT allow, inactive_any_rank FROM %s WHERE id = $1`, table), id).Scan(&r[0], &r[1]))
	return r
}

func (e *m211Env) stateTableGone() bool {
	e.t.Helper()
	return e.boolOf(`SELECT to_regclass(format('%I.any_rank_rollback_state', current_schema())) IS NULL`)
}

func (e *m211Env) constraintDef(name string) string {
	e.t.Helper()
	var def string
	require.NoError(e.t, e.tx.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = $1`, name).Scan(&def))
	return def
}

func (e *m211Env) validated(name string) bool {
	e.t.Helper()
	return e.boolOf(`SELECT convalidated FROM pg_constraint WHERE conname = $1`, name)
}

// syncAsHandler mirrors replaceChannelOverridesForSyncTx: sync_permissions =
// TRUE, delete the channel's rows, insert copies of the category's rows under
// fresh ids. A non-voice channel's copies are masked to the text keep mask.
func (e *m211Env) syncAsHandler(ch, cat uuid.UUID, chType string) {
	e.t.Helper()
	mask := int64(-1)
	if chType != "voice" {
		mask = m211TextMask
	}
	e.exec(`UPDATE channels SET sync_permissions = TRUE WHERE id = $1`, ch)
	e.exec(`DELETE FROM channel_permission_overrides WHERE channel_id = $1`, ch)
	e.exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		SELECT gen_random_uuid(), $1, target_type, target_id, allow & $3::bigint, deny & $3::bigint
		  FROM category_permission_overrides WHERE category_id = $2`, ch, cat, mask)
}

func (e *m211Env) syncedRow(ch, target uuid.UUID) [2]int64 {
	e.t.Helper()
	var r [2]int64
	require.NoError(e.t, e.tx.QueryRow(`SELECT allow, inactive_any_rank FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_id = $2`, ch, target).Scan(&r[0], &r[1]))
	return r
}

func TestMigration000211_StripsStoredAnyRankBitsThenBackfillsMove(t *testing.T) {
	require.Zero(t, int64(rbac.BasePermissions)&m211Move, "BasePermissions must not hold Move: the backfill leaves it unchanged")
	e := newM211(t)
	cases := []struct {
		name     string
		in, want int64
	}{
		{"strip33", m211Mute | m211AnyMute, m211Mute},
		{"strip34", m211AnyDeaf, 0},
		{"backfillMove", m211Move, m211MoveFull},
		{"moveAlreadyAny", m211Move | m211AnyMove, m211MoveFull},
		{"strip35", m211AnyMove, 0},
		{"administrator", int64(rbac.PermAdministrator), int64(rbac.PermAdministrator)},
		{"base", int64(rbac.BasePermissions), int64(rbac.BasePermissions)},
	}
	ids := make([]uuid.UUID, len(cases))
	for i, c := range cases {
		ids[i] = e.role(c.in)
	}
	untouched := e.role(m211Mute | 1<<9)
	target := e.role(0)
	voice := e.channel("voice", nil, false)
	cat := e.category()
	e.chOv(voice, target, m211Move, 0)
	e.catOv(cat, target, m211Move, 0)
	chBefore, catBefore := e.snapshot("channel_permission_overrides"), e.snapshot("category_permission_overrides")
	require.NotEmpty(t, chBefore)
	require.NotEmpty(t, catBefore)

	e.up()

	for i, c := range cases {
		assert.Equal(t, c.want, e.rolePerm(ids[i]), c.name)
		// A first upgrade leaves every stripped or backfilled role with no inactive flag.
		assert.Equal(t, [2]int64{c.want, 0}, e.roleLiveInactive(ids[i]), c.name+" inactive_any_rank")
	}
	assert.Equal(t, m211Mute|1<<9, e.rolePerm(untouched), "a role without Move is unchanged")
	assert.Equal(t, int64(0), e.rolePerm(target), "no other role changes")
	assert.Equal(t, chBefore, e.snapshot("channel_permission_overrides"), "override rows are not touched")
	assert.Equal(t, catBefore, e.snapshot("category_permission_overrides"), "override rows are not touched")
}

func TestMigration000211_ChecksAcceptVoiceRowsAndRefuseBit36(t *testing.T) {
	e := newM211(t)
	e.up()
	for _, table := range m211OverrideTables {
		parent := e.parentFor(table)
		e.accept(func() error { return e.ovErr(table, parent, m211VoiceRow, 0, 0) })
		e.refuse("23514", table+"_allow_catalog", func() error { return e.ovErr(table, parent, m211Bit36, 0, 0) })
		e.refuse("23514", table+"_deny_catalog", func() error { return e.ovErr(table, parent, 0, m211Bit36, 0) })
	}
}

func TestMigration000211_ParentAndDenyChecksOnFiveColumns(t *testing.T) {
	e := newM211(t)
	e.up()
	for _, bit := range []int64{m211AnyMute, m211AnyDeaf, m211AnyMove} {
		e.refuse("23514", "roles_permissions_any_rank_parent", func() error { return e.roleErr(bit, 0) })
	}
	e.accept(func() error {
		return e.roleErr(m211Mute|m211AnyMute|m211Deafen|m211AnyDeaf|m211Move|m211AnyMove, 0)
	})
	for _, table := range m211OverrideTables {
		parent := e.parentFor(table)
		for _, bit := range []int64{m211AnyMute, m211AnyDeaf, m211AnyMove} {
			e.refuse("23514", table+"_allow_any_rank_parent", func() error { return e.ovErr(table, parent, bit, 0, 0) })
			e.refuse("23514", table+"_deny_no_any_rank", func() error { return e.ovErr(table, parent, 0, bit, 0) })
		}
		e.accept(func() error { return e.ovErr(table, parent, m211Mute|m211AnyMute, 0, 0) })
	}
}

func TestMigration000211_CheckLiteralsMatchGoConsts(t *testing.T) {
	e := newM211(t)
	noAdmin := []string{"channel_permission_overrides_allow_no_admin", "channel_permission_overrides_deny_no_admin"}
	before := map[string]bool{}
	for _, n := range noAdmin {
		before[n] = e.validated(n)
	}
	e.up()

	want := strconv.FormatInt(int64(rbac.ChannelOverridablePermissions), 10)
	assert.Equal(t, "61698211336", want)
	for _, n := range m211CatalogNames {
		assert.Contains(t, e.constraintDef(n), want, n)
	}
	// The channel catalog CHECKs keep #452's bit-62 term (a legacy row survives;
	// 000209's *_no_admin refuses a new one). The category CHECKs never admitted
	// bit 62. All four are re-added VALID.
	const bit62 = "4611686018427387904"
	for _, n := range m211CatalogNames {
		def := e.constraintDef(n)
		if strings.HasPrefix(n, "channel_") {
			assert.Contains(t, def, bit62, n+" admits bit 62")
		} else {
			assert.NotContains(t, def, bit62, n+" does not admit bit 62")
		}
		assert.True(t, e.validated(n), n+" is VALID")
	}
	// The same, by behaviour. CHECKs run in name order, so on a channel row the
	// catalog (…_catalog) answers before …_no_admin: a refusal by _no_admin
	// proves the catalog let bit 62 through. A category row is refused by its
	// catalog.
	bit62v := int64(1) << 62
	chParent, catParent := e.parentFor("channel_permission_overrides"), e.parentFor("category_permission_overrides")
	e.refuse("23514", "channel_permission_overrides_allow_no_admin", func() error {
		return e.ovErr("channel_permission_overrides", chParent, bit62v, 0, 0)
	})
	e.refuse("23514", "channel_permission_overrides_deny_no_admin", func() error {
		return e.ovErr("channel_permission_overrides", chParent, 0, bit62v, 0)
	})
	e.refuse("23514", "category_permission_overrides_allow_catalog", func() error {
		return e.ovErr("category_permission_overrides", catParent, bit62v, 0, 0)
	})
	e.refuse("23514", "category_permission_overrides_deny_catalog", func() error {
		return e.ovErr("category_permission_overrides", catParent, 0, bit62v, 0)
	})
	s := strconv.FormatInt(int64(rbac.AnyRankPermissions), 10)
	assert.Equal(t, "60129542144", s)
	assert.Equal(t, m211AnyRank, int64(rbac.AnyRankPermissions))
	live := make([]string, 0, 1+2*len(m211OverrideTables))
	live = append(live, "roles_permissions_any_rank_parent")
	for _, table := range m211OverrideTables {
		assert.Contains(t, e.constraintDef(table+"_deny_no_any_rank"), s, table)
		live = append(live, table+"_allow_any_rank_parent", table+"_deny_no_any_rank")
	}
	for _, n := range live {
		assert.True(t, e.validated(n), n)
	}
	for _, n := range noAdmin {
		assert.Equal(t, before[n], e.validated(n), n+" keeps its convalidated")
	}
}

func TestMigration000211_DownStripsAndKeepsCatalogParity(t *testing.T) {
	e := newM211(t)
	d1 := map[string]string{}
	for _, n := range m211CatalogNames {
		d1[n] = e.constraintDef(n)
		assert.Contains(t, d1[n], m211OldC, n)
	}
	e.up()
	role := e.role(m211Mute | m211AnyMute)
	target := e.role(0)
	voice := e.channel("voice", nil, false)
	cat := e.category()
	chOv := e.chOv(voice, target, m211Move|m211AnyMove, 0)
	catOv := e.catOv(cat, target, m211Deafen|m211AnyDeaf, 0)
	plain := e.chOv(voice, e.role(0), m211Move, 0)

	e.down()

	for _, n := range m211CatalogNames {
		assert.Equal(t, d1[n], e.constraintDef(n), n+" after the second down equals the first")
	}
	for _, table := range m211AllTables {
		assert.Equal(t, int64(0), e.int64Of(`SELECT COUNT(*) FROM pg_constraint WHERE conrelid = $1::regclass AND conname LIKE '%any_rank%'`, table), table)
		assert.False(t, e.boolOf(`SELECT EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = $1::text AND column_name = 'inactive_any_rank')`, table), table)
	}
	assert.Equal(t, m211Mute, e.rolePerm(role))
	assert.Equal(t, m211Move, e.int64Of(`SELECT allow FROM channel_permission_overrides WHERE id = $1`, chOv))
	assert.Equal(t, m211Deafen, e.int64Of(`SELECT allow FROM category_permission_overrides WHERE id = $1`, catOv))

	assert.Equal(t, e.int64Of(`SELECT COUNT(*) FROM roles`), e.int64Of(`SELECT COUNT(*) FROM any_rank_rollback_state WHERE kind = 'role'`),
		"one role row for every role")
	assert.Equal(t, int64(8589934592), e.int64Of(`SELECT merged_any_rank FROM any_rank_rollback_state WHERE kind = 'role' AND parent_id = $1`, role))
	assert.Equal(t, int64(34359738368), e.int64Of(`SELECT merged_any_rank FROM any_rank_rollback_state WHERE kind = 'channel' AND row_id = $1`, chOv))
	assert.Equal(t, int64(17179869184), e.int64Of(`SELECT merged_any_rank FROM any_rank_rollback_state WHERE kind = 'category' AND row_id = $1`, catOv))
	assert.Equal(t, int64(0), e.int64Of(`SELECT COUNT(*) FROM any_rank_rollback_state WHERE row_id = $1`, plain), "no row for an override without S")

	e.up()
	assert.True(t, e.stateTableGone())
}

func TestMigration000211_RollbackRoundTripKeepsFlags(t *testing.T) {
	e := newM211(t)
	e.up()
	cleared := e.roleI(m211Move, 0)
	moveAny := e.roleI(m211MoveFull, 0)
	baseOff := e.roleI(0, m211AnyMove)
	toggled := e.roleI(m211MoveFull, 0)
	voice := e.channel("voice", nil, false)
	cat := e.category()
	a, b := e.role(0), e.role(0)
	ovA := e.chOv(voice, a, m211VoiceRow, 0)
	ovB := e.chOv(voice, b, 0, 0)
	e.exec(`UPDATE channel_permission_overrides SET inactive_any_rank = $2 WHERE id = $1`, ovB, m211AnyDeaf)
	ovC := e.catOv(cat, a, 17180393472, 0)

	e.down()
	e.exec(`UPDATE roles SET permissions = $2 WHERE id = $1`, baseOff, m211Move)
	e.exec(`UPDATE roles SET permissions = 0 WHERE id = $1`, toggled)
	e.up()

	assert.Equal(t, [2]int64{m211Move, 0}, e.roleLiveInactive(cleared), "cleared is not backfilled")
	assert.Equal(t, [2]int64{m211MoveFull, 0}, e.roleLiveInactive(moveAny))
	assert.Equal(t, [2]int64{m211MoveFull, 0}, e.roleLiveInactive(baseOff))
	assert.Equal(t, [2]int64{0, m211AnyMove}, e.roleLiveInactive(toggled))
	assert.Equal(t, [2]int64{m211VoiceRow, 0}, e.ovLiveInactive("channel_permission_overrides", ovA))
	assert.Equal(t, [2]int64{0, m211AnyDeaf}, e.ovLiveInactive("channel_permission_overrides", ovB))
	assert.Equal(t, [2]int64{17180393472, 0}, e.ovLiveInactive("category_permission_overrides", ovC))
	assert.True(t, e.stateTableGone())
}

func TestMigration000211_RollbackRoleCreatedBetweenGetsBackfill(t *testing.T) {
	e := newM211(t)
	e.up()
	listedMove := e.roleI(m211MoveFull, 0)
	listedCleared := e.roleI(m211Move, 0)
	e.down()
	newMove := e.role(m211Move)
	newPlain := e.role(m211Deafen)
	e.up()
	assert.Equal(t, m211MoveFull, e.rolePerm(newMove))
	assert.Equal(t, m211Deafen, e.rolePerm(newPlain))
	assert.Equal(t, m211MoveFull, e.rolePerm(listedMove), "a listed role holds its saved flags")
	assert.Equal(t, m211Move, e.rolePerm(listedCleared), "a listed role is not backfilled")
}

// A role given Move while rolled back gets the backfill, like a role created while
// rolled back. A role that held Move when the down ran keeps its saved choice.
// PR 569 review, F14.
func TestMigration000211_RollbackRoleGainedMoveGetsBackfill(t *testing.T) {
	e := newM211(t)
	e.up()
	gained := e.roleI(m211Deafen, 0)
	gainedFlag := e.roleI(0, m211AnyMute)
	heldCleared := e.roleI(m211Move, 0)

	e.down()
	for _, id := range []uuid.UUID{gained, gainedFlag} {
		e.exec(`UPDATE roles SET permissions = permissions | $2 WHERE id = $1`, id, m211Move)
	}
	e.up()

	assert.Equal(t, [2]int64{m211Deafen | m211MoveFull, 0}, e.roleLiveInactive(gained), "a role given Move while rolled back gets the backfill")
	assert.Equal(t, [2]int64{m211MoveFull, m211AnyMute}, e.roleLiveInactive(gainedFlag), "step 7 still restores its other saved flags")
	assert.Equal(t, [2]int64{m211Move, 0}, e.roleLiveInactive(heldCleared), "a role that held Move keeps its cleared flag")
	assert.True(t, e.stateTableGone())
}

// A state table an older down left has no held_move column. The up then skips every
// role it lists, as before, instead of failing on the column and leaving 211 dirty.
// PR 569 review, F14.
func TestMigration000211_RollbackStaleStateTableSkipsEveryListedRole(t *testing.T) {
	e := newM211(t)
	e.up()
	gained := e.roleI(m211Deafen, 0)
	heldCleared := e.roleI(m211Move, 0)

	e.down()
	e.exec(`ALTER TABLE any_rank_rollback_state DROP COLUMN IF EXISTS held_move`)
	e.exec(`UPDATE roles SET permissions = permissions | $2 WHERE id = $1`, gained, m211Move)
	created := e.role(m211Move)
	e.up()

	assert.Equal(t, [2]int64{m211Deafen | m211Move, 0}, e.roleLiveInactive(gained), "a role a stale table lists is not backfilled")
	assert.Equal(t, [2]int64{m211Move, 0}, e.roleLiveInactive(heldCleared))
	assert.Equal(t, [2]int64{m211MoveFull, 0}, e.roleLiveInactive(created), "a role the stale table does not list gets the backfill")
	assert.True(t, e.stateTableGone())
}

func TestMigration000211_RollbackSkipsDeletedOverrideRow(t *testing.T) {
	e := newM211(t)
	e.up()
	voice := e.channel("voice", nil, false)
	t1, t2, t3 := e.role(0), e.role(0), e.role(0)
	o1 := e.chOv(voice, t1, m211VoiceRow, 0)
	o2 := e.chOv(voice, t2, m211VoiceRow, 0)
	o3 := e.chOv(voice, t3, m211VoiceRow, 0)

	e.down()
	e.exec(`DELETE FROM channel_permission_overrides WHERE id = $1`, o1)
	e.exec(`DELETE FROM channel_permission_overrides WHERE id = $1`, o2)
	recreated := e.chOv(voice, t2, m211Mute, 0)

	e.up()

	assert.False(t, e.boolOf(`SELECT EXISTS (SELECT 1 FROM channel_permission_overrides WHERE id = $1)`, o1), "the deleted row stays absent")
	assert.Equal(t, [2]int64{m211Mute, 0}, e.ovLiveInactive("channel_permission_overrides", recreated),
		"the recreated row is matched by id, not by target")
	assert.Equal(t, [2]int64{m211VoiceRow, 0}, e.ovLiveInactive("channel_permission_overrides", o3))
}

func TestMigration000211_RollbackSyncToCategoryWithoutFlagDropsOwnFlag(t *testing.T) {
	e := newM211(t)
	e.up()
	cat := e.category()
	x := e.channel("voice", &cat, false)
	r := e.role(0)
	e.chOv(x, r, m211MoveFull, 0)
	catRow := e.catOv(cat, r, m211Move, 0)

	e.down()
	e.syncAsHandler(x, cat, "voice")
	e.up()

	assert.Equal(t, [2]int64{m211Move, 0}, e.syncedRow(x, r))
	assert.Equal(t, [2]int64{m211Move, 0}, e.ovLiveInactive("category_permission_overrides", catRow))
}

func TestMigration000211_RollbackSyncToCategoryWithSavedFlagCopiesIt(t *testing.T) {
	e := newM211(t)
	e.up()
	cat := e.category()
	r, r2 := e.role(0), e.role(0)
	c1 := e.catOv(cat, r, m211MoveFull, 0)
	c2 := e.catOv(cat, r2, 0, 0)
	e.exec(`UPDATE category_permission_overrides SET inactive_any_rank = $2 WHERE id = $1`, c2, m211AnyMove)
	v := e.channel("voice", &cat, false)
	txt := e.channel("text", &cat, false)

	e.down()
	e.syncAsHandler(v, cat, "voice")
	e.syncAsHandler(txt, cat, "text")
	e.up()

	assert.Equal(t, [2]int64{m211MoveFull, 0}, e.ovLiveInactive("category_permission_overrides", c1))
	assert.Equal(t, [2]int64{0, m211AnyMove}, e.ovLiveInactive("category_permission_overrides", c2))
	assert.Equal(t, [2]int64{m211MoveFull, 0}, e.syncedRow(v, r))
	assert.Equal(t, [2]int64{0, m211AnyMove}, e.syncedRow(v, r2))
	assert.Equal(t, [2]int64{0, 0}, e.syncedRow(txt, r))
	assert.Equal(t, [2]int64{0, 0}, e.syncedRow(txt, r2))
}

func TestMigration000211_RollbackChannelTurnedTextGetsZero(t *testing.T) {
	e := newM211(t)
	e.up()
	ch := e.channel("voice", nil, false)
	ov := e.chOv(ch, e.role(0), m211VoiceRow, 0)
	e.down()
	e.exec(`UPDATE channels SET type = 'text' WHERE id = $1`, ch)
	e.exec(`UPDATE channel_permission_overrides SET allow = allow & $2::bigint WHERE id = $1`, ov, m211TextMask)
	version := e.rowVersion("channel_permission_overrides", ov)
	e.up()
	assert.Equal(t, [2]int64{0, 0}, e.ovLiveInactive("channel_permission_overrides", ov))
	assert.Equal(t, version, e.rowVersion("channel_permission_overrides", ov), "a restore that changes nothing does not rewrite the row")
}

func TestMigration000211_AddsInactiveColumnAtZero(t *testing.T) {
	e := newM211(t)
	r := e.role(m211Mute)
	voice := e.channel("voice", nil, false)
	cat := e.category()
	chOv := e.chOv(voice, r, m211Mute, 0)
	catOv := e.catOv(cat, r, m211Mute, 0)
	e.up()
	for _, table := range m211AllTables {
		var typ, nullable, def string
		require.NoError(t, e.tx.QueryRow(`SELECT data_type, is_nullable, column_default FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = $1::text AND column_name = 'inactive_any_rank'`, table).Scan(&typ, &nullable, &def), table)
		assert.Equal(t, "bigint", typ, table)
		assert.Equal(t, "NO", nullable, table)
		assert.Equal(t, "0", def, table)
	}
	assert.Equal(t, [2]int64{m211Mute, 0}, e.roleLiveInactive(r))
	assert.Equal(t, [2]int64{m211Mute, 0}, e.ovLiveInactive("channel_permission_overrides", chOv))
	assert.Equal(t, [2]int64{m211Mute, 0}, e.ovLiveInactive("category_permission_overrides", catOv))
}

func TestMigration000211_InactiveChecksOnThreeTables(t *testing.T) {
	e := newM211(t)
	e.up()
	insert := func(table string, live, inactive int64) func() error {
		if table == "roles" {
			return func() error { return e.roleErr(live, inactive) }
		}
		parent := e.parentFor(table)
		return func() error { return e.ovErr(table, parent, live, 0, inactive) }
	}
	for _, table := range m211AllTables {
		e.refuse("23514", table+"_inactive_any_rank_subset", insert(table, 0, m211Bit36))
		for _, pair := range [][2]int64{{m211AnyMove, m211Move}, {m211AnyMute, m211Mute}, {m211AnyDeaf, m211Deafen}} {
			e.refuse("23514", table+"_inactive_any_rank_parent_off", insert(table, pair[1], pair[0]))
		}
		e.accept(insert(table, 0, m211AnyMove))
		e.accept(insert(table, m211MoveFull, 0))
		for _, n := range []string{table + "_inactive_any_rank_subset", table + "_inactive_any_rank_parent_off"} {
			assert.True(t, e.validated(n), n)
		}
	}
}

// seedLegacy inserts a legacy bit-62 channel override row past 000209's NOT
// VALID no_admin CHECKs: it drops both inside the transaction, inserts, and
// re-adds them NOT VALID from their own definitions.
func (e *m211Env) seedLegacy(ch, target uuid.UUID, allow, deny int64) uuid.UUID {
	e.t.Helper()
	names := []string{"channel_permission_overrides_allow_no_admin", "channel_permission_overrides_deny_no_admin"}
	defs := make([]string, len(names))
	for i, n := range names {
		defs[i] = e.constraintDef(n)
		e.exec(fmt.Sprintf(`ALTER TABLE channel_permission_overrides DROP CONSTRAINT %s`, n))
	}
	id := e.chOv(ch, target, allow, deny)
	for i, n := range names {
		def := defs[i]
		if !strings.HasSuffix(def, "NOT VALID") {
			def += " NOT VALID"
		}
		e.exec(fmt.Sprintf(`ALTER TABLE channel_permission_overrides ADD CONSTRAINT %s %s`, n, def))
	}
	return id
}

func (e *m211Env) rowImage(id uuid.UUID) string {
	e.t.Helper()
	var s string
	require.NoError(e.t, e.tx.QueryRow(`SELECT allow || ' ' || deny || ' ' || inactive_any_rank FROM channel_permission_overrides WHERE id = $1`, id).Scan(&s))
	return s
}

// rowVersion identifies the physical tuple. xmin alone cannot show a rewrite
// inside one transaction (the new version keeps the same xid), so ctid, which
// moves on every UPDATE, is part of it.
func (e *m211Env) rowVersion(table string, id uuid.UUID) string {
	e.t.Helper()
	var s string
	require.NoError(e.t, e.tx.QueryRow(fmt.Sprintf(`SELECT xmin::text || ' ' || ctid::text FROM %s WHERE id = $1`, table), id).Scan(&s))
	return s
}

func TestMigration000211_ReupgradeSkipsLegacyAdministratorRows(t *testing.T) {
	const bit62 = int64(4611686018427387904)
	e := newM211Raw(t)
	r, r2 := e.role(0), e.role(0)
	cat, cat2 := e.category(), e.category()
	e.catOv(cat, r, m211MoveFull, 0)

	v1 := e.channel("voice", &cat, true)
	v2 := e.channel("voice", &cat, false)
	v3 := e.channel("voice", &cat, true)
	v4 := e.channel("voice", &cat2, true)

	legacy1 := e.seedLegacy(v1, r, bit62|m211Move, 0)
	legacy2 := e.seedLegacy(v2, r2, bit62|m211Move, bit62)
	ordinary2 := e.chOv(v2, r, m211MoveFull, 0)
	ordinary3 := e.chOv(v3, r, m211Move, 0)
	e.catOv(cat2, r, m211Move, 0)
	plain4 := e.chOv(v4, r, m211Move, 0)
	catRows := e.snapshot("category_permission_overrides")
	require.Len(t, catRows, 2)

	legacy := []uuid.UUID{legacy1, legacy2}
	before := make([]string, len(legacy))
	for i, id := range legacy {
		before[i] = e.rowImage(id)
	}

	e.down()
	// No bit-62 row can hold a flag, so the down never saves one. Plant one to
	// pin the restore-by-row-id's own bit-62 skip.
	e.exec(`INSERT INTO any_rank_rollback_state (kind, parent_id, row_id, merged_any_rank)
		VALUES ('channel', $1, $2, $3)`, v2, legacy2, m211AnyMove)
	plainVersion := e.rowVersion("channel_permission_overrides", plain4)
	roleVersion := e.rowVersion("roles", r2)
	e.up()

	for i, id := range legacy {
		assert.Equal(t, before[i], e.rowImage(id), "a legacy bit-62 row is byte-identical after the re-upgrade")
	}
	assert.Equal(t, [2]int64{m211MoveFull, 0}, e.ovLiveInactive("channel_permission_overrides", ordinary2), "the ordinary row on the unsynced channel gets its flag back")
	assert.Equal(t, [2]int64{m211MoveFull, 0}, e.ovLiveInactive("channel_permission_overrides", ordinary3), "an ordinary synced row receives the category copy")
	assert.Equal(t, catRows, e.snapshot("category_permission_overrides"), "the category row gets its flag back and cat2's row is unchanged")
	assert.True(t, e.stateTableGone())
	assert.Equal(t, plainVersion, e.rowVersion("channel_permission_overrides", plain4), "a synced row whose value does not change is not rewritten")
	assert.Equal(t, [2]int64{m211Move, 0}, e.ovLiveInactive("channel_permission_overrides", plain4))
	assert.Equal(t, roleVersion, e.rowVersion("roles", r2), "a listed role with no saved flag is not rewritten")
}

func TestMigration000211_StripsSubBitWithoutBaseOnBit62Role(t *testing.T) {
	const bit62 = int64(4611686018427387904)
	e := newM211(t)
	id := e.role(bit62 | int64(1)<<33)
	e.up()
	assert.Equal(t, bit62, e.rolePerm(id), "the sub-bit is stripped and nothing is backfilled (no Move)")
}

func TestMigration000211_ReupgradeStripsGarbageOnListedRoleSavedFlagWins(t *testing.T) {
	e := newM211(t)
	e.up()
	id := e.roleI(m211MoveFull, 0)
	e.down()
	e.exec(`UPDATE roles SET permissions = permissions | 17179869184 WHERE id = $1`, id)
	e.up()
	assert.Equal(t, [2]int64{m211MoveFull, 0}, e.roleLiveInactive(id), "garbage bit 34 stripped, the saved flag wins, no extra bit 35 from the backfill")
}

// gapX4LockArmChannelBlocked parks the up behind a ROW EXCLUSIVE lock on
// channel_permission_overrides and samples pg_locks while it waits: roles is
// granted AccessExclusiveLock, channel_permission_overrides is requested and
// not granted, and category_permission_overrides has no lock row at all. The
// up runs in its own transaction, which is rolled back once it completes.
func gapX4LockArmChannelBlocked(t *testing.T, db *sql.DB, up string) {
	t.Helper()
	ctx := context.Background()
	blocker, err := db.Begin()
	require.NoError(t, err)
	_, err = blocker.Exec(`LOCK TABLE channel_permission_overrides IN ROW EXCLUSIVE MODE`)
	require.NoError(t, err)

	conn, err := db.Conn(ctx)
	require.NoError(t, err)
	var pid int
	require.NoError(t, conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	upTx, err := conn.BeginTx(ctx, nil)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		_, upErr := upTx.ExecContext(ctx, up)
		done <- upErr
	}()
	upJoined := false
	// Teardown order: release the blocker, join the up, then roll it back.
	defer func() {
		_ = blocker.Rollback()
		if !upJoined {
			<-done // the up acquires or hits its 3 s lock_timeout once the blocker is gone
		}
		_ = upTx.Rollback()
		assert.NoError(t, conn.Close())
	}()

	// granted reports (every AccessExclusiveLock row on rel is granted, a row exists).
	granted := func(rel string) (bool, bool) {
		var g sql.NullBool
		qErr := db.QueryRow(`SELECT bool_and(l.granted) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
			WHERE l.pid = $1 AND c.relname = $2 AND l.mode = 'AccessExclusiveLock'`, pid, rel).Scan(&g)
		return g.Bool, qErr == nil && g.Valid
	}
	require.Eventually(t, func() bool {
		rolesOK, rolesSeen := granted("roles")
		chOK, chSeen := granted("channel_permission_overrides")
		return rolesSeen && rolesOK && chSeen && !chOK
	}, 2*time.Second, 25*time.Millisecond, "the up must hold roles and wait on channel overrides")
	var catLocks int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
		WHERE l.pid = $1 AND c.relname = 'category_permission_overrides'`, pid).Scan(&catLocks))
	assert.Equal(t, 0, catLocks, "the up has not asked for category overrides while it waits on channel overrides")

	require.NoError(t, blocker.Rollback())
	select {
	case upErr := <-done:
		upJoined = true
		require.NoError(t, upErr, "the up completes once the blocker releases")
	case <-time.After(10 * time.Second):
		t.Fatal("the up did not complete after the blocker released")
	}
}

func TestMigration000211_LockOrderAndNoChannelsLock(t *testing.T) {
	up, down := m211Read(t, "up"), m211Read(t, "down")
	db, _ := testhelpers.SetupTestDB(t)
	_, err := db.Exec(down)
	require.NoError(t, err)
	_, err = db.Exec(`DROP TABLE any_rank_rollback_state`)
	require.NoError(t, err)
	migrationDown := true
	t.Cleanup(func() {
		if migrationDown {
			_, restoreErr := db.Exec(up)
			require.NoError(t, restoreErr, "restore migration 000211 after test")
		}
	})

	// Arm 0: the blocker holds channel overrides. The up's LOCK TABLE takes
	// roles, channel overrides, category overrides in that order (000144's), so
	// it must hold roles, wait on channel overrides, and not yet have asked for
	// category overrides. The up runs in a transaction that is rolled back, so
	// the schema is still down for phase 1.
	gapX4LockArmChannelBlocked(t, db, up)

	blocker, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = blocker.Rollback() }()
	_, err = blocker.Exec(`LOCK TABLE category_permission_overrides IN ROW EXCLUSIVE MODE`)
	require.NoError(t, err)

	conn, err := db.Conn(context.Background())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	var pid int
	require.NoError(t, conn.QueryRowContext(context.Background(), `SELECT pg_backend_pid()`).Scan(&pid))
	done := make(chan error, 1)
	go func() {
		_, upErr := conn.ExecContext(context.Background(), up)
		done <- upErr
	}()

	// granted reports (all AccessExclusiveLock rows on rel are granted, any row seen).
	granted := func(rel string) (bool, bool) {
		var g sql.NullBool
		qErr := db.QueryRow(`SELECT bool_and(l.granted) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
			WHERE l.pid = $1 AND c.relname = $2 AND l.mode = 'AccessExclusiveLock'`, pid, rel).Scan(&g)
		return g.Bool, qErr == nil && g.Valid
	}
	require.Eventually(t, func() bool {
		rolesOK, rolesSeen := granted("roles")
		chOK, chSeen := granted("channel_permission_overrides")
		catOK, catSeen := granted("category_permission_overrides")
		return rolesSeen && rolesOK && chSeen && chOK && catSeen && !catOK
	}, 2*time.Second, 25*time.Millisecond, "the up must hold roles and channel overrides and wait on category overrides")
	var channelsLocks int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
		WHERE l.pid = $1 AND c.relname = 'channels'`, pid).Scan(&channelsLocks))
	assert.Equal(t, 0, channelsLocks, "the up never locks channels")

	require.NoError(t, blocker.Rollback())
	select {
	case upErr := <-done:
		require.NoError(t, upErr)
		migrationDown = false
	case <-time.After(10 * time.Second):
		t.Fatal("the up did not complete after the blocker released")
	}

	// Phase 2: what the up still holds on channels at its END. Step 7 reads
	// channels (type mask, sync flag), so a rollback state makes it run; the
	// lock sampled above cannot see that read.
	owner := testhelpers.CreateUser(t, db)
	server := testhelpers.CreateServer(t, db, owner)
	roleID, chID, target := uuid.New(), uuid.New(), uuid.New()
	_, err = db.Exec(`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed)
		VALUES ($1, $2, 'lock-r', 100, $3, FALSE, FALSE)`, target, server, int64(0))
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type, sync_permissions) VALUES ($1, $2, 'lock-v', 'voice', FALSE)`, chID, server)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'role', $3, $4, 0)`, roleID, chID, target, m211MoveFull)
	require.NoError(t, err)

	_, err = db.Exec(down)
	require.NoError(t, err)
	migrationDown = true
	var saved int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM any_rank_rollback_state WHERE kind = 'channel' AND row_id = $1`, roleID).Scan(&saved))
	require.Equal(t, 1, saved, "setup: the down saved the flag")

	conn2, err := db.Conn(context.Background())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn2.Close()) })
	tx, err := conn2.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() }) // runs before the restore cleanup (LIFO)
	_, err = tx.Exec(up)
	require.NoError(t, err)
	require.False(t, func() bool {
		var exists bool
		require.NoError(t, tx.QueryRow(`SELECT to_regclass(format('%I.any_rank_rollback_state', current_schema())) IS NOT NULL`).Scan(&exists))
		return exists
	}(), "setup: step 7 ran (the state table is gone)")

	rows, err := tx.Query(`SELECT mode FROM pg_locks WHERE relation = 'channels'::regclass AND pid = pg_backend_pid() AND granted`)
	require.NoError(t, err)
	var modes []string
	for rows.Next() {
		var m string
		require.NoError(t, rows.Scan(&m))
		modes = append(modes, m)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	require.NotEmpty(t, modes, "step 7 must have read channels")
	for _, m := range modes {
		assert.Equal(t, "AccessShareLock", m, "the up holds only a read lock on channels")
	}
	require.NoError(t, tx.Commit())
	migrationDown = false
}

// m211DownLockArm runs the down in a transaction that is rolled back, parks it
// behind a ROW EXCLUSIVE lock on blockTable, and samples pg_locks while it
// waits: every table in held has a granted AccessExclusiveLock, blockTable has
// an ungranted one, and channels and each table in untouched have no lock row.
func m211DownLockArm(t *testing.T, db *sql.DB, down, blockTable string, held, untouched []string) {
	t.Helper()
	ctx := context.Background()
	blocker, err := db.Begin()
	require.NoError(t, err)
	_, err = blocker.Exec(`LOCK TABLE ` + blockTable + ` IN ROW EXCLUSIVE MODE`)
	require.NoError(t, err)

	conn, err := db.Conn(ctx)
	require.NoError(t, err)
	var pid int
	require.NoError(t, conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	downTx, err := conn.BeginTx(ctx, nil)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() {
		_, downErr := downTx.ExecContext(ctx, down)
		done <- downErr
	}()
	joined := false
	defer func() {
		_ = blocker.Rollback()
		if !joined {
			<-done
		}
		_ = downTx.Rollback()
		assert.NoError(t, conn.Close())
	}()

	granted := func(rel string) (bool, bool) {
		var g sql.NullBool
		qErr := db.QueryRow(`SELECT bool_and(l.granted) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
			WHERE l.pid = $1 AND c.relname = $2 AND l.mode = 'AccessExclusiveLock'`, pid, rel).Scan(&g)
		return g.Bool, qErr == nil && g.Valid
	}
	require.Eventually(t, func() bool {
		for _, rel := range held {
			if ok, seen := granted(rel); !seen || !ok {
				return false
			}
		}
		ok, seen := granted(blockTable)
		return seen && !ok
	}, 2*time.Second, 25*time.Millisecond, "the down must hold %v and wait on %s", held, blockTable)
	for _, rel := range append([]string{"channels"}, untouched...) {
		var n int
		require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
			WHERE l.pid = $1 AND c.relname = $2`, pid, rel).Scan(&n))
		assert.Equal(t, 0, n, "the down has not asked for %s while it waits on %s", rel, blockTable)
	}

	require.NoError(t, blocker.Rollback())
	select {
	case downErr := <-done:
		joined = true
		require.NoError(t, downErr, "the down completes once the blocker releases")
	case <-time.After(10 * time.Second):
		t.Fatal("the down did not complete after the blocker released")
	}
}

// The down takes roles, channel overrides, category overrides in the up's and
// 000144's order and never locks channels. A reordered LOCK TABLE list would
// deadlock against a writer that follows the documented order.
func TestMigration000211_DownLockOrderThroughPgLocks(t *testing.T) {
	down := m211Read(t, "down")
	db, _ := testhelpers.SetupTestDB(t)
	m211DownLockArm(t, db, down, "channel_permission_overrides",
		[]string{"roles"}, []string{"category_permission_overrides"})
	m211DownLockArm(t, db, down, "category_permission_overrides",
		[]string{"roles", "channel_permission_overrides"}, nil)
}

// TestMigration000211_CutoverGateSeesMigration pins the stop-start cutover
// (Security#71 LG). 000211 must never run beside an older binary. The
// blue-green rail's gate (`control-plane migrations status` in a fresh
// container of the built image) and green's MIGRATIONS_MODE=verify both read
// this binary's migration source, so a database still at the previous
// migration reads "pending", the rail takes the drained path, and green refuses
// to start. Nothing in the deploy scripts names 000211.
func TestMigration000211_CutoverGateSeesMigration(t *testing.T) {
	db, _ := testhelpers.SetupTestDB(t)
	var latest int64
	require.NoError(t, db.QueryRow(`SELECT version FROM schema_migrations`).Scan(&latest))
	t.Cleanup(func() { setRecordedVersions(t, db, recordedVersion{version: latest}) })
	t.Chdir("../..")

	// Mutation: rename the up file so the source no longer carries 000211.
	src, err := source.Open("file://migrations")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, src.Close()) })
	up, _, err := src.ReadUp(211)
	require.NoError(t, err)
	require.NoError(t, up.Close())
	down, _, err := src.ReadDown(211)
	require.NoError(t, err)
	require.NoError(t, down.Close())
	require.GreaterOrEqual(t, latest, int64(211))

	// An upgrading database records the migration before 000211, which is
	// #467's 000210, so the recovery text's <p> is 210 (migrations.md).
	const prevVersion = 210
	prev, err := src.Prev(211)
	require.NoError(t, err)
	require.Equal(t, uint(prevVersion), prev)

	ctx := context.Background()
	setRecordedVersions(t, db, recordedVersion{version: prevVersion})
	st, err := database.MigrationStatus(ctx, db)
	require.NoError(t, err)
	require.True(t, st.Initialised)
	require.Equal(t, prev, st.Version)
	require.EqualValues(t, latest, st.Latest)
	require.False(t, st.Current())
	require.EqualError(t, database.VerifyMigrations(ctx, db),
		fmt.Sprintf("schema not current for this binary (verify mode): pending %d %d", prev, latest))
	// Verify mode never applies a migration.
	require.Equal(t, []recordedVersion{{version: prevVersion}}, readRecordedVersions(t, db))

	setRecordedVersions(t, db, recordedVersion{version: latest})
	st, err = database.MigrationStatus(ctx, db)
	require.NoError(t, err)
	require.True(t, st.Current())
}

// The down's saved table holds no user id. It restores by row id only, so a copy of a
// user-target override's target would outlive that user once the live row is gone
// (migrations.md, the 000210 receipts rule). PR 569 review, Copilot.
func TestMigration000211_DownSavesNoUserIdentity(t *testing.T) {
	e := newM211(t)
	e.up()
	voice := e.channel("voice", nil, false)
	cat := e.category()
	user := uuid.New()
	chUser, catUser := uuid.New(), uuid.New()
	e.exec(`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, $4, 0)`, chUser, voice, user, m211Move|m211AnyMove)
	e.exec(`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, $4, 0)`, catUser, cat, user, m211Deafen|m211AnyDeaf)

	e.down()

	var cols string
	require.NoError(t, e.tx.QueryRow(`SELECT string_agg(column_name::text, ',' ORDER BY column_name)
		FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'any_rank_rollback_state'`).Scan(&cols))
	assert.Equal(t, "held_move,kind,merged_any_rank,parent_id,row_id", cols, "the saved table has no target columns")
	assert.Zero(t, e.int64Of(`SELECT COUNT(*) FROM any_rank_rollback_state s
		WHERE strpos(to_jsonb(s)::text, $1::text) > 0`, user), "no saved row holds the user id")
	assert.Equal(t, m211AnyMove, e.int64Of(`SELECT merged_any_rank FROM any_rank_rollback_state WHERE row_id = $1`, chUser))
	assert.Equal(t, m211AnyDeaf, e.int64Of(`SELECT merged_any_rank FROM any_rank_rollback_state WHERE row_id = $1`, catUser))

	e.up()
	assert.Equal(t, [2]int64{m211Move | m211AnyMove, 0}, e.ovLiveInactive("channel_permission_overrides", chUser))
	assert.Equal(t, [2]int64{m211Deafen | m211AnyDeaf, 0}, e.ovLiveInactive("category_permission_overrides", catUser))
	assert.True(t, e.stateTableGone())
}
