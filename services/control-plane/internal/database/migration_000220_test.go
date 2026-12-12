package database_test

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// Migration 000220: the control-plane runtime roles. concord_rt is a NOLOGIN
// group that holds every runtime grant; concord_app is the login identity and
// a member of it. The migration never sets LOGIN or a password.
//
// Every test runs on a transaction that is always rolled back. It runs the
// down FILE TEXT and then the up FILE TEXT, so it starts from a database
// without the roles. Runtime checks use SET LOCAL ROLE concord_app inside a
// savepoint; the session user is the migrating owner.

type m220Env struct {
	t     *testing.T
	db    *sql.DB
	tx    *sql.Tx
	upSQL string
	dnSQL string
}

func m220Read(t *testing.T, direction string) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000220_cp_runtime_role."+direction+".sql")
}

// newM220 leaves the transaction on a freshly applied 000220.
func newM220(t *testing.T) *m220Env {
	t.Helper()
	e := newM220Raw(t)
	e.down()
	e.up()
	return e
}

func newM220Raw(t *testing.T) *m220Env {
	t.Helper()
	upSQL, dnSQL := m220Read(t, "up"), m220Read(t, "down")
	db, _ := testhelpers.SetupTestDB(t)
	tx, err := db.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { migrationRollback(t, tx) })
	return &m220Env{t: t, db: db, tx: tx, upSQL: upSQL, dnSQL: dnSQL}
}

func (e *m220Env) exec(q string, args ...any) {
	e.t.Helper()
	_, err := e.tx.Exec(q, args...)
	require.NoError(e.t, err)
}

func (e *m220Env) up()   { e.t.Helper(); e.exec(e.upSQL) }
func (e *m220Env) down() { e.t.Helper(); e.exec(e.dnSQL) }

func (e *m220Env) boolOf(q string, args ...any) bool {
	e.t.Helper()
	var v bool
	require.NoError(e.t, e.tx.QueryRow(q, args...).Scan(&v))
	return v
}

func (e *m220Env) intOf(q string, args ...any) int {
	e.t.Helper()
	var v int
	require.NoError(e.t, e.tx.QueryRow(q, args...).Scan(&v))
	return v
}

// refuse runs q in a savepoint and requires the SQLSTATE code.
func (e *m220Env) refuse(code, q string, args ...any) {
	e.t.Helper()
	e.exec(`SAVEPOINT m220`)
	_, err := e.tx.Exec(q, args...)
	migrationRequirePQError(e.t, err, code, "")
	e.exec(`ROLLBACK TO SAVEPOINT m220`)
}

// asRuntime runs fn as concord_app inside a savepoint that is rolled back.
func (e *m220Env) asRuntime(fn func()) {
	e.t.Helper()
	e.exec(`SAVEPOINT m220_rt`)
	e.exec(`SET LOCAL ROLE concord_app`)
	fn()
	e.exec(`ROLLBACK TO SAVEPOINT m220_rt`)
}

// runtimeRefuses runs q as concord_app and requires the SQLSTATE code.
func (e *m220Env) runtimeRefuses(code, q string, args ...any) {
	e.t.Helper()
	e.exec(`SAVEPOINT m220_rr`)
	e.exec(`SET LOCAL ROLE concord_app`)
	_, err := e.tx.Exec(q, args...)
	migrationRequirePQError(e.t, err, code, "")
	e.exec(`ROLLBACK TO SAVEPOINT m220_rr`)
}

// setTestLogin gives concord_app LOGIN, a random password and an expiry,
// inside the rolled-back transaction. No password literal appears here.
func (e *m220Env) setTestLogin() {
	e.t.Helper()
	e.exec(`DO $$ BEGIN
		EXECUTE format('ALTER ROLE concord_app LOGIN PASSWORD %L VALID UNTIL %L',
			md5(gen_random_uuid()::text), '2100-01-01 00:00:00+00');
	END $$`)
}

func TestMigration000220_RoleAttributes(t *testing.T) {
	e := newM220(t)
	for _, role := range []string{"concord_rt", "concord_app"} {
		var super, createDB, createRole, repl, bypass, login bool
		require.NoError(t, e.tx.QueryRow(`SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolcanlogin
			FROM pg_roles WHERE rolname = $1`, role).Scan(&super, &createDB, &createRole, &repl, &bypass, &login))
		assert.False(t, super, role)
		assert.False(t, createDB, role)
		assert.False(t, createRole, role)
		assert.False(t, repl, role)
		assert.False(t, bypass, role)
		assert.False(t, login, role)
	}
}

func TestMigration000220_Memberships(t *testing.T) {
	e := newM220(t)
	type edge struct {
		member, role         string
		inherit, set, admins bool
	}
	rows, err := e.tx.Query(`SELECT m.rolname, r.rolname, a.inherit_option, a.set_option, a.admin_option
		FROM pg_auth_members a
		JOIN pg_roles m ON m.oid = a.member
		JOIN pg_roles r ON r.oid = a.roleid
		WHERE m.rolname IN ('concord_app', 'concord_rt')
		ORDER BY m.rolname`)
	require.NoError(t, err)
	var got []edge
	for rows.Next() {
		var g edge
		require.NoError(t, rows.Scan(&g.member, &g.role, &g.inherit, &g.set, &g.admins))
		got = append(got, g)
	}
	require.NoError(t, rows.Close())
	assert.Equal(t, []edge{
		{member: "concord_app", role: "concord_rt", inherit: true, set: true},
		{member: "concord_rt", role: "concord_admin_rt", inherit: false, set: true},
	}, got)
	assert.True(t, e.boolOf(`SELECT pg_has_role('concord_app', 'concord_admin_rt', 'SET')`))
	assert.False(t, e.boolOf(`SELECT pg_has_role('concord_app', 'concord_admin_rt', 'USAGE')`))
}

func TestMigration000220_RuntimeCannotCreateTable(t *testing.T) {
	e := newM220(t)
	e.runtimeRefuses("42501", `CREATE TABLE m220_probe (x int)`)
	e.runtimeRefuses("42501", `CREATE TABLE public.m220_probe (x int)`)
	assert.False(t, e.boolOf(`SELECT has_schema_privilege('public', 'public', 'CREATE')`))
	assert.False(t, e.boolOf(`SELECT has_schema_privilege('concord_app', 'public', 'CREATE')`))
	assert.False(t, e.boolOf(`SELECT has_database_privilege('concord_app', current_database(), 'CREATE')`))
}

func TestMigration000220_RuntimeOwnsNothing(t *testing.T) {
	e := newM220(t)
	assert.Zero(t, e.intOf(`SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner
		WHERE r.rolname IN ('concord_app', 'concord_rt')`))
	assert.Zero(t, e.intOf(`SELECT count(*) FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
		WHERE r.rolname IN ('concord_app', 'concord_rt')`))
}

func TestMigration000220_ReadWriteSample(t *testing.T) {
	e := newM220Raw(t)
	user := testhelpers.CreateUser(t, e.db)
	e.down()
	e.up()
	e.asRuntime(func() {
		assert.Equal(t, 1, e.intOf(`SELECT count(*) FROM users WHERE id = $1`, user))
		e.exec(`UPDATE users SET updated_at = now() WHERE id = $1`, user)
		e.exec(`SET LOCAL ROLE concord_admin_rt`)
		e.exec(`INSERT INTO admin_audit_log (event_type, result) VALUES ('m220.probe', 'success')`)
	})
}

func TestMigration000220_CarveOuts(t *testing.T) {
	e := newM220(t)
	e.runtimeRefuses("42501", `INSERT INTO schema_migrations (version, dirty) VALUES (1, false)`)
	e.runtimeRefuses("42501", `UPDATE schema_migrations SET dirty = false`)
	e.runtimeRefuses("42501", `DELETE FROM schema_migrations`)
	e.runtimeRefuses("42501", `UPDATE admin_audit_log SET result = 'success'`)
	e.runtimeRefuses("42501", `DELETE FROM admin_audit_log`)

	// A column grant to the group is removed again by a re-run.
	e.exec(`GRANT INSERT (version) ON schema_migrations TO concord_rt`)
	e.up()
	assert.False(t, e.boolOf(`SELECT has_any_column_privilege('concord_app', 'schema_migrations', 'INSERT')`))

	// A grant from another source fails the effective-privilege check.
	e.exec(`GRANT INSERT (version) ON schema_migrations TO PUBLIC`)
	e.refuse("55000", e.upSQL)
	e.exec(`REVOKE INSERT (version) ON schema_migrations FROM PUBLIC`)
	e.exec(`GRANT UPDATE (result) ON admin_audit_log TO PUBLIC`)
	e.refuse("55000", e.upSQL)
}

// Tables whose rules come from triggers need no carve-out: the runtime owns
// nothing, so it can neither disable a trigger nor skip it by replica mode.
func TestMigration000220_TriggerGuardedTables(t *testing.T) {
	e := newM220(t)
	rows, err := e.tx.Query(`SELECT c.relname, tg.tgname
		FROM pg_trigger tg
		JOIN pg_class c ON c.oid = tg.tgrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND NOT tg.tgisinternal
		ORDER BY 1, 2`)
	require.NoError(t, err)
	type trig struct{ table, name string }
	var trigs []trig
	for rows.Next() {
		var tr trig
		require.NoError(t, rows.Scan(&tr.table, &tr.name))
		trigs = append(trigs, tr)
	}
	require.NoError(t, rows.Close())
	require.NotEmpty(t, trigs)
	for _, tr := range trigs {
		t.Run(tr.table+"/"+tr.name, func(t *testing.T) {
			e.runtimeRefuses("42501", `ALTER TABLE `+quoteIdent(tr.table)+` DISABLE TRIGGER `+quoteIdent(tr.name))
		})
	}
	e.runtimeRefuses("42501", `SET session_replication_role = replica`)
}

func TestMigration000220_LargeObjects(t *testing.T) {
	e := newM220(t)
	e.runtimeRefuses("42501", `SELECT lo_creat(-1)`)
	e.runtimeRefuses("42501", `SELECT lo_create(0)`)
	e.runtimeRefuses("42501", `SELECT lo_from_bytea(0, '\x00'::bytea)`)
}

func TestMigration000220_Idempotent(t *testing.T) {
	e := newM220(t)
	e.up()
	e.down()
	e.up()

	e.down()
	e.exec(`CREATE ROLE concord_app NOLOGIN CREATEDB REPLICATION`)
	e.exec(`CREATE ROLE concord_rt NOLOGIN CREATEROLE BYPASSRLS`)
	e.up()
	for _, role := range []string{"concord_rt", "concord_app"} {
		assert.False(t, e.boolOf(`SELECT rolcreatedb OR rolreplication OR rolcreaterole OR rolbypassrls OR rolsuper
			FROM pg_roles WHERE rolname = $1`, role), role)
	}
}

func TestMigration000220_RerunKeepsLogin(t *testing.T) {
	e := newM220(t)
	e.setTestLogin()
	var before string
	require.NoError(t, e.tx.QueryRow(`SELECT rolpassword FROM pg_authid WHERE rolname = 'concord_app'`).Scan(&before))
	e.up()
	var after string
	require.NoError(t, e.tx.QueryRow(`SELECT rolpassword FROM pg_authid WHERE rolname = 'concord_app'`).Scan(&after))
	assert.Equal(t, before, after)
	assert.True(t, e.boolOf(`SELECT rolcanlogin FROM pg_roles WHERE rolname = 'concord_app'`))
	assert.True(t, e.boolOf(`SELECT rolvaliduntil = '2100-01-01 00:00:00+00' FROM pg_roles WHERE rolname = 'concord_app'`))
}

func TestMigration000220_ReachRefusal(t *testing.T) {
	e := newM220(t)
	e.exec(`GRANT pg_read_server_files TO concord_rt`)
	e.refuse("55000", e.upSQL)
	e.exec(`REVOKE pg_read_server_files FROM concord_rt`)
	e.exec(`GRANT concord_admin_rt TO concord_app`)
	e.refuse("55000", e.upSQL)
	e.exec(`REVOKE concord_admin_rt FROM concord_app`)
	e.exec(`ALTER ROLE concord_admin_rt CREATEDB`)
	e.refuse("55000", e.upSQL)
}

func TestMigration000220_DownKeepsLoginRole(t *testing.T) {
	e := newM220(t)
	e.setTestLogin()
	e.down()
	assert.True(t, e.boolOf(`SELECT rolcanlogin FROM pg_roles WHERE rolname = 'concord_app'`))
	assert.False(t, e.boolOf(`SELECT has_table_privilege('concord_app', 'users', 'SELECT')`))
	assert.False(t, e.boolOf(`SELECT EXISTS (SELECT 1 FROM pg_proc WHERE proname LIKE 'concord\_rt\_%')`))

	e.exec(`ALTER ROLE concord_app NOLOGIN PASSWORD NULL`)
	e.down()
	assert.False(t, e.boolOf(`SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('concord_app', 'concord_rt'))`))
}

func TestMigration000220_Wrappers(t *testing.T) {
	e := newM220(t)
	rows, err := e.tx.Query(`SELECT p.proname, p.prosecdef, r.rolname, COALESCE(p.proconfig, '{}')::text,
			has_function_privilege('public', p.oid, 'EXECUTE'),
			has_function_privilege('concord_app', p.oid, 'EXECUTE')
		FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
		WHERE p.proname LIKE 'concord\_rt\_ops\_reader\_%' ORDER BY 1`)
	require.NoError(t, err)
	var names []string
	for rows.Next() {
		var name, owner, config string
		var secdef, public, runtime bool
		require.NoError(t, rows.Scan(&name, &secdef, &owner, &config, &public, &runtime))
		names = append(names, name)
		assert.True(t, secdef, name)
		assert.Equal(t, "{\"search_path=pg_catalog, public, pg_temp\"}", config, name)
		assert.False(t, public, name)
		assert.True(t, runtime, name)
		assert.NotEqual(t, "concord_app", owner, name)
	}
	require.NoError(t, rows.Close())
	assert.Equal(t, []string{
		"concord_rt_ops_reader_disable", "concord_rt_ops_reader_enable",
		"concord_rt_ops_reader_password_is_null", "concord_rt_ops_reader_terminate",
	}, names)
}

func quoteIdent(s string) string {
	return `"` + s + `"`
}

