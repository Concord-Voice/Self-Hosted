package database_test

import (
	"database/sql"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// Migration 000229: the control-plane runtime roles, named per database
// (RuntimeRoleNames). The tests write the short names concord_rt (the NOLOGIN
// group that holds every runtime grant) and concord_app (the login identity, a
// member of it); the helpers replace them with the derived names. The migration never sets LOGIN or a password.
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
	rt    string // the runtime group for the test database
	app   string // the login role for the test database
	adm   string // the audit role for the test database
	later string // 000230's down, run first so 000229's down sees its own state
}

// m220RoleToken matches the short names the tests write, concord_rt and
// concord_app, but not concord_admin_rt or the concord_rt_ops_reader_*
// functions. sub replaces them with the test database's derived names.
var m220RoleToken = regexp.MustCompile(`\bconcord_(app|rt|adm)\b`)

func (e *m220Env) sub(s string) string {
	return m220RoleToken.ReplaceAllStringFunc(s, func(m string) string {
		switch m {
		case "concord_app":
			return e.app
		case "concord_adm":
			return e.adm
		}
		return e.rt
	})
}

func (e *m220Env) subArgs(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		if v, ok := a.(string); ok {
			a = e.sub(v)
		}
		out[i] = a
	}
	return out
}

func (e *m220Env) row(q string, args ...any) *sql.Row {
	return e.tx.QueryRow(e.sub(q), e.subArgs(args)...)
}

func (e *m220Env) query(q string, args ...any) (*sql.Rows, error) {
	return e.tx.Query(e.sub(q), e.subArgs(args)...)
}

// record writes role (a short or a full name) and its current oid into the
// registry, as the migration does when it creates the role.
func (e *m220Env) record(role string) {
	e.t.Helper()
	e.exec(`INSERT INTO runtime_role_registry (role_name, role_oid)
		SELECT rolname, oid FROM pg_roles WHERE rolname = $1
		ON CONFLICT (role_name) DO UPDATE SET role_oid = EXCLUDED.role_oid`, role)
}

func m220Read(t *testing.T, direction string) string {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000229_cp_runtime_role."+direction+".sql")
}

// newM220 leaves the transaction on a freshly applied 000229.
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
	db, _ := setupOwnerDB(t)
	tx, err := db.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { migrationRollback(t, tx) })
	var dbName string
	require.NoError(t, tx.QueryRow(`SELECT current_database()`).Scan(&dbName))
	rt, app := database.RuntimeRoleNames(dbName)
	// 000309, 000308, 000307 and 000297 grant the runtime role a function, which would keep the role.
	for _, name := range []string{"000309_expire_account_recovery_iocs", "000308_expire_authority_requests", "000307_expire_local_recovery_tokens", "000297_audit_expiry"} {
		_, err = tx.Exec(migrationReadFile(t, "../../migrations/"+name+".down.sql"))
		require.NoError(t, err)
	}
	later := migrationReadFile(t, "../../migrations/000230_cp_runtime_reach_hardening.down.sql")
	return &m220Env{t: t, db: db, tx: tx, upSQL: upSQL, dnSQL: dnSQL, rt: rt, app: app, later: later,
		adm: "concord_admin_rt_" + rt[len("concord_rt_"):]}
}

func (e *m220Env) exec(q string, args ...any) {
	e.t.Helper()
	_, err := e.tx.Exec(e.sub(q), e.subArgs(args)...)
	require.NoError(e.t, err)
}

func (e *m220Env) up() { e.t.Helper(); e.exec(e.upSQL) }

// down undoes 000230 and then 000229: the database under test is migrated
// to the latest version.
func (e *m220Env) down() { e.t.Helper(); e.exec(e.later); e.exec(e.dnSQL) }

func (e *m220Env) boolOf(q string, args ...any) bool {
	e.t.Helper()
	var v bool
	require.NoError(e.t, e.row(q, args...).Scan(&v))
	return v
}

func (e *m220Env) intOf(q string, args ...any) int {
	e.t.Helper()
	var v int
	require.NoError(e.t, e.row(q, args...).Scan(&v))
	return v
}

// refuse runs q in a savepoint and requires the SQLSTATE code.
func (e *m220Env) refuse(code, q string, args ...any) {
	e.t.Helper()
	e.exec(`SAVEPOINT m220`)
	_, err := e.tx.Exec(e.sub(q), e.subArgs(args)...)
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
	_, err := e.tx.Exec(e.sub(q), e.subArgs(args)...)
	migrationRequirePQError(e.t, err, code, "")
	e.exec(`ROLLBACK TO SAVEPOINT m220_rr`)
}

// runtimeAsIsRefuses runs q under the current role and requires the SQLSTATE.
func (e *m220Env) runtimeAsIsRefuses(code, q string, args ...any) {
	e.t.Helper()
	e.exec(`SAVEPOINT m220_ai`)
	_, err := e.tx.Exec(e.sub(q), e.subArgs(args)...)
	migrationRequirePQError(e.t, err, code, "")
	e.exec(`ROLLBACK TO SAVEPOINT m220_ai`)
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

func TestMigration000229_RoleAttributes(t *testing.T) {
	e := newM220(t)
	// SetupTestDB gives the runtime login role LOGIN for the pool it hands out; the
	// migration under test leaves it NOLOGIN, so reset it inside this rolled-back
	// transaction.
	e.exec(`ALTER ROLE concord_app NOLOGIN PASSWORD NULL`)
	for _, role := range []string{"concord_rt", "concord_app"} {
		var super, createDB, createRole, repl, bypass, login bool
		require.NoError(t, e.row(`SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolcanlogin
			FROM pg_roles WHERE rolname = $1`, role).Scan(&super, &createDB, &createRole, &repl, &bypass, &login))
		assert.False(t, super, role)
		assert.False(t, createDB, role)
		assert.False(t, createRole, role)
		assert.False(t, repl, role)
		assert.False(t, bypass, role)
		assert.False(t, login, role)
	}
}

func TestMigration000229_Memberships(t *testing.T) {
	e := newM220(t)
	type edge struct {
		member, role         string
		inherit, set, admins bool
	}
	rows, err := e.query(`SELECT m.rolname, r.rolname, a.inherit_option, a.set_option, a.admin_option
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
		{member: e.app, role: e.rt, inherit: true, set: true},
		{member: e.rt, role: e.adm, inherit: false, set: true},
	}, got)
	assert.True(t, e.boolOf(`SELECT pg_has_role('concord_app', 'concord_adm', 'SET')`))
	assert.False(t, e.boolOf(`SELECT pg_has_role('concord_app', 'concord_adm', 'USAGE')`))
	assert.False(t, e.boolOf(`SELECT pg_has_role('concord_app', 'concord_admin_rt', 'SET')`),
		"the cluster-wide 000077 role reaches every database's admin tables")
}

func TestMigration000229_RuntimeCannotCreateTable(t *testing.T) {
	e := newM220(t)
	e.runtimeRefuses("42501", `CREATE TABLE m220_probe (x int)`)
	e.runtimeRefuses("42501", `CREATE TABLE public.m220_probe (x int)`)
	assert.False(t, e.boolOf(`SELECT has_schema_privilege('public', 'public', 'CREATE')`))
	assert.False(t, e.boolOf(`SELECT has_schema_privilege('concord_app', 'public', 'CREATE')`))
	assert.False(t, e.boolOf(`SELECT has_database_privilege('concord_app', current_database(), 'CREATE')`))
}

func TestMigration000229_RuntimeOwnsNothing(t *testing.T) {
	e := newM220(t)
	assert.Zero(t, e.intOf(`SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner
		WHERE r.rolname IN ('concord_app', 'concord_rt')`))
	assert.Zero(t, e.intOf(`SELECT count(*) FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
		WHERE r.rolname IN ('concord_app', 'concord_rt')`))
}

func TestMigration000229_ReadWriteSample(t *testing.T) {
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

func TestMigration000229_CarveOuts(t *testing.T) {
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
func TestMigration000229_TriggerGuardedTables(t *testing.T) {
	e := newM220(t)
	rows, err := e.query(`SELECT c.relname, tg.tgname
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
			parent := e.t
			e.t = t // report on, and stop, this subtest
			defer func() { e.t = parent }()
			e.runtimeRefuses("42501", `ALTER TABLE `+quoteIdent(tr.table)+` DISABLE TRIGGER `+quoteIdent(tr.name))
		})
	}
	e.runtimeRefuses("42501", `SET session_replication_role = replica`)
}

func TestMigration000229_LargeObjects(t *testing.T) {
	e := newM220(t)
	e.runtimeRefuses("42501", `SELECT lo_creat(-1)`)
	e.runtimeRefuses("42501", `SELECT lo_create(0)`)
	e.runtimeRefuses("42501", `SELECT lo_from_bytea(0, '\x00'::bytea)`)
}

func TestMigration000229_Idempotent(t *testing.T) {
	e := newM220(t)
	e.up()
	e.down()
	e.up()

	e.exec(`ALTER ROLE concord_app CREATEDB REPLICATION`)
	e.exec(`ALTER ROLE concord_rt CREATEROLE BYPASSRLS`)
	e.up()
	for _, role := range []string{"concord_rt", "concord_app"} {
		assert.False(t, e.boolOf(`SELECT rolcreatedb OR rolreplication OR rolcreaterole OR rolbypassrls OR rolsuper
			FROM pg_roles WHERE rolname = $1`, role), role)
	}
}

func TestMigration000229_RerunKeepsLogin(t *testing.T) {
	e := newM220(t)
	e.setTestLogin()
	var before string
	require.NoError(t, e.row(`SELECT rolpassword FROM pg_authid WHERE rolname = 'concord_app'`).Scan(&before))
	e.up()
	var after string
	require.NoError(t, e.row(`SELECT rolpassword FROM pg_authid WHERE rolname = 'concord_app'`).Scan(&after))
	assert.Equal(t, before, after)
	assert.True(t, e.boolOf(`SELECT rolcanlogin FROM pg_roles WHERE rolname = 'concord_app'`))
	assert.True(t, e.boolOf(`SELECT rolvaliduntil = '2100-01-01 00:00:00+00' FROM pg_roles WHERE rolname = 'concord_app'`))
}

func TestMigration000229_ReachRefusal(t *testing.T) {
	e := newM220(t)
	e.exec(`GRANT pg_read_server_files TO concord_rt`)
	e.refuse("55000", e.upSQL)
	e.exec(`REVOKE pg_read_server_files FROM concord_rt`)
	e.exec(`GRANT concord_adm TO concord_app`)
	e.refuse("55000", e.upSQL)
	e.exec(`REVOKE concord_adm FROM concord_app`)
	e.exec(`GRANT concord_admin_rt TO concord_rt`)
	e.refuse("55000", e.upSQL)
	e.exec(`REVOKE concord_admin_rt FROM concord_rt`)
	// The audit role is one of ours: a re-run re-pins its attributes.
	// The owner's edge has exact options too: a re-run re-pins INHERIT and
	// SET, and ADMIN OPTION, which no GRANT in the file removes, is refused.
	e.exec(`SAVEPOINT m220_admin`)
	e.exec(`GRANT concord_adm TO CURRENT_USER WITH ADMIN TRUE`)
	e.refuse("55000", e.upSQL)
	e.exec(`ROLLBACK TO SAVEPOINT m220_admin`)
	e.exec(`GRANT concord_adm TO CURRENT_USER WITH INHERIT TRUE`)
	e.up()
	assert.False(t, e.boolOf(`SELECT inherit_option FROM pg_auth_members
		WHERE roleid = 'concord_adm'::regrole AND member = current_user::regrole`))
	e.exec(`ALTER ROLE concord_adm CREATEDB`)
	e.up()
	assert.False(t, e.boolOf(`SELECT rolcreatedb FROM pg_roles WHERE rolname = 'concord_adm'`))
}

func TestMigration000229_DownKeepsLoginRole(t *testing.T) {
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

func TestMigration000229_Wrappers(t *testing.T) {
	e := newM220(t)
	rows, err := e.query(`SELECT p.proname, p.prosecdef, r.rolname, COALESCE(p.proconfig, '{}')::text,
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
		assert.NotEqual(t, e.app, owner, name)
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

// Only the two expected edges may name the runtime roles: no other member of
// concord_rt or concord_app, and no member of concord_admin_rt beyond
// concord_rt and the owner that 000077 granted it to.
func TestMigration000229_MembershipGrantees(t *testing.T) {
	for _, grant := range []string{"concord_rt", "concord_app", "concord_adm"} {
		t.Run(grant, func(t *testing.T) {
			e := newM220(t)
			e.exec(`CREATE ROLE m220_extra NOLOGIN`)
			e.exec(`GRANT ` + grant + ` TO m220_extra`)
			e.refuse("55000", e.upSQL)
			e.exec(`REVOKE ` + grant + ` FROM m220_extra`)
			e.up()
		})
	}
}

// m220OwnerOnlyTables are written only by migrations, by owner-operated
// functions or by the SECURITY DEFINER quota charge trigger.
var m220OwnerOnlyTables = []string{
	"accountguard_state",
	"expiration_held_stamps_evidence",
	"expiration_keep_pins_evidence",
	"linked_chat_sync_receipts",
	"message_id_quota_author_bindings",
	"message_id_quota_capacity",
	"message_id_quota_pool_shards",
	"message_id_quota_pools",
	"message_id_quota_server_bindings",
	"message_id_reservation_account_usage",
	"message_id_reservation_policy",
	"message_id_reservation_quota",
	"message_id_reservation_rollout",
	"permission_override_strip_receipts",
	"runtime_role_registry",
	"schema_migrations",
}

func TestMigration000229_OwnerOnlyTables(t *testing.T) {
	e := newM220(t)
	for _, table := range m220OwnerOnlyTables {
		t.Run(table, func(t *testing.T) {
			assert.True(t, e.boolOf(`SELECT has_table_privilege('concord_app', $1, 'SELECT')`, table))
			for _, priv := range []string{"INSERT", "UPDATE", "DELETE", "TRUNCATE"} {
				assert.False(t, e.boolOf(`SELECT has_table_privilege('concord_app', $1, $2)`, table, priv), priv)
			}
		})
	}
	e.runtimeRefuses("42501", `UPDATE message_id_reservation_policy SET max_per_account = max_per_account`)
	e.runtimeRefuses("42501", `UPDATE message_id_quota_capacity SET activated = activated`)

	e.exec(`GRANT UPDATE (max_per_account) ON message_id_reservation_policy TO PUBLIC`)
	e.refuse("55000", e.upSQL)
	e.exec(`REVOKE UPDATE (max_per_account) ON message_id_reservation_policy FROM PUBLIC`)
	e.exec(`GRANT INSERT ON message_id_quota_pools TO concord_adm`)
	e.refuse("55000", e.upSQL)
}

// The runtime still sends messages: the quota charge trigger writes its
// counters with the owner's rights.
func TestMigration000229_RuntimeChargesQuota(t *testing.T) {
	e := newM220Raw(t)
	_, _, channelID, userID, conversationID := migration000206Fixture(t, e.db)
	e.down()
	e.up()
	before := e.intOf(`SELECT COALESCE((SELECT issued FROM message_id_reservation_account_usage WHERE user_id = $1), 0)`, userID)
	e.asRuntime(func() {
		e.exec(`INSERT INTO messages (id, channel_id, user_id, content, key_version)
			VALUES (gen_random_uuid(), $1, $2, 'runtime', 1)`, channelID, userID)
		e.exec(`INSERT INTO dm_messages (id, conversation_id, user_id, content, key_version)
			VALUES (gen_random_uuid(), $1, $2, 'runtime', 1)`, conversationID, userID)
		assert.Equal(t, before+2, e.intOf(`SELECT issued FROM message_id_reservation_account_usage WHERE user_id = $1`, userID))
	})
	assert.True(t, e.boolOf(`SELECT prosecdef FROM pg_proc WHERE proname = 'charge_message_id_reservation_quota'`))
}

// The operations metrics reader refuses to start while it can execute any
// security-definer function outside the system schemas. The quota trigger
// becomes one in 000229, so PUBLIC must lose EXECUTE on it; the down gives it
// back with SECURITY INVOKER.
func TestMigration000229_NoSecurityDefinerOpenToPublic(t *testing.T) {
	e := newM220Raw(t)
	const publicDefiners = `SELECT count(*) FROM pg_proc AS p
		JOIN pg_namespace AS n ON n.oid = p.pronamespace
		WHERE p.prosecdef
		  AND n.nspname NOT LIKE 'pg\_%' ESCAPE '\'
		  AND n.nspname <> 'information_schema'
		  AND (p.proacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) AS a WHERE a.grantee = 0))`
	e.down()
	assert.True(t, e.boolOf(`SELECT EXISTS (SELECT 1 FROM pg_proc AS p, aclexplode(p.proacl) AS a
		WHERE p.oid = 'charge_message_id_reservation_quota()'::regprocedure AND a.grantee = 0 AND a.privilege_type = 'EXECUTE')`))
	e.up()
	assert.Equal(t, 0, e.intOf(publicDefiners))
}

// The roles are per database: their names come from the database name, and
// RuntimeRoleNames gives the same names the migration created.
func TestMigration000229_NamesArePerDatabase(t *testing.T) {
	e := newM220(t)
	assert.True(t, e.boolOf(`SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, e.rt))
	assert.True(t, e.boolOf(`SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, e.app))
	assert.True(t, e.boolOf(`SELECT $1 = 'concord_app_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32)`, e.app))
	for _, role := range []string{e.rt, e.app, e.adm} {
		assert.True(t, e.boolOf(`SELECT x.role_oid = g.oid FROM pg_roles g
			JOIN runtime_role_registry x ON x.role_name = g.rolname WHERE g.rolname = $1`, role), role)
	}
}

// A role with a derived name is adopted only when the owner-only registry
// records it with the same oid. A comment proves nothing.
func TestMigration000229_AdoptsOnlyRecordedRoles(t *testing.T) {
	for _, role := range []string{"concord_rt", "concord_app", "concord_adm"} {
		t.Run(role, func(t *testing.T) {
			e := newM220(t)
			e.exec(`DELETE FROM runtime_role_registry WHERE role_name = $1`, role)
			e.refuse("55000", e.upSQL)
			e.exec(`INSERT INTO runtime_role_registry (role_name, role_oid) VALUES ($1, 1)`, role)
			e.refuse("55000", e.upSQL)
			e.record(role)
			e.up()
		})
	}
	e := newM220(t)
	e.runtimeRefuses("42501", `UPDATE runtime_role_registry SET role_oid = role_oid`)
	e.runtimeRefuses("42501", `DELETE FROM runtime_role_registry`)
}

// The runtime roles hold no privilege on another database.
func TestMigration000229_NoPeerDatabaseGrant(t *testing.T) {
	for _, role := range []string{"concord_rt", "concord_app"} {
		t.Run(role, func(t *testing.T) {
			e := newM220(t)
			e.exec(`GRANT CONNECT ON DATABASE postgres TO ` + role)
			e.refuse("55000", e.upSQL)
			e.exec(`REVOKE CONNECT ON DATABASE postgres FROM ` + role)
			e.up()
		})
	}
}

// The audit role is per database. No other database's role may be a member,
// not even another database's correctly marked runtime group: a peer runtime
// that could SET it, and connect here through PUBLIC's CONNECT, would write
// this database's admin tables.
func TestMigration000229_AuditRoleRefusesPeerMembers(t *testing.T) {
	peer, peerApp := database.RuntimeRoleNames("m220_peer_db")
	cases := []struct{ name, role string }{
		{"peer runtime group", peer},
		{"peer login role", peerApp},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newM220(t)
			e.exec(`CREATE ROLE ` + quoteIdent(c.role) + ` NOLOGIN`)
			e.exec(`GRANT concord_adm TO ` + quoteIdent(c.role) + ` WITH INHERIT FALSE, SET TRUE`)
			e.refuse("55000", e.upSQL)
		})
	}
}

// Under the audit role the runtime appends to admin_audit_log and cannot
// rewrite it, as under 000077's role.
func TestMigration000229_AuditRoleIsAppendOnly(t *testing.T) {
	e := newM220(t)
	assert.True(t, e.boolOf(`SELECT has_table_privilege('concord_adm', 'admin_audit_log', 'INSERT')`))
	assert.False(t, e.boolOf(`SELECT has_table_privilege('concord_adm', 'admin_audit_log', 'UPDATE')`))
	assert.False(t, e.boolOf(`SELECT has_table_privilege('concord_adm', 'admin_audit_log', 'DELETE')`))
	assert.True(t, e.boolOf(`SELECT has_table_privilege('concord_adm', 'admin_users', 'UPDATE')`))
	e.asRuntime(func() {
		e.exec(`SELECT set_config('role', 'concord_admin_rt_' || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32), true)`)
		e.runtimeAsIsRefuses("42501", `UPDATE admin_audit_log SET id = id`)
	})
}
