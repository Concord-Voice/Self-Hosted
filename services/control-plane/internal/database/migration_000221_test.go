package database_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000221: the runtime role's reach hardening. No TEMPORARY, no
// sequence UPDATE, no TRIGGER, TRUNCATE or REFERENCES (default ACLs
// included), a pinned search_path on every function in public, and a reader
// credential that lasts one day and is renewed.
//
// Each test rolls back: it runs 000221 down, 000220 down, 000220 up and
// 000221 up as FILE TEXT inside one transaction.

type m221Env struct {
	*m220Env
	up221 string
	dn221 string
}

func newM221(t *testing.T) *m221Env {
	t.Helper()
	up := migrationReadFile(t, "../../migrations/000221_cp_runtime_reach_hardening.up.sql")
	dn := migrationReadFile(t, "../../migrations/000221_cp_runtime_reach_hardening.down.sql")
	e := &m221Env{m220Env: newM220Raw(t), up221: up, dn221: dn}
	e.exec(e.dn221)
	e.down()
	e.up()
	e.exec(e.up221)
	return e
}

func TestMigration000221_NoTemporary(t *testing.T) {
	e := newM221(t)
	e.runtimeRefuses("42501", `CREATE TEMP TABLE m221_probe (x int)`)
	assert.False(t, e.boolOf(`SELECT has_database_privilege('concord_app', current_database(), 'TEMPORARY')`))

	e.exec(`DO $$ BEGIN EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO concord_app', current_database()); END $$`)
	e.refuse("55000", e.up221)
}

func TestMigration000221_NoSequenceUpdateOrTruncate(t *testing.T) {
	e := newM221(t)
	e.runtimeRefuses("42501", `SELECT setval('voice_authorization_revision_seq', 1)`)
	e.runtimeRefuses("42501", `TRUNCATE users`)
	e.runtimeRefuses("42501", `CREATE TRIGGER m221_probe BEFORE INSERT ON users
		FOR EACH ROW EXECUTE FUNCTION login_family_immutable()`)
	e.runtimeRefuses("42501", `ALTER TABLE servers ADD FOREIGN KEY (owner_id) REFERENCES users (id)`)

	e.exec(`GRANT TRUNCATE ON users TO concord_adm`)
	e.refuse("55000", e.up221)
	e.exec(`REVOKE TRUNCATE ON users FROM concord_adm`)
	e.exec(`GRANT UPDATE ON SEQUENCE voice_authorization_revision_seq TO concord_adm`)
	e.refuse("55000", e.up221)
}

func TestMigration000221_NoUnsafeDefaultACL(t *testing.T) {
	e := newM221(t)
	assert.Zero(t, e.intOf(`SELECT count(*) FROM pg_default_acl d, aclexplode(d.defaclacl) a
		WHERE a.privilege_type IN ('TRIGGER', 'TRUNCATE', 'REFERENCES')
		   OR (d.defaclobjtype = 'S' AND a.privilege_type = 'UPDATE' AND a.grantee <> d.defaclrole)`))

	e.exec(`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT TRIGGER ON TABLES TO concord_adm`)
	e.refuse("55000", e.up221)
}

func TestMigration000221_FunctionSearchPathPinned(t *testing.T) {
	e := newM221(t)
	assert.Zero(t, e.intOf(`SELECT count(*) FROM pg_proc p
		WHERE p.pronamespace = 'public'::regnamespace AND p.prokind IN ('f', 'p')
		  AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass
		                  AND d.objid = p.oid AND d.deptype = 'e')
		  AND NOT (COALESCE(p.proconfig, '{}') @> ARRAY['search_path=pg_catalog, public, pg_temp'])`))
}

func TestMigration000221_ReaderCredentialIsBounded(t *testing.T) {
	e := newM221(t)
	validUntil := func() time.Time {
		var v time.Time
		require.NoError(t, e.row(`SELECT rolvaliduntil FROM pg_roles
			WHERE rolname = 'concord_ops_metrics_reader_' || md5(current_database())`).Scan(&v))
		return v
	}
	var now time.Time
	require.NoError(t, e.row(`SELECT now()`).Scan(&now))

	e.exec(`SET LOCAL ROLE concord_app`)
	var secret string
	require.NoError(t, e.row(`SELECT public.concord_rt_ops_reader_enable()`).Scan(&secret))
	assert.Regexp(t, `^[0-9a-f]{96}$`, secret)
	e.exec(`RESET ROLE`)
	minted := validUntil()
	assert.WithinDuration(t, now.Add(24*time.Hour), minted, time.Minute)

	// Renew moves the expiry forward from the time of the call.
	e.exec(`DO $$ BEGIN EXECUTE format('ALTER ROLE %I VALID UNTIL %L',
		'concord_ops_metrics_reader_' || md5(current_database()), '2000-01-01 00:00:00+00'); END $$`)
	e.asRuntime(func() {
		e.exec(`SELECT public.concord_rt_ops_reader_renew()`)
		assert.WithinDuration(t, now.Add(24*time.Hour), validUntil(), time.Minute)
	})

	// Renew never revives a disabled credential.
	e.asRuntime(func() {
		e.exec(`SELECT public.concord_rt_ops_reader_disable()`)
	})
	e.exec(`SELECT public.concord_rt_ops_reader_disable()`)
	e.runtimeRefuses("55000", `SELECT public.concord_rt_ops_reader_renew()`)
	assert.False(t, e.boolOf(`SELECT rolcanlogin FROM pg_roles
		WHERE rolname = 'concord_ops_metrics_reader_' || md5(current_database())`))
}
