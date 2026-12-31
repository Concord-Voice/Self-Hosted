package database_test

import (
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
)

// Every table, column, sequence and function right in public that the runtime
// role effectively has.
const m296Rights = `SELECT COALESCE(string_agg(x, E'\n' ORDER BY x), '') FROM (
	SELECT 'table ' || c.relname || ' ' || p FROM pg_class c,
		unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) p
	WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r','p','v','m')
	  AND has_table_privilege($1, c.oid, p)
	UNION ALL
	SELECT 'column ' || c.relname || '.' || a.attname || ' ' || p FROM pg_class c
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped,
		unnest(ARRAY['SELECT','INSERT','UPDATE']) p
	WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r','p','v','m')
	  AND has_column_privilege($1, c.oid, a.attnum, p)
	UNION ALL
	SELECT 'sequence ' || c.relname || ' ' || p FROM pg_class c, unnest(ARRAY['USAGE','SELECT','UPDATE']) p
	WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'S'
	  AND has_sequence_privilege($1, c.oid, p)
	UNION ALL
	SELECT 'function ' || p.oid::regprocedure::text FROM pg_proc p
	WHERE p.pronamespace = 'public'::regnamespace AND has_function_privilege($1, p.oid, 'EXECUTE')
) r(x)`

// Migration 000296 keeps the grants of 000295 and sets them again.
func TestMigration000296_SetsRuntimeTableGrants(t *testing.T) {
	owner, _, name := upgradeDB(t)
	rt, app := database.RuntimeRoleNames(name)
	driver, err := postgres.WithInstance(owner, &postgres.Config{})
	require.NoError(t, err)
	m, err := migrate.NewWithDatabaseInstance("file://../../migrations", "postgres", driver)
	require.NoError(t, err)
	rights := func() string {
		t.Helper()
		var s string
		require.NoError(t, owner.QueryRow(m296Rights, app).Scan(&s))
		return s
	}

	require.NoError(t, m.Migrate(295))
	want := rights()
	require.NoError(t, m.Migrate(296))
	require.Equal(t, want, rights())

	// #nosec G202 -- pq.QuoteIdentifier quotes the database-derived role name.
	_, err = owner.Exec(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ` + pq.QuoteIdentifier(rt))
	require.NoError(t, err)
	require.NotEqual(t, want, rights())
	_, err = owner.Exec(migrationReadFile(t, "../../migrations/000296_runtime_table_grants.up.sql"))
	require.NoError(t, err)
	require.Equal(t, want, rights())
}
