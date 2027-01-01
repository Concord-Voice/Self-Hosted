package database_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
)

// Migration 000308: only the database ends answered authority requests.
func TestMigration000308RoundTrip(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	exists := func() (ok bool) {
		require.NoError(t, tx.QueryRow(`SELECT to_regprocedure('public.expire_authority_requests()') IS NOT NULL`).Scan(&ok))
		return ok
	}
	for _, step := range []struct {
		file string
		want bool
	}{{"down", false}, {"up", true}} {
		_, err = tx.Exec(migrationReadFile(t, "../../migrations/000308_expire_authority_requests."+step.file+".sql"))
		require.NoError(t, err)
		require.Equal(t, step.want, exists())
	}
	var public bool
	require.NoError(t, tx.QueryRow(`SELECT has_function_privilege('public', 'public.expire_authority_requests()', 'EXECUTE')`).Scan(&public))
	require.False(t, public)
	var dbName string
	require.NoError(t, tx.QueryRow(`SELECT current_database()`).Scan(&dbName))
	rt, _ := database.RuntimeRoleNames(dbName)
	var runtime bool
	require.NoError(t, tx.QueryRow(`SELECT has_function_privilege($1, 'public.expire_authority_requests()', 'EXECUTE')`, rt).Scan(&runtime))
	require.True(t, runtime)
	var body string
	require.NoError(t, tx.QueryRow(`SELECT prosrc FROM pg_proc WHERE oid = 'public.expire_authority_requests()'::regprocedure`).Scan(&body))
	require.NotRegexp(t, `\bdays?\b`, body, "a calendar day follows the caller's TimeZone, which could end a request early")
}
