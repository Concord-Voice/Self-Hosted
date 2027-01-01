package database_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
)

// Migration 000305: only the database ends operator recovery tokens.
func TestMigration000305RoundTrip(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	exists := func() (ok bool) {
		require.NoError(t, tx.QueryRow(`SELECT to_regprocedure('public.expire_local_recovery_tokens()') IS NOT NULL`).Scan(&ok))
		return ok
	}
	for _, step := range []struct {
		file string
		want bool
	}{{"down", false}, {"up", true}} {
		_, err = tx.Exec(migrationReadFile(t, "../../migrations/000305_expire_local_recovery_tokens."+step.file+".sql"))
		require.NoError(t, err)
		require.Equal(t, step.want, exists())
	}
	var public bool
	require.NoError(t, tx.QueryRow(`SELECT has_function_privilege('public', 'public.expire_local_recovery_tokens()', 'EXECUTE')`).Scan(&public))
	require.False(t, public)
	var dbName string
	require.NoError(t, tx.QueryRow(`SELECT current_database()`).Scan(&dbName))
	rt, _ := database.RuntimeRoleNames(dbName)
	var runtime bool
	require.NoError(t, tx.QueryRow(`SELECT has_function_privilege($1, 'public.expire_local_recovery_tokens()', 'EXECUTE')`, rt).Scan(&runtime))
	require.True(t, runtime)
}
