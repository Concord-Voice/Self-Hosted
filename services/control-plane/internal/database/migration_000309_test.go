package database_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
)

// Migration 000309: only the database ends account recovery reports.
func TestMigration000309RoundTrip(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	exists := func() (ok bool) {
		require.NoError(t, tx.QueryRow(`SELECT to_regprocedure('public.expire_account_recovery_iocs()') IS NOT NULL`).Scan(&ok))
		return ok
	}
	var user string
	require.NoError(t, tx.QueryRow(`INSERT INTO users (email, username, password_hash)
		VALUES ('ioc309@example.com', 'ioc309', 'x') RETURNING id`).Scan(&user))
	_, err = tx.Exec(`INSERT INTO account_recovery_iocs (user_id, kind, value_digest, expires_at)
		SELECT $1, 'session', decode(repeat('ab', 32), 'hex'), now() + d * interval '24 hours' FROM unnest(ARRAY[90, 10]) d`, user)
	require.NoError(t, err)
	// A time that no clock gives must not stop the upgrade.
	var odd string
	require.NoError(t, tx.QueryRow(`INSERT INTO users (email, username, password_hash)
		VALUES ('ioc309b@example.com', 'ioc309b', 'x') RETURNING id`).Scan(&odd))
	_, err = tx.Exec(`INSERT INTO account_recovery_iocs (user_id, kind, value_digest, reported_at, expires_at)
		VALUES ($1, 'session', decode(repeat('ab', 32), 'hex'), '-infinity', now()),
			($1, 'session', decode(repeat('ab', 32), 'hex'), '294276-12-15', 'infinity')`, odd)
	require.NoError(t, err)
	for _, step := range []struct {
		file string
		want bool
	}{{"down", false}, {"up", true}} {
		_, err = tx.Exec(migrationReadFile(t, "../../migrations/000309_expire_account_recovery_iocs."+step.file+".sql"))
		require.NoError(t, err)
		require.Equal(t, step.want, exists())
	}
	var days string
	require.NoError(t, tx.QueryRow(`SELECT string_agg((extract(epoch FROM expires_at - reported_at) / 86400)::int::text, ',' ORDER BY expires_at)
		FROM account_recovery_iocs WHERE user_id = $1`, user).Scan(&days))
	require.Equal(t, "10,45", days, "a longer deadline is shortened, a shorter one stays")
	var public bool
	require.NoError(t, tx.QueryRow(`SELECT has_function_privilege('public', 'public.expire_account_recovery_iocs()', 'EXECUTE')`).Scan(&public))
	require.False(t, public)
	var dbName string
	require.NoError(t, tx.QueryRow(`SELECT current_database()`).Scan(&dbName))
	rt, _ := database.RuntimeRoleNames(dbName)
	var runtime bool
	require.NoError(t, tx.QueryRow(`SELECT has_function_privilege($1, 'public.expire_account_recovery_iocs()', 'EXECUTE')`, rt).Scan(&runtime))
	require.True(t, runtime)
}
