package database_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// CanRunMigrationsTx is true for a role that can apply migrations here and
// false for the runtime role, so startup applies or only verifies.
func TestCanRunMigrations(t *testing.T) {
	db, _ := testhelpers.SetupTestDB(t)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })

	probe := func(role string) bool {
		t.Helper()
		_, err := tx.Exec(`SAVEPOINT probe`)
		require.NoError(t, err)
		if role != "" {
			_, err = tx.Exec(`SELECT set_config('role', $1, true)`, role)
			require.NoError(t, err)
		}
		ok, err := database.CanRunMigrationsTx(ctx, tx)
		require.NoError(t, err)
		_, err = tx.Exec(`ROLLBACK TO SAVEPOINT probe`)
		require.NoError(t, err)
		return ok
	}

	var dbName string
	require.NoError(t, tx.QueryRow(`SELECT current_database()`).Scan(&dbName))
	_, app := database.RuntimeRoleNames(dbName)
	assert.True(t, probe(""), "the owner")
	assert.False(t, probe(app), "the runtime login role")

	_, err = tx.Exec(`CREATE ROLE m_probe_creator NOLOGIN`)
	require.NoError(t, err)
	_, err = tx.Exec(`GRANT CREATE ON SCHEMA public TO m_probe_creator`)
	require.NoError(t, err)
	assert.False(t, probe("m_probe_creator"), "CREATE on public without the version table owner's rights")

	_, err = tx.Exec(`ALTER TABLE schema_migrations RENAME TO schema_migrations_hidden`)
	require.NoError(t, err)
	assert.True(t, probe("m_probe_creator"), "CREATE on public and no version table yet")
}
