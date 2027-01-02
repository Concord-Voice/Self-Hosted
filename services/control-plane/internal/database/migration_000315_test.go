package database_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func TestMigration000315_ServerReservedTermAllowlist(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	admin := testdb.AdminDB(t)

	upSQL := migrationReadFile(t, "../../migrations/000315_server_reserved_term_allowlist.up.sql")
	downSQL := migrationReadFile(t, "../../migrations/000315_server_reserved_term_allowlist.down.sql")

	owner := testhelpers.CreateUser(t, db)
	serverID := testhelpers.CreateServer(t, db, owner)

	_, err := db.Exec(`
		INSERT INTO server_reserved_term_allowlist (server_id, reason, granted_by)
		VALUES ($1, 'Official Concord Voice server', 'test-admin')
	`, serverID)
	require.NoError(t, err)

	// Guarded down refuses rollback while a row exists.
	_, err = admin.Exec(downSQL)
	migrationRequirePQError(t, err, "23001", "")

	// Removing the row allows clean rollback and re-apply.
	_, err = db.Exec(`DELETE FROM server_reserved_term_allowlist WHERE server_id = $1`, serverID)
	require.NoError(t, err)
	_, err = admin.Exec(downSQL)
	require.NoError(t, err)
	_, err = admin.Exec(upSQL)
	require.NoError(t, err)

	var count int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM server_reserved_term_allowlist`).Scan(&count))
	assert.Zero(t, count)
}
