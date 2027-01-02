package database_test

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000310ConnectionVaultsUpDownUp(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	upSQL := migrationReadFile(t, "../../migrations/000310_create_connection_vaults.up.sql")
	downSQL := migrationReadFile(t, "../../migrations/000310_create_connection_vaults.down.sql")
	applied := migrationSchemaSnapshot(t, tx, "connection_vaults")
	require.NotEmpty(t, applied)

	_, err = tx.Exec(downSQL)
	require.NoError(t, err)
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "connection_vaults"))

	_, err = tx.Exec(upSQL)
	require.NoError(t, err)
	assert.Equal(t, applied, migrationSchemaSnapshot(t, tx, "connection_vaults"))
}

func TestMigration000310ConnectionVaultsDownRefusesNonemptyData(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	userID := testhelpers.CreateUser(t, db)

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	downSQL := migrationReadFile(t, "../../migrations/000310_create_connection_vaults.down.sql")

	_, err = tx.Exec(`
		INSERT INTO connection_vaults (user_id, encrypted_data, version)
		VALUES ($1, 'b1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==', 3)
	`, userID)
	require.NoError(t, err)
	_, err = tx.Exec("SAVEPOINT connection_vault_down")
	require.NoError(t, err)

	_, err = tx.Exec(downSQL)
	migrationRequirePQError(t, err, "23001", "")
	assert.Contains(t, err.Error(), "while encrypted connection vault records remain")
	_, err = tx.Exec("ROLLBACK TO SAVEPOINT connection_vault_down")
	require.NoError(t, err)

	var ciphertext string
	var version int
	require.NoError(t, tx.QueryRow(
		`SELECT encrypted_data, version FROM connection_vaults WHERE user_id = $1`, userID,
	).Scan(&ciphertext, &version))
	assert.Equal(t, "b1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", ciphertext)
	assert.Equal(t, 3, version)
}
