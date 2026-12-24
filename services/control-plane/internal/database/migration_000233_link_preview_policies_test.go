package database_test

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000233LinkPreviewPoliciesUpDownUp(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	upSQL := migrationReadFile(t, "../../migrations/000233_create_link_preview_policies.up.sql")
	downSQL := migrationReadFile(t, "../../migrations/000233_create_link_preview_policies.down.sql")
	applied := migrationSchemaSnapshot(t, tx, "link_preview_policies")
	require.NotEmpty(t, applied)

	_, err = tx.Exec(downSQL)
	require.NoError(t, err)
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "link_preview_policies"))

	_, err = tx.Exec(upSQL)
	require.NoError(t, err)
	assert.Equal(t, applied, migrationSchemaSnapshot(t, tx, "link_preview_policies"))
}

func TestMigration000233LinkPreviewPoliciesDownRefusesNonemptyData(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	userID := testhelpers.CreateUser(t, db)

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	downSQL := migrationReadFile(t, "../../migrations/000233_create_link_preview_policies.down.sql")

	_, err = tx.Exec(`
		INSERT INTO link_preview_policies (user_id, encrypted_data, version)
		VALUES ($1, 'b2xkLXBvbGljeQ==', 7)
	`, userID)
	require.NoError(t, err)
	_, err = tx.Exec("SAVEPOINT link_preview_policy_down")
	require.NoError(t, err)

	_, err = tx.Exec(downSQL)
	migrationRequirePQError(t, err, "23001", "")
	assert.Contains(t, err.Error(), "while encrypted policy records remain")
	_, err = tx.Exec("ROLLBACK TO SAVEPOINT link_preview_policy_down")
	require.NoError(t, err)

	var ciphertext string
	var version int
	require.NoError(t, tx.QueryRow(
		`SELECT encrypted_data, version FROM link_preview_policies WHERE user_id = $1`, userID,
	).Scan(&ciphertext, &version))
	assert.Equal(t, "b2xkLXBvbGljeQ==", ciphertext)
	assert.Equal(t, 7, version)
}
