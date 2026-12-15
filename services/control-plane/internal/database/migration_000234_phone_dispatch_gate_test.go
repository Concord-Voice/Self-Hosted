package database_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000234PhoneDispatchGateUpDownUpAndSeed(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	upSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.up.sql")
	downSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.down.sql")
	gateSchema := migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_gate")
	permitsSchema := migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_permits")
	require.NotEmpty(t, gateSchema)
	require.NotEmpty(t, permitsSchema)

	var revision int64
	var open bool
	var timestampsOrdered bool
	require.NoError(t, tx.QueryRow(`SELECT revision, admission_open, updated_at >= created_at
		FROM phone_mfa_dispatch_gate WHERE singleton`).Scan(&revision, &open, &timestampsOrdered))
	assert.EqualValues(t, 1, revision)
	assert.True(t, open)
	assert.True(t, timestampsOrdered)

	_, err = tx.Exec(downSQL)
	require.NoError(t, err)
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_gate"))
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_permits"))

	_, err = tx.Exec(upSQL)
	require.NoError(t, err)
	assert.Equal(t, gateSchema, migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_gate"))
	assert.Equal(t, permitsSchema, migrationSchemaSnapshot(t, tx, "phone_mfa_dispatch_permits"))
	require.NoError(t, tx.QueryRow(`SELECT revision, admission_open, updated_at >= created_at
		FROM phone_mfa_dispatch_gate WHERE singleton`).Scan(&revision, &open, &timestampsOrdered))
	assert.EqualValues(t, 1, revision)
	assert.True(t, open)
	assert.True(t, timestampsOrdered)
	var permits int
	require.NoError(t, tx.QueryRow(`SELECT count(*) FROM phone_mfa_dispatch_permits`).Scan(&permits))
	assert.Zero(t, permits)
}

func TestMigration000234PhoneDispatchGateDownRefusesClosedOrOutstandingPermit(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	t.Run("closed admission", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)
		downSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.down.sql")
		_, err = tx.Exec(`UPDATE phone_mfa_dispatch_gate SET admission_open=FALSE, updated_at=clock_timestamp() WHERE singleton`)
		require.NoError(t, err)
		_, err = tx.Exec(`SAVEPOINT phone_dispatch_gate_closed`)
		require.NoError(t, err)
		_, err = tx.Exec(downSQL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "admission is closed")
		_, err = tx.Exec(`ROLLBACK TO SAVEPOINT phone_dispatch_gate_closed`)
		require.NoError(t, err)
		var open bool
		require.NoError(t, tx.QueryRow(`SELECT admission_open FROM phone_mfa_dispatch_gate WHERE singleton`).Scan(&open))
		assert.False(t, open)
	})

	t.Run("outstanding permit", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)
		downSQL := migrationReadFile(t, "../../migrations/000234_add_phone_dispatch_gate.down.sql")
		permitID := uuid.NewString()
		_, err = tx.Exec(`INSERT INTO phone_mfa_dispatch_permits(dispatch_id, revision) VALUES ($1, 1)`, permitID)
		require.NoError(t, err)
		_, err = tx.Exec(`SAVEPOINT phone_dispatch_gate_permit`)
		require.NoError(t, err)
		_, err = tx.Exec(downSQL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unresolved permit")
		_, err = tx.Exec(`ROLLBACK TO SAVEPOINT phone_dispatch_gate_permit`)
		require.NoError(t, err)
		var revision int64
		require.NoError(t, tx.QueryRow(`SELECT revision FROM phone_mfa_dispatch_permits WHERE dispatch_id=$1`, permitID).Scan(&revision))
		assert.EqualValues(t, 1, revision)
	})
}
