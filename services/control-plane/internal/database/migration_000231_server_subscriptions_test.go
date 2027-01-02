package database_test

import (
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000231_UpDownUpRoundTripAndGuards(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	// Step back migrations 000316 -> 000315, 000257 -> 000255 and 000249 -> 000247 in tx so applied snapshots 000231's schema.
	_, err = tx.Exec(migrationReadFile(t, "../../migrations/000316_validate_permanent_bundle_boost_slots.down.sql"))
	require.NoError(t, err)
	_, err = tx.Exec(migrationReadFile(t, "../../migrations/000315_permanent_bundle_boost_slots.down.sql"))
	require.NoError(t, err)
	_, err = tx.Exec(`DROP INDEX IF EXISTS idx_server_subscriptions_live_afterburner_pool`)
	require.NoError(t, err)
	_, err = tx.Exec(migrationReadFile(t, "../../migrations/000256_validate_server_subs_afterburner.down.sql"))
	require.NoError(t, err)
	_, err = tx.Exec(migrationReadFile(t, "../../migrations/000255_afterburner_pools_and_pledges.down.sql"))
	require.NoError(t, err)
	_, err = tx.Exec(`DROP INDEX IF EXISTS idx_server_subscriptions_live_bundle_slot`)
	require.NoError(t, err)
	_, err = tx.Exec(migrationReadFile(t, "../../migrations/000248_validate_server_subs_bundle_slot.down.sql"))
	require.NoError(t, err)
	_, err = tx.Exec(migrationReadFile(t, "../../migrations/000247_bundle_boost_slots_and_server_subs.down.sql"))
	require.NoError(t, err)

	upSQL := migrationReadFile(t, "../../migrations/000231_server_subscriptions.up.sql")
	downSQL := migrationReadFile(t, "../../migrations/000231_server_subscriptions.down.sql")

	applied := migrationSchemaSnapshot(t, tx, "server_subscriptions")
	assert.NotEmpty(t, applied)
	for _, line := range applied {
		assert.NotContains(t, line, "FOREIGN KEY (server_id)", "server_id must not have FK to servers")
	}

	// Guard: non-empty server_subscriptions refuses rollback.
	_, err = tx.Exec(`
		INSERT INTO server_subscriptions (server_id, tier, status, source)
		VALUES ($1, 'mach1', 'active', 'code')
	`, uuid.New())
	require.NoError(t, err)
	_, err = tx.Exec(downSQL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "server_subscriptions contains rows")
	require.NoError(t, tx.Rollback())

	// Guard: servers.allow_role_subscription_management = TRUE refuses rollback.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	ownerID := uuid.New()
	serverID := uuid.New()
	_, err = tx.Exec(`
		INSERT INTO users (id, username, email, password_hash)
		VALUES ($1, 'mig231owner', 'mig231owner@example.com', 'h')
	`, ownerID)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO servers (id, name, owner_id, allow_role_subscription_management)
		VALUES ($1, 'Mig231 Server', $2, TRUE)
	`, serverID, ownerID)
	require.NoError(t, err)
	_, err = tx.Exec(downSQL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "allow_role_subscription_management is enabled")
	require.NoError(t, tx.Rollback())

	// Clean round trip: down -> idempotent down -> up.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	_, err = tx.Exec(downSQL)
	require.NoError(t, err)
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "server_subscriptions"))

	_, err = tx.Exec(downSQL)
	require.NoError(t, err, "second down must be idempotent")

	_, err = tx.Exec(upSQL)
	require.NoError(t, err)
	assert.Equal(t, applied, migrationSchemaSnapshot(t, tx, "server_subscriptions"))
}

func TestMigration000232_UpDownUpRoundTripAndGuard(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	upSQL := migrationReadFile(t, "../../migrations/000232_server_billing_cancel_outbox.up.sql")
	downSQL := migrationReadFile(t, "../../migrations/000232_server_billing_cancel_outbox.down.sql")

	applied := migrationSchemaSnapshot(t, tx, "server_billing_cancel_outbox")
	assert.NotEmpty(t, applied)
	assert.Empty(t, migrationSnapshotLine(applied, "column server_id "))
	for _, line := range applied {
		assert.NotContains(t, line, "FOREIGN KEY")
	}

	// Guard: pending row refuses rollback.
	_, err = tx.Exec(`INSERT INTO server_billing_cancel_outbox (stripe_subscription_id) VALUES ('sub_mig232')`)
	require.NoError(t, err)
	_, err = tx.Exec(downSQL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cancellation obligations are pending")
	require.NoError(t, tx.Rollback())

	// Clean round trip: down -> idempotent down -> up.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	_, err = tx.Exec(downSQL)
	require.NoError(t, err)
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "server_billing_cancel_outbox"))

	_, err = tx.Exec(downSQL)
	require.NoError(t, err)

	_, err = tx.Exec(upSQL)
	require.NoError(t, err)
	assert.Equal(t, applied, migrationSchemaSnapshot(t, tx, "server_billing_cancel_outbox"))
}

// The guarded down must take its locks before it looks for blocking state.
func TestMigration000231_DownChecksOnlyAfterItHoldsTheLock(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	down := migrationReadFile(t, "../../migrations/000231_server_subscriptions.down.sql")

	t.Run("server_subscriptions row", func(t *testing.T) {
		migrationRequireGuardRunsUnderLock(t, db, down, "server_subscriptions",
			"server_subscriptions contains rows",
			func(tx *sql.Tx) error {
				_, err := tx.Exec(`INSERT INTO server_subscriptions (server_id, tier, status, source)
					VALUES ($1, 'mach1', 'active', 'code')`, uuid.New())
				return err
			})
	})

	t.Run("allow_role_subscription_management toggle", func(t *testing.T) {
		// The case above committed a row the down refuses first; clear it so
		// only the toggle check can answer.
		_, err := db.Exec(`TRUNCATE server_subscriptions`)
		require.NoError(t, err)
		owner, server := uuid.New(), uuid.New()
		_, err = db.Exec(`INSERT INTO users (id, username, email, password_hash)
			VALUES ($1, 'mig231lock', 'mig231lock@example.com', 'h')`, owner)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Mig231 Lock', $2)`, server, owner)
		require.NoError(t, err)
		// The blocker's UPDATE holds servers, so the down parks on servers.
		migrationRequireGuardRunsUnderLock(t, db, down, "servers",
			"allow_role_subscription_management is enabled",
			func(tx *sql.Tx) error {
				_, err := tx.Exec(`UPDATE servers SET allow_role_subscription_management = TRUE WHERE id = $1`, server)
				return err
			})
	})
}
