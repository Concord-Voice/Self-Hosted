package database_test

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000229_UpDownUpRoundTripAndGuards(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	upSQL := migrationReadFile(t, "../../migrations/000229_server_subscriptions.up.sql")
	downSQL := migrationReadFile(t, "../../migrations/000229_server_subscriptions.down.sql")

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
		VALUES ($1, 'mig229owner', 'mig229owner@example.com', 'h')
	`, ownerID)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO servers (id, name, owner_id, allow_role_subscription_management)
		VALUES ($1, 'Mig229 Server', $2, TRUE)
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

func TestMigration000230_UpDownUpRoundTripAndGuard(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	upSQL := migrationReadFile(t, "../../migrations/000230_server_billing_cancel_outbox.up.sql")
	downSQL := migrationReadFile(t, "../../migrations/000230_server_billing_cancel_outbox.down.sql")

	applied := migrationSchemaSnapshot(t, tx, "server_billing_cancel_outbox")
	assert.NotEmpty(t, applied)
	assert.Empty(t, migrationSnapshotLine(applied, "column server_id "))
	for _, line := range applied {
		assert.NotContains(t, line, "FOREIGN KEY")
	}

	// Guard: pending row refuses rollback.
	_, err = tx.Exec(`INSERT INTO server_billing_cancel_outbox (stripe_subscription_id) VALUES ('sub_mig230')`)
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
