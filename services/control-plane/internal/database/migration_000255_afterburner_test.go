package database_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000255_AfterburnerRoundTripAndGuards(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	up255 := migrationReadFile(t, "../../migrations/000255_afterburner_pools_and_pledges.up.sql")
	down255 := migrationReadFile(t, "../../migrations/000255_afterburner_pools_and_pledges.down.sql")
	up256 := migrationReadFile(t, "../../migrations/000256_validate_server_subs_afterburner.up.sql")
	down256 := migrationReadFile(t, "../../migrations/000256_validate_server_subs_afterburner.down.sql")
	up257 := migrationReadFile(t, "../../migrations/000257_idx_server_subs_live_afterburner.up.sql")
	down257 := migrationReadFile(t, "../../migrations/000257_idx_server_subs_live_afterburner.down.sql")

	// 000257 runs outside a transaction (CONCURRENTLY).
	_, err := db.Exec(down257)
	require.NoError(t, err)
	_, err = db.Exec(up257)
	require.NoError(t, err)

	// Guard: allow_afterburner = TRUE refuses 000255.down.
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	ownerID := uuid.New()
	serverID := uuid.New()
	_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'mig255u', 'mig255u@example.com', 'h')`, ownerID)
	require.NoError(t, err)
	_, err = tx.Exec(`INSERT INTO servers (id, name, owner_id, allow_afterburner) VALUES ($1, 'Mig255 Srv', $2, TRUE)`, serverID, ownerID)
	require.NoError(t, err)
	_, err = tx.Exec(down255)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "allow_afterburner")
	require.NoError(t, tx.Rollback())

	// Guard: afterburner_pools row refuses 000255.down.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	poolID := uuid.New()
	_, err = tx.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 1499, 500, 'pledging')
	`, poolID, serverID)
	require.NoError(t, err)
	_, err = tx.Exec(down255)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "afterburner_pools")
	require.NoError(t, tx.Rollback())

	// Guard: afterburner_pledges row refuses 000255.down.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 1499, 500, 'pledging')
	`, poolID, serverID)
	require.NoError(t, err)
	pledgeID := uuid.New()
	_, err = tx.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, pledge_net_cents, charge_gross_cents, state)
		VALUES ($1, $2, 500, 546, 'pledged')
	`, pledgeID, poolID)
	require.NoError(t, err)
	_, err = tx.Exec(down255)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "afterburner_pledges")
	require.NoError(t, tx.Rollback())

	// Guard: afterburner_stripe_outbox row refuses 000255.down.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 1499, 500, 'activating')
	`, poolID, serverID)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, pledge_net_cents, charge_gross_cents, state)
		VALUES ($1, $2, 500, 546, 'pledged')
	`, pledgeID, poolID)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, 'create_sub', 'k_mig255')
	`, poolID, pledgeID)
	require.NoError(t, err)
	_, err = tx.Exec(down255)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "afterburner_stripe_outbox")
	require.NoError(t, tx.Rollback())

	// Guard: server_subscriptions.afterburner_pool_id IS NOT NULL refuses 000255.down.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 1499, 500, 'active')
	`, poolID, serverID)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO server_subscriptions (server_id, tier, status, source, afterburner_pool_id, current_period_end)
		VALUES ($1, 'mach2', 'active', 'afterburner', $2, NOW() + INTERVAL '30 days')
	`, serverID, poolID)
	require.NoError(t, err)
	_, err = tx.Exec(down255)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "server_subscriptions")
	require.NoError(t, tx.Rollback())

	// Clean down/up round-trip on an empty Afterburner schema.
	_, err = db.Exec(down257)
	require.NoError(t, err)
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(down256)
	require.NoError(t, err)
	_, err = tx.Exec(down255)
	require.NoError(t, err)
	_, err = tx.Exec(up255)
	require.NoError(t, err)
	_, err = tx.Exec(up256)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())

	_, err = db.Exec(up257)
	require.NoError(t, err)
}
