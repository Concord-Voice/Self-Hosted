package database_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000315_PermanentBundleBoostSlotUpDownRoundTripAndGuards(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	up315 := migrationReadFile(t, "../../migrations/000315_permanent_bundle_boost_slots.up.sql")
	down315 := migrationReadFile(t, "../../migrations/000315_permanent_bundle_boost_slots.down.sql")
	up316 := migrationReadFile(t, "../../migrations/000316_validate_permanent_bundle_boost_slots.up.sql")
	down316 := migrationReadFile(t, "../../migrations/000316_validate_permanent_bundle_boost_slots.down.sql")

	// Permanent bundle_slot row (current_period_end IS NULL) is allowed after 000315/000316.
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	userID := uuid.New()
	_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'mig315u', 'mig315u@example.com', 'h')`, userID)
	require.NoError(t, err)
	var subID, slotID uuid.UUID
	require.NoError(t, tx.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach3', 'active', 'code', NULL)
		RETURNING id
	`, userID).Scan(&subID))
	require.NoError(t, tx.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier)
		VALUES ($1, $2, 'mach3')
		RETURNING id
	`, subID, userID).Scan(&slotID))
	_, err = tx.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_end)
		VALUES ($1, $2, 'mach3', 'active', 'bundle_slot', $3, NULL)
	`, uuid.New(), userID, slotID)
	require.NoError(t, err)

	// Guard: 000315.down refuses while a permanent bundle_slot row exists.
	_, err = tx.Exec(down316)
	require.NoError(t, err)
	_, err = tx.Exec(down315)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "permanent bundle_slot rows remain")
	require.NoError(t, tx.Rollback())

	// Constraint still rejects bundle_slot without bundle_slot_id or with stripe_subscription_id.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(`
		INSERT INTO server_subscriptions (server_id, tier, status, source, current_period_end)
		VALUES ($1, 'mach3', 'active', 'bundle_slot', NULL)
	`, uuid.New())
	require.Error(t, err)
	require.NoError(t, tx.Rollback())

	// Clean round trip: down 316/315 -> up 315/316 preserves identical schema.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	applied := migrationSchemaSnapshot(t, tx, "server_subscriptions")
	_, err = tx.Exec(down316)
	require.NoError(t, err)
	_, err = tx.Exec(down315)
	require.NoError(t, err)
	_, err = tx.Exec(up315)
	require.NoError(t, err)
	_, err = tx.Exec(up316)
	require.NoError(t, err)
	assert.Equal(t, applied, migrationSchemaSnapshot(t, tx, "server_subscriptions"))
}
