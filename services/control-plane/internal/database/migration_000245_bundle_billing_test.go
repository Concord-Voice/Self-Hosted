package database_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000245_BundleBillingUpDownRoundTripAndGuards(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	up245 := migrationReadFile(t, "../../migrations/000245_group_bundle_subscriptions.up.sql")
	down245 := migrationReadFile(t, "../../migrations/000245_group_bundle_subscriptions.down.sql")
	up246 := migrationReadFile(t, "../../migrations/000246_validate_subscriptions_plan_check.up.sql")
	down246 := migrationReadFile(t, "../../migrations/000246_validate_subscriptions_plan_check.down.sql")
	up247 := migrationReadFile(t, "../../migrations/000247_bundle_boost_slots_and_server_subs.up.sql")
	down247 := migrationReadFile(t, "../../migrations/000247_bundle_boost_slots_and_server_subs.down.sql")
	up248 := migrationReadFile(t, "../../migrations/000248_validate_server_subs_bundle_slot.up.sql")
	down248 := migrationReadFile(t, "../../migrations/000248_validate_server_subs_bundle_slot.down.sql")
	up249 := migrationReadFile(t, "../../migrations/000249_idx_server_subs_live_bundle_slot.up.sql")
	down249 := migrationReadFile(t, "../../migrations/000249_idx_server_subs_live_bundle_slot.down.sql")

	// 000249 runs outside a transaction (CONCURRENTLY).
	_, err := db.Exec(down249)
	require.NoError(t, err)
	_, err = db.Exec(up249)
	require.NoError(t, err)

	// Guard: 000245.down refuses when a hypersonic_mach1 row exists.
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	userID := uuid.New()
	_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'mig245u', 'mig245u@example.com', 'h')`, userID)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, stripe_customer_id, stripe_subscription_id, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'stripe', 'cus_mig245', 'sub_mig245', NOW() + INTERVAL '30 days')
	`, userID)
	require.NoError(t, err)
	_, err = tx.Exec(down246)
	require.NoError(t, err)
	_, err = tx.Exec(down245)
	require.Error(t, err)
	require.NoError(t, tx.Rollback())

	// Guard: 000247.down refuses when a bundle_boost_slots row exists.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'mig247u', 'mig247u@example.com', 'h')`, userID)
	require.NoError(t, err)
	var subID uuid.UUID
	require.NoError(t, tx.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, stripe_customer_id, stripe_subscription_id, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach2', 'active', 'stripe', 'cus_mig247', 'sub_mig247', NOW() + INTERVAL '30 days')
		RETURNING id
	`, userID).Scan(&subID))
	_, err = tx.Exec(`INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier) VALUES ($1, $2, 'mach2')`, subID, userID)
	require.NoError(t, err)
	_, err = tx.Exec(`DROP INDEX IF EXISTS idx_server_subscriptions_live_bundle_slot`)
	require.NoError(t, err)
	_, err = tx.Exec(down248)
	require.NoError(t, err)
	_, err = tx.Exec(down247)
	require.Error(t, err)
	require.NoError(t, tx.Rollback())

	// Clean round trip for 000245-000248 inside a rolled-back tx.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	// Step back 000316 -> 000315 so appliedSrvSubs matches 000247/000248.
	_, err = tx.Exec(migrationReadFile(t, "../../migrations/000316_validate_permanent_bundle_boost_slots.down.sql"))
	require.NoError(t, err)
	_, err = tx.Exec(migrationReadFile(t, "../../migrations/000315_permanent_bundle_boost_slots.down.sql"))
	require.NoError(t, err)

	appliedSubs := migrationSchemaSnapshot(t, tx, "subscriptions")
	appliedSrvSubs := migrationSchemaSnapshot(t, tx, "server_subscriptions")

	_, err = tx.Exec(`DROP INDEX IF EXISTS idx_server_subscriptions_live_bundle_slot`)
	require.NoError(t, err)
	for _, sqlText := range []string{down248, down247, down246, down245} {
		_, err = tx.Exec(sqlText)
		require.NoError(t, err)
	}
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "bundle_boost_slots"))

	for _, sqlText := range []string{up245, up246, up247, up248} {
		_, err = tx.Exec(sqlText)
		require.NoError(t, err)
	}
	_, err = tx.Exec(`CREATE UNIQUE INDEX idx_server_subscriptions_live_bundle_slot ON server_subscriptions (bundle_slot_id) WHERE bundle_slot_id IS NOT NULL AND status IN ('active', 'trialing', 'past_due')`)
	require.NoError(t, err)

	assert.Equal(t, appliedSubs, migrationSchemaSnapshot(t, tx, "subscriptions"))
	assert.Equal(t, appliedSrvSubs, migrationSchemaSnapshot(t, tx, "server_subscriptions"))
}
