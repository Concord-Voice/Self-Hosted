package database_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000250_SquadronSeatsLifecycleUpDownAndGuards(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	up250 := migrationReadFile(t, "../../migrations/000250_squadron_seats_lifecycle.up.sql")
	down250 := migrationReadFile(t, "../../migrations/000250_squadron_seats_lifecycle.down.sql")
	up251 := migrationReadFile(t, "../../migrations/000251_validate_drop_wing_open_seat_idx.up.sql")
	down251 := migrationReadFile(t, "../../migrations/000251_validate_drop_wing_open_seat_idx.down.sql")
	up252 := migrationReadFile(t, "../../migrations/000252_idx_subscription_seats_open_holder.up.sql")
	down252 := migrationReadFile(t, "../../migrations/000252_idx_subscription_seats_open_holder.down.sql")
	up253 := migrationReadFile(t, "../../migrations/000253_idx_subscription_seats_active_leaving.up.sql")
	down253 := migrationReadFile(t, "../../migrations/000253_idx_subscription_seats_active_leaving.down.sql")
	up254 := migrationReadFile(t, "../../migrations/000254_idx_subscription_seats_holder_activated.up.sql")
	down254 := migrationReadFile(t, "../../migrations/000254_idx_subscription_seats_holder_activated.down.sql")

	// Concurrent indexes (000252-000254) run outside a transaction.
	for _, stmt := range []string{down254, down253, down252, up252, up253, up254} {
		_, err := db.Exec(stmt)
		require.NoError(t, err)
	}

	// Clean round-trip: down251 -> down250 -> up250 -> up251.
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	for _, stmt := range []string{down251, down250, up250, up251} {
		_, err = tx.Exec(stmt)
		require.NoError(t, err)
	}

	// Verify multi-seat insert + 'leaving' state + user_conversion_graces work after up250+up251.
	captain := uuid.New()
	holder1 := uuid.New()
	holder2 := uuid.New()
	for _, u := range []struct {
		id   uuid.UUID
		name string
	}{
		{captain, "cap250"},
		{holder1, "h1_250"},
		{holder2, "h2_250"},
	} {
		_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'h')`,
			u.id, u.name, u.name+"@example.com")
		require.NoError(t, err)
	}
	var subID uuid.UUID
	require.NoError(t, tx.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, stripe_customer_id, stripe_subscription_id, current_period_end)
		VALUES ($1, 'premium', 'squadron4_mach2', 'active', 'stripe', 'cus_250', 'sub_250', NOW() + INTERVAL '30 days')
		RETURNING id
	`, captain).Scan(&subID))

	// Two active/leaving seats on one Squadron subscription succeed.
	_, err = tx.Exec(`
		INSERT INTO subscription_seats (subscription_id, payer_user_id, holder_user_id, state, invite_expires_at, activated_at, leaving_at)
		VALUES ($1, $2, $3, 'leaving', NOW() + INTERVAL '7 days', NOW() - INTERVAL '1 day', NOW())
	`, subID, captain, holder1)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO subscription_seats (subscription_id, payer_user_id, holder_user_id, state, invite_expires_at, activated_at)
		VALUES ($1, $2, $3, 'active', NOW() + INTERVAL '7 days', NOW())
	`, subID, captain, holder2)
	require.NoError(t, err)

	// Guard: down251 refuses while multi-seat subscriptions exist.
	_, err = tx.Exec(down251)
	require.Error(t, err)
	require.NoError(t, tx.Rollback())

	// Guard: down250 refuses while live user_conversion_graces exist.
	tx, err = db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'g250', 'g250@example.com', 'h')`, holder1)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO user_conversion_graces (user_id, source_plan, grace_until)
		VALUES ($1, 'squadron4_mach2', NOW() + INTERVAL '7 days')
	`, holder1)
	require.NoError(t, err)
	_, err = tx.Exec(down251)
	require.NoError(t, err)
	_, err = tx.Exec(down250)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "user_conversion_graces")
}
