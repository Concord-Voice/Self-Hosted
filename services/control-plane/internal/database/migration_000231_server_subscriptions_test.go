package database_test

import (
	"database/sql"
	"regexp"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
)

func TestMigration000231_UpDownUpRoundTripAndGuards(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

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

// Bit 36 (manage_subscription) gains its meaning in 000231. A role that
// already stored it, or any other undefined bit, as meaningless garbage must
// not wake up holding authority: the up migration strips every undefined bit
// and leaves every defined bit alone.
func TestMigration000231_StripsStoredBit36(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	upSQL := migrationReadFile(t, "../../migrations/000231_server_subscriptions.up.sql")
	downSQL := migrationReadFile(t, "../../migrations/000231_server_subscriptions.down.sql")
	_, err = tx.Exec(downSQL)
	require.NoError(t, err)

	const bit36 = int64(1)<<36 | int64(1)<<31 | int64(1)<<40
	const kept = int64(1)<<3 | int64(1)<<12
	ownerID, serverID := uuid.New(), uuid.New()
	_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash)
		VALUES ($1, 'mig231strip', 'mig231strip@example.com', 'h')`, ownerID)
	require.NoError(t, err)
	_, err = tx.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Mig231 Strip', $2)`, serverID, ownerID)
	require.NoError(t, err)
	var planted, clean uuid.UUID
	require.NoError(t, tx.QueryRow(`INSERT INTO roles (server_id, name, position, permissions)
		VALUES ($1, 'Planted', 1, $2) RETURNING id`, serverID, kept|bit36).Scan(&planted))
	require.NoError(t, tx.QueryRow(`INSERT INTO roles (server_id, name, position, permissions)
		VALUES ($1, 'Clean', 2, $2) RETURNING id`, serverID, kept).Scan(&clean))

	_, err = tx.Exec(upSQL)
	require.NoError(t, err)

	for _, id := range []uuid.UUID{planted, clean} {
		var perms int64
		require.NoError(t, tx.QueryRow(`SELECT permissions FROM roles WHERE id = $1`, id).Scan(&perms))
		assert.Equal(t, kept, perms)
	}
}

func TestMigration000231_CodeRowsCarryNoStripeIDs(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	for name, insert := range map[string]string{
		"subscription id": `INSERT INTO server_subscriptions (server_id, tier, status, source, stripe_subscription_id)
			VALUES ($1, 'mach1', 'active', 'code', 'sub_x')`,
		"customer id": `INSERT INTO server_subscriptions (server_id, tier, status, source, stripe_customer_id)
			VALUES ($1, 'mach1', 'active', 'code', 'cus_x')`,
	} {
		_, err := db.Exec(insert, uuid.New())
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "server_subscriptions_code_no_stripe_ids_check", name)
	}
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

// The 000231 strip keeps exactly the bits that were defined before 000231
// named bit 36.
func TestMigration000231_StripMaskIsDefinedPermissions(t *testing.T) {
	upSQL := migrationReadFile(t, "../../migrations/000231_server_subscriptions.up.sql")
	masks := regexp.MustCompile(`permissions & ~?(\d+)::bigint`).FindAllStringSubmatch(upSQL, -1)
	require.Len(t, masks, 2)
	for _, m := range masks {
		v, err := strconv.ParseInt(m[1], 10, 64)
		require.NoError(t, err)
		assert.Equal(t, int64(rbac.DefinedPermissions&^rbac.PermManageSubscription), v)
	}
}
