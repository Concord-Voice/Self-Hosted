package database_test

import (
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
)

const (
	mig235Up   = "../../migrations/000235_reapply_server_subscription_guards.up.sql"
	mig235Down = "../../migrations/000235_reapply_server_subscription_guards.down.sql"
	mig231Down = "../../migrations/000231_server_subscriptions.down.sql"
	// The first 000231 as merged: no code-row CHECK, no roles strip.
	mig231First = "testdata/000231_server_subscriptions.first.up.sql"

	mig235Bit36 = int64(1) << 36
	// Undefined bits from both ranges 000235 clears (31-32 and 37-61).
	mig235Undefined = int64(1)<<31 | int64(1)<<32 | int64(1)<<37 | int64(1)<<40 | int64(1)<<61
	mig235Kept      = int64(1)<<3 | int64(1)<<12
)

func mig235InsertRole(t *testing.T, tx *sql.Tx, name string, perms int64) uuid.UUID {
	t.Helper()
	ownerID, serverID := uuid.New(), uuid.New()
	_, err := tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'h')`,
		ownerID, "mig235"+name, "mig235"+name+"@example.com")
	require.NoError(t, err)
	_, err = tx.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Mig235', $2)`, serverID, ownerID)
	require.NoError(t, err)
	var id uuid.UUID
	require.NoError(t, tx.QueryRow(`INSERT INTO roles (server_id, name, position, permissions)
		VALUES ($1, $2, 1, $3) RETURNING id`, serverID, name, perms).Scan(&id))
	return id
}

func mig235Permissions(t *testing.T, tx *sql.Tx, id uuid.UUID) int64 {
	t.Helper()
	var perms int64
	require.NoError(t, tx.QueryRow(`SELECT permissions FROM roles WHERE id = $1`, id).Scan(&perms))
	return perms
}

func mig235ConstraintValidated(t *testing.T, tx *sql.Tx) (exists, validated bool) {
	t.Helper()
	err := tx.QueryRow(`SELECT convalidated FROM pg_constraint
		WHERE conrelid = 'server_subscriptions'::regclass
		  AND conname = 'server_subscriptions_code_no_stripe_ids_check'`).Scan(&validated)
	if err == sql.ErrNoRows {
		return false, false
	}
	require.NoError(t, err)
	return true, validated
}

// A database that applied the FIRST 000231 has neither the CHECK nor the
// strip. 000235 adds both, and keeps bit 36, which is live by then.
func TestMigration000235_RepairsDatabaseThatRanFirst000231(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	_, err = tx.Exec(migrationReadFile(t, mig231Down))
	require.NoError(t, err)
	_, err = tx.Exec(migrationReadFile(t, mig231First))
	require.NoError(t, err)
	exists, _ := mig235ConstraintValidated(t, tx)
	require.False(t, exists, "the first 000231 must not create the CHECK")

	planted := mig235InsertRole(t, tx, "planted", mig235Kept|mig235Bit36|mig235Undefined)
	clean := mig235InsertRole(t, tx, "clean", mig235Kept)
	require.Equal(t, mig235Kept|mig235Bit36|mig235Undefined, mig235Permissions(t, tx, planted),
		"the first 000231 must leave undefined bits in place")

	_, err = tx.Exec(migrationReadFile(t, mig235Up))
	require.NoError(t, err)

	exists, validated := mig235ConstraintValidated(t, tx)
	assert.True(t, exists)
	assert.True(t, validated)
	assert.Equal(t, mig235Kept|mig235Bit36, mig235Permissions(t, tx, planted))
	assert.Equal(t, mig235Kept, mig235Permissions(t, tx, clean))
}

// Where the edited 000231 already ran, 000235 changes nothing.
func TestMigration000235_IsNoOpAfterEdited000231(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	role := mig235InsertRole(t, tx, "granted", mig235Kept|mig235Bit36)
	before := migrationSchemaSnapshot(t, tx, "server_subscriptions")
	_, err = tx.Exec(migrationReadFile(t, mig235Up))
	require.NoError(t, err)
	assert.Equal(t, before, migrationSchemaSnapshot(t, tx, "server_subscriptions"))
	assert.Equal(t, mig235Kept|mig235Bit36, mig235Permissions(t, tx, role))
}

// The strip keeps exactly rbac.DefinedPermissions: a role holding every bit
// 0-62 comes out holding DefinedPermissions and nothing else.
func TestMigration000235_StripMaskIsDefinedPermissions(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	all := mig235InsertRole(t, tx, "all", int64(^uint64(0)>>1))
	_, err = tx.Exec(migrationReadFile(t, mig235Up))
	require.NoError(t, err)
	assert.Equal(t, int64(rbac.DefinedPermissions), mig235Permissions(t, tx, all))
}

// A code row that already carries a Stripe id fails the migration closed.
func TestMigration000235_RefusesCodeRowWithStripeID(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	_, err = tx.Exec(migrationReadFile(t, mig235Down))
	require.NoError(t, err)
	_, err = tx.Exec(`INSERT INTO server_subscriptions (server_id, tier, status, source, stripe_customer_id)
		VALUES ($1, 'mach1', 'active', 'code', 'cus_test_mig235')`, uuid.New())
	require.NoError(t, err)

	_, err = tx.Exec(migrationReadFile(t, mig235Up))
	migrationRequirePQError(t, err, "23514", "")
	assert.Contains(t, err.Error(), "1 code server_subscriptions row(s) carry a Stripe id")
}

func TestMigration000235_CodeRowsCarryNoStripeIDs(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	for name, insert := range map[string]string{
		"subscription id": `INSERT INTO server_subscriptions (server_id, tier, status, source, stripe_subscription_id)
			VALUES ($1, 'mach1', 'active', 'code', 'sub_test_mig235')`,
		"customer id": `INSERT INTO server_subscriptions (server_id, tier, status, source, stripe_customer_id)
			VALUES ($1, 'mach1', 'active', 'code', 'cus_test_mig235')`,
	} {
		_, err := db.Exec(insert, uuid.New())
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "server_subscriptions_code_no_stripe_ids_check", name)
	}
	// Control: a code row without Stripe ids is accepted.
	_, err := db.Exec(`INSERT INTO server_subscriptions (server_id, tier, status, source)
		VALUES ($1, 'mach1', 'active', 'code')`, uuid.New())
	require.NoError(t, err)
	_, err = db.Exec(`TRUNCATE server_subscriptions`)
	require.NoError(t, err)
}

func TestMigration000235_UpDownUpRoundTrip(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	applied := migrationSchemaSnapshot(t, tx, "server_subscriptions")
	_, err = tx.Exec(migrationReadFile(t, mig235Down))
	require.NoError(t, err)
	exists, _ := mig235ConstraintValidated(t, tx)
	assert.False(t, exists)
	_, err = tx.Exec(migrationReadFile(t, mig235Down))
	require.NoError(t, err, "second down must be idempotent")
	_, err = tx.Exec(migrationReadFile(t, mig235Up))
	require.NoError(t, err)
	assert.Equal(t, applied, migrationSchemaSnapshot(t, tx, "server_subscriptions"))
}
