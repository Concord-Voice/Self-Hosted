package database_test

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func migration000310SQL(t *testing.T, direction string) string {
	t.Helper()
	m310 := migrationReadFile(t, "../../migrations/000310_redemption_code_target_user."+direction+".sql")
	m311 := migrationReadFile(t, "../../migrations/000311_promo_campaign_deliveries."+direction+".sql")
	m312 := migrationReadFile(t, "../../migrations/000312_validate_promo_campaign_fks."+direction+".sql")
	if direction == "down" {
		return m312 + "\n" + m311 + "\n" + m310
	}
	return m310 + "\n" + m311 + "\n" + m312
}

func TestMigration000310_UpDownUpRoundTripAndConstraints(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	// Seed user BEFORE opening the DDL transaction so CreateTestUser (which uses
	// ts.DB) never blocks on tx's SHARE ROW EXCLUSIVE lock on users.
	user := ts.CreateTestUser(t, "m310_user")
	db := testhelpers.AdminDB(t)
	tx, err := db.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { migrationRollback(t, tx) })

	_, err = tx.Exec(migration000310SQL(t, "down"))
	require.NoError(t, err, "down must succeed when promo_campaign_deliveries has no sent rows")

	var colExists, tableExists bool
	require.NoError(t, tx.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM information_schema.columns
		WHERE table_name = 'redemption_codes' AND column_name = 'target_user_id')`).Scan(&colExists))
	require.NoError(t, tx.QueryRow(`SELECT to_regclass('promo_campaign_deliveries') IS NOT NULL`).Scan(&tableExists))
	assert.False(t, colExists)
	assert.False(t, tableExists)

	_, err = tx.Exec(migration000310SQL(t, "up"))
	require.NoError(t, err, "up must reapply cleanly after down")

	for _, name := range []string{
		"redemption_codes_target_user_id_fkey",
		"promo_campaign_deliveries_user_id_fkey",
		"promo_campaign_deliveries_code_id_fkey",
	} {
		var validated bool
		err := tx.QueryRow(`SELECT convalidated FROM pg_constraint WHERE conname = $1`, name).Scan(&validated)
		require.NoError(t, err, "constraint %s must exist", name)
		assert.True(t, validated, "constraint %s must be validated", name)
	}

	var codeID uuid.UUID
	require.NoError(t, tx.QueryRow(`
		INSERT INTO redemption_codes (code_hash, grant_kind, single_use, max_redemptions, target_user_id)
		VALUES ($1, 'premium:subscription', TRUE, 1, $2)
		RETURNING id`, "hash-"+uuid.NewString(), user.ID).Scan(&codeID))

	// Invalid status must be rejected by CHECK.
	_, err = tx.Exec(`SAVEPOINT m310_bad_status`)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO promo_campaign_deliveries (campaign_id, user_id, code_id, status)
		VALUES ('camp-1', $1, $2, 'unknown')`, user.ID, codeID)
	migrationRequirePQError(t, err, "23514", "")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT m310_bad_status`)
	require.NoError(t, err)

	// Negative attempts must be rejected by CHECK.
	_, err = tx.Exec(`SAVEPOINT m310_bad_attempts`)
	require.NoError(t, err)
	_, err = tx.Exec(`
		INSERT INTO promo_campaign_deliveries (campaign_id, user_id, code_id, status, attempts)
		VALUES ('camp-1', $1, $2, 'failed', -1)`, user.ID, codeID)
	migrationRequirePQError(t, err, "23514", "")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT m310_bad_attempts`)
	require.NoError(t, err)

	// Guarded down must refuse to drop when a 'sent' row exists.
	_, err = tx.Exec(`
		INSERT INTO promo_campaign_deliveries (campaign_id, user_id, code_id, status, attempts, sent_at)
		VALUES ('camp-1', $1, $2, 'sent', 1, NOW())`, user.ID, codeID)
	require.NoError(t, err)

	_, err = tx.Exec(`SAVEPOINT m310_guarded_down`)
	require.NoError(t, err)
	_, err = tx.Exec(migration000310SQL(t, "down"))
	migrationRequirePQError(t, err, "23001", "")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT m310_guarded_down`)
	require.NoError(t, err)
}

func TestMigration000313_IndexExists(t *testing.T) {
	testhelpers.SetupTestServer(t)
	var exists bool
	err := testhelpers.AdminDB(t).QueryRow(`
		SELECT EXISTS (
			SELECT 1 FROM pg_indexes
			WHERE tablename = 'redemption_codes'
			  AND indexname = 'idx_redemption_codes_target_user'
		)`).Scan(&exists)
	require.NoError(t, err)
	assert.True(t, exists)
}
