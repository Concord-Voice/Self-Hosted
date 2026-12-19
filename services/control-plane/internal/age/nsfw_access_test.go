package age

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedNSFWAgeRecord(t *testing.T, db *sql.DB, userID string, validAge, nsfwAuth bool) {
	t.Helper()
	_, err := db.Exec(
		`INSERT INTO age_verification_records (
			user_id, valid_age, nsfw_auth, jurisdiction_obligation,
			client_signature, client_version, signature_key_version, canonical_version, last_change
		) VALUES ($1, $2, $3, 1, 'test-sig', '0.2.0', 1, 1, NOW())`,
		userID, validAge, nsfwAuth,
	)
	require.NoError(t, err)
}

func seedNSFWPrivacyRow(t *testing.T, db *sql.DB, userID string, enabled bool) {
	t.Helper()
	_, err := db.Exec(
		`INSERT INTO privacy_settings (user_id, nsfw_access_enabled) VALUES ($1, $2)`,
		userID, enabled,
	)
	require.NoError(t, err)
}

func TestHasNSFWEligibilityAndCanAccessNSFW_TruthTable(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()

	for _, validAge := range []bool{false, true} {
		for _, nsfwAuth := range []bool{false, true} {
			for _, accessEnabled := range []bool{false, true} {
				name := fmt.Sprintf("valid_age=%v/nsfw_auth=%v/nsfw_access_enabled=%v", validAge, nsfwAuth, accessEnabled)
				t.Run(name, func(t *testing.T) {
					userID := dbtest.CreateUser(t, db).String()
					seedNSFWAgeRecord(t, db, userID, validAge, nsfwAuth)
					seedNSFWPrivacyRow(t, db, userID, accessEnabled)

					wantEligibility := validAge && nsfwAuth
					wantAccess := validAge && nsfwAuth && accessEnabled

					eligible, err := HasNSFWEligibility(ctx, db, userID)
					require.NoError(t, err)
					assert.Equal(t, wantEligibility, eligible)

					allowed, err := CanAccessNSFW(ctx, db, userID)
					require.NoError(t, err)
					assert.Equal(t, wantAccess, allowed)
				})
			}
		}
	}
}

func TestHasNSFWEligibilityAndCanAccessNSFW_MissingRows(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()

	t.Run("missing age_verification_records and missing privacy_settings", func(t *testing.T) {
		userID := dbtest.CreateUser(t, db).String()

		eligible, err := HasNSFWEligibility(ctx, db, userID)
		require.NoError(t, err)
		assert.False(t, eligible)

		allowed, err := CanAccessNSFW(ctx, db, userID)
		require.NoError(t, err)
		assert.False(t, allowed)
	})

	t.Run("missing age_verification_records with privacy_settings enabled", func(t *testing.T) {
		userID := dbtest.CreateUser(t, db).String()
		seedNSFWPrivacyRow(t, db, userID, true)

		eligible, err := HasNSFWEligibility(ctx, db, userID)
		require.NoError(t, err)
		assert.False(t, eligible)

		allowed, err := CanAccessNSFW(ctx, db, userID)
		require.NoError(t, err)
		assert.False(t, allowed)
	})

	t.Run("verified adult with missing privacy_settings row", func(t *testing.T) {
		userID := dbtest.CreateUser(t, db).String()
		seedNSFWAgeRecord(t, db, userID, true, true)

		eligible, err := HasNSFWEligibility(ctx, db, userID)
		require.NoError(t, err)
		assert.True(t, eligible)

		allowed, err := CanAccessNSFW(ctx, db, userID)
		require.NoError(t, err)
		assert.False(t, allowed)
	})
}

func TestHasNSFWEligibilityAndCanAccessNSFW_ClosedDBFailClosed(t *testing.T) {
	db, err := sql.Open("postgres", dbtest.DatabaseURL())
	require.NoError(t, err)
	require.NoError(t, db.Close())

	ctx := context.Background()
	const userID = "00000000-0000-0000-0000-000000000001"

	eligible, err := HasNSFWEligibility(ctx, db, userID)
	require.Error(t, err)
	assert.False(t, eligible)

	allowed, err := CanAccessNSFW(ctx, db, userID)
	require.Error(t, err)
	assert.False(t, allowed)
}
