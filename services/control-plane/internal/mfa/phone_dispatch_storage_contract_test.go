package mfa

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func storagePhoneConfig() config.PhoneMFAConfig {
	return config.PhoneMFAConfig{
		Enabled: true, APIKeySID: "SKstorage", APIKeySecret: "storage-secret", ServiceSID: "VAstorage",
		DestinationHMACKey: "storage-destination-key", ConsentVersion: "storage-v1", ConsentRetentionDays: 7,
		TermsURL: "https://terms.test", PrivacyURL: "https://privacy.test", Routes: []config.PhoneMFARoute{config.PhoneMFARouteText},
	}
}

func TestPhoneGenerationStorageContractTransitionsAndFences(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	ctx := context.Background()
	cfg := storagePhoneConfig()

	first, err := InitializePhoneGeneration(ctx, db, cfg)
	require.NoError(t, err)
	require.NotEmpty(t, first)
	second, err := InitializePhoneGeneration(ctx, db, cfg)
	require.NoError(t, err)
	assert.Equal(t, first, second, "identical deployment joins the active generation")

	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	require.NoError(t, RequirePhoneGenerationTx(ctx, tx, first, cfg))
	require.NoError(t, tx.Commit())

	changed := cfg
	changed.ServiceSID = "VAchanged"
	_, err = InitializePhoneGeneration(ctx, db, changed)
	require.ErrorIs(t, err, errPhoneGenerationTransition)

	disabled, err := InitializePhoneGeneration(ctx, db, config.PhoneMFAConfig{})
	require.NoError(t, err)
	assert.Empty(t, disabled)
	var state string
	var current sql.NullString
	require.NoError(t, db.QueryRowContext(ctx, `SELECT generation_id::text FROM phone_mfa_deployment_state WHERE singleton`).Scan(&current))
	assert.False(t, current.Valid)
	require.NoError(t, db.QueryRowContext(ctx, `SELECT state FROM phone_mfa_provider_generations WHERE generation_id=$1::uuid`, first).Scan(&state))
	assert.Equal(t, "disabled", state)

	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	err = RequirePhoneGenerationTx(ctx, tx, first, cfg)
	require.ErrorIs(t, err, ErrPhoneMFAUnavailable)
	require.NoError(t, tx.Rollback())

	changed.DestinationHMACKey = "rotated-storage-destination-key"
	_, err = InitializePhoneGeneration(ctx, db, changed)
	require.ErrorIs(t, err, errPhoneGenerationTransition, "a retired generation remains a live lookup reference during the grace window")
}

func TestPhoneGenerationStorageContractRejectsUnavailablePreconditions(t *testing.T) {
	cfg := storagePhoneConfig()
	_, err := InitializePhoneGeneration(context.Background(), nil, cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "database is nil")
	_, err = initializePhoneGenerationTx(context.Background(), nil, cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "transaction is nil")

	// Invalid process or transaction inputs are an availability failure, not a
	// configuration-transition error that might invite an unsafe retry.
	err = RequirePhoneGenerationTx(context.Background(), nil, "", cfg)
	require.ErrorIs(t, err, ErrPhoneMFAUnavailable)
	err = RequirePhoneGenerationTx(context.Background(), nil, "generation", config.PhoneMFAConfig{})
	require.ErrorIs(t, err, ErrPhoneMFAUnavailable)
	assert.False(t, errors.Is(err, errPhoneGenerationTransition))
}

func TestPhoneGenerationStorageContractPersistenceFailuresDoNotActivate(t *testing.T) {
	base, _ := testdb.SetupTestDB(t)
	ctx := context.Background()
	cfg := storagePhoneConfig()

	t.Run("advisory lock failure leaves no deployment state", func(t *testing.T) {
		hook, db := stmthook.Open(t)
		hook.Arm([]string{"pg_advisory_xact_lock"}, nil, stmthook.ErrInjected)
		_, err := InitializePhoneGeneration(ctx, db, cfg)
		require.ErrorIs(t, err, stmthook.ErrInjected)
		var rows int
		require.NoError(t, base.QueryRowContext(ctx, `SELECT count(*) FROM phone_mfa_deployment_state`).Scan(&rows))
		assert.Zero(t, rows)
	})

	t.Run("commit failure rolls back generation activation", func(t *testing.T) {
		hook, db := stmthook.Open(t)
		hook.ArmCommit(false, stmthook.ErrInjected)
		_, err := InitializePhoneGeneration(ctx, db, cfg)
		require.ErrorIs(t, err, stmthook.ErrInjected)
		var rows int
		require.NoError(t, base.QueryRowContext(ctx, `SELECT count(*) FROM phone_mfa_provider_generations WHERE provider_service_sid=$1`, cfg.ServiceSID).Scan(&rows))
		assert.Zero(t, rows)
	})
}
