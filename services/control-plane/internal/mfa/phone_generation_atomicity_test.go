package mfa

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPhoneGenerationAtomicityContractFailedDisableLeavesActiveGeneration(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	ctx := context.Background()
	cfg := storagePhoneConfig()
	generation, err := InitializePhoneGeneration(ctx, db, cfg)
	require.NoError(t, err)

	for _, tt := range []struct{ name, fragment string }{
		{"read deployment", "WHERE singleton = TRUE FOR UPDATE"},
		{"retire provider generation", "SET state = 'disabled', retired_at"},
		{"revoke pending operations", "SET state = 'revoked', phone_ciphertext"},
		{"unlink enrollment consent", "SET user_id = NULL, retained_until"},
		{"record disabled state", "SET generation_id = NULL, config_fingerprint"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hook, wrapped := stmthook.Open(t)
			hook.Arm([]string{tt.fragment}, nil, stmthook.ErrInjected)
			_, err = InitializePhoneGeneration(ctx, wrapped, config.PhoneMFAConfig{})
			require.ErrorIs(t, err, stmthook.ErrInjected)
			seen, hookErr := hook.Report()
			require.Equal(t, 1, seen)
			require.NoError(t, hookErr)

			var current sql.NullString
			var state string
			require.NoError(t, db.QueryRowContext(ctx, `SELECT generation_id::text FROM phone_mfa_deployment_state WHERE singleton`).Scan(&current))
			require.True(t, current.Valid)
			assert.Equal(t, generation, current.String)
			require.NoError(t, db.QueryRowContext(ctx, `SELECT state FROM phone_mfa_provider_generations WHERE generation_id=$1::uuid`, generation).Scan(&state))
			assert.Equal(t, "active", state)

			tx, err := db.BeginTx(ctx, nil)
			require.NoError(t, err)
			require.NoError(t, RequirePhoneGenerationTx(ctx, tx, generation, cfg))
			require.NoError(t, tx.Rollback())
		})
	}
}

func TestPhoneGenerationAtomicityContractFailedEnableRemainsDisabled(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	ctx := context.Background()
	cfg := storagePhoneConfig()
	_, err := InitializePhoneGeneration(ctx, db, cfg)
	require.NoError(t, err)
	_, err = InitializePhoneGeneration(ctx, db, config.PhoneMFAConfig{})
	require.NoError(t, err)

	for _, tt := range []struct{ name, fragment string }{
		{"create provider generation", "INSERT INTO phone_mfa_provider_generations"},
		{"publish new generation", "SET generation_id = $1, config_fingerprint"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hook, wrapped := stmthook.Open(t)
			hook.Arm([]string{tt.fragment}, nil, stmthook.ErrInjected)
			_, err = InitializePhoneGeneration(ctx, wrapped, cfg)
			require.ErrorIs(t, err, stmthook.ErrInjected)
			seen, hookErr := hook.Report()
			require.Equal(t, 1, seen)
			require.NoError(t, hookErr)
			var current sql.NullString
			require.NoError(t, db.QueryRowContext(ctx, `SELECT generation_id::text FROM phone_mfa_deployment_state WHERE singleton`).Scan(&current))
			assert.False(t, current.Valid, "failed enable must not publish a new generation")
			var active int
			require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM phone_mfa_provider_generations WHERE state='active'`).Scan(&active))
			assert.Zero(t, active)
		})
	}
}
