package mfa

import (
	"context"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPhoneMaintenanceContractRejectsMissingDependencies(t *testing.T) {
	t.Run("rekey requires both database and keyring", func(t *testing.T) {
		_, err := RekeyPhoneFactors(context.Background(), nil, nil, 1, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "database and keyring are required")
	})
	t.Run("cleanup requires a database", func(t *testing.T) {
		_, err := CleanupExpiredPhoneMFA(context.Background(), nil, 1)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "database is nil")
	})
}

func TestPhoneMaintenanceContractDryRunPreservesOldKeyAndLivePassRetiresIt(t *testing.T) {
	db, userID, factorID, phone := seedPhoneRekeyFactor(t, true)
	_, activeRing := phoneRekeyRings(t)
	operationID := seedPhoneRekeyCandidate(t, db, userID)

	var beforeCiphertext, beforeNonce []byte
	var beforeVersion int
	require.NoError(t, db.QueryRow(`SELECT phone_ciphertext, phone_nonce, encryption_key_version FROM user_mfa_phone_factors WHERE factor_id = $1`, factorID).Scan(&beforeCiphertext, &beforeNonce, &beforeVersion))
	dryRun, err := RekeyPhoneFactors(context.Background(), db, activeRing, 0, true)
	require.NoError(t, err)
	assert.True(t, dryRun.SchemaAvailable)
	assert.Equal(t, 1, dryRun.Scanned)
	assert.Equal(t, 1, dryRun.CandidatePending)
	assert.Equal(t, 2, dryRun.Pending)

	var afterDryCiphertext, afterDryNonce []byte
	var afterDryVersion int
	require.NoError(t, db.QueryRow(`SELECT phone_ciphertext, phone_nonce, encryption_key_version FROM user_mfa_phone_factors WHERE factor_id = $1`, factorID).Scan(&afterDryCiphertext, &afterDryNonce, &afterDryVersion))
	assert.Equal(t, beforeCiphertext, afterDryCiphertext)
	assert.Equal(t, beforeNonce, afterDryNonce)
	assert.Equal(t, beforeVersion, afterDryVersion, "dry run must not retire a durable factor key")

	live, err := RekeyPhoneFactors(context.Background(), db, activeRing, 1, false)
	require.NoError(t, err)
	assert.Equal(t, 1, live.Rekeyed)
	assert.Equal(t, 1, live.CandidatePending)
	assert.Equal(t, 1, live.Pending)
	var ciphertext, nonce []byte
	var version int
	require.NoError(t, db.QueryRow(`SELECT phone_ciphertext, phone_nonce, encryption_key_version FROM user_mfa_phone_factors WHERE factor_id = $1`, factorID).Scan(&ciphertext, &nonce, &version))
	assert.Equal(t, activeRing.ActiveVersion(), version)
	opened, err := activeRing.openPhone(userID, factorID, false, ciphertext, nonce, version)
	require.NoError(t, err)
	assert.Equal(t, phone, opened)
	require.NoError(t, db.QueryRow(`SELECT encryption_key_version FROM phone_mfa_operations WHERE operation_id = $1`, operationID).Scan(&version))
	assert.Equal(t, beforeVersion, version, "live enrollment candidate remains sealed under its original key")
}

func TestPhoneMaintenanceContractBatchesExpiredArtifactsWithoutDeletingActiveConsent(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	ctx := context.Background()
	userID := testdb.CreateUser(t, db).String()
	generationID := uuid.NewString()
	_, err := db.ExecContext(ctx, `INSERT INTO phone_mfa_provider_generations (generation_id, service_namespace, provider_service_sid, state, activated_at) VALUES ($1, 'phone-maintenance-contract', 'VAmaintenance', 'active', clock_timestamp())`, generationID)
	require.NoError(t, err)
	for range 2 {
		operationID := uuid.NewString()
		_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_operations (operation_id, user_id, purpose, factor_revision, destination_digest, provider_generation, credential_epoch, state, expires_at, created_at) VALUES ($1, $2, 'enrollment', $3, $4, $5, 'contract-epoch', 'expired', clock_timestamp()-interval '1 minute', clock_timestamp()-interval '2 minutes')`, operationID, userID, uuid.NewString(), strings.Repeat("c", 64), generationID)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_consent_events (consent_id, user_id, destination_digest, action, route, consent_version, terms_url, privacy_url, captured_at, retained_until, retention_days) VALUES ($1, $2, $3, 'grant', 'text', 'contract-v1', 'https://terms.test', 'https://privacy.test', clock_timestamp()-interval '2 minutes', clock_timestamp()+interval '30 days', 30)`, phoneConsentID(operationID, "text"), userID, strings.Repeat("c", 64))
		require.NoError(t, err)
	}
	activeFactor, activeDigest := uuid.NewString(), strings.Repeat("a", 64)
	_, err = db.ExecContext(ctx, `INSERT INTO user_mfa_phone_factors (factor_id, user_id, phone_ciphertext, phone_nonce, encryption_key_version, destination_digest, factor_revision, enabled, consent_version, consented_at, selected_route, enabled_at) VALUES ($1, $2, $3, $4, 1, $5, $6, TRUE, 'contract-v1', clock_timestamp(), 'text', clock_timestamp())`, activeFactor, userID, []byte("ciphertext"), make([]byte, phoneNonceSize), activeDigest, uuid.NewString())
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_consent_events (consent_id, user_id, factor_id, destination_digest, action, route, consent_version, terms_url, privacy_url, captured_at, retained_until) VALUES ($1, $2, $3, $4, 'grant', 'text', 'contract-v1', 'https://terms.test', 'https://privacy.test', clock_timestamp()-interval '2 days', clock_timestamp()-interval '1 day')`, uuid.NewString(), userID, activeFactor, activeDigest)
	require.NoError(t, err)

	first, err := CleanupExpiredPhoneMFA(ctx, db, 1)
	require.NoError(t, err)
	assert.EqualValues(t, 2, first.Operations, "full batches repeat within one pass")
	assert.EqualValues(t, 2, first.CandidateReceipts)
	second, err := CleanupExpiredPhoneMFA(ctx, db, 1)
	require.NoError(t, err)
	assert.Zero(t, second.Total(), "a repeat has nothing left to do")

	var linkedCandidates, activeReceipts int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM phone_mfa_consent_events WHERE user_id = $1 AND factor_id IS NULL`, userID).Scan(&linkedCandidates))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM phone_mfa_consent_events WHERE factor_id = $1`, activeFactor).Scan(&activeReceipts))
	assert.Zero(t, linkedCandidates, "expired enrollment receipts are de-linked but retained")
	assert.Equal(t, 1, activeReceipts, "active-factor consent survives its retention deadline")
}
