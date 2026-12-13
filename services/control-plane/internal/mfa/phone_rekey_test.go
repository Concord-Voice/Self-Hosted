package mfa

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func phoneRekeyRings(t *testing.T) (*Keyring, *Keyring) {
	t.Helper()
	oldRing, err := ParseKeyring("0101010101010101010101010101010101010101010101010101010101010101", 1, "")
	require.NoError(t, err)
	activeRing, err := ParseKeyring("0202020202020202020202020202020202020202020202020202020202020202", 2, "1:0101010101010101010101010101010101010101010101010101010101010101")
	require.NoError(t, err)
	return oldRing, activeRing
}

func seedPhoneRekeyFactor(t *testing.T, enabled bool) (*sql.DB, string, string, string) {
	t.Helper()
	db, _ := testdb.SetupTestDB(t)
	oldRing, _ := phoneRekeyRings(t)
	userID := testdb.CreateUser(t, db).String()
	factorID := uuid.NewString()
	phone := "+15555550100"
	ciphertext, nonce, version, err := oldRing.sealPhone(userID, factorID, false, phone)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO user_mfa_phone_factors
		(factor_id, user_id, phone_ciphertext, phone_nonce, encryption_key_version, destination_digest,
		 factor_revision, enabled, consent_version, consented_at, selected_route, enabled_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'phone-rekey-v1', clock_timestamp(), 'text',
		CASE WHEN $8 THEN clock_timestamp() ELSE NULL END)`,
		factorID, userID, ciphertext, nonce, version, strings.Repeat("f", 64), uuid.NewString(), enabled)
	require.NoError(t, err)
	return db, userID, factorID, phone
}

func TestRekeyPhoneFactorsRewrapsEnabledFactorsOnly(t *testing.T) {
	db, userID, factorID, phone := seedPhoneRekeyFactor(t, true)
	oldRing, activeRing := phoneRekeyRings(t)
	inactiveUser := testdb.CreateUser(t, db).String()
	inactiveFactor := uuid.NewString()
	inactiveCiphertext, inactiveNonce, inactiveVersion, err := oldRing.sealPhone(inactiveUser, inactiveFactor, false, "+15555550101")
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO user_mfa_phone_factors
		(factor_id, user_id, phone_ciphertext, phone_nonce, encryption_key_version, destination_digest,
		 factor_revision, enabled, consent_version, consented_at, selected_route)
		VALUES ($1, $2, $3, $4, $5, $6, $7, FALSE, 'phone-rekey-v1', clock_timestamp(), 'text')`,
		inactiveFactor, inactiveUser, inactiveCiphertext, inactiveNonce, inactiveVersion, strings.Repeat("g", 64), uuid.NewString())
	require.NoError(t, err)

	result, err := RekeyPhoneFactors(context.Background(), db, activeRing, 1, false)
	require.NoError(t, err)
	assert.True(t, result.SchemaAvailable)
	assert.Equal(t, 1, result.Rekeyed)
	assert.Zero(t, result.Pending)
	assert.Empty(t, result.Failed)

	var ciphertext, nonce []byte
	var version int
	require.NoError(t, db.QueryRow(`SELECT phone_ciphertext, phone_nonce, encryption_key_version FROM user_mfa_phone_factors WHERE factor_id = $1`, factorID).Scan(&ciphertext, &nonce, &version))
	assert.Equal(t, activeRing.ActiveVersion(), version)
	opened, err := activeRing.openPhone(userID, factorID, false, ciphertext, nonce, version)
	require.NoError(t, err)
	assert.Equal(t, phone, opened)
	require.NoError(t, db.QueryRow(`SELECT encryption_key_version FROM user_mfa_phone_factors WHERE factor_id = $1`, inactiveFactor).Scan(&version))
	assert.Equal(t, inactiveVersion, version)
}

func TestRekeyPhoneFactorsReportsUndecryptableEnabledFactor(t *testing.T) {
	db, _, factorID, _ := seedPhoneRekeyFactor(t, true)
	_, activeRing := phoneRekeyRings(t)
	_, err := db.Exec(`UPDATE user_mfa_phone_factors SET encryption_key_version = 3 WHERE factor_id = $1`, factorID)
	require.NoError(t, err)

	result, err := RekeyPhoneFactors(context.Background(), db, activeRing, 10, false)
	require.NoError(t, err)
	assert.Zero(t, result.Rekeyed)
	require.Len(t, result.Failed, 1)
	assert.Equal(t, factorID, result.Failed[0].FactorID)
	assert.Equal(t, 3, result.Failed[0].SealedVersion)
	assert.Equal(t, 1, result.Pending)
}

func seedPhoneRekeyCandidate(t *testing.T, db *sql.DB, userID string) string {
	t.Helper()
	oldRing, _ := phoneRekeyRings(t)
	operationID := uuid.NewString()
	ciphertext, nonce, version, err := oldRing.sealPhone(userID, operationID, true, "+15555550102")
	require.NoError(t, err)
	generationID := uuid.NewString()
	_, err = db.Exec(`INSERT INTO phone_mfa_provider_generations
		(generation_id, service_namespace, provider_service_sid, state, activated_at)
		VALUES ($1, 'phone-rekey', 'VArekey', 'active', clock_timestamp())`, generationID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO phone_mfa_operations
		(operation_id, user_id, purpose, factor_revision, destination_digest, provider_generation,
			credential_epoch, state, expires_at, phone_ciphertext, phone_nonce, encryption_key_version,
			consent_version, terms_url, privacy_url)
		VALUES ($1, $2, 'enrollment', $3, $4, $5, '', 'pending', clock_timestamp()+interval '5 minutes',
			$6, $7, $8, 'phone-rekey-v1', 'https://terms.test', 'https://privacy.test')`,
		operationID, userID, uuid.NewString(), strings.Repeat("c", 64), generationID, ciphertext, nonce, version)
	require.NoError(t, err)
	return operationID
}

func TestRekeyPhoneFactorsRetainsLiveOldKeyCandidateDependency(t *testing.T) {
	db, userID, _, _ := seedPhoneRekeyFactor(t, true)
	_, activeRing := phoneRekeyRings(t)
	operationID := seedPhoneRekeyCandidate(t, db, userID)

	dry, err := RekeyPhoneFactors(context.Background(), db, activeRing, 10, true)
	require.NoError(t, err)
	assert.Equal(t, 1, dry.Scanned)
	assert.Equal(t, 1, dry.CandidatePending)
	assert.Equal(t, 2, dry.Pending)

	result, err := RekeyPhoneFactors(context.Background(), db, activeRing, 10, false)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Rekeyed)
	assert.Equal(t, 1, result.CandidatePending)
	assert.Equal(t, 1, result.Pending)
	var version int
	require.NoError(t, db.QueryRow(`SELECT encryption_key_version FROM phone_mfa_operations WHERE operation_id = $1`, operationID).Scan(&version))
	assert.Equal(t, 1, version, "the live candidate must remain usable with its original key")

	_, err = db.Exec(`UPDATE phone_mfa_operations
		SET created_at = clock_timestamp()-interval '10 minutes', expires_at = clock_timestamp()-interval '1 second'
		WHERE operation_id = $1`, operationID)
	require.NoError(t, err)
	afterExpiry, err := RekeyPhoneFactors(context.Background(), db, activeRing, 10, false)
	require.NoError(t, err)
	assert.Zero(t, afterExpiry.CandidatePending)
	assert.Zero(t, afterExpiry.Pending)

	_, err = db.Exec(`UPDATE phone_mfa_operations SET state = 'consumed', consumed_at = clock_timestamp(),
		expires_at = clock_timestamp()+interval '5 minutes',
		phone_ciphertext = NULL, phone_nonce = NULL, encryption_key_version = NULL WHERE operation_id = $1`, operationID)
	require.NoError(t, err)
	afterCompletion, err := RekeyPhoneFactors(context.Background(), db, activeRing, 10, false)
	require.NoError(t, err)
	assert.Zero(t, afterCompletion.CandidatePending)
	assert.Zero(t, afterCompletion.Pending)
}
