package mfa

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestPhoneRekeyStorageErrorsPreserveOldMaterial(t *testing.T) {
	for _, tc := range []struct {
		name, statement              string
		dryRun, factor, rejectCommit bool
	}{
		{name: "schema probe", statement: "to_regclass('user_mfa_phone_factors')"},
		{name: "dry run inventory", statement: "COUNT(*) FROM user_mfa_phone_factors WHERE enabled", dryRun: true},
		{name: "read batch", statement: "SELECT factor_id::text, user_id::text, phone_ciphertext", factor: true},
		{name: "update ciphertext", statement: "UPDATE user_mfa_phone_factors", factor: true},
		{name: "consent schema probe", statement: "to_regclass('phone_mfa_consent_events')"},
		{name: "read consent batch", statement: "SELECT consent_id::text, '', phone_ciphertext"},
		{name: "lock operation inventory", statement: "LOCK TABLE phone_mfa_operations IN SHARE MODE"},
		{name: "lock factor inventory", statement: "LOCK TABLE user_mfa_phone_factors IN SHARE MODE"},
		{name: "count locked inventory", statement: "COUNT(*) FROM user_mfa_phone_factors WHERE enabled"},
		{name: "commit inventory", statement: "COUNT(*) FROM user_mfa_phone_factors WHERE enabled", rejectCommit: true},
		{name: "lock consent inventory", statement: "LOCK TABLE phone_mfa_consent_events IN SHARE MODE"},
		{name: "count consent inventory", statement: "COUNT(*) FROM phone_mfa_consent_events"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var db *sql.DB
			var factorID string
			var oldCiphertext, oldNonce []byte
			const readFactor = `SELECT phone_ciphertext, phone_nonce, encryption_key_version
				FROM user_mfa_phone_factors WHERE factor_id = $1`
			oldKey, currentKey := phoneRekeyRings(t)
			if tc.factor {
				db, _, factorID, _ = seedPhoneRekeyFactor(t, true)
				var version int
				require.NoError(t, db.QueryRow(readFactor, factorID).Scan(&oldCiphertext, &oldNonce, &version))
				require.Equal(t, oldKey.ActiveVersion(), version)
			} else {
				db, _ = testdb.SetupTestDB(t)
			}
			hook, wrapped := stmthook.Open(t)
			armPhoneStorageFault(hook, tc.statement, tc.rejectCommit)
			result, err := RekeyPhoneFactors(t.Context(), wrapped, currentKey, 1, tc.dryRun)
			require.ErrorIs(t, err, stmthook.ErrInjected)
			requirePhoneStorageFault(t, hook)
			require.Zero(t, result.Rekeyed)
			if tc.factor {
				var ciphertext, nonce []byte
				var version int
				require.NoError(t, db.QueryRow(readFactor, factorID).Scan(&ciphertext, &nonce, &version))
				require.Equal(t, oldCiphertext, ciphertext)
				require.Equal(t, oldNonce, nonce)
				require.Equal(t, oldKey.ActiveVersion(), version)
			}
		})
	}
}

func armPhoneStorageFault(hook *stmthook.Hook, statement string, rejectCommit bool) {
	if rejectCommit {
		hook.Arm([]string{statement}, nil, nil)
		hook.ArmCommit(false, stmthook.ErrInjected)
		return
	}
	hook.Arm([]string{statement}, nil, stmthook.ErrInjected)
}

func requirePhoneStorageFault(t *testing.T, hook *stmthook.Hook) {
	t.Helper()
	hits, err := hook.Report()
	require.NoError(t, err)
	require.Equal(t, 1, hits)
}

func TestPhoneCleanupRunsEveryStageAndReportsOnlyCommittedOnes(t *testing.T) {
	noOperations := PhoneMFACleanupResult{RecoveryProofs: 1, ConsentReceipts: 1, DestinationFences: 1}
	noProofs := PhoneMFACleanupResult{Operations: 1, CandidateReceipts: 1, ConsentReceipts: 1, DestinationFences: 1}
	noReceipts := PhoneMFACleanupResult{Operations: 1, CandidateReceipts: 1, RecoveryProofs: 1, DestinationFences: 1}
	noFences := PhoneMFACleanupResult{Operations: 1, CandidateReceipts: 1, RecoveryProofs: 1, ConsentReceipts: 1}
	for _, tc := range []struct {
		name, statement string
		rejectCommit    bool
		want            PhoneMFACleanupResult
	}{
		{name: "select batch", statement: "SELECT operation_id::text, purpose", want: noOperations},
		{name: "unlink candidate consent", statement: "UPDATE phone_mfa_consent_events", want: noOperations},
		{name: "delete operation after unlink", statement: "WHERE operation_id = $1::uuid", want: noOperations},
		{name: "commit operation and consent together", statement: "WHERE operation_id = $1::uuid", rejectCommit: true, want: noOperations},
		{name: "delete recovery proof", statement: "WHERE proof.recovery_jti = expired.recovery_jti", want: noProofs},
		{name: "delete expired consent", statement: "WHERE event.consent_id = expired.consent_id", want: noReceipts},
		{name: "delete expired fence", statement: "WHERE claim.service_namespace = expired.service_namespace", want: noFences},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := testdb.SetupTestDB(t)
			userID := testdb.CreateUser(t, db).String()
			generationID, operationID, receiptID, jti := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
			candidateID := phoneConsentID(operationID, "text")
			digest := strings.Repeat("b", 64)
			_, err := db.Exec(`INSERT INTO phone_mfa_provider_generations
				(generation_id, service_namespace, provider_service_sid, state, activated_at)
				VALUES ($1, 'cleanup-test', 'VAfixture', 'active', clock_timestamp())`, generationID)
			require.NoError(t, err)
			_, err = db.Exec(`INSERT INTO phone_mfa_operations
				(operation_id, user_id, purpose, factor_revision, destination_digest, provider_generation, state, created_at, expires_at)
				VALUES ($1, $2, 'enrollment', $3, $4, $5, 'expired', clock_timestamp()-interval '2 minutes', clock_timestamp()-interval '1 minute')`,
				operationID, userID, uuid.NewString(), digest, generationID)
			require.NoError(t, err)
			_, err = db.Exec(`INSERT INTO phone_mfa_consent_events
				(consent_id, user_id, destination_digest, action, route, consent_version, terms_url, privacy_url, captured_at, retained_until)
				VALUES ($1, $2, $3, 'grant', 'text', 'v1', 'https://terms.test', 'https://privacy.test', clock_timestamp(), clock_timestamp()+interval '1 day'),
				       ($4, NULL, $3, 'withdraw', 'text', 'v1', 'https://terms.test', 'https://privacy.test', clock_timestamp()-interval '2 days', clock_timestamp()-interval '1 day')`,
				candidateID, userID, digest, receiptID)
			require.NoError(t, err)
			_, err = db.Exec(`INSERT INTO mfa_recovery_phone_proofs
				(recovery_jti, user_id, factor_revision, credential_epoch, created_at, expires_at)
				VALUES ($1, $2, $3, 'test', clock_timestamp()-interval '2 minutes', clock_timestamp()-interval '1 minute')`, jti, userID, uuid.NewString())
			require.NoError(t, err)
			_, err = db.Exec(`INSERT INTO phone_mfa_destination_claims
				(service_namespace, destination_digest, owner_generation, claimed_at, safe_reuse_after)
				VALUES ('cleanup-test', $1, $2, clock_timestamp()-interval '2 minutes', clock_timestamp()-interval '1 minute')`, digest, generationID)
			require.NoError(t, err)

			hook, wrapped := stmthook.Open(t)
			armPhoneStorageFault(hook, tc.statement, tc.rejectCommit)
			result, err := CleanupExpiredPhoneMFA(t.Context(), wrapped, 10)
			require.ErrorIs(t, err, stmthook.ErrInjected)
			requirePhoneStorageFault(t, hook)
			var operation, candidateLinked, proof, consent, fence bool
			err = db.QueryRow(`SELECT
				EXISTS (SELECT 1 FROM phone_mfa_operations WHERE operation_id=$1),
				(SELECT user_id IS NOT NULL FROM phone_mfa_consent_events WHERE consent_id=$2),
				EXISTS (SELECT 1 FROM mfa_recovery_phone_proofs WHERE recovery_jti=$3),
				EXISTS (SELECT 1 FROM phone_mfa_consent_events WHERE consent_id=$4),
				EXISTS (SELECT 1 FROM phone_mfa_destination_claims WHERE destination_digest=$5)`,
				operationID, candidateID, jti, receiptID, digest).Scan(&operation, &candidateLinked, &proof, &consent, &fence)
			require.NoError(t, err)
			require.Equal(t, tc.want.Operations == 0, operation)
			require.Equal(t, tc.want.CandidateReceipts == 0, candidateLinked)
			require.Equal(t, tc.want.RecoveryProofs == 0, proof)
			require.Equal(t, tc.want.ConsentReceipts == 0, consent)
			require.Equal(t, tc.want.DestinationFences == 0, fence)
			require.Equal(t, tc.want, result)
		})
	}
}
