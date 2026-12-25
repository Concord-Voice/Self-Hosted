package mfa

import (
	"context"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCleanupExpiredPhoneMFARespectsActiveConsentAndFenceDeadlines(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	ctx := context.Background()
	userID := testdb.CreateUser(t, db).String()
	factorID := uuid.NewString()
	factorRevision := uuid.NewString()
	generationID := uuid.NewString()
	digest := strings.Repeat("a", 64)
	_, err := db.ExecContext(ctx, `INSERT INTO phone_mfa_provider_generations
		(generation_id, service_namespace, provider_service_sid, state, activated_at)
		VALUES ($1, 'phone-cleanup', 'VAcleanup', 'active', clock_timestamp())`, generationID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO user_mfa_phone_factors
		(factor_id, user_id, phone_ciphertext, phone_nonce, encryption_key_version, destination_digest,
		 factor_revision, enabled, consent_version, consented_at, selected_route, enabled_at)
		VALUES ($1, $2, $3, $4, 1, $5, $6, TRUE, 'cleanup-v1', clock_timestamp(), 'text', clock_timestamp())`,
		factorID, userID, []byte("ciphertext"), make([]byte, phoneNonceSize), digest, factorRevision)
	require.NoError(t, err)

	_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_consent_events
		(consent_id, user_id, factor_id, destination_digest, action, route, consent_version, terms_url, privacy_url, captured_at, retained_until)
		VALUES
		($1, $2, $3, $4, 'grant', 'text', 'cleanup-v1', 'https://terms.test', 'https://privacy.test', clock_timestamp()-interval '2 days', clock_timestamp()-interval '1 day'),
		($5, NULL, NULL, $6, 'withdraw', 'text', 'cleanup-v1', 'https://terms.test', 'https://privacy.test', clock_timestamp()-interval '2 days', clock_timestamp()-interval '1 day'),
		($7, NULL, NULL, $6, 'withdraw', 'whatsapp', 'cleanup-v1', 'https://terms.test', 'https://privacy.test', clock_timestamp()-interval '2 days', clock_timestamp()-interval '1 day')`,
		uuid.NewString(), userID, factorID, digest, uuid.NewString(), strings.Repeat("b", 64), uuid.NewString())
	require.NoError(t, err)

	_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_operations
		(operation_id, user_id, purpose, factor_id, factor_revision, destination_digest, provider_generation,
		 credential_epoch, state, expires_at, created_at)
		VALUES ($1, $2, 'login', $3, $4, $5, $6, 'cleanup-epoch', 'expired', clock_timestamp()-interval '10 minutes', clock_timestamp()-interval '20 minutes')`,
		uuid.NewString(), userID, factorID, factorRevision, digest, generationID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO mfa_recovery_phone_proofs
		(recovery_jti, user_id, factor_id, factor_revision, credential_epoch, expires_at, created_at)
		VALUES ($1, $2, $3, $4, 'cleanup-epoch', clock_timestamp()-interval '10 minutes', clock_timestamp()-interval '20 minutes')`,
		"cleanup-proof-"+uuid.NewString(), userID, factorID, factorRevision)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_destination_claims
		(service_namespace, destination_digest, owner_generation, claimed_at, safe_reuse_after)
		VALUES
		('phone-cleanup', $1, $2, clock_timestamp()-interval '2 minutes', clock_timestamp()-interval '1 minute'),
		('phone-cleanup', $3, $2, clock_timestamp(), clock_timestamp()+interval '1 hour')`,
		strings.Repeat("c", 64), generationID, strings.Repeat("d", 64))
	require.NoError(t, err)

	result, err := CleanupExpiredPhoneMFA(ctx, db, 1)
	require.NoError(t, err)
	assert.EqualValues(t, 1, result.Operations)
	assert.EqualValues(t, 1, result.RecoveryProofs)
	assert.EqualValues(t, 2, result.ConsentReceipts, "a full batch is followed by another")
	assert.EqualValues(t, 1, result.DestinationFences)

	var activeReceipts, futureFences, factors int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM phone_mfa_consent_events WHERE factor_id = $1`, factorID).Scan(&activeReceipts))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM phone_mfa_destination_claims WHERE destination_digest = $1`, strings.Repeat("d", 64)).Scan(&futureFences))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM user_mfa_phone_factors WHERE factor_id = $1 AND enabled`, factorID).Scan(&factors))
	assert.Equal(t, 1, activeReceipts)
	assert.Equal(t, 1, futureFences)
	assert.Equal(t, 1, factors)
}

func TestCleanupExpiredPhoneMFADoesNotShortenAccountDeletionFence(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	ctx := context.Background()
	userID := testdb.CreateUser(t, db).String()
	generationID := uuid.NewString()
	digest := strings.Repeat("e", 64)
	_, err := db.ExecContext(ctx, `INSERT INTO phone_mfa_provider_generations
		(generation_id, service_namespace, provider_service_sid, state, activated_at)
		VALUES ($1, 'phone-delete-fence', 'VAdelete', 'active', clock_timestamp())`, generationID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_destination_claims
		(service_namespace, destination_digest, owner_generation, safe_reuse_after)
		VALUES ('phone-delete-fence', $1, $2, clock_timestamp()+interval '1 hour')`, digest, generationID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, userID)
	require.NoError(t, err)

	result, err := CleanupExpiredPhoneMFA(ctx, db, 10)
	require.NoError(t, err)
	assert.Zero(t, result.DestinationFences)
	var fences int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM phone_mfa_destination_claims WHERE destination_digest = $1`, digest).Scan(&fences))
	assert.Equal(t, 1, fences)
}

func TestCleanupExpiredPhoneMFAUnlinksOnlyExpiredEnrollmentCandidateReceipts(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	ctx := context.Background()
	userID := testdb.CreateUser(t, db).String()
	generationID := uuid.NewString()
	expiredEnrollment := uuid.NewString()
	liveEnrollment := uuid.NewString()
	expiredLogin := uuid.NewString()
	_, err := db.ExecContext(ctx, `INSERT INTO phone_mfa_provider_generations
		(generation_id, service_namespace, provider_service_sid, state, activated_at)
		VALUES ($1, 'phone-candidate-cleanup', 'VAcandidate', 'active', clock_timestamp())`, generationID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_operations
		(operation_id, user_id, purpose, factor_revision, destination_digest, provider_generation, credential_epoch,
		 state, expires_at, created_at)
		VALUES
		($1, $2, 'enrollment', $3, $4, $5, 'candidate-epoch', 'expired', clock_timestamp()-interval '1 minute', clock_timestamp()-interval '2 minutes'),
		($6, $2, 'enrollment', $7, $8, $5, 'candidate-epoch', 'pending', clock_timestamp()+interval '1 minute', clock_timestamp()),
		($9, $2, 'login', $10, $11, $5, 'candidate-epoch', 'expired', clock_timestamp()-interval '1 minute', clock_timestamp()-interval '2 minutes')`,
		expiredEnrollment, userID, uuid.NewString(), strings.Repeat("h", 64), generationID,
		liveEnrollment, uuid.NewString(), strings.Repeat("i", 64),
		expiredLogin, uuid.NewString(), strings.Repeat("j", 64))
	require.NoError(t, err)
	insertReceipt := func(operationID, digest string) {
		t.Helper()
		_, insertErr := db.ExecContext(ctx, `INSERT INTO phone_mfa_consent_events
			(consent_id, user_id, destination_digest, action, route, consent_version, terms_url, privacy_url,
			 captured_at, retained_until, retention_days)
			VALUES ($1, $2, $3, 'grant', 'text', 'candidate-v1', 'https://terms.test', 'https://privacy.test',
			clock_timestamp()-interval '1 minute', clock_timestamp()+interval '41 days', 41)`,
			phoneConsentID(operationID, config.PhoneMFARouteText), userID, digest)
		require.NoError(t, insertErr)
	}
	insertReceipt(expiredEnrollment, strings.Repeat("h", 64))
	insertReceipt(liveEnrollment, strings.Repeat("i", 64))
	insertReceipt(expiredLogin, strings.Repeat("j", 64))

	result, err := CleanupExpiredPhoneMFA(ctx, db, 10)
	require.NoError(t, err)
	assert.EqualValues(t, 2, result.Operations)
	assert.EqualValues(t, 1, result.CandidateReceipts)

	var userCleared, factorCleared, retentionIntact bool
	var retentionDays int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT user_id IS NULL, factor_id IS NULL,
		retained_until > clock_timestamp(), retention_days FROM phone_mfa_consent_events WHERE consent_id = $1`,
		phoneConsentID(expiredEnrollment, config.PhoneMFARouteText)).Scan(&userCleared, &factorCleared, &retentionIntact, &retentionDays))
	assert.True(t, userCleared)
	assert.True(t, factorCleared)
	assert.True(t, retentionIntact, "cleanup keeps the captured receipt deadline")
	assert.Equal(t, 41, retentionDays, "cleanup keeps the captured retention policy")

	for _, operationID := range []string{liveEnrollment, expiredLogin} {
		var linked bool
		require.NoError(t, db.QueryRowContext(ctx, `SELECT user_id = $2 FROM phone_mfa_consent_events WHERE consent_id = $1`,
			phoneConsentID(operationID, config.PhoneMFARouteText), userID).Scan(&linked))
		assert.True(t, linked, "only expired enrollment receipts are unlinked")
	}
}

func TestCleanupExpiredPhoneMFASkipsAnAccountThatIsBeingErased(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	ctx := t.Context()
	userID := testdb.CreateUser(t, db).String()
	generationID := uuid.NewString()
	_, err := db.ExecContext(ctx, `INSERT INTO phone_mfa_provider_generations
		(generation_id, service_namespace, provider_service_sid, state, activated_at)
		VALUES ($1, 'phone-erasure-cleanup', 'VAerasure', 'active', clock_timestamp())`, generationID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_operations
		(operation_id, user_id, purpose, factor_revision, destination_digest, provider_generation, credential_epoch,
		 state, expires_at, created_at)
		VALUES ($1, $2, 'enrollment', $3, $4, $5, 'erasure-epoch', 'expired',
		 clock_timestamp()-interval '1 minute', clock_timestamp()-interval '2 minutes')`,
		uuid.NewString(), userID, uuid.NewString(), strings.Repeat("k", 64), generationID)
	require.NoError(t, err)

	erasure, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = erasure.Rollback() }()
	_, err = erasure.ExecContext(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, userID)
	require.NoError(t, err)
	result, err := CleanupExpiredPhoneMFA(ctx, db, 10)
	require.NoError(t, err)
	assert.Zero(t, result.Operations, "the erasure owns these rows")
	require.NoError(t, erasure.Rollback())

	result, err = CleanupExpiredPhoneMFA(ctx, db, 10)
	require.NoError(t, err)
	assert.EqualValues(t, 1, result.Operations)
}
