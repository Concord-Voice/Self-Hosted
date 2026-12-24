package mfa

import (
	"context"
	"database/sql"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type withdrawalNoCallProvider struct {
	calls atomic.Int32
}

func (p *withdrawalNoCallProvider) Start(_ context.Context, _ phoneverify.StartRequest) (phoneverify.Verification, error) {
	p.calls.Add(1)
	return phoneverify.Verification{}, nil
}

func (p *withdrawalNoCallProvider) Check(_ context.Context, _ phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	p.calls.Add(1)
	return phoneverify.CheckResult{}, nil
}

type phoneWithdrawalFixture struct {
	userID, factorID, oldOperationID, keepOperationID string
	factorGrantID, candidateGrantID, keepGrantID      string
	digest, generationID                              string
}

func disabledPhoneWithdrawalOperations(t *testing.T, db *sql.DB, provider phoneverify.Provider) *PhoneOperations {
	t.Helper()
	keyring, err := ParseKeyring("0000000000000000000000000000000000000000000000000000000000000000", 1, "")
	require.NoError(t, err)
	operations, err := NewPhoneOperations(db, keyring, config.PhoneMFAConfig{}, provider, "", nil)
	require.NoError(t, err)
	require.False(t, operations.PhoneAvailable())
	return operations
}

func seedPhoneWithdrawalFixture(t *testing.T, db *sql.DB, keepReplacement bool) phoneWithdrawalFixture {
	t.Helper()
	ctx := context.Background()
	fixture := phoneWithdrawalFixture{
		userID:         testdb.CreateUser(t, db).String(),
		factorID:       uuid.NewString(),
		oldOperationID: uuid.NewString(),
		digest:         strings.Repeat("a", 64),
		generationID:   uuid.NewString(),
	}
	factorRevision := uuid.NewString()
	_, err := db.ExecContext(ctx, `INSERT INTO phone_mfa_provider_generations
		(generation_id, service_namespace, provider_service_sid, state, activated_at)
		VALUES ($1, 'phone-withdrawal', 'VAwithdrawal', 'active', clock_timestamp())`, fixture.generationID)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO user_mfa_phone_factors
		(factor_id,user_id,phone_ciphertext,phone_nonce,encryption_key_version,destination_digest,
		 factor_revision,enabled,consent_version,consented_at,selected_route,enabled_at)
		VALUES ($1,$2,$3,$4,1,$5,$6,TRUE,'withdraw-v1',clock_timestamp(),'text',clock_timestamp())`,
		fixture.factorID, fixture.userID, []byte("old-factor-ciphertext"), make([]byte, phoneNonceSize), fixture.digest, factorRevision)
	require.NoError(t, err)
	fixture.factorGrantID = uuid.NewString()
	_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_consent_events
		(consent_id,user_id,factor_id,destination_digest,action,route,consent_version,terms_url,privacy_url,retention_days)
		VALUES ($1,$2,$3,$4,'grant','text','withdraw-v1','https://terms.test','https://privacy.test',17)`,
		fixture.factorGrantID, fixture.userID, fixture.factorID, fixture.digest)
	require.NoError(t, err)

	insertCandidate := func(operationID string) {
		_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_operations
			(operation_id,user_id,purpose,factor_revision,destination_digest,provider_generation,credential_epoch,
			 state,expires_at,phone_ciphertext,phone_nonce,encryption_key_version,consent_version,terms_url,privacy_url)
			VALUES ($1,$2,'enrollment',$3,$4,$5,'withdraw-epoch','pending',clock_timestamp()+interval '10 minutes',
				$6,$7,1,'withdraw-v1','https://terms.test','https://privacy.test')`,
			operationID, fixture.userID, uuid.NewString(), fixture.digest, fixture.generationID,
			[]byte("candidate-ciphertext-"+operationID), make([]byte, phoneNonceSize))
		require.NoError(t, err)
	}
	insertCandidate(fixture.oldOperationID)
	fixture.candidateGrantID = phoneConsentID(fixture.oldOperationID, config.PhoneMFARouteText)
	_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_consent_events
		(consent_id,user_id,destination_digest,action,route,consent_version,terms_url,privacy_url,retention_days,retained_until)
		SELECT $1,$2,$3,'grant','text','withdraw-v1','https://terms.test','https://privacy.test',11,expires_at+interval '11 days'
		FROM phone_mfa_operations WHERE operation_id=$4`,
		fixture.candidateGrantID, fixture.userID, fixture.digest, fixture.oldOperationID)
	require.NoError(t, err)

	if keepReplacement {
		fixture.keepOperationID = uuid.NewString()
		insertCandidate(fixture.keepOperationID)
		fixture.keepGrantID = phoneConsentID(fixture.keepOperationID, config.PhoneMFARouteWhatsApp)
		_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_consent_events
			(consent_id,user_id,destination_digest,action,route,consent_version,terms_url,privacy_url,retention_days,retained_until)
			SELECT $1,$2,$3,'grant','whatsapp','withdraw-v1','https://terms.test','https://privacy.test',23,expires_at+interval '23 days'
			FROM phone_mfa_operations WHERE operation_id=$4`,
			fixture.keepGrantID, fixture.userID, fixture.digest, fixture.keepOperationID)
		require.NoError(t, err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_destination_claims
		(service_namespace,destination_digest,owner_operation_id,owner_generation,safe_reuse_after)
		VALUES ('phone-mfa',$1,$2,$3,clock_timestamp()+interval '1 hour')`,
		fixture.digest, fixture.oldOperationID, fixture.generationID)
	require.NoError(t, err)
	return fixture
}

func requireTerminatedPhoneReceipt(t *testing.T, db *sql.DB, consentID string, retentionDays int) {
	t.Helper()
	var userGone, factorGone bool
	var capturedDays int
	var secondsRemaining float64
	require.NoError(t, db.QueryRow(`SELECT user_id IS NULL,factor_id IS NULL,retention_days,
		EXTRACT(EPOCH FROM retained_until-clock_timestamp()) FROM phone_mfa_consent_events WHERE consent_id=$1`, consentID).
		Scan(&userGone, &factorGone, &capturedDays, &secondsRemaining))
	require.True(t, userGone)
	require.True(t, factorGone)
	require.Equal(t, retentionDays, capturedDays)
	require.InDelta(t, float64(retentionDays*24*60*60), secondsRemaining, 5.0)
}

func requireTerminatedPhoneOperation(t *testing.T, db *sql.DB, operationID string) {
	t.Helper()
	var state string
	var ciphertext, nonce []byte
	var keyVersion sql.NullInt64
	require.NoError(t, db.QueryRow(`SELECT state,phone_ciphertext,phone_nonce,encryption_key_version
		FROM phone_mfa_operations WHERE operation_id=$1`, operationID).Scan(&state, &ciphertext, &nonce, &keyVersion))
	require.Equal(t, "revoked", state)
	require.Nil(t, ciphertext)
	require.Nil(t, nonce)
	require.False(t, keyVersion.Valid)
}

func TestPhoneWithdrawalProviderDisabledErasesMaterialAndTerminatesReceipts(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	fixture := seedPhoneWithdrawalFixture(t, db, false)
	provider := &withdrawalNoCallProvider{}
	operations := disabledPhoneWithdrawalOperations(t, db, provider)

	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, operations.WithdrawTx(t.Context(), tx, fixture.userID))
	require.NoError(t, tx.Commit())

	require.Equal(t, int32(0), provider.calls.Load(), "withdrawal must not invoke a disabled provider")
	requireTerminatedPhoneOperation(t, db, fixture.oldOperationID)
	requireTerminatedPhoneReceipt(t, db, fixture.factorGrantID, 17)
	requireTerminatedPhoneReceipt(t, db, fixture.candidateGrantID, 11)
	var factors, withdrawalReceipts, fences int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id=$1`, fixture.userID).Scan(&factors))
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM phone_mfa_consent_events
		WHERE destination_digest=$1 AND action='withdraw' AND user_id IS NULL AND factor_id IS NULL`, fixture.digest).Scan(&withdrawalReceipts))
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM phone_mfa_destination_claims
		WHERE service_namespace='phone-mfa' AND destination_digest=$1 AND safe_reuse_after>clock_timestamp()`, fixture.digest).Scan(&fences))
	require.Zero(t, factors, "removing the factor deletes its encrypted contact material")
	require.Equal(t, 1, withdrawalReceipts)
	require.Equal(t, 1, fences, "withdrawal must preserve the destination fence")
}

func TestPhoneReplacementRetiresOldFactorAndOnlyTerminatesSupersededCandidate(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	fixture := seedPhoneWithdrawalFixture(t, db, true)
	provider := &withdrawalNoCallProvider{}
	operations := disabledPhoneWithdrawalOperations(t, db, provider)

	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, operations.retireFactorsTx(t.Context(), tx, fixture.userID, fixture.keepOperationID))
	require.NoError(t, tx.Commit())

	require.Equal(t, int32(0), provider.calls.Load(), "replacement retirement must not invoke the provider")
	requireTerminatedPhoneOperation(t, db, fixture.oldOperationID)
	requireTerminatedPhoneReceipt(t, db, fixture.factorGrantID, 17)
	requireTerminatedPhoneReceipt(t, db, fixture.candidateGrantID, 11)
	var state string
	var ciphertext []byte
	require.NoError(t, db.QueryRow(`SELECT state,phone_ciphertext FROM phone_mfa_operations WHERE operation_id=$1`, fixture.keepOperationID).Scan(&state, &ciphertext))
	require.Equal(t, "pending", state)
	require.NotEmpty(t, ciphertext)
	var userRetained, deadlinePreserved bool
	require.NoError(t, db.QueryRow(`SELECT c.user_id=o.user_id,c.retained_until=o.expires_at+interval '23 days'
		FROM phone_mfa_consent_events c JOIN phone_mfa_operations o ON o.operation_id=$2
		WHERE c.consent_id=$1`, fixture.keepGrantID, fixture.keepOperationID).Scan(&userRetained, &deadlinePreserved))
	require.True(t, userRetained)
	require.True(t, deadlinePreserved)
}
