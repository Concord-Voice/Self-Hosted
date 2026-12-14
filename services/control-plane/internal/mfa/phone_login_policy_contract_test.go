package mfa

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type policyPhoneProvider struct{}

func (policyPhoneProvider) Start(context.Context, phoneverify.StartRequest) (phoneverify.Verification, error) {
	return phoneverify.Verification{}, nil
}

func (policyPhoneProvider) Check(context.Context, phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	return phoneverify.CheckResult{}, nil
}

func newPhoneLoginPolicyFixture(t *testing.T) (*sql.DB, *Handler, *PhoneOperations, string) {
	t.Helper()
	db, _ := testdb.SetupTestDB(t)
	userID := testdb.CreateUser(t, db).String()
	keyring, err := ParseKeyring("0101010101010101010101010101010101010101010101010101010101010101", 1, "")
	require.NoError(t, err)
	phone := config.PhoneMFAConfig{
		Enabled: true, ServiceSID: "VA0123456789abcdef0123456789abcdef", ConsentVersion: "policy-v1",
		DestinationHMACKey: strings.Repeat("k", 32), Routes: []config.PhoneMFARoute{config.PhoneMFARouteText},
	}
	generationID, err := InitializePhoneGeneration(t.Context(), db, phone)
	require.NoError(t, err)
	operations := &PhoneOperations{db: db, keyring: keyring, phone: phone, provider: policyPhoneProvider{}, generationID: generationID}
	handler := NewHandler(db, nil, logger.New("test"), keyring, "test", nil, "test")
	handler.SetPhoneOperations(operations)
	return db, handler, operations, userID
}

func seedPolicyPhoneFactor(t *testing.T, db *sql.DB, operations *PhoneOperations, userID string, enabled bool) PhoneFactor {
	t.Helper()
	factorID, revision := uuid.NewString(), uuid.NewString()
	ciphertext, nonce, version, err := operations.keyring.sealPhone(userID, factorID, false, "+12025550191")
	require.NoError(t, err)
	digest := "policy-factor-digest-0123456789012345678901234567890123456789"
	_, err = db.Exec(`INSERT INTO user_mfa_phone_factors
		(factor_id,user_id,phone_ciphertext,phone_nonce,encryption_key_version,destination_digest,
		 factor_revision,enabled,consent_version,consented_at,selected_route,enabled_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,clock_timestamp(),'text',CASE WHEN $8 THEN clock_timestamp() END)`,
		factorID, userID, ciphertext, nonce, version, digest, revision, enabled, operations.phone.ConsentVersion)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO phone_mfa_consent_events
		(user_id,factor_id,destination_digest,action,route,consent_version,terms_url,privacy_url)
		VALUES ($1,$2,$3,'grant','text',$4,'https://terms.test','https://privacy.test')`, userID, factorID, digest, operations.phone.ConsentVersion)
	require.NoError(t, err)
	return PhoneFactor{ID: factorID, Revision: revision, DestinationDigest: digest, Enabled: enabled, ConsentVersion: operations.phone.ConsentVersion, Routes: []config.PhoneMFARoute{config.PhoneMFARouteText}}
}

func TestPhoneLoginPolicyContractVisibilityAndFactorReads(t *testing.T) {
	db, handler, operations, userID := newPhoneLoginPolicyFixture(t)
	ctx := t.Context()

	t.Run("unknown factor is an ordinary unconfigured account", func(t *testing.T) {
		factor, err := operations.ReadFactor(ctx, userID)
		require.NoError(t, err)
		assert.False(t, factor.Enabled)
		status, err := operations.PhoneStatus(ctx, userID)
		require.NoError(t, err)
		assert.False(t, status.Enabled)
		assert.Empty(t, status.Routes)
		enabled, err := operations.HasEnabledRecoveryPhone(ctx, userID)
		require.NoError(t, err)
		assert.False(t, enabled)
		_, err = operations.HasEnabledRecoveryPhone(ctx, "")
		require.ErrorIs(t, err, ErrPhoneMFAUnavailable)
	})

	factor := seedPolicyPhoneFactor(t, db, operations, userID, true)
	t.Run("verified factor is visible to primary sign in but not nonprimary flows", func(t *testing.T) {
		methods, err := handler.GetPrimaryLoginMethods(ctx, userID)
		require.NoError(t, err)
		assert.Equal(t, []string{"sms"}, methods)
		nonPrimary, err := handler.GetNonPrimaryLoginMethods(ctx, userID)
		require.ErrorIs(t, err, auth.ErrMFAProofUnavailable)
		assert.Nil(t, nonPrimary)

		status, err := operations.PhoneStatus(ctx, userID)
		require.NoError(t, err)
		assert.Equal(t, PhoneStatus{Enabled: true, MaskedPhone: "+*******0191", ConsentVersion: operations.phone.ConsentVersion, Routes: factor.Routes}, status)
		enabled, err := operations.HasEnabledRecoveryPhone(ctx, userID)
		require.NoError(t, err)
		assert.True(t, enabled)
	})

	t.Run("recovery-only policy preserves the durable factor but withholds sign in", func(t *testing.T) {
		_, err := db.Exec(`UPDATE users SET recovery_only_methods = ARRAY['sms']::text[] WHERE id=$1`, userID)
		require.NoError(t, err)
		methods, err := handler.GetPrimaryLoginMethods(ctx, userID)
		require.NoError(t, err)
		assert.Empty(t, methods)
		nonPrimary, err := handler.GetNonPrimaryLoginMethods(ctx, userID)
		require.NoError(t, err)
		assert.Empty(t, nonPrimary)
	})

	t.Run("unavailable deployment fails closed for a sole sign in factor", func(t *testing.T) {
		_, err := db.Exec(`UPDATE users SET recovery_only_methods = '{}'::text[] WHERE id=$1`, userID)
		require.NoError(t, err)
		operations.provider = nil
		methods, err := handler.GetPrimaryLoginMethods(ctx, userID)
		require.ErrorIs(t, err, auth.ErrMFAProofUnavailable)
		assert.Nil(t, methods)
		operations.provider = policyPhoneProvider{}
	})

	t.Run("transactional eligibility rejects nil dependencies and accepts intact factor", func(t *testing.T) {
		_, err := (&PhoneOperations{}).HasEnabledRecoveryPhoneTx(ctx, nil, userID)
		require.ErrorIs(t, err, ErrPhoneMFAUnavailable)
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		eligible, err := operations.FactorEligibleTx(ctx, tx, userID)
		require.NoError(t, err)
		assert.True(t, eligible)
		require.ErrorIs(t, operations.ValidateProofTx(ctx, tx, PhoneProof{}), ErrPhoneMFAInvalid)
	})

	t.Run("disabled and malformed factors never become routable", func(t *testing.T) {
		_, err := db.Exec(`UPDATE user_mfa_phone_factors SET enabled=FALSE, enabled_at=NULL WHERE user_id=$1`, userID)
		require.NoError(t, err)
		status, err := operations.PhoneStatus(ctx, userID)
		require.NoError(t, err)
		assert.False(t, status.Enabled)
		assert.Empty(t, status.Routes)
		_, err = db.Exec(`UPDATE user_mfa_phone_factors SET enabled=TRUE, enabled_at=clock_timestamp(), phone_nonce='bad'::bytea WHERE user_id=$1`, userID)
		require.NoError(t, err)
		_, err = operations.PhoneStatus(ctx, userID)
		require.Error(t, err)
	})

	t.Run("nil or incomplete readers fail closed", func(t *testing.T) {
		_, err := (*PhoneOperations)(nil).ReadFactor(ctx, userID)
		require.ErrorIs(t, err, ErrPhoneMFAUnavailable)
		_, err = (&PhoneOperations{}).FactorEligibleTx(ctx, nil, userID)
		require.ErrorIs(t, err, ErrPhoneMFAUnavailable)
		nilPhoneHandler := NewHandler(db, nil, logger.New("test"), operations.keyring, "test", nil, "test")
		methods, err := nilPhoneHandler.GetPrimaryLoginMethods(ctx, userID)
		require.NoError(t, err)
		assert.Empty(t, methods)
		nonPrimary, err := nilPhoneHandler.GetNonPrimaryLoginMethods(ctx, userID)
		require.NoError(t, err)
		assert.Empty(t, nonPrimary)
	})
}
