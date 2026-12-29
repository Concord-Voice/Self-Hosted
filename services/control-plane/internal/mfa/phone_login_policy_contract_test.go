package mfa

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/email"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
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
		assert.Equal(t, PhoneStatus{Enabled: true, EnrollmentAllowed: true, MaskedPhone: "+*******0191", ConsentVersion: operations.phone.ConsentVersion, Routes: factor.Routes}, status)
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

// Development cannot use an unconfigured SMTP service as an email-sign-in
// delivery channel. These are direct policy reads: no request may acquire a
// send claim or trigger an email delivery merely to decide method eligibility.
func TestLoginMethodsRequireSMTPForEmailSignInOutsideTest(t *testing.T) {
	db, handler, operations, userID := newPhoneLoginPolicyFixture(t)
	ctx := t.Context()
	handler.environment = "development"

	t.Run("standalone email unavailable does not downgrade to password only", func(t *testing.T) {
		_, err := db.Exec(`UPDATE users SET mfa_methods = ARRAY['email']::text[], email_phone_hardened = FALSE WHERE id = $1`, userID)
		require.NoError(t, err)

		methods, err := handler.GetLoginMethods(ctx, userID)

		require.ErrorIs(t, err, auth.ErrMFAProofUnavailable)
		assert.Nil(t, methods)
	})

	t.Run("standalone keeps independent eligible method", func(t *testing.T) {
		_, err := db.Exec(`UPDATE users SET mfa_methods = ARRAY['email','totp']::text[], email_phone_hardened = FALSE WHERE id = $1`, userID)
		require.NoError(t, err)

		methods, err := handler.GetLoginMethods(ctx, userID)

		require.NoError(t, err)
		assert.Equal(t, []string{"totp"}, methods)
	})

	seedPolicyPhoneFactor(t, db, operations, userID, true)
	mini := miniredis.RunT(t)
	redisClient := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { require.NoError(t, redisClient.Close()) })
	handler.redis = redisClient
	require.NoError(t, redisClient.Set(ctx, fmt.Sprintf(redisKeyEmailSmsEnabledEmail, userID), "1", 0).Err())

	t.Run("paired unavailable does not downgrade to password only", func(t *testing.T) {
		_, err := db.Exec(`UPDATE users SET mfa_methods = ARRAY['email']::text[], email_phone_hardened = TRUE WHERE id = $1`, userID)
		require.NoError(t, err)

		methods, err := handler.GetPrimaryLoginMethods(ctx, userID)

		require.ErrorIs(t, err, auth.ErrMFAProofUnavailable)
		assert.Nil(t, methods)
	})

	t.Run("paired keeps independent eligible method", func(t *testing.T) {
		_, err := db.Exec(`UPDATE users SET mfa_methods = ARRAY['email','totp']::text[], email_phone_hardened = TRUE WHERE id = $1`, userID)
		require.NoError(t, err)

		methods, err := handler.GetPrimaryLoginMethods(ctx, userID)

		require.NoError(t, err)
		assert.Equal(t, []string{"totp"}, methods)
	})

	t.Run("configured SMTP admits paired method without delivery", func(t *testing.T) {
		handler.SetEmailService(email.NewService(&config.Config{
			Environment: "development", SMTPHost: "127.0.0.1", SMTPPort: 1, SMTPFrom: "noreply@example.test",
		}, logger.New("test")))
		_, err := db.Exec(`UPDATE users SET mfa_methods = ARRAY['email']::text[], email_phone_hardened = TRUE WHERE id = $1`, userID)
		require.NoError(t, err)

		methods, err := handler.GetPrimaryLoginMethods(ctx, userID)

		require.NoError(t, err)
		assert.Equal(t, []string{"email_phone"}, methods)
		assert.Equal(t, []string{fmt.Sprintf(redisKeyEmailSmsEnabledEmail, userID)}, mini.DB(0).Keys(),
			"eligibility must neither acquire a send claim nor store a code")
	})
}

func TestPhoneChallengeOfferIntersectsCurrentConsentAndDeduplicatesConfiguredRoutes(t *testing.T) {
	db, handler, operations, userID := newPhoneLoginPolicyFixture(t)
	factor := seedPolicyPhoneFactor(t, db, operations, userID, true)
	operations.phone.Routes = []config.PhoneMFARoute{config.PhoneMFARouteText, config.PhoneMFARouteText}

	offer, err := handler.PhoneChallengeOffer(t.Context(), userID, "phone-offer-contract", false)
	require.NoError(t, err)
	require.NotNil(t, offer)
	assert.Equal(t, "+*******0191", offer.MaskedDestination)
	assert.Equal(t, []string{"text"}, offer.Routes, "the configured route list must not duplicate a current consented route")

	_, err = db.Exec(`INSERT INTO phone_mfa_consent_events
		(user_id,factor_id,destination_digest,action,route,consent_version,terms_url,privacy_url)
		VALUES ($1,$2,$3,'grant','whatsapp',$4,'https://terms.test','https://privacy.test')`,
		userID, factor.ID, factor.DestinationDigest, operations.phone.ConsentVersion)
	require.NoError(t, err)
	operations.phone.Routes = []config.PhoneMFARoute{config.PhoneMFARouteWhatsApp}
	whatsAppOnly, err := handler.PhoneChallengeOffer(t.Context(), userID, "phone-offer-contract", false)
	require.NoError(t, err)
	require.NotNil(t, whatsAppOnly)
	assert.Equal(t, []string{"whatsapp"}, whatsAppOnly.Routes)

	operations.phone.Routes = []config.PhoneMFARoute{config.PhoneMFARouteText, config.PhoneMFARouteWhatsApp, config.PhoneMFARouteText}
	both, err := handler.PhoneChallengeOffer(t.Context(), userID, "phone-offer-contract", false)
	require.NoError(t, err)
	require.NotNil(t, both)
	assert.Equal(t, []string{"text", "whatsapp"}, both.Routes)

	_, err = db.Exec(`UPDATE phone_mfa_consent_events SET retained_until=clock_timestamp()
		WHERE factor_id=$1 AND action='grant'`, factor.ID)
	require.NoError(t, err)
	withdrawn, err := handler.PhoneChallengeOffer(t.Context(), userID, "phone-offer-contract", false)
	require.NoError(t, err)
	assert.Nil(t, withdrawn, "a no-longer-allowed route must not remain in the challenge offer")
}

func TestPhoneChallengeOfferRequiresActiveOperations(t *testing.T) {
	db, handler, operations, userID := newPhoneLoginPolicyFixture(t)
	seedPolicyPhoneFactor(t, db, operations, userID, true)
	checkOmitted := func() {
		t.Helper()
		offer, err := handler.PhoneChallengeOffer(t.Context(), userID, "inactive-phone", false)
		require.NoError(t, err)
		require.Nil(t, offer)
	}
	handler.SetPhoneOperations(nil)
	checkOmitted()
	handler.SetPhoneOperations(operations)
	_, err := db.Exec("UPDATE phone_mfa_provider_generations SET state='disabled' WHERE generation_id=$1", operations.generationID)
	require.NoError(t, err)
	checkOmitted()
}

func TestPhoneRecoveryOptInRequiresLiveWebAuthnCeremony(t *testing.T) {
	ctx := t.Context()
	db, rdb := iuNewTestDB(t), iuNewTestRedis(t)
	userID := iuCreateUser(t, db, iuPassword)
	sfNewAuthenticator(t, db, userID)
	_, err := db.Exec("UPDATE users SET recovery_only_methods='{webauthn}' WHERE id=$1", userID)
	require.NoError(t, err)
	h := sfWebAuthnHandler(t, db, rdb, iuKeyring(t))
	token, jti, err := h.GenerateRecoveryChallenge(ctx, userID, "verified@example.test")
	require.NoError(t, err)
	claims, err := ValidateChallengeToken(token, h.jwtSecret, PurposeRecoveryChallenge)
	require.NoError(t, err)
	_, err = h.BeginWebAuthnLogin(ctx, userID, jti)
	require.NoError(t, err)
	outstanding := []string{"webauthn"}
	methods, err := h.remainingRecoveryMethods(ctx, claims, outstanding)
	require.NoError(t, err)
	require.Equal(t, outstanding, methods)

	require.NoError(t, rdb.Del(ctx, "mfa_webauthn_session:"+jti).Err())
	methods, err = h.remainingRecoveryMethods(ctx, claims, outstanding)
	require.ErrorIs(t, err, auth.ErrRecoveryPolicyUnavailable)
	require.Empty(t, methods)
}

func TestPhoneChallengeRejectsStalePolicyAtContinuation(t *testing.T) {
	db, handler, operations, userID := newPhoneLoginPolicyFixture(t)
	handler.redis = iuNewTestRedis(t)
	seedPolicyPhoneFactor(t, db, operations, userID, true)
	_, err := db.Exec("UPDATE users SET recovery_hardened=true, credential_epoch='current' WHERE id=$1", userID)
	require.NoError(t, err)
	claims := &ChallengeClaims{UserID: userID, CredentialEpoch: "previous"}
	methods, err := handler.remainingRecoveryMethods(t.Context(), claims, []string{"sms"})
	require.ErrorIs(t, err, auth.ErrRecoveryProofInvalid)
	require.Empty(t, methods)
	claims.CredentialEpoch = "current"
	methods, err = handler.remainingRecoveryMethods(t.Context(), claims, []string{"totp"})
	require.ErrorIs(t, err, auth.ErrRecoveryPolicyUnavailable)
	require.Empty(t, methods)
}
