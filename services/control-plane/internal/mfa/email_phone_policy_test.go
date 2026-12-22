package mfa

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEmailPhonePairReadyTxRequiresDurableEligibleFactors(t *testing.T) {
	db, handler, operations, userID := newPhoneLoginPolicyFixture(t)
	ctx := context.Background()

	// A Redis-style enabled email flag alone is insufficient: the durable MFA
	// method must be present too, so a stale cache cannot enable the pair.
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	ready, err := handler.emailPhonePairReadyTx(ctx, tx, userID, true)
	require.NoError(t, err)
	assert.False(t, ready)
	require.NoError(t, tx.Rollback())

	seedPolicyPhoneFactor(t, db, operations, userID, true)
	_, err = db.Exec(`UPDATE users SET mfa_methods = ARRAY['email']::text[] WHERE id = $1`, userID)
	require.NoError(t, err)

	// Without an authenticator app or security key, losing the phone would
	// remove every way to sign in.
	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	ready, err = handler.emailPhonePairReadyTx(ctx, tx, userID, true)
	require.NoError(t, err)
	assert.False(t, ready)
	require.NoError(t, tx.Rollback())

	_, err = db.Exec(`INSERT INTO user_mfa_webauthn (user_id, credential_id, public_key, credential_name)
		VALUES ($1, $2, $3, 'key')`, userID, []byte("pair-key"), []byte("public-key"))
	require.NoError(t, err)
	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	ready, err = handler.emailPhonePairReadyTx(ctx, tx, userID, true)
	require.NoError(t, err)
	assert.True(t, ready)
	require.NoError(t, tx.Rollback())

	_, err = db.Exec(`UPDATE users SET recovery_only_methods = ARRAY['email']::text[] WHERE id = $1`, userID)
	require.NoError(t, err)
	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	ready, err = handler.emailPhonePairReadyTx(ctx, tx, userID, true)
	require.NoError(t, err)
	assert.False(t, ready)
	require.NoError(t, tx.Rollback())

	// With everything else in place, a missing durable email method still
	// refuses the pair.
	_, err = db.Exec(`UPDATE users SET mfa_methods = '{webauthn,sms}', recovery_only_methods = '{}' WHERE id = $1`, userID)
	require.NoError(t, err)
	tx, err = db.BeginTx(ctx, nil)
	require.NoError(t, err)
	ready, err = handler.emailPhonePairReadyTx(ctx, tx, userID, true)
	require.NoError(t, err)
	assert.False(t, ready)
	require.NoError(t, tx.Rollback())
}

func TestEmailPhoneHardenedTxIsIndependentFromLegacyRecovery(t *testing.T) {
	db, _, _, userID := newPhoneLoginPolicyFixture(t)
	ctx := context.Background()
	_, err := db.Exec(`UPDATE users SET recovery_hardened = TRUE, email_phone_hardened = FALSE WHERE id = $1`, userID)
	require.NoError(t, err)

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	hardened, err := emailPhoneHardenedTx(ctx, tx, userID)
	require.NoError(t, err)
	assert.False(t, hardened, "legacy recovery hardening must not enable paired sign-in")
	require.NoError(t, tx.Rollback())
}

func TestEmailPhoneStandaloneProofRechecksCurrentEligibility(t *testing.T) {
	db, h, _, id := newPhoneLoginPolicyFixture(t)
	claims := &ChallengeClaims{UserID: id, Purpose: PurposeLogin}
	_, err := db.Exec(`UPDATE users SET mfa_methods='{totp,email}',recovery_only_methods='{email}' WHERE id=$1`, id)
	require.NoError(t, err)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.ErrorIs(t, h.validateStandaloneEmailTx(t.Context(), tx, claims), auth.ErrMFAProofInvalid)
}

func TestEmailPhonePolicyUnavailableAndRestricted(t *testing.T) {
	db, h, _, id := newPhoneLoginPolicyFixture(t)
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	ready, err := h.emailPhonePairReadyTx(ctx, tx, id, true)
	require.NoError(t, err)
	require.False(t, ready)
	require.NoError(t, tx.Rollback())
	_, err = h.emailPhonePairReadyTx(ctx, tx, id, true)
	require.Error(t, err)
	_, err = emailPhoneHardenedTx(ctx, tx, id)
	require.Error(t, err)
	claims := &ChallengeClaims{Purpose: PurposeLogin, UserID: id, EmailPhoneHardened: true}
	_, err = h.deliveryRevision(ctx, tx, claims, true)
	require.ErrorIs(t, err, auth.ErrMFAProofUnavailable)
	require.ErrorIs(t, h.validateStandaloneEmailTx(ctx, tx, claims), auth.ErrMFAProofUnavailable)
	_, err = db.Exec(`UPDATE users SET email_phone_hardened=true,mfa_methods='{totp,email}',recovery_only_methods='{sms}' WHERE id=$1`, id)
	require.NoError(t, err)
	require.ErrorIs(t, h.validateDelivery(ctx, db, claims, true, true), auth.ErrMFAProofInvalid)
}

func TestEmailPhonePairRecoveryUsesEffectivePolicy(t *testing.T) {
	db, h, operations, id := newPhoneLoginPolicyFixture(t)
	h.redis = iuNewTestRedis(t)
	seedPolicyPhoneFactor(t, db, operations, id, true)
	for _, tc := range []struct {
		paired, prior bool
		want          []string
	}{
		{true, false, []string{"sms"}},
		{false, false, []string{}},
		{true, true, []string{"sms"}},
		{false, true, []string{"sms"}},
	} {
		_, err := db.Exec(`UPDATE users SET recovery_hardened=$2,email_phone_hardened=$3,mfa_methods='{email,sms}' WHERE id=$1`, id, tc.prior, tc.paired)
		require.NoError(t, err)
		got, err := h.GetRecoveryMethods(t.Context(), id)
		require.NoError(t, err)
		require.Equal(t, tc.want, got)
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		locked, _, err := h.lockRecoveryPolicyTx(t.Context(), tx, id)
		require.NoError(t, tx.Rollback())
		require.NoError(t, err)
		require.Equal(t, tc.want, locked)
	}
}
