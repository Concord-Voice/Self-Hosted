package mfa

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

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

func TestEmailPhoneHardenedWhenPhoneDisabledOnServer(t *testing.T) {
	t.Run("status reports false while keeping recovery_hardened and fail-closed login/recovery", func(t *testing.T) {
		db, h, operations, id := newPhoneLoginPolicyFixture(t)
		h.redis = iuNewTestRedis(t)
		ctx := t.Context()
		kr := iuKeyring(t)
		h.keyring = kr
		_ = iuEnrollTOTP(t, db, kr, id)
		seedPolicyPhoneFactor(t, db, operations, id, true)
		_, err := db.Exec(`UPDATE users SET mfa_methods = '{totp,email,sms}', recovery_hardened = FALSE, email_phone_hardened = TRUE, email_phone_revision = 1 WHERE id = $1`, id)
		require.NoError(t, err)
		require.NoError(t, h.redis.Set(ctx, fmt.Sprintf(redisKeyEmailSmsEnabledEmail, id), "1", 0).Err())

		// Disable phone verification on the server.
		operations.provider = nil
		require.False(t, h.phoneAvailable())

		c, w := iuGinContext(http.MethodGet, "/api/v1/mfa/status", "", id, "")
		h.GetStatus(c)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var status map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &status))
		assert.Equal(t, false, status["email_phone_hardened"], "status must report false while phone is disabled on server")
		assert.Equal(t, true, status["recovery_hardened"], "recovery_hardened must stay true while stale pairing + phone factor exist")

		// Fail-closed sign-in: standalone email must not be offered for a paired account.
		methods, err := h.GetPrimaryLoginMethods(ctx, id)
		require.NoError(t, err)
		assert.NotContains(t, methods, "email")
		assert.NotContains(t, methods, "email_phone")
		assert.Contains(t, methods, "totp")

		// Fail-closed recovery: sms must still be required for a previously paired phone factor.
		recovery, err := h.GetRecoveryMethods(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, []string{"sms"}, recovery)
	})

	t.Run("cannot enable pairing while phone is disabled on server", func(t *testing.T) {
		db, h, operations, _ := newPhoneLoginPolicyFixture(t)
		h.redis = iuNewTestRedis(t)
		ctx := t.Context()
		kr := iuKeyring(t)
		h.keyring = kr
		id := iuCreateUser(t, db, iuPassword)
		secret := iuEnrollTOTP(t, db, kr, id)
		seedPolicyPhoneFactor(t, db, operations, id, true)
		_, err := db.Exec(`UPDATE users SET mfa_methods = '{totp,email,sms}', email_phone_hardened = FALSE WHERE id = $1`, id)
		require.NoError(t, err)
		require.NoError(t, h.redis.Set(ctx, fmt.Sprintf(redisKeyEmailSmsEnabledEmail, id), "1", 0).Err())

		operations.provider = nil
		body := fmt.Sprintf(`{"scope":"email_phone","enabled":true,"password":%q,"mfa_code":%q}`, iuPassword, iuTOTPCode(t, secret))
		c, w := iuGinContext(http.MethodPut, "/api/v1/mfa/recovery-hardened", body, id, "")
		h.SetRecoveryHardened(c)
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

		var paired bool
		require.NoError(t, db.QueryRow(`SELECT email_phone_hardened FROM users WHERE id = $1`, id).Scan(&paired))
		assert.False(t, paired)
	})

	for _, tc := range []struct {
		name       string
		method     string
		path       string
		wantStatus int
		body       func(code string) string
		invoke     func(h *Handler, c *gin.Context)
	}{
		{
			name:       "disable email clears stale pairing",
			method:     http.MethodPost,
			path:       "/api/v1/mfa/email-sms/disable",
			wantStatus: http.StatusOK,
			body:       func(code string) string { return fmt.Sprintf(`{"method":"email","password":%q,"mfa_code":%q}`, iuPassword, code) },
			invoke:     func(h *Handler, c *gin.Context) { h.EmailSmsDisable(c) },
		},
		{
			name:       "disable phone clears stale pairing",
			method:     http.MethodPost,
			path:       "/api/v1/mfa/phone/disable",
			wantStatus: http.StatusNoContent,
			body:       func(code string) string { return fmt.Sprintf(`{"password":%q,"mfa_code":%q}`, iuPassword, code) },
			invoke:     func(h *Handler, c *gin.Context) { h.PhoneDisable(c) },
		},
		{
			name:       "recovery-only email clears stale pairing",
			method:     http.MethodPut,
			path:       "/api/v1/mfa/recovery-only",
			wantStatus: http.StatusOK,
			body:       func(code string) string { return fmt.Sprintf(`{"methods":["email"],"password":%q,"mfa_code":%q}`, iuPassword, code) },
			invoke:     func(h *Handler, c *gin.Context) { h.SetRecoveryOnly(c) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, h, operations, _ := newPhoneLoginPolicyFixture(t)
			h.redis = iuNewTestRedis(t)
			ctx := t.Context()
			kr := iuKeyring(t)
			h.keyring = kr
			id := iuCreateUser(t, db, iuPassword)
			secret := iuEnrollTOTP(t, db, kr, id)
			seedPolicyPhoneFactor(t, db, operations, id, true)
			_, err := db.Exec(`UPDATE users SET mfa_methods = '{totp,email,sms}', email_phone_hardened = TRUE, email_phone_revision = 3 WHERE id = $1`, id)
			require.NoError(t, err)
			require.NoError(t, h.redis.Set(ctx, fmt.Sprintf(redisKeyEmailSmsEnabledEmail, id), "1", 0).Err())

			operations.provider = nil
			c, w := iuGinContext(tc.method, tc.path, tc.body(iuTOTPCode(t, secret)), id, "")
			tc.invoke(h, c)
			c.Writer.WriteHeaderNow()
			require.Equal(t, tc.wantStatus, c.Writer.Status(), w.Body.String())
			require.Equal(t, tc.wantStatus, w.Code, w.Body.String())

			var paired bool
			var revision int64
			require.NoError(t, db.QueryRow(`SELECT email_phone_hardened, email_phone_revision FROM users WHERE id = $1`, id).Scan(&paired, &revision))
			assert.False(t, paired)
			assert.Equal(t, int64(4), revision)
		})
	}

	t.Run("clearing stale pairing DB error fails closed with 500", func(t *testing.T) {
		db, hits := sfFaultDB(t, "SET email_phone_hardened = FALSE")
		kr := iuKeyring(t)
		userID := iuCreateUser(t, db, iuPassword)
		secret := iuEnrollTOTP(t, db, kr, userID)
		iuSetFlags(t, db, userID, []string{"totp", "email"})
		_, err := db.Exec(`UPDATE users SET email_phone_hardened = TRUE, email_phone_revision = 2 WHERE id = $1`, userID)
		require.NoError(t, err)
		h := iuHandler(db, iuNewTestRedis(t), kr)

		body := fmt.Sprintf(`{"methods":["email"],"password":%q,"mfa_code":%q}`, iuPassword, iuTOTPCode(t, secret))
		c, w := iuGinContext(http.MethodPut, "/api/v1/mfa/recovery-only", body, userID, "")
		h.SetRecoveryOnly(c)

		sfRequireFired(t, hits)
		require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
		var paired bool
		var restricted []string
		require.NoError(t, db.QueryRow(`SELECT email_phone_hardened, recovery_only_methods FROM users WHERE id = $1`, userID).Scan(&paired, pq.Array(&restricted)))
		assert.True(t, paired)
		assert.Empty(t, restricted)
	})
}
