package mfa_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func phoneSettingsTOTPCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(secret, time.Now().Add(30*time.Second), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	require.NoError(t, err)
	return code
}

func TestPhoneSettingsContractValidatesConsentAndProjectsOwnerStatus(t *testing.T) {
	provider := &recordingPhoneProvider{}
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, provider)
	user := ts.CreateTestUser(t, "phone-settings-contract")
	auth := testhelpers.AuthHeaders(user.AccessToken)

	t.Run("status is authenticated owner projection", func(t *testing.T) {
		unauthenticated := ts.DoRequest(http.MethodGet, "/api/v1/mfa/phone", nil, nil)
		require.Equal(t, http.StatusUnauthorized, unauthenticated.Code)
		status := ts.DoRequest(http.MethodGet, "/api/v1/mfa/phone", nil, auth)
		require.Equal(t, http.StatusOK, status.Code, status.Body.String())
		var body map[string]any
		testhelpers.ParseJSON(t, status, &body)
		assert.Equal(t, false, body["enabled"])
		assert.Equal(t, "", body["masked_destination"])
		assert.Equal(t, []any{}, body["routes"])
		assert.Equal(t, true, body["withdrawal_available"])
	})

	t.Run("setup rejects malformed and non-consensual input before delivery", func(t *testing.T) {
		for name, body := range map[string]map[string]any{
			"missing affirmative consent": {"phone": "+14155550124", "route": "text", "consent_version": "contract-v1"},
			"unknown field":               {"phone": "+14155550124", "route": "text", "consent_version": "contract-v1", "consented": true, "unexpected": true},
		} {
			t.Run(name, func(t *testing.T) {
				response := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", body, auth)
				require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
			})
		}
		starts, _ := provider.callCounts()
		assert.Zero(t, starts, "invalid requests must not send a verification")
	})

	t.Run("retry and verify require their public inputs", func(t *testing.T) {
		for name, tc := range map[string]struct {
			path string
			body map[string]any
		}{
			"retry needs id and route":        {"/api/v1/mfa/phone/retry", map[string]any{}},
			"retry route consent is complete": {"/api/v1/mfa/phone/retry", map[string]any{"enrollment_id": "00000000-0000-0000-0000-000000000001", "route": "text", "consented": true}},
			"verify needs code":               {"/api/v1/mfa/phone/verify", map[string]any{"enrollment_id": "00000000-0000-0000-0000-000000000001"}},
		} {
			t.Run(name, func(t *testing.T) {
				response := ts.DoRequest(http.MethodPost, tc.path, tc.body, auth)
				require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
			})
		}
	})
}

func TestPhoneSettingsContractWithdrawalRequiresStepUpAndRemovesFactor(t *testing.T) {
	// This existing fixture completes the public enrollment ceremony, including
	// consent and the required email proof, leaving one durable phone factor.
	ts, _, user, secret, _ := phoneRecoveryFixture(t, nil)
	auth := testhelpers.AuthHeaders(user.AccessToken)
	denied := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/disable", map[string]any{}, auth)
	require.Equal(t, http.StatusForbidden, denied.Code, denied.Body.String())
	assert.Contains(t, denied.Body.String(), "password_required")
	var count int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id=$1`, user.ID).Scan(&count))
	assert.Equal(t, 1, count, "missing step-up must leave the factor intact")
	withdraw := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/disable", map[string]any{"password": testPassword, "mfa_code": phoneSettingsTOTPCode(t, secret)}, auth)
	require.Equal(t, http.StatusNoContent, withdraw.Code, withdraw.Body.String())
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id=$1`, user.ID).Scan(&count))
	assert.Zero(t, count, "a successful withdrawal removes the durable factor")
	status := ts.DoRequest(http.MethodGet, "/api/v1/mfa/phone", nil, auth)
	require.Equal(t, http.StatusOK, status.Code, status.Body.String())
	var statusBody map[string]any
	testhelpers.ParseJSON(t, status, &statusBody)
	assert.Equal(t, false, statusBody["enabled"])
	assert.Equal(t, []any{}, statusBody["routes"])
}

func TestPhoneSettingsContractUnavailableProviderDoesNotExposeOrCreateFactors(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "phone-disabled-contract")
	auth := testhelpers.AuthHeaders(user.AccessToken)
	setup := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{"phone": "+14155550126", "route": "text", "consent_version": "contract-v1", "consented": true}, auth)
	require.Equal(t, http.StatusForbidden, setup.Code, setup.Body.String())
	assert.Contains(t, setup.Body.String(), "not available")
	var count int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id=$1`, user.ID).Scan(&count))
	assert.Zero(t, count, "an unavailable provider must not activate a factor")
}
