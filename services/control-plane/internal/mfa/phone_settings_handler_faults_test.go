package mfa_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func phoneHandlerFaultFixture(t *testing.T) (*testhelpers.TestServer, *stmthook.Hook, *recordingPhoneProvider, testhelpers.TestUser, string) {
	t.Helper()
	hook, wrapped := stmthook.Open(t)
	provider := &recordingPhoneProvider{}
	ts := testhelpers.SetupTestServerWithPhoneProviderAndRouterDB(t, wrapped, provider)
	user := ts.CreateTestUser(t, "phone-handler-fault")
	_, err := ts.DB.Exec(`UPDATE users SET recovery_hardened=FALSE WHERE id=$1`, user.ID)
	require.NoError(t, err)
	secret, _ := enrollTOTP(t, ts, user)
	return ts, hook, provider, user, secret
}

func phoneHandlerFaultCode(t *testing.T, secret string, next bool) string {
	t.Helper()
	at := time.Now()
	if next {
		at = at.Add(30 * time.Second)
	}
	code, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	require.NoError(t, err)
	return code
}

func phoneHandlerFaultEnroll(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, secret string) string {
	t.Helper()
	start := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
		"password": testPassword, "mfa_code": phoneHandlerFaultCode(t, secret, false),
		"phone": "+14155550188", "route": "text", "consent_version": ts.Config.PhoneMFA.ConsentVersion, "consented": true,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusCreated, start.Code, start.Body.String())
	var body map[string]any
	testhelpers.ParseJSON(t, start, &body)
	return testhelpers.JSONField[string](t, body, "enrollment_id")
}

func TestPhoneSignInHonorsPolicyChangeBeforeCheckingCode(t *testing.T) {
	ts, _, provider, user, secret := phoneHandlerFaultFixture(t)
	id := phoneHandlerFaultEnroll(t, ts, user, secret)
	authHeaders := testhelpers.AuthHeaders(user.AccessToken)
	enrolled := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{"enrollment_id": id, "code": "123456"}, authHeaders)
	require.Equal(t, http.StatusOK, enrolled.Code, enrolled.Body.String())
	login := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": user.Email, "password": testPassword}, nil)
	require.Equal(t, http.StatusOK, login.Code, login.Body.String())
	var challenge struct {
		Token string `json:"mfa_challenge_token"`
	}
	testhelpers.ParseJSON(t, login, &challenge)
	require.NotEmpty(t, challenge.Token)
	sent := ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]any{"mfa_challenge_token": challenge.Token, "route": "text"}, nil)
	require.Equal(t, http.StatusAccepted, sent.Code, sent.Body.String())
	_, previousChecks := provider.callCounts()
	_, err := ts.DB.Exec(`UPDATE users SET recovery_only_methods=ARRAY['sms'] WHERE id=$1`, user.ID)
	require.NoError(t, err)

	verify := ts.DoRequest(http.MethodPost, urlMFAVerify, map[string]any{"mfa_challenge_token": challenge.Token, "method": "sms", "code": "123456"}, nil)
	require.Equal(t, http.StatusForbidden, verify.Code, verify.Body.String())
	require.Empty(t, verify.Result().Cookies())
	require.NotContains(t, verify.Body.String(), "access_token")
	_, checks := provider.callCounts()
	require.Equal(t, previousChecks, checks)
	var attempts int
	require.NoError(t, ts.DB.QueryRow(`SELECT check_attempts FROM phone_mfa_operations WHERE user_id=$1 AND purpose='login'`, user.ID).Scan(&attempts))
	require.Zero(t, attempts)
}

func TestPhoneSettingsHandlerFaultsEnrollmentWritesRollBackTogether(t *testing.T) {
	for _, tt := range []struct{ name, statement string }{
		{"recheck recovery policy", "SELECT recovery_hardened, email, COALESCE(credential_epoch"},
		{"lock approved candidate", "SELECT o.phone_ciphertext,o.phone_nonce"},
		{"find superseded factor", "SELECT factor_id,factor_revision FROM user_mfa_phone_factors"},
		{"activate factor", "INSERT INTO user_mfa_phone_factors"},
		{"link consent", "UPDATE phone_mfa_consent_events SET factor_id="},
		{"consume operation", "SET state='consumed',consumed_at=clock_timestamp()"},
		{"release destination", "UPDATE phone_mfa_destination_claims d"},
		{"update method flags", "UPDATE users\n\tSET mfa_methods"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts, hook, provider, user, secret := phoneHandlerFaultFixture(t)
			id := phoneHandlerFaultEnroll(t, ts, user, secret)
			hook.Arm([]string{tt.statement}, nil, stmthook.ErrInjected)

			response := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{
				"enrollment_id": id, "code": "123456",
			}, testhelpers.AuthHeaders(user.AccessToken))
			require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
			seen, hookErr := hook.Report()
			require.NoError(t, hookErr)
			require.Equal(t, 1, seen)
			var factors int
			require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id=$1`, user.ID).Scan(&factors))
			assert.Zero(t, factors)
			var state string
			require.NoError(t, ts.DB.QueryRow(`SELECT state FROM phone_mfa_operations WHERE operation_id=$1`, id).Scan(&state))
			require.Equal(t, "approved", state, "local activation must leave the previously approved candidate intact on rollback")
			starts, checks := provider.callCounts()
			assert.Equal(t, 1, starts)
			assert.Equal(t, 1, checks, "provider approval cannot activate a factor after storage failure")
		})
	}
}

func TestPhoneSettingsHandlerFaultsWithdrawalWritesRollBackTogether(t *testing.T) {
	for _, tt := range []struct{ name, statement string }{
		{"lock existing factor", "SELECT factor_id,factor_revision FROM user_mfa_phone_factors"},
		{"record withdrawal", "SELECT destination_digest,'withdraw',route"},
		{"retire consent", "SET user_id=NULL,factor_id=NULL"},
		{"remove factor", "WHERE user_id=$1 AND factor_id=$2 AND factor_revision=$3"},
		{"clear recovery policy", "UPDATE users SET recovery_only_methods"},
		{"update method flags", "UPDATE users\n\tSET mfa_methods"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts, hook, _, user, secret := phoneHandlerFaultFixture(t)
			id := phoneHandlerFaultEnroll(t, ts, user, secret)
			verified := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{"enrollment_id": id, "code": "123456"}, testhelpers.AuthHeaders(user.AccessToken))
			require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())
			hook.Arm([]string{tt.statement}, nil, stmthook.ErrInjected)

			withdraw := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/disable", map[string]any{
				"password": testPassword, "mfa_code": phoneHandlerFaultCode(t, secret, true),
			}, testhelpers.AuthHeaders(user.AccessToken))
			require.Equal(t, http.StatusInternalServerError, withdraw.Code, withdraw.Body.String())
			seen, hookErr := hook.Report()
			require.NoError(t, hookErr)
			require.Equal(t, 1, seen)
			var factors int
			require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id=$1`, user.ID).Scan(&factors))
			assert.Equal(t, 1, factors, "failed withdrawal write must retain the active factor")
			var consentActive bool
			require.NoError(t, ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM phone_mfa_consent_events
 WHERE factor_id=$1 AND user_id=$2 AND action='grant' AND retained_until IS NULL)`, id, user.ID).Scan(&consentActive))
			require.True(t, consentActive)
		})
	}
}
