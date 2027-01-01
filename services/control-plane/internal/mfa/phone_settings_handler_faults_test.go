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
		{"recheck recovery policy", "SELECT (recovery_hardened OR email_phone_hardened), email, COALESCE(credential_epoch"},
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

			verify := func() int {
				return verifyPhoneEnrollment(ts, user.AccessToken, id, "123456", "")
			}
			require.Equal(t, http.StatusInternalServerError, verify())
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

			require.Equal(t, http.StatusOK, verify(), "the original session can finish local activation")
			require.Equal(t, http.StatusForbidden, verify(), "an approval is consumed only once")
			require.NoError(t, ts.DB.QueryRow(`SELECT state FROM phone_mfa_operations WHERE operation_id=$1`, id).Scan(&state))
			require.Equal(t, "consumed", state)
			require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id=$1 AND factor_id=$2 AND enabled`, user.ID, id).Scan(&factors))
			require.Equal(t, 1, factors)
			starts, checks = provider.callCounts()
			assert.Equal(t, 1, starts)
			assert.Equal(t, 1, checks, "resuming activation must not recheck the provider")
		})
	}
}

func interruptedPhoneEnrollment(t *testing.T) (*testhelpers.TestServer, *recordingPhoneProvider, testhelpers.TestUser, string) {
	t.Helper()
	ts, hook, provider, user, secret := phoneHandlerFaultFixture(t)
	id := phoneHandlerFaultEnroll(t, ts, user, secret)
	hook.Arm([]string{"INSERT INTO user_mfa_phone_factors"}, nil, stmthook.ErrInjected)
	require.Equal(t, http.StatusInternalServerError, verifyPhoneEnrollment(ts, user.AccessToken, id, "123456", ""))
	seen, err := hook.Report()
	require.NoError(t, err)
	require.Equal(t, 1, seen)
	return ts, provider, user, id
}

func verifyPhoneEnrollment(ts *testhelpers.TestServer, token, id, code, emailCode string) int {
	return ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{
		"enrollment_id": id, "code": code, "email_code": emailCode,
	}, testhelpers.AuthHeaders(token)).Code
}

func TestPhoneEnrollmentResumeRejectsOtherCallersAndMalformedRequests(t *testing.T) {
	ts, provider, user, id := interruptedPhoneEnrollment(t)
	other := ts.CreateTestUser(t, "phone-other-owner")
	_, err := ts.DB.Exec(`UPDATE users SET recovery_hardened=FALSE WHERE id=$1`, other.ID)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, verifyPhoneEnrollment(ts, other.AccessToken, id, "123456", ""))
	require.Equal(t, http.StatusForbidden, verifyPhoneEnrollment(ts, ts.RenewedAccessToken(t, user.ID), id, "123456", ""))
	require.Equal(t, http.StatusForbidden, verifyPhoneEnrollment(ts, user.AccessToken, id, "!", ""))
	require.Equal(t, http.StatusForbidden, verifyPhoneEnrollment(ts, user.AccessToken, "urn:uuid:"+id, "123456", ""))
	require.Equal(t, http.StatusOK, verifyPhoneEnrollment(ts, user.AccessToken, id, "123456", ""))
	starts, checks := provider.callCounts()
	assert.Equal(t, 1, starts)
	assert.Equal(t, 1, checks)
}

func TestPhoneEnrollmentResumeConcurrentRequestsConsumeOnce(t *testing.T) {
	ts, provider, user, id := interruptedPhoneEnrollment(t)
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- verifyPhoneEnrollment(ts, user.AccessToken, id, "123456", "") }()
	}
	require.ElementsMatch(t, []int{http.StatusOK, http.StatusForbidden}, []int{<-results, <-results})
	var factors int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id=$1 AND enabled`, user.ID).Scan(&factors))
	require.Equal(t, 1, factors)
	starts, checks := provider.callCounts()
	assert.Equal(t, 1, starts)
	assert.Equal(t, 1, checks)
}

func TestPhoneEnrollmentResumeRechecksApproval(t *testing.T) {
	for _, tc := range []struct {
		name, change string
		want         int
	}{
		{"expired", `UPDATE phone_mfa_operations SET created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour' WHERE operation_id=$1`, http.StatusForbidden},
		{"different epoch", `UPDATE phone_mfa_operations SET credential_epoch='old-epoch' WHERE operation_id=$1`, http.StatusForbidden},
		{"changed consent", `UPDATE phone_mfa_operations SET consent_version='old' WHERE operation_id=$1`, http.StatusForbidden},
		{"unknown dispatch", `UPDATE phone_mfa_operations SET dispatch_state='unknown' WHERE operation_id=$1`, http.StatusForbidden},
		{"revoked approval", `UPDATE phone_mfa_challenges SET provider_state='canceled' WHERE operation_id=$1`, http.StatusForbidden},
		{"retired generation", `UPDATE phone_mfa_provider_generations SET state='retired' WHERE generation_id=(SELECT provider_generation FROM phone_mfa_operations WHERE operation_id=$1)`, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, provider, user, id := interruptedPhoneEnrollment(t)
			res, err := ts.DB.Exec(tc.change, id)
			require.NoError(t, err)
			n, err := res.RowsAffected()
			require.NoError(t, err)
			require.EqualValues(t, 1, n)
			require.Equal(t, tc.want, verifyPhoneEnrollment(ts, user.AccessToken, id, "123456", ""))
			var factors int
			require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id=$1`, user.ID).Scan(&factors))
			require.Zero(t, factors)
			starts, checks := provider.callCounts()
			assert.Equal(t, 1, starts)
			assert.Equal(t, 1, checks)
		})
	}
}

func TestPhoneEnrollmentResumeRequiresEmailAndInlineFactor(t *testing.T) {
	provider := &recordingPhoneProvider{}
	host, port, roots, mailCode := captureVerificationEmail(t, false)
	ts := testhelpers.SetupTestServerWithPhoneVerificationProviderAndSMTP(t, provider, host, port, roots)
	user := ts.CreateTestUser(t, "phone-resume-email")
	secret, _ := enrollTOTP(t, ts, user)
	id := phoneHandlerFaultEnroll(t, ts, user, secret)
	emailCode := mailCode()
	// Lose the inline factor between setup and verification. The provider approves
	// the phone but local activation must wait until the prerequisite is restored.
	_, err := ts.DB.Exec(`UPDATE user_mfa_totp SET enabled=false WHERE user_id=$1`, user.ID)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, verifyPhoneEnrollment(ts, user.AccessToken, id, "123456", emailCode))
	_, err = ts.DB.Exec(`UPDATE user_mfa_totp SET enabled=true WHERE user_id=$1`, user.ID)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, verifyPhoneEnrollment(ts, user.AccessToken, id, "123456", ""))
	require.Equal(t, http.StatusOK, verifyPhoneEnrollment(ts, user.AccessToken, id, "123456", emailCode))
	require.Equal(t, http.StatusForbidden, verifyPhoneEnrollment(ts, user.AccessToken, id, "123456", emailCode))
	starts, checks := provider.callCounts()
	assert.Equal(t, 1, starts)
	assert.Equal(t, 1, checks)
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

// An approval whose commit reply is lost still counts.
func TestPhoneApprovalLostCommitReply(t *testing.T) {
	ts, hook, provider, user, secret := phoneHandlerFaultFixture(t)
	id := phoneHandlerFaultEnroll(t, ts, user, secret)
	provider.onCheck = func() { hook.ArmCommit(true, stmthook.ErrInjected) }
	require.Equal(t, http.StatusOK, verifyPhoneEnrollment(ts, user.AccessToken, id, "123456", ""))
}

// A number that cannot be used is refused before the second factor is taken.
func TestPhoneSetup_RefusedNumberKeepsTheCode(t *testing.T) {
	ts, _, provider, user, secret := phoneHandlerFaultFixture(t)
	code := phoneHandlerFaultCode(t, secret, false)
	setup := func(phone string) int {
		return ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
			"password": testPassword, "mfa_code": code, "phone": phone, "route": "text",
			"consent_version": ts.Config.PhoneMFA.ConsentVersion, "consented": true,
		}, testhelpers.AuthHeaders(user.AccessToken)).Code
	}
	require.Equal(t, http.StatusForbidden, setup("not a number"))
	starts, _ := provider.callCounts()
	require.Zero(t, starts)
	require.Equal(t, http.StatusCreated, setup("+14155550188"))
}
