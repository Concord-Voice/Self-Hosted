package mfa_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type deliveryChallenge struct {
	Token   string          `json:"mfa_challenge_token"`
	Methods []string        `json:"methods"`
	Default string          `json:"default_method"`
	Phone   json.RawMessage `json:"phone_mfa"`
}

func pairedAccount(t *testing.T) (*testhelpers.TestServer, testhelpers.TestUser, string) {
	t.Helper()
	provider := &recoveringPhoneProvider{}
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, provider)
	user := ts.CreateTestUser(t, "paired-login")
	_, err := ts.DB.Exec(`UPDATE users SET recovery_hardened = FALSE WHERE id = $1`, user.ID)
	require.NoError(t, err)

	seed, _ := enrollTOTP(t, ts, user)
	code, err := totp.GenerateCode(seed, time.Now())
	require.NoError(t, err)
	start := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
		"password": testPassword, "mfa_code": code, "phone": "+12025550160", "route": "text",
		"consent_version": ts.Config.PhoneMFA.ConsentVersion, "consented": true,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusCreated, start.Code, start.Body.String())
	var enrollment struct {
		ID string `json:"enrollment_id"`
	}
	testhelpers.ParseJSON(t, start, &enrollment)
	require.NotEmpty(t, enrollment.ID)
	verified := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{
		"enrollment_id": enrollment.ID, "code": "654321",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())

	_, err = ts.DB.Exec(`UPDATE users SET mfa_methods='{totp,email,sms}' WHERE id=$1`, user.ID)
	require.NoError(t, err)
	enabledKey := fmt.Sprintf(redisEmailSMSEnabled, user.ID)
	require.NoError(t, ts.Redis.Set(t.Context(), enabledKey, "1", 0).Err())
	return ts, user, seed
}

func TestEmailPhoneHardenedLogin(t *testing.T) {
	ts, user, seed := pairedAccount(t)
	enabledKey := fmt.Sprintf(redisEmailSMSEnabled, user.ID)
	_, err := ts.DB.Exec(`UPDATE users SET email_phone_hardened=TRUE,email_phone_revision=1,recovery_hardened=TRUE WHERE id=$1`, user.ID)
	require.NoError(t, err)
	login := func() deliveryChallenge {
		t.Helper()
		resp := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": user.Email, "password": testPassword}, nil)
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		var challenge deliveryChallenge
		testhelpers.ParseJSON(t, resp, &challenge)
		require.NotEmpty(t, challenge.Token)
		require.Contains(t, challenge.Methods, "email_phone")
		require.Contains(t, challenge.Methods, "totp")
		require.NotContains(t, challenge.Methods, "email")
		require.NotContains(t, challenge.Methods, "sms")
		require.NotEmpty(t, challenge.Phone)
		return challenge
	}
	ch := login()
	send := func() int {
		return ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]any{"mfa_challenge_token": ch.Token, "route": "text"}, nil).Code
	}
	assert.Equal(t, http.StatusUnauthorized, send())
	verify := func(method, value string, want int) map[string]any {
		t.Helper()
		resp := ts.DoRequest(http.MethodPost, urlMFAVerify, map[string]any{"mfa_challenge_token": ch.Token, "method": method, "code": value}, nil)
		require.Equal(t, want, resp.Code, resp.Body.String())
		var body map[string]any
		testhelpers.ParseJSON(t, resp, &body)
		return body
	}
	emailStage := func() {
		t.Helper()
		seedPairedEmailCode(t, ts, ch.Token)
		partial := verify("email_phone", "123456", http.StatusOK)
		require.Equal(t, map[string]any{"mfa_required": true, "next_method": "sms"}, partial)
	}
	verify("email", "123456", http.StatusUnauthorized)
	emailStage()
	var pref string
	require.NoError(t, ts.DB.QueryRow(`SELECT COALESCE(last_login_mfa_method,'') FROM users WHERE id=$1`, user.ID).Scan(&pref))
	assert.Empty(t, pref)
	require.Equal(t, http.StatusAccepted, send())
	require.NotEmpty(t, verify("sms", "654321", http.StatusOK)["access_token"])
	assert.Equal(t, http.StatusUnauthorized, send())
	// Start a clean test rate-limit window and make a fresh authenticator proof.
	require.NoError(t, redistest.Reset(t.Context(), ts.Redis))
	require.NoError(t, ts.Redis.Set(t.Context(), enabledKey, "1", 0).Err())
	ch = login()
	require.Equal(t, "email_phone", ch.Default)
	emailStage()
	alt, err := totp.GenerateCode(seed, time.Now().Add(30*time.Second))
	require.NoError(t, err)
	require.NotEmpty(t, verify("totp", alt, http.StatusOK)["access_token"])
	assert.Equal(t, http.StatusUnauthorized, send())
	ch = login()
	require.Equal(t, "totp", ch.Default)
	emailStage()
	_, err = ts.DB.Exec(`UPDATE users SET email_phone_revision=email_phone_revision+1 WHERE id=$1`, user.ID)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, send())
}

func TestEmailPhoneSettings(t *testing.T) {
	for _, mode := range []string{"enable", "disable", "disable_preserving_recovery", "remove", "paired_remove", "legacy_lower", "restrict_email", "restrict_sms", "withdraw_phone"} {
		t.Run(mode, func(t *testing.T) {
			checkEmailPhoneSettings(t, mode)
		})
	}
}

func checkEmailPhoneSettings(t *testing.T, mode string) {
	t.Helper()
	ts, user, seed := pairedAccount(t)
	active := mode != "enable" && mode != "remove"
	priorRecovery := active && mode != "disable"
	if active {
		_, err := ts.DB.Exec(`UPDATE users SET email_phone_hardened=TRUE,email_phone_revision=1,recovery_hardened=$2 WHERE id=$1`, user.ID, priorRecovery)
		require.NoError(t, err)
	}
	code, err := totp.GenerateCode(seed, time.Now().Add(30*time.Second))
	require.NoError(t, err)
	path, verb, want := urlRecoveryHardened, http.MethodPut, http.StatusOK
	body := map[string]any{"password": testPassword, "mfa_code": code}
	switch mode {
	case "remove", "paired_remove":
		path, verb = urlEmailSmsDisable, http.MethodPost
		body["method"] = "email"
		if active {
			want = http.StatusConflict
		}
	case "restrict_email", "restrict_sms":
		path, want = urlRecoveryOnly, http.StatusConflict
		body["methods"] = []string{strings.TrimPrefix(mode, "restrict_")}
	case "withdraw_phone":
		path, verb, want = "/api/v1/mfa/phone/disable", http.MethodPost, http.StatusConflict
	case "legacy_lower":
		body["enabled"] = false
		want = http.StatusConflict
	default:
		body["scope"] = "email_phone"
		body["enabled"] = !active
	}
	resp := ts.DoRequest(verb, path, body, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, want, resp.Code, resp.Body.String())
	status := ts.DoRequest(http.MethodGet, "/api/v1/mfa/status", nil, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, status.Code, status.Body.String())
	var state map[string]any
	testhelpers.ParseJSON(t, status, &state)
	paired := mode == "enable" || (active && want == http.StatusConflict)
	assert.Equal(t, paired, state["email_phone_hardened"])
	assert.Equal(t, paired || priorRecovery, state["recovery_hardened"])
	var stored bool
	require.NoError(t, ts.DB.QueryRow(`SELECT recovery_hardened FROM users WHERE id=$1`, user.ID).Scan(&stored))
	assert.Equal(t, priorRecovery, stored)
	if body["scope"] == "email_phone" {
		var policy map[string]bool
		testhelpers.ParseJSON(t, resp, &policy)
		assert.Equal(t, paired || priorRecovery, policy["recovery_hardened"])
	}
	assert.Equal(t, mode != "remove", state["email_mfa_enabled"])
	assert.Contains(t, state["methods"], "sms")
	if mode == "remove" {
		assert.NotContains(t, state["methods"], "email")
	}
}

func TestEmailPhoneSettingsRequireBothFactorsAndProof(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "pair-settings-missing")
	seed, _ := enrollTOTP(t, ts, user)
	headers := testhelpers.AuthHeaders(user.AccessToken)
	code, err := totp.GenerateCode(seed, time.Now())
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		body map[string]any
		want int
	}{
		{"missing selection", map[string]any{"scope": "email_phone"}, http.StatusBadRequest},
		{"missing proof", map[string]any{"scope": "email_phone", "enabled": true}, http.StatusForbidden},
		{"no enrolled delivery factors", map[string]any{"scope": "email_phone", "enabled": true, "password": testPassword, "mfa_code": code}, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := ts.DoRequest(http.MethodPut, urlRecoveryHardened, tc.body, headers)
			require.Equal(t, tc.want, resp.Code, resp.Body.String())
			var paired bool
			require.NoError(t, ts.DB.QueryRow(`SELECT email_phone_hardened FROM users WHERE id=$1`, user.ID).Scan(&paired))
			assert.False(t, paired)
		})
	}
}

func TestEmailPhoneChallengeRetainsAttemptsAndDoesNotReuseEmail(t *testing.T) {
	ts, user, _ := pairedAccount(t)
	_, err := ts.DB.Exec(`UPDATE users SET email_phone_hardened=TRUE,email_phone_revision=1,recovery_hardened=TRUE WHERE id=$1`, user.ID)
	require.NoError(t, err)
	resp := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": user.Email, "password": testPassword}, nil)
	require.Equal(t, http.StatusOK, resp.Code)
	var ch deliveryChallenge
	testhelpers.ParseJSON(t, resp, &ch)
	require.Contains(t, ch.Methods, "email_phone")
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(ch.Token, ".")[1])
	require.NoError(t, err)
	var claims struct {
		JTI string `json:"jti"`
	}
	require.NoError(t, json.Unmarshal(payload, &claims))
	require.NotEmpty(t, claims.JTI)
	submit := func(code string, want int) {
		t.Helper()
		result := ts.DoRequest(http.MethodPost, urlMFAVerify, map[string]any{"method": "email_phone", "mfa_challenge_token": ch.Token, "code": code}, nil)
		require.Equal(t, want, result.Code, result.Body.String())
		require.Empty(t, result.Result().Cookies())
		assert.NotContains(t, result.Body.String(), "access_token")
	}
	pending := "mfa_email_login:" + claims.JTI
	require.NoError(t, ts.Redis.Set(t.Context(), pending, "123456", time.Minute).Err())
	submit("000000", http.StatusForbidden)
	submit("123456", http.StatusOK)
	submit("123456", http.StatusBadRequest)
	require.NoError(t, ts.Redis.Set(t.Context(), pending, "234567", time.Minute).Err())
	submit("234567", http.StatusUnauthorized)
	_, err = ts.DB.Exec(`UPDATE users SET email_phone_hardened=FALSE,email_phone_revision=2 WHERE id=$1`, user.ID)
	require.NoError(t, err)
	submit("234567", http.StatusUnauthorized)
}

func TestEmailPhoneUnavailablePairRetainsOtherSignInOptions(t *testing.T) {
	ts, user, _ := pairedAccount(t)
	_, err := ts.DB.Exec(`UPDATE users SET email_phone_hardened=TRUE, recovery_hardened=TRUE, last_login_mfa_method='email_phone' WHERE id=$1`, user.ID)
	require.NoError(t, err)
	require.NoError(t, ts.Redis.Del(t.Context(), fmt.Sprintf(redisEmailSMSEnabled, user.ID)).Err())
	resp := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": user.Email, "password": testPassword}, nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var ch deliveryChallenge
	testhelpers.ParseJSON(t, resp, &ch)
	require.NotEmpty(t, ch.Token)
	assert.Contains(t, ch.Methods, "totp")
	assert.NotContains(t, ch.Methods, "email_phone")
	assert.NotContains(t, ch.Methods, "email")
	assert.NotContains(t, ch.Methods, "sms")
	assert.NotEqual(t, "email_phone", ch.Default)
}

func seedPairedEmailCode(t *testing.T, ts *testhelpers.TestServer, token string) {
	t.Helper()
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	require.NoError(t, err)
	var claims struct {
		JTI string `json:"jti"`
	}
	require.NoError(t, json.Unmarshal(payload, &claims))
	require.NotEmpty(t, claims.JTI)
	require.NoError(t, ts.Redis.Set(t.Context(), "mfa_email_login:"+claims.JTI, "123456", time.Minute).Err())
}

func TestEmailPhoneOnlySignInRefresh(t *testing.T) {
	ts, user, _ := pairedAccount(t)
	_, err := ts.DB.Exec(`UPDATE users SET recovery_only_methods='{totp}',email_phone_hardened=TRUE,mfa_enabled_at=NOW() WHERE id=$1`, user.ID)
	require.NoError(t, err)
	login := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": user.Email, "password": testPassword}, nil)
	require.Equal(t, http.StatusOK, login.Code, login.Body.String())
	var ch deliveryChallenge
	testhelpers.ParseJSON(t, login, &ch)
	require.Contains(t, ch.Methods, "email_phone")
	require.NotContains(t, ch.Methods, "totp")
	seedPairedEmailCode(t, ts, ch.Token)
	verify := func(method, code string) map[string]any {
		t.Helper()
		response := ts.DoRequest(http.MethodPost, urlMFAVerify, map[string]any{"mfa_challenge_token": ch.Token, "method": method, "code": code}, nil)
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		var body map[string]any
		testhelpers.ParseJSON(t, response, &body)
		return body
	}
	require.Equal(t, "sms", verify("email_phone", "123456")["next_method"])
	send := ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]any{"mfa_challenge_token": ch.Token, "route": "text"}, nil)
	require.Equal(t, http.StatusAccepted, send.Code, send.Body.String())
	refresh, ok := verify("sms", "654321")["refresh_token"].(string)
	require.True(t, ok)
	require.NotEmpty(t, refresh)
	result := ts.DoRequest(http.MethodPost, "/api/v1/auth/refresh", nil, http.Header{"X-Refresh-Token": {refresh}})
	require.Equal(t, http.StatusOK, result.Code, result.Body.String())
}

// pairedStepUp returns fresh step-up credentials plus extra body fields.
// Clearing last_used_step stands in for the wait between two codes.
func pairedStepUp(t *testing.T, ts *testhelpers.TestServer, userID, seed string, extra map[string]any) map[string]any {
	t.Helper()
	_, err := ts.DB.Exec(`UPDATE user_mfa_totp SET last_used_step=NULL WHERE user_id=$1`, userID)
	require.NoError(t, err)
	code, err := totp.GenerateCode(seed, time.Now())
	require.NoError(t, err)
	body := map[string]any{"password": testPassword, "mfa_code": code}
	maps.Copy(body, extra)
	return body
}

// Paired email also needs the phone, so a paired account must keep an
// authenticator app or security key for sign-in in case phone delivery stops.
func TestEmailPhonePairKeepsAnIndependentSignInFactor(t *testing.T) {
	ts, user, seed := pairedAccount(t)
	headers := testhelpers.AuthHeaders(user.AccessToken)
	pair := func(enabled bool) int {
		return ts.DoRequest(http.MethodPut, "/api/v1/mfa/recovery-hardened", pairedStepUp(t, ts, user.ID, seed,
			map[string]any{"scope": "email_phone", "enabled": enabled}), headers).Code
	}
	reserve := func(methods ...string) int {
		return ts.DoRequest(http.MethodPut, "/api/v1/mfa/recovery-only", pairedStepUp(t, ts, user.ID, seed,
			map[string]any{"methods": methods}), headers).Code
	}

	require.Equal(t, http.StatusOK, reserve("totp"), "unpaired email signs in without the phone")
	require.Equal(t, http.StatusBadRequest, pair(true), "pairing with the only authenticator reserved")
	require.Equal(t, http.StatusOK, reserve())
	require.Equal(t, http.StatusOK, pair(true))
	require.Equal(t, http.StatusConflict, reserve("totp"), "reserving the only authenticator while paired")

	// A second factor makes the reservation safe, until that factor is removed.
	_, err := ts.DB.Exec(`INSERT INTO user_mfa_webauthn (user_id, credential_id, public_key, credential_name)
		VALUES ($1, $2, $3, 'key')`, user.ID, []byte("pair-key"), []byte("public-key"))
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE users SET mfa_methods='{totp,webauthn,email,sms}' WHERE id=$1`, user.ID)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, reserve("totp"))
	var keyID string
	require.NoError(t, ts.DB.QueryRow(`SELECT id FROM user_mfa_webauthn WHERE user_id=$1`, user.ID).Scan(&keyID))
	remove := ts.DoRequest(http.MethodDelete, "/api/v1/mfa/webauthn/credentials/"+keyID, pairedStepUp(t, ts, user.ID, seed, nil), headers)
	require.Equal(t, http.StatusConflict, remove.Code, remove.Body.String())
	var keys int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_webauthn WHERE user_id=$1`, user.ID).Scan(&keys))
	require.Equal(t, 1, keys, "the refused removal must roll back")

	require.Equal(t, http.StatusOK, pair(false), "turning pairing off stays available")
	removeKey := func() int {
		return ts.DoRequest(http.MethodDelete, "/api/v1/mfa/webauthn/credentials/"+keyID, pairedStepUp(t, ts, user.ID, seed, nil), headers).Code
	}
	require.Equal(t, http.StatusOK, removeKey(), "unpaired, a reserved authenticator may be the last one")

	// Paired again, a removal passes while an unreserved authenticator remains.
	require.Equal(t, http.StatusOK, reserve())
	require.NoError(t, ts.DB.QueryRow(`INSERT INTO user_mfa_webauthn (user_id, credential_id, public_key, credential_name)
		VALUES ($1, $2, $3, 'key') RETURNING id`, user.ID, []byte("pair-key"), []byte("public-key")).Scan(&keyID))
	require.Equal(t, http.StatusOK, pair(true))
	require.Equal(t, http.StatusOK, removeKey(), "an unreserved authenticator remains")
}
