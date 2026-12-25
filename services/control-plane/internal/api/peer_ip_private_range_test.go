package api_test

// Client-IP provenance regression for a client that sits INSIDE a private
// range. Production pins TRUSTED_PROXY_CIDRS to the exact reverse-proxy peer,
// so a client from 10.0.0.0/8 that is not that peer is untrusted: the
// X-Forwarded-For / X-Real-IP it sends must not choose the address its auth
// failures are counted against. Each case drives the full router with a wrong
// credential and asserts the failure is keyed to the client's own address and
// to nothing derived from the claimed one.
//
// Mutant killed: a trusted-proxy allowlist that covers the whole private range
// (for example 10.0.0.0/8) instead of the exact proxy peer.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

const (
	privateRangeClientIP = "10.20.30.40"
	// privateRangeProxyCIDR is the trusted-proxy allowlist under test. The
	// vacuity check swaps it for "10.0.0.0/8" and expects every case to fail.
	privateRangeProxyCIDR = "172.19.0.1/32"
	privateRangeWrongPass = "WrongPassword999!" //nolint:gosec // G101 false positive: test credential
	privateRangeUserPass  = "TestPassword123!"  //nolint:gosec // G101 false positive: test credential
)

func enrollTOTPForLogin(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser) {
	t.Helper()
	auth := testhelpers.AuthHeaders(user.AccessToken)
	w := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/setup", map[string]string{"password": privateRangeUserPass}, auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var setup map[string]interface{}
	testhelpers.ParseJSON(t, w, &setup)
	secret, ok := setup["secret"].(string)
	require.True(t, ok)

	// Previous step's code: verify-setup records the step it accepts, so the
	// current step is reserved for later use. One retry covers a step boundary.
	verify := func() int {
		code, err := totp.GenerateCodeCustom(secret, time.Now().Add(-30*time.Second), totp.ValidateOpts{
			Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
		require.NoError(t, err)
		return ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/verify-setup", map[string]string{"code": code}, auth).Code
	}
	if verify() == http.StatusForbidden {
		require.Equal(t, http.StatusOK, verify())
	}
	w = ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/confirm-setup", nil, auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

type privateRangeCase struct {
	name   string
	status int
	run    func(t *testing.T, ts *testhelpers.TestServer) int
}

func privateRangeCases() []privateRangeCase {
	spoof := testhelpers.WithSpoofedForwarding
	post := func(ts *testhelpers.TestServer, path string, body interface{}, h http.Header) int {
		return ts.DoRequest(http.MethodPost, path, body, h).Code
	}
	return []privateRangeCase{
		{"login", http.StatusUnauthorized, func(t *testing.T, ts *testhelpers.TestServer) int {
			user := ts.CreateTestUser(t, "prlogin")
			return post(ts, "/api/v1/auth/login",
				map[string]string{"email": user.Email, "password": privateRangeWrongPass}, spoof(nil))
		}},
		{"recovery verify-code", http.StatusUnauthorized, func(t *testing.T, ts *testhelpers.TestServer) int {
			user := ts.CreateTestUser(t, "prrecovery")
			sum := sha256.Sum256([]byte("123456"))
			rec, err := json.Marshal(map[string]interface{}{"code_hash": hex.EncodeToString(sum[:]), "user_id": user.ID, "attempts": 0})
			require.NoError(t, err)
			require.NoError(t, ts.Redis.Set(context.Background(), "recovery_code:"+user.Email, rec, 10*time.Minute).Err())
			return post(ts, "/api/v1/auth/recovery/verify-code",
				map[string]string{"email": user.Email, "code": "000000"}, spoof(nil))
		}},
		{"recovery reset-password", http.StatusUnauthorized, func(_ *testing.T, ts *testhelpers.TestServer) int {
			_, priv, salt := testhelpers.E2EETestKeys()
			return post(ts, "/api/v1/auth/recovery/reset-password", map[string]string{ //nolint:gosec // G101 false positive: test fixture
				"recovery_token":      "not-a-valid-recovery-token",
				"new_password":        "NewSecurePassword123!",
				"wrapped_private_key": priv,
				"key_derivation_salt": salt,
				"key_derivation_alg":  "argon2id",
			}, spoof(nil))
		}},
		{"mfa verify", http.StatusForbidden, func(t *testing.T, ts *testhelpers.TestServer) int {
			user := ts.CreateTestUser(t, "prmfa")
			enrollTOTPForLogin(t, ts, user)
			w := ts.DoRequest(http.MethodPost, "/api/v1/auth/login",
				map[string]string{"email": user.Email, "password": privateRangeUserPass}, nil)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var body map[string]interface{}
			testhelpers.ParseJSON(t, w, &body)
			challenge, ok := body["mfa_challenge_token"].(string)
			require.True(t, ok, "login must return an MFA challenge: %v", body)
			return post(ts, "/api/v1/auth/mfa/verify",
				map[string]string{"mfa_challenge_token": challenge, "method": "totp", "code": "000000"}, spoof(nil))
		}},
		{"step-up password", http.StatusForbidden, func(t *testing.T, ts *testhelpers.TestServer) int {
			user := ts.CreateTestUser(t, "prstepup")
			return post(ts, "/api/v1/auth/step-up/password",
				map[string]string{"current_password": "wrong-password", "purpose": "dm.clear"},
				spoof(testhelpers.AuthHeaders(user.AccessToken)))
		}},
		{"keys reveal", http.StatusForbidden, func(t *testing.T, ts *testhelpers.TestServer) int {
			user := ts.CreateTestUser(t, "prreveal")
			renewed := testhelpers.AuthHeaders(ts.RenewedAccessToken(t, user.ID))
			return post(ts, "/api/v1/users/me/keys/reveal",
				map[string]string{"current_password": privateRangeWrongPass}, spoof(renewed))
		}},
	}
}

func TestAuthFailures_PrivateRangeClientSpoofedForwardingKeysClient(t *testing.T) {
	for _, tc := range privateRangeCases() {
		t.Run(tc.name, func(t *testing.T) {
			ts := testhelpers.SetupTestServer(t)
			ts.UseExactTrustedProxy(t, privateRangeClientIP, privateRangeProxyCIDR)
			require.Equal(t, tc.status, tc.run(t, ts))
			testhelpers.RequireAuthFailureKeyedToPeer(t, ts.Redis, privateRangeClientIP)
		})
	}
}
