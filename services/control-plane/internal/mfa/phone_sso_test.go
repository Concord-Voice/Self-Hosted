package mfa_test

import (
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Start at the SSO adapter's authenticated provider callback boundary; all
// subsequent delivery, verification, and session/link effects use the router.
func TestPhoneSSOLoginAndIdentityLink(t *testing.T) {
	provider := &recordingPhoneProvider{}
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, provider)
	user := ts.CreateTestUser(t, "phonesso")
	_, err := ts.DB.Exec(`UPDATE users SET recovery_hardened=FALSE WHERE id=$1`, user.ID)
	require.NoError(t, err)
	seed, _ := enrollTOTP(t, ts, user)
	code, err := totp.GenerateCode(seed, time.Now())
	require.NoError(t, err)
	headers := testhelpers.AuthHeaders(user.AccessToken)
	start := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
		"password": testPassword, "mfa_code": code, "phone": "+12025550160", "route": "text",
		"consent_version": ts.Config.PhoneMFA.ConsentVersion, "consented": true,
	}, headers)
	require.Equal(t, http.StatusCreated, start.Code, start.Body.String())
	var enrollment struct {
		ID string `json:"enrollment_id"`
	}
	testhelpers.ParseJSON(t, start, &enrollment)
	answer := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{"enrollment_id": enrollment.ID, "code": "321098"}, headers)
	require.Equal(t, http.StatusOK, answer.Code, answer.Body.String())

	log := logger.NewWithWriter(io.Discard)
	ring, err := mfa.ParseKeyring(ts.Config.MFAEncryptionKey, ts.Config.MFAEncryptionKeyVersion, "")
	require.NoError(t, err)
	checker := mfa.NewHandler(ts.DB, ts.Redis, log, ring, testhelpers.TestJWTSecret, nil, "test")
	checker.SetPhoneOperations(phoneReplica(t, ts, provider))
	adapter := auth.NewHandler(ts.DB, ts.Redis, log, testhelpers.TestJWTSecret, nil)
	adapter.SetMFAChecker(checker)
	finish := func(token string) {
		t.Helper()
		send := ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]any{"mfa_challenge_token": token, "route": "text"}, nil)
		require.Equal(t, http.StatusAccepted, send.Code, send.Body.String())
		input := map[string]any{"mfa_challenge_token": token, "method": "sms", "code": "321098"}
		var receipt map[string]any
		testhelpers.ParseJSON(t, send, &receipt)
		require.Equal(t, true, receipt["sent"])
		require.Equal(t, false, receipt["resend_exhausted"])
		require.Len(t, receipt, 4, "the accepted challenge receipt must not disclose destination or provider state")
		retryAfter, ok := receipt["retry_after"].(string)
		require.True(t, ok)
		expiresAt, ok := receipt["expires_at"].(string)
		require.True(t, ok)
		retry, err := time.Parse(time.RFC3339Nano, retryAfter)
		require.NoError(t, err)
		expires, err := time.Parse(time.RFC3339Nano, expiresAt)
		require.NoError(t, err)
		assert.True(t, retry.Before(expires))
		verify := ts.DoRequest(http.MethodPost, urlMFAVerify, input, nil)
		require.Equal(t, http.StatusOK, verify.Code)
		var session struct {
			Token string `json:"access_token"`
		}
		testhelpers.ParseJSON(t, verify, &session)
		require.NotEmpty(t, session.Token)
		require.NotEqual(t, http.StatusOK, ts.DoRequest(http.MethodPost, urlMFAVerify, input, nil).Code)
	}
	token, methods, _, _, phone, required, err := adapter.IssueMFAChallenge(t.Context(), user.ID)
	require.NoError(t, err)
	require.True(t, required)
	require.Contains(t, methods, "sms")
	require.NotNil(t, phone)
	require.Equal(t, "+*******0160", phone.MaskedDestination)
	require.Equal(t, []string{"text"}, phone.Routes)
	finish(token)
	identity := auth.SSOIdentityLink{Provider: "google", ProviderUserID: "phone-sso-fixture", ProviderEmail: user.Email}
	link, err := adapter.PrepareSSOLink(t.Context(), user.ID, fixturePhoneEpoch(t, ts, user.ID), identity)
	require.NoError(t, err)
	require.NotNil(t, link)
	require.Contains(t, link.Methods, "sms")
	require.NotNil(t, link.Phone)
	require.Equal(t, "+*******0160", link.Phone.MaskedDestination)
	require.Equal(t, []string{"text"}, link.Phone.Routes)
	finish(link.Token)
	var linked int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_sso_identities WHERE user_id=$1 AND provider=$2 AND provider_user_id=$3`,
		user.ID, identity.Provider, identity.ProviderUserID).Scan(&linked))
	require.Equal(t, 1, linked)
	starts, checks := provider.callCounts()
	require.Equal(t, 3, starts)
	require.Equal(t, 3, checks)
}
