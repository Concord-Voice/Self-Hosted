package mfa_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPhoneDestinationPriorityPreservesVerifiedOwner ensures an unverified
// candidate cannot block the enabled owner from using their phone factor.
func TestPhoneDestinationPriorityPreservesVerifiedOwner(t *testing.T) {
	t.Run("owner can still start sign-in", func(t *testing.T) {
		ts, provider, owner, _, _ := phoneRecoveryFixture(t, nil)
		refuseOtherAccountPhoneEnrollment(t, ts, provider)

		login := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{
			"email": owner.Email, "password": testPassword,
		}, nil)
		require.Equal(t, http.StatusOK, login.Code, login.Body.String())
		var body struct {
			Token string `json:"mfa_challenge_token"`
		}
		testhelpers.ParseJSON(t, login, &body)
		require.NotEmpty(t, body.Token)

		sent := ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]string{
			"mfa_challenge_token": body.Token, "route": "text",
		}, nil)
		require.Equal(t, http.StatusAccepted, sent.Code, sent.Body.String())
	})

	t.Run("owner can still start hardened recovery", func(t *testing.T) {
		ts, provider, _, _, recoveryChallenge := phoneRecoveryFixture(t, nil)
		refuseOtherAccountPhoneEnrollment(t, ts, provider)

		sent := ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
			"mfa_challenge_token": recoveryChallenge, "route": "text",
		}, nil)
		require.Equal(t, http.StatusAccepted, sent.Code, sent.Body.String())
	})
}

func refuseOtherAccountPhoneEnrollment(t *testing.T, server *testhelpers.TestServer, provider *recordingPhoneProvider) {
	t.Helper()
	candidate := server.CreateTestUser(t, "phone616_priority_candidate")
	candidateSecret, _ := enrollTOTP(t, server, candidate)

	startsBefore, _ := provider.callCounts()
	conflict := server.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
		"password": testPassword, "mfa_code": phoneSettingsTOTPCode(t, candidateSecret),
		"phone": "+14155550123", "route": "text", "consent_version": "test-phone-consent-v1", "consented": true,
	}, testhelpers.AuthHeaders(candidate.AccessToken))
	require.Equal(t, http.StatusConflict, conflict.Code, conflict.Body.String())
	assert.JSONEq(t, `{"error":"Phone verification is already in progress"}`, conflict.Body.String())

	startsAfter, _ := provider.callCounts()
	assert.Equal(t, startsBefore, startsAfter, "a refused candidate must not send through the provider")
	charged, err := server.Redis.Exists(context.Background(), "mfa:{phone-budget}:send:account:"+candidate.ID).Result()
	require.NoError(t, err)
	assert.Zero(t, charged, "a refused candidate must not spend its send budget")
}
