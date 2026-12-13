package mfa_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recoveringPhoneProvider models the ordinary operational failure mode: a
// provider initially cannot start a verification, then becomes available again.
// It stays entirely in-process, like the production test provider.
type recoveringPhoneProvider struct {
	mu        sync.Mutex
	failStart bool
}

func (p *recoveringPhoneProvider) Start(_ context.Context, req phoneverify.StartRequest) (phoneverify.Verification, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failStart {
		return phoneverify.Verification{}, errors.New("provider temporarily unavailable")
	}
	return phoneverify.Verification{SID: "VE0123456789abcdef0123456789abcdef", Status: phoneverify.StatusPending, Channel: req.Channel}, nil
}

func (p *recoveringPhoneProvider) Check(_ context.Context, _ phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	return phoneverify.CheckResult{Status: phoneverify.StatusApproved}, nil
}

func (p *recoveringPhoneProvider) recover() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failStart = false
}

func (p *recoveringPhoneProvider) becomeUnavailable() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failStart = true
}

func TestPhoneSigninContractLoginVisibilityAndProviderRecovery(t *testing.T) {
	provider := &recoveringPhoneProvider{}
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, provider)
	user := ts.CreateTestUser(t, "phone-signin-contract")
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

	login := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": user.Email, "password": testPassword}, nil)
	require.Equal(t, http.StatusOK, login.Code, login.Body.String())
	var challenge struct {
		Token   string   `json:"mfa_challenge_token"`
		Methods []string `json:"methods"`
	}
	testhelpers.ParseJSON(t, login, &challenge)
	require.NotEmpty(t, challenge.Token, "an enrolled phone must require a challenge")
	assert.Contains(t, challenge.Methods, "sms", "the public sign-in response must expose the usable phone factor")
	provider.becomeUnavailable()

	t.Run("denies malformed and unavailable sends without completing login", func(t *testing.T) {
		malformed := ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]any{
			"mfa_challenge_token": challenge.Token,
		}, nil)
		assert.Equal(t, http.StatusBadRequest, malformed.Code, malformed.Body.String())

		unavailable := ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]any{
			"mfa_challenge_token": challenge.Token, "route": "text",
		}, nil)
		assert.Equal(t, http.StatusServiceUnavailable, unavailable.Code, unavailable.Body.String())
		assert.NotContains(t, unavailable.Body.String(), "access_token")
		// The source budget is deliberately shared across accounts. Reset this
		// isolated test Redis before modeling service recovery on a new ceremony.
		require.NoError(t, redistest.Reset(t.Context(), ts.Redis))
	})

	t.Run("recovers and completes only after a verified proof", func(t *testing.T) {
		provider.recover()
		// A failed provider operation retains its destination fence. A subsequent
		// sign-in ceremony therefore uses an independently enrolled account,
		// which is exactly the public recovery path rather than a test-only reset.
		recoveryUser := ts.CreateTestUser(t, "phone-signin-recovery")
		_, err := ts.DB.Exec(`UPDATE users SET recovery_hardened = FALSE WHERE id = $1`, recoveryUser.ID)
		require.NoError(t, err)
		recoverySeed, _ := enrollTOTP(t, ts, recoveryUser)
		recoveryCode, err := totp.GenerateCode(recoverySeed, time.Now())
		require.NoError(t, err)
		recoveryStart := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
			"password": testPassword, "mfa_code": recoveryCode, "phone": "+12025550161", "route": "text",
			"consent_version": ts.Config.PhoneMFA.ConsentVersion, "consented": true,
		}, testhelpers.AuthHeaders(recoveryUser.AccessToken))
		require.Equal(t, http.StatusCreated, recoveryStart.Code, recoveryStart.Body.String())
		var recoveryEnrollment struct {
			ID string `json:"enrollment_id"`
		}
		testhelpers.ParseJSON(t, recoveryStart, &recoveryEnrollment)
		recoveryVerified := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{
			"enrollment_id": recoveryEnrollment.ID, "code": "654321",
		}, testhelpers.AuthHeaders(recoveryUser.AccessToken))
		require.Equal(t, http.StatusOK, recoveryVerified.Code, recoveryVerified.Body.String())

		freshLogin := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": recoveryUser.Email, "password": testPassword}, nil)
		require.Equal(t, http.StatusOK, freshLogin.Code, freshLogin.Body.String())
		var freshChallenge struct {
			Token string `json:"mfa_challenge_token"`
		}
		testhelpers.ParseJSON(t, freshLogin, &freshChallenge)
		require.NotEmpty(t, freshChallenge.Token)
		send := ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]any{
			"mfa_challenge_token": freshChallenge.Token, "route": "text",
		}, nil)
		require.Equal(t, http.StatusAccepted, send.Code, send.Body.String())

		missingCode := ts.DoRequest(http.MethodPost, urlMFAVerify, map[string]any{
			"mfa_challenge_token": freshChallenge.Token, "method": "sms",
		}, nil)
		assert.Equal(t, http.StatusBadRequest, missingCode.Code, missingCode.Body.String())

		complete := ts.DoRequest(http.MethodPost, urlMFAVerify, map[string]any{
			"mfa_challenge_token": freshChallenge.Token, "method": "sms", "code": "654321",
		}, nil)
		require.Equal(t, http.StatusOK, complete.Code, complete.Body.String())
		var session struct {
			AccessToken string `json:"access_token"`
		}
		testhelpers.ParseJSON(t, complete, &session)
		assert.NotEmpty(t, session.AccessToken)

		replay := ts.DoRequest(http.MethodPost, urlMFAVerify, map[string]any{
			"mfa_challenge_token": freshChallenge.Token, "method": "sms", "code": "654321",
		}, nil)
		assert.Equal(t, http.StatusUnauthorized, replay.Code, replay.Body.String())
	})
}
