package mfa_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type toggleablePhoneProvider struct {
	mu     sync.Mutex
	starts int
	checks int
	status phoneverify.Status
	err    error
}

func (p *toggleablePhoneProvider) Start(_ context.Context, req phoneverify.StartRequest) (phoneverify.Verification, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.starts++
	return phoneverify.Verification{SID: "VE0123456789abcdef0123456789abcdef", Status: phoneverify.StatusPending, Channel: req.Channel}, nil
}

func (p *toggleablePhoneProvider) Check(_ context.Context, _ phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checks++
	if p.err != nil {
		return phoneverify.CheckResult{}, p.err
	}
	st := p.status
	if st == "" {
		st = phoneverify.StatusPending
	}
	return phoneverify.CheckResult{Status: st}, nil
}

func (p *toggleablePhoneProvider) setStatus(st phoneverify.Status) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status = st
}

func (p *toggleablePhoneProvider) checkCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.checks
}

func TestPhoneOperationsTOTPRotate_InvalidArgGuards(t *testing.T) {
	var p mfa.PhoneOperations
	_, err := p.StartTOTPRotate(t.Context(), mfa.PhoneTOTPRotateStart{})
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)

	_, err = p.ApproveTOTPRotate(t.Context(), mfa.PhoneTOTPRotateCheck{})
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)

	err = p.ConsumeTOTPRotateTx(t.Context(), nil, mfa.PhoneProof{}, "")
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
}

// sentPhoneRotation signs a user up with an authenticator app and a verified
// phone, sends a rotation code to that phone and returns its challenge.
func sentPhoneRotation(t *testing.T, provider *toggleablePhoneProvider) (*testhelpers.TestServer, testhelpers.TestUser, string) {
	t.Helper()
	host, port, roots, mailCode := captureVerificationEmail(t, false)
	ts := testhelpers.SetupTestServerWithPhoneVerificationProviderAndSMTP(t, provider, host, port, roots)
	user := ts.CreateTestUser(t, "totprotatephone")
	secret, _ := enrollTOTP(t, ts, user)
	totpCode, err := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)

	// Enroll and verify phone factor
	setup := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
		"password": testPassword, "mfa_code": totpCode,
		"phone": "+1 (415) 555-0199", "route": "text",
		"consent_version": "test-phone-consent-v1", "consented": true,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusCreated, setup.Code, setup.Body.String())
	var setupBody map[string]any
	testhelpers.ParseJSON(t, setup, &setupBody)
	enrollmentID, ok := setupBody["enrollment_id"].(string)
	require.True(t, ok)

	verifyPhone := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{
		"enrollment_id": enrollmentID, "code": "123456", "email_code": mailCode(),
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, verifyPhone.Code, verifyPhone.Body.String())

	// Send the phone rotation code
	send := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", map[string]any{
		"method": "phone", "route": "text",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, send.Code, send.Body.String())
	var sendBody map[string]any
	testhelpers.ParseJSON(t, send, &sendBody)
	challengeID, ok := sendBody["challenge_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, challengeID)
	assert.NotEmpty(t, sendBody["operation_id"])
	assert.NotEmpty(t, sendBody["masked_phone"])
	return ts, user, challengeID
}

func TestTOTPRotate_PhoneRecovery_EndToEnd(t *testing.T) {
	// 1. Send phone rotation code
	provider := &toggleablePhoneProvider{status: phoneverify.StatusApproved}
	ts, user, challengeID := sentPhoneRotation(t, provider)

	// 2. Immediate repeat send is refused while active/cooling down
	repeat := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", map[string]any{
		"method": "phone", "route": "text",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Contains(t, []int{http.StatusTooManyRequests, http.StatusServiceUnavailable}, repeat.Code, repeat.Body.String())
	if repeat.Code == http.StatusTooManyRequests {
		assert.NotEmpty(t, repeat.Header().Get("Retry-After"))
	}

	checksBeforeWrongPW := provider.checkCount()

	// 3. Wrong password must fail before invoking provider Check
	wrongPW := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
		"password": "wrong-password", "method": "phone", "challenge_id": challengeID, "mfa_code": "123456",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusForbidden, wrongPW.Code, wrongPW.Body.String())
	assert.Equal(t, checksBeforeWrongPW, provider.checkCount(), "wrong password must not trigger provider Check")

	// 4. Valid password with unapproved phone code fails closed
	provider.setStatus(phoneverify.StatusPending)
	pending := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
		"password": testPassword, "method": "phone", "challenge_id": challengeID, "mfa_code": "000000",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusForbidden, pending.Code, pending.Body.String())

	// 5. Valid password with approved phone code succeeds
	provider.setStatus(phoneverify.StatusApproved)
	begin := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
		"password": testPassword, "method": "phone", "challenge_id": challengeID, "mfa_code": "123456",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())
	var beginBody map[string]any
	testhelpers.ParseJSON(t, begin, &beginBody)
	rotationID, ok := beginBody["rotation_id"].(string)
	require.True(t, ok)
	newSecret, ok := beginBody["secret"].(string)
	require.True(t, ok)
	assert.NotEmpty(t, beginBody["otpauth_url"])

	// 6. Verify single-use consumption directly in DB and Redis (a 4th HTTP call
	// to /rotate/begin would trip the route's 3/min rate limiter).
	var opState string
	require.NoError(t, ts.DB.QueryRow(
		`SELECT state FROM phone_mfa_operations WHERE user_id = $1 AND purpose = 'mfa_upgrade' ORDER BY created_at DESC LIMIT 1`,
		user.ID,
	).Scan(&opState))
	assert.Equal(t, "consumed", opState)
	exists, err := ts.Redis.Exists(t.Context(), "mfa_totp_rotate_phone_challenge:"+user.ID).Result()
	require.NoError(t, err)
	assert.Zero(t, exists, "phone rotation challenge key must be deleted after consumption")

	// 7. Complete rotation with new secret's TOTP code
	newCode, err := totp.GenerateCodeCustom(newSecret, time.Now(), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	finish := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/finish", map[string]any{
		"rotation_id": rotationID, "code": newCode, "authenticator_name": "Phone Recovery App",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())
}

// A provider outage is an outage, never "wrong code", and rotates nothing.
func TestTOTPRotate_PhoneProviderOutageIsUnavailable(t *testing.T) {
	provider := &toggleablePhoneProvider{status: phoneverify.StatusApproved}
	ts, user, challengeID := sentPhoneRotation(t, provider)
	provider.mu.Lock()
	provider.err = errors.New("provider outage")
	provider.mu.Unlock()

	begin := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
		"password": testPassword, "method": "phone", "challenge_id": challengeID, "mfa_code": "123456",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusServiceUnavailable, begin.Code, begin.Body.String())
	exists, err := ts.Redis.Exists(t.Context(), "mfa_totp_rotate:"+user.ID).Result()
	require.NoError(t, err)
	assert.Zero(t, exists)
}
