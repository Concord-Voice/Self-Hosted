package mfa_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type toggleablePhoneProvider struct {
	mu     sync.Mutex
	starts int
	checks int
	status phoneverify.Status
	err    error
	// onCheck runs while the provider judges a code.
	onCheck func()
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
	if p.onCheck != nil {
		p.onCheck()
	}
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
// phone, sends a rotation code to that phone and returns its challenge and the
// refresh token of the session that sent it.
func sentPhoneRotation(t *testing.T, provider *toggleablePhoneProvider) (ts *testhelpers.TestServer, user testhelpers.TestUser, challengeID, session string) {
	t.Helper()
	host, port, roots, mailCode := captureVerificationEmail(t, false)
	ts = testhelpers.SetupTestServerWithPhoneVerificationProviderAndSMTP(t, provider, host, port, roots)
	user = ts.CreateTestUser(t, "totprotatephone")
	user.AccessToken, session = tokensOf(t, passwordLogin(ts, user))
	secret, _ := enrollTOTP(t, ts, user)
	user.AccessToken, session = tokensOf(t, refreshWith(ts, session))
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
		"password": testPassword, "method": "phone", "route": "text",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, send.Code, send.Body.String())
	var sendBody map[string]any
	testhelpers.ParseJSON(t, send, &sendBody)
	challengeID, ok = sendBody["challenge_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, challengeID)
	assert.NotEmpty(t, sendBody["operation_id"])
	assert.NotEmpty(t, sendBody["masked_phone"])
	return ts, user, challengeID, session
}

func TestTOTPRotate_PhoneRecovery_EndToEnd(t *testing.T) {
	// 1. Send phone rotation code
	provider := &toggleablePhoneProvider{status: phoneverify.StatusApproved}
	ts, user, challengeID, session := sentPhoneRotation(t, provider)

	// 2. A repeat within the cooldown is refused with a wait time. After it, the
	// resend goes to the same operation, so the challenge stays the same.
	resend := func() *httptest.ResponseRecorder {
		return ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", map[string]any{
			"password": testPassword, "method": "phone", "route": "text",
		}, testhelpers.AuthHeaders(user.AccessToken))
	}
	repeat := resend()
	require.Equal(t, http.StatusTooManyRequests, repeat.Code, repeat.Body.String())
	assert.NotEmpty(t, repeat.Header().Get("Retry-After"))
	_, err := ts.DB.Exec(`UPDATE phone_mfa_operations SET next_send_at = now() - interval '1 second' WHERE user_id = $1 AND purpose = 'mfa_upgrade'`, user.ID)
	require.NoError(t, err)
	repeat = resend()
	require.Equal(t, http.StatusOK, repeat.Code, repeat.Body.String())
	assert.Equal(t, challengeID, jsonBody(t, repeat)["challenge_id"])

	// The client refreshes its token here, which gives it a new sid.
	access, session := tokensOf(t, refreshWith(ts, session))

	checksBeforeWrongPW := provider.checkCount()

	// 3. Wrong password must fail before invoking provider Check
	wrongPW := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
		"password": "wrong-password", "method": "phone", "challenge_id": challengeID, "mfa_code": "123456",
	}, testhelpers.AuthHeaders(access))
	require.Equal(t, http.StatusForbidden, wrongPW.Code, wrongPW.Body.String())
	assert.Equal(t, checksBeforeWrongPW, provider.checkCount(), "wrong password must not trigger provider Check")

	// 4. Valid password with unapproved phone code fails closed
	provider.setStatus(phoneverify.StatusPending)
	pending := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
		"password": testPassword, "method": "phone", "challenge_id": challengeID, "mfa_code": "000000",
	}, testhelpers.AuthHeaders(access))
	require.Equal(t, http.StatusForbidden, pending.Code, pending.Body.String())

	// 5. Valid password with approved phone code succeeds
	provider.setStatus(phoneverify.StatusApproved)
	begin := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
		"password": testPassword, "method": "phone", "challenge_id": challengeID, "mfa_code": "123456",
	}, testhelpers.AuthHeaders(access))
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

	var held bool
	require.NoError(t, ts.DB.QueryRow(`SELECT EXISTS (SELECT 1 FROM phone_mfa_destination_claims WHERE safe_reuse_after > clock_timestamp())`).Scan(&held))
	assert.False(t, held, "a used code must free the number for the next one")

	// Both rotation routes charge the client address as every phone route does.
	for _, kind := range []string{"send", "check"} {
		prefix := "mfa:{phone-budget}:" + kind + ":"
		account, err := ts.Redis.Get(t.Context(), prefix+"account:"+user.ID).Int()
		require.NoError(t, err)
		sources, err := ts.Redis.Keys(t.Context(), prefix+"source:*").Result()
		require.NoError(t, err)
		require.Len(t, sources, 1)
		source, err := ts.Redis.Get(t.Context(), sources[0]).Int()
		require.NoError(t, err)
		assert.Equal(t, account, source, kind)
	}

	// 7. A second refresh, then complete the rotation with new secret's TOTP code
	newCode, err := totp.GenerateCodeCustom(newSecret, time.Now(), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	access, _ = tokensOf(t, refreshWith(ts, session))
	finish := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/finish", map[string]any{
		"rotation_id": rotationID, "code": newCode, "authenticator_name": "Phone Recovery App",
	}, testhelpers.AuthHeaders(access))
	require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())
}

// A provider outage is an outage, never "wrong code", and rotates nothing.
func TestTOTPRotate_PhoneProviderOutageIsUnavailable(t *testing.T) {
	provider := &toggleablePhoneProvider{status: phoneverify.StatusApproved}
	ts, user, challengeID, _ := sentPhoneRotation(t, provider)
	provider.mu.Lock()
	provider.err = errors.New("provider outage")
	provider.mu.Unlock()

	begin := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
		"password": testPassword, "method": "phone", "challenge_id": challengeID, "mfa_code": "123456",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusServiceUnavailable, begin.Code, begin.Body.String())
	exists, err := ts.Redis.Keys(t.Context(), "mfa_totp_rotate:"+user.ID+":*").Result()
	require.NoError(t, err)
	assert.Empty(t, exists)
}

// The provider judges a code once. When the rotation's own transaction refuses
// after an approval, the approval is still there for the retry, and when it
// expires unused it does not hold the number.
func TestTOTPRotate_PhoneApprovalSurvivesARefusal(t *testing.T) {
	provider := &toggleablePhoneProvider{status: phoneverify.StatusApproved}
	ts, user, challengeID, _ := sentPhoneRotation(t, provider)
	auth := testhelpers.AuthHeaders(user.AccessToken)
	exec := func(query string) {
		_, err := ts.DB.Exec(query, user.ID)
		require.NoError(t, err)
	}
	begin := func() *httptest.ResponseRecorder {
		return ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
			"password": testPassword, "method": "phone", "challenge_id": challengeID, "mfa_code": "123456",
		}, auth)
	}
	// A key registered while the provider answers changes what is required.
	provider.onCheck = func() {
		exec(`INSERT INTO user_mfa_webauthn (user_id, credential_id, credential_name, credential_type, public_key, sign_count)
			VALUES ($1, 'race-id', 'Owner key', 'public-key', 'race-key', 0)`)
	}
	refused := begin()
	require.Equal(t, http.StatusConflict, refused.Code, refused.Body.String())
	exec(`DELETE FROM user_mfa_webauthn WHERE user_id = $1`)
	checks := provider.checkCount()
	challengeKey := "mfa_totp_rotate_phone_challenge:" + user.ID
	challenge, err := ts.Redis.Get(t.Context(), challengeKey).Result()
	require.NoError(t, err)

	retried := begin()

	require.Equal(t, http.StatusOK, retried.Code, retried.Body.String())
	require.Equal(t, checks, provider.checkCount(), "the retry uses the saved approval")
	// With its challenge back, only the spent approval can refuse the replay.
	require.NoError(t, ts.Redis.Set(t.Context(), challengeKey, challenge, time.Minute).Err())
	replayed := begin()
	require.Equal(t, http.StatusForbidden, replayed.Code, "a used approval opens nothing: "+replayed.Body.String())
}

// A refused send leaves an old challenge behind. The send that then works gives
// it the operation's expiry, so the code is not refused while it is still good.
func TestTOTPRotate_PhoneChallengeLivesAsLongAsItsOperation(t *testing.T) {
	ts, user, challengeID, _ := sentPhoneRotation(t, &toggleablePhoneProvider{status: phoneverify.StatusApproved})
	key := "mfa_totp_rotate_phone_challenge:" + user.ID
	require.NoError(t, ts.Redis.Expire(t.Context(), key, 20*time.Second).Err())
	_, err := ts.DB.Exec(`UPDATE phone_mfa_operations SET next_send_at = now() - interval '1 second' WHERE user_id = $1 AND purpose = 'mfa_upgrade'`, user.ID)
	require.NoError(t, err)

	send := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", map[string]any{
		"password": testPassword, "method": "phone", "route": "text",
	}, testhelpers.AuthHeaders(user.AccessToken))

	require.Equal(t, http.StatusOK, send.Code, send.Body.String())
	var body map[string]any
	testhelpers.ParseJSON(t, send, &body)
	require.Equal(t, challengeID, body["challenge_id"])
	left, err := ts.Redis.TTL(t.Context(), key).Result()
	require.NoError(t, err)
	assert.InDelta(t, body["expires_in"], left.Seconds(), 5)
}

func TestTOTPRotate_ExpiredPhoneApprovalFreesTheNumber(t *testing.T) {
	ts, user, _, _ := sentPhoneRotation(t, &toggleablePhoneProvider{status: phoneverify.StatusApproved})
	for _, query := range []string{
		`UPDATE phone_mfa_challenges SET provider_state = 'approved', approved_at = now() WHERE operation_id IN (SELECT operation_id FROM phone_mfa_operations WHERE user_id = $1 AND purpose = 'mfa_upgrade')`,
		`UPDATE phone_mfa_operations SET state = 'approved', created_at = now() - interval '6 minutes', next_send_at = NULL,
			expires_at = now() - interval '1 second' WHERE user_id = $1 AND purpose = 'mfa_upgrade'`,
	} {
		_, err := ts.DB.Exec(query, user.ID)
		require.NoError(t, err)
	}
	_, err := mfa.CleanupExpiredPhoneMFA(t.Context(), ts.DB, 0)
	require.NoError(t, err)
	require.NoError(t, ts.Redis.Del(t.Context(), "mfa_totp_rotate_phone_challenge:"+user.ID).Err())

	send := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", map[string]any{
		"password": testPassword, "method": "phone", "route": "text",
	}, testhelpers.AuthHeaders(user.AccessToken))

	require.Equal(t, http.StatusOK, send.Code, send.Body.String())
}

// A phone kept for recovery only still approves a replacement, for the login
// that asked for the code and no other.
func TestTOTPRotate_RecoveryOnlyPhoneAndAnotherLogin(t *testing.T) {
	provider := &toggleablePhoneProvider{status: phoneverify.StatusApproved}
	ts, user, challengeID, _ := sentPhoneRotation(t, provider)
	_, err := ts.DB.Exec(`UPDATE users SET recovery_only_methods = '{sms}' WHERE id = $1`, user.ID)
	require.NoError(t, err)
	begin := func(access string) *httptest.ResponseRecorder {
		return ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
			"password": testPassword, "method": "phone", "challenge_id": challengeID, "mfa_code": "123456",
		}, testhelpers.AuthHeaders(access))
	}

	other := begin(ts.RenewedAccessToken(t, user.ID))
	require.Equal(t, http.StatusForbidden, other.Code, other.Body.String())
	own := begin(user.AccessToken)
	require.Equal(t, http.StatusOK, own.Code, own.Body.String())
}

// Only the code that the provider approved resumes a saved approval.
func TestTOTPRotate_PhoneApprovalResumesOnlyWithItsCode(t *testing.T) {
	provider := &toggleablePhoneProvider{status: phoneverify.StatusApproved}
	ts, user, challengeID, _ := sentPhoneRotation(t, provider)
	begin := func(code string) *httptest.ResponseRecorder {
		return ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
			"password": testPassword, "method": "phone", "challenge_id": challengeID, "mfa_code": code,
		}, testhelpers.AuthHeaders(user.AccessToken))
	}
	// A key registered while the provider answers changes what is required.
	provider.onCheck = func() {
		_, err := ts.DB.Exec(`INSERT INTO user_mfa_webauthn (user_id, credential_id, credential_name, credential_type, public_key, sign_count)
			VALUES ($1, 'resume-id', 'Owner key', 'public-key', 'resume-key', 0)`, user.ID)
		require.NoError(t, err)
	}
	refused := begin("123456")
	require.Equal(t, http.StatusConflict, refused.Code, refused.Body.String())
	_, err := ts.DB.Exec(`DELETE FROM user_mfa_webauthn WHERE user_id = $1`, user.ID)
	require.NoError(t, err)
	checks := provider.checkCount()

	other := begin("654321")
	require.Equal(t, http.StatusForbidden, other.Code, other.Body.String())
	same := begin("123456")
	require.Equal(t, http.StatusOK, same.Code, same.Body.String())
	require.Equal(t, checks, provider.checkCount())
}

// duringResendHook runs do just before a resend extends its challenge.
type duringResendHook struct {
	key string
	do  func()
}

func (duringResendHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (duringResendHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h duringResendHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		if len(args) > 1 && args[1] == h.key && (cmd.Name() == "pexpire" || cmd.Name() == "set" && !strings.Contains(fmt.Sprint(args...), "nx")) {
			h.do()
		}
		return next(ctx, cmd)
	}
}

// A resend extends the challenge and changes nothing else in it, whatever a
// begin did to it while the code went out.
func TestTOTPRotate_ResendKeepsWhatBeginDid(t *testing.T) {
	for _, refused := range []bool{false, true} {
		t.Run(fmt.Sprintf("begin refused=%v", refused), func(t *testing.T) {
			ts, user, challengeID, _ := sentPhoneRotation(t, &toggleablePhoneProvider{status: phoneverify.StatusApproved})
			_, err := ts.DB.Exec(`UPDATE phone_mfa_operations SET next_send_at = now() - interval '1 second' WHERE user_id = $1 AND purpose = 'mfa_upgrade'`, user.ID)
			require.NoError(t, err)
			begin := func() *httptest.ResponseRecorder {
				return ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/begin", map[string]any{
					"password": testPassword, "method": "phone", "challenge_id": challengeID, "mfa_code": "123456",
				}, testhelpers.AuthHeaders(user.AccessToken))
			}
			key, budget := "mfa_totp_rotate_phone_challenge:"+user.ID, "stepup:mfa_settings:"+user.ID
			var once sync.Once
			var during *httptest.ResponseRecorder
			ts.Redis.AddHook(duringResendHook{key, func() {
				once.Do(func() {
					if refused {
						ts.Redis.Set(context.Background(), budget, 5, time.Minute)
					}
					during = begin()
					ts.Redis.Del(context.Background(), budget)
				})
			}})
			resent := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/rotate/send-code", map[string]any{
				"password": testPassword, "method": "phone", "route": "text",
			}, testhelpers.AuthHeaders(user.AccessToken))
			require.Equal(t, http.StatusOK, resent.Code, resent.Body.String())
			require.NotNil(t, during)

			if !refused {
				require.Equal(t, http.StatusOK, during.Code, during.Body.String())
				require.Zero(t, ts.Redis.Exists(t.Context(), key).Val(), "a spent challenge stays spent")
				return
			}
			require.Equal(t, http.StatusTooManyRequests, during.Code, during.Body.String())
			again := begin()
			require.Equal(t, http.StatusOK, again.Code, again.Body.String())
		})
	}
}
