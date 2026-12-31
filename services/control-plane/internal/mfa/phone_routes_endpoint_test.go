package mfa_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func captureVerificationEmail(t *testing.T, rejectFirst bool) (string, int, *x509.CertPool, func() string) {
	t.Helper()
	certServer := httptest.NewTLSServer(nil)
	certificate := certServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	mail := make(chan string, 1)
	go func() {
		connections := 1
		if rejectFirst {
			connections = 2
		}
		for attempt := 0; attempt < connections; attempt++ {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			func() {
				defer func() { _ = conn.Close() }()
				if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
					return
				}
				reader := bufio.NewReader(conn)
				write := func(line string) { _, _ = fmt.Fprintf(conn, "%s\r\n", line) }
				write("220 test ESMTP")
				for {
					line, readErr := reader.ReadString('\n')
					if readErr != nil {
						return
					}
					command := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(command, "EHLO"):
						write("250-localhost")
						write("250 STARTTLS")
					case command == "STARTTLS":
						write("220 Ready for TLS")
						secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
						if err := secure.Handshake(); err != nil {
							return
						}
						conn = secure
						reader = bufio.NewReader(secure)
					case strings.HasPrefix(command, "HELO"), strings.HasPrefix(command, "MAIL FROM:"), strings.HasPrefix(command, "RCPT TO:"):
						write("250 OK")
					case command == "DATA":
						write("354 continue")
						var body strings.Builder
						for {
							data, readErr := reader.ReadString('\n')
							if readErr != nil {
								return
							}
							if strings.TrimSpace(data) == "." {
								break
							}
							body.WriteString(data)
						}
						if rejectFirst && attempt == 0 {
							write("554 delivery rejected")
							return
						}
						mail <- body.String()
						write("250 OK")
					case command == "QUIT":
						write("221 bye")
						return
					default:
						write("250 OK")
					}
				}
			}()
		}
	}()
	host, portText, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portText)
	require.NoError(t, err)
	return host, port, roots, func() string {
		t.Helper()
		select {
		case body := <-mail:
			match := regexp.MustCompile(">([0-9]{6})</div>").FindStringSubmatch(body)
			require.Len(t, match, 2, "expected a delivered verification email")
			return match[1]
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for the verification email")
			return ""
		}
	}
}

type recordingPhoneProvider struct {
	mu     sync.Mutex
	starts []phoneverify.StartRequest
	checks []phoneverify.CheckRequest
	refuse *phoneverify.Rejection
	// onCheck runs while the provider judges a code.
	onCheck func()
}

func (p *recordingPhoneProvider) Start(_ context.Context, req phoneverify.StartRequest) (phoneverify.Verification, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.starts = append(p.starts, req)
	if p.refuse != nil {
		return phoneverify.Verification{}, p.refuse
	}
	return phoneverify.Verification{SID: "VE0123456789abcdef0123456789abcdef", Status: phoneverify.StatusPending, Channel: req.Channel}, nil
}

func (p *recordingPhoneProvider) Check(_ context.Context, req phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checks = append(p.checks, req)
	if p.onCheck != nil {
		p.onCheck()
	}
	return phoneverify.CheckResult{Status: phoneverify.StatusApproved}, nil
}

func (p *recordingPhoneProvider) callCounts() (starts, checks int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.starts), len(p.checks)
}

// These tests deliberately use the public router, rather than calling the
// handlers directly: an unavailable provider must neither expose an anonymous
// side channel nor permit any of the canonical settings routes to deliver a
// code. SetupTestServer leaves PHONE_MFA disabled.
func TestPhoneMFARoutesRequireAuthenticationWhenProviderIsDisabled(t *testing.T) {
	ts := setupTS(t)

	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   map[string]any
	}{
		{name: "status", method: http.MethodGet, path: "/api/v1/mfa/phone"},
		{name: "setup", method: http.MethodPost, path: "/api/v1/mfa/phone/setup", body: map[string]any{}},
		{name: "retry", method: http.MethodPost, path: "/api/v1/mfa/phone/retry", body: map[string]any{}},
		{name: "verify", method: http.MethodPost, path: "/api/v1/mfa/phone/verify", body: map[string]any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := ts.DoRequest(tc.method, tc.path, tc.body, nil)
			require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
		})
	}
}

func TestPhoneMFARoutesFailClosedWithoutDeliveringWhenProviderIsDisabled(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "phonemfadisabled")
	headers := testhelpers.AuthHeaders(user.AccessToken)
	status := ts.DoRequest(http.MethodGet, "/api/v1/mfa/phone", nil, headers)
	require.Equal(t, http.StatusOK, status.Code)
	var response map[string]any
	testhelpers.ParseJSON(t, status, &response)
	assert.Equal(t, []any{}, response["routes"])
	assert.Equal(t, "", response["masked_destination"])

	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   map[string]any
	}{
		{name: "setup", method: http.MethodPost, path: "/api/v1/mfa/phone/setup", body: map[string]any{
			"phone": "+14155550123", "route": "text", "consent_version": "test-v1", "consented": true,
		}},
		{name: "retry", method: http.MethodPost, path: "/api/v1/mfa/phone/retry", body: map[string]any{
			"enrollment_id": "00000000-0000-0000-0000-000000000001", "route": "text",
		}},
		{name: "verify", method: http.MethodPost, path: "/api/v1/mfa/phone/verify", body: map[string]any{
			"enrollment_id": "00000000-0000-0000-0000-000000000001", "code": "123456",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := ts.DoRequest(tc.method, tc.path, tc.body, headers)
			assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "Phone MFA is not available on this server")
		})
	}
}

func TestPhoneMFAEnrollmentWithInjectedProviderPersistsOnlyVerifiedFactor(t *testing.T) {
	provider := &recordingPhoneProvider{}
	host, port, roots, mailCode := captureVerificationEmail(t, false)
	ts := testhelpers.SetupTestServerWithPhoneVerificationProviderAndSMTP(t, provider, host, port, roots)
	user := ts.CreateTestUser(t, "phoneenrollment")
	secret, _ := enrollTOTP(t, ts, user)
	logs := ts.CaptureLogs(t)
	code, err := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)

	start := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
		"password": testPassword, "mfa_code": code,
		"phone": "+1 (415) 555-0123", "route": "text",
		"consent_version": "test-phone-consent-v1", "consented": true,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusCreated, start.Code, start.Body.String())
	var operation map[string]any
	testhelpers.ParseJSON(t, start, &operation)
	enrollmentID, ok := operation["enrollment_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, enrollmentID)
	assert.Equal(t, "text", operation["route"])
	starts, checks := provider.callCounts()
	assert.Equal(t, 1, starts)
	assert.Zero(t, checks)

	emailCode := mailCode()
	verify := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{
		"enrollment_id": enrollmentID, "code": "123456", "email_code": emailCode,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, verify.Code, verify.Body.String())
	starts, checks = provider.callCounts()
	assert.Equal(t, 1, starts, "verification must not issue another provider delivery")
	assert.Equal(t, 1, checks)

	status := ts.DoRequest(http.MethodGet, "/api/v1/mfa/phone", nil, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, status.Code, status.Body.String())
	var response map[string]any
	testhelpers.ParseJSON(t, status, &response)
	assert.Equal(t, true, response["enabled"])
	assert.Equal(t, "+*******0123", response["masked_destination"])
	assert.Equal(t, []any{"text"}, response["routes"])
	assert.Equal(t, "test-phone-consent-v1", response["consent_version"])

	var factors int
	require.NoError(t, ts.DB.QueryRow("SELECT count(*) FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled", user.ID).Scan(&factors))
	assert.Equal(t, 1, factors, "a provider approval must create one durable factor")

	login := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": user.Email, "password": testPassword}, nil)
	require.Equal(t, http.StatusOK, login.Code)
	var challenge struct {
		Token string `json:"mfa_challenge_token"`
		Phone *struct {
			MaskedDestination string   `json:"masked_destination"`
			Routes            []string `json:"routes"`
		} `json:"phone_mfa"`
	}
	testhelpers.ParseJSON(t, login, &challenge)
	require.NotEmpty(t, challenge.Token)
	require.NotNil(t, challenge.Phone, login.Body.String())
	require.Equal(t, "+*******0123", challenge.Phone.MaskedDestination)
	require.Equal(t, []string{"text"}, challenge.Phone.Routes)
	rejected := ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]any{
		"mfa_challenge_token": challenge.Token, "route": "text", "phone": "+12025550111",
	}, nil)
	require.Equal(t, http.StatusBadRequest, rejected.Code)
	starts, _ = provider.callCounts()
	require.Equal(t, 1, starts)
	send := ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]any{
		"mfa_challenge_token": challenge.Token, "route": "text",
	}, nil)
	require.Equal(t, http.StatusAccepted, send.Code, send.Body.String())
	var receipt map[string]any
	testhelpers.ParseJSON(t, send, &receipt)
	require.Equal(t, true, receipt["sent"])
	require.Equal(t, false, receipt["resend_exhausted"])
	require.Len(t, receipt, 4, "password login receipt must not disclose phone or provider state")
	retryAfter, ok := receipt["retry_after"].(string)
	require.True(t, ok)
	expiresAt, ok := receipt["expires_at"].(string)
	require.True(t, ok)
	retry, err := time.Parse(time.RFC3339Nano, retryAfter)
	require.NoError(t, err)
	expires, err := time.Parse(time.RFC3339Nano, expiresAt)
	require.NoError(t, err)
	assert.True(t, retry.Before(expires))
	earlyRetry := ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]any{
		"mfa_challenge_token": challenge.Token, "route": "text",
	}, nil)
	require.Equal(t, http.StatusTooManyRequests, earlyRetry.Code)
	assert.NotContains(t, earlyRetry.Body.String(), "retry_after", "429 returns only Retry-After, not an operation receipt")
	assert.NotContains(t, earlyRetry.Body.String(), "expires_at")
	delay, err := strconv.Atoi(earlyRetry.Header().Get("Retry-After"))
	require.NoError(t, err)
	assert.Positive(t, delay)
	answer := map[string]any{"mfa_challenge_token": challenge.Token, "method": "sms", "code": "461892"}
	complete := ts.DoRequest(http.MethodPost, urlMFAVerify, answer, nil)
	require.Equal(t, http.StatusOK, complete.Code)
	var session struct {
		AccessToken string `json:"access_token"`
	}
	testhelpers.ParseJSON(t, complete, &session)
	require.NotEmpty(t, session.AccessToken)
	require.NotEqual(t, http.StatusOK, ts.DoRequest(http.MethodPost, urlMFAVerify, answer, nil).Code)
	assert.NotContains(t, logs.String(), "461892")
	assert.NotContains(t, logs.String(), "+14155550123")
	assert.NotContains(t, logs.String(), "+1 (415) 555-0123")
	assert.NotContains(t, logs.String(), ts.Config.PhoneMFA.APIKeySecret)
	assert.NotContains(t, logs.String(), emailCode)
	starts, checks = provider.callCounts()
	assert.Equal(t, 2, starts)
	assert.Equal(t, 2, checks)
}

// regression for #622: the durable phone factor must survive status's legacy
// Redis-marker reconciliation so recovery-only can persist its policy.
func TestPhoneMFAStatusReconciliationRetainsDurablePhoneForRecoveryOnly(t *testing.T) {
	provider := &recordingPhoneProvider{}
	host, port, roots, mailCode := captureVerificationEmail(t, false)
	ts := testhelpers.SetupTestServerWithPhoneVerificationProviderAndSMTP(t, provider, host, port, roots)
	user := ts.CreateTestUser(t, "phone-status-recovery-only")
	secret, _ := enrollTOTP(t, ts, user)
	auth := testhelpers.AuthHeaders(user.AccessToken)

	code, err := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	start := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
		"password": testPassword, "mfa_code": code,
		"phone": "+1 (415) 555-0142", "route": "text",
		"consent_version": "test-phone-consent-v1", "consented": true,
	}, auth)
	require.Equal(t, http.StatusCreated, start.Code, start.Body.String())
	var operation struct {
		ID string `json:"enrollment_id"`
	}
	testhelpers.ParseJSON(t, start, &operation)
	require.NotEmpty(t, operation.ID)
	verified := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{
		"enrollment_id": operation.ID, "code": "123456", "email_code": mailCode(),
	}, auth)
	require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())

	status := ts.DoRequest(http.MethodGet, urlMFAStatus, nil, auth)
	require.Equal(t, http.StatusOK, status.Code, status.Body.String())
	var statusBody struct {
		Methods []string `json:"methods"`
	}
	testhelpers.ParseJSON(t, status, &statusBody)
	require.Contains(t, statusBody.Methods, "sms", "status reconciliation must retain a durable verified phone without a legacy Redis SMS marker")

	recoveryOnly := ts.DoRequest(http.MethodPut, urlRecoveryOnly, map[string]any{
		"password": testPassword, "mfa_code": phoneSettingsTOTPCode(t, secret), "methods": []string{"sms"},
	}, auth)
	require.Equal(t, http.StatusOK, recoveryOnly.Code, recoveryOnly.Body.String())
	var recoveryOnlyBody struct {
		Methods []string `json:"recovery_only_methods"`
	}
	testhelpers.ParseJSON(t, recoveryOnly, &recoveryOnlyBody)
	require.Equal(t, []string{"sms"}, recoveryOnlyBody.Methods)

	login := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": user.Email, "password": testPassword}, nil)
	require.Equal(t, http.StatusOK, login.Code, login.Body.String())
	var challenge struct {
		Token   string   `json:"mfa_challenge_token"`
		Methods []string `json:"methods"`
	}
	testhelpers.ParseJSON(t, login, &challenge)
	require.NotEmpty(t, challenge.Token)
	assert.Contains(t, challenge.Methods, "totp")
	assert.NotContains(t, challenge.Methods, "sms", "the recovery-only phone must not remain eligible at the next sign-in")
}

// A stale listing cannot stand in for the last real sign-in factor. Normal
// removal already protects the last authenticator, so seed drift directly.
func TestPhoneRecoveryOnlyRefusesToReserveLastSignInFactor(t *testing.T) {
	ts, _, user, _, _ := phoneRecoveryFixture(t, nil)
	_, err := ts.DB.Exec(`UPDATE user_mfa_totp SET enabled=false WHERE user_id=$1`, user.ID)
	require.NoError(t, err)

	for _, listing := range []string{"{sms}", "{sms,totp}"} {
		_, err = ts.DB.Exec(`UPDATE users SET mfa_methods=$1 WHERE id=$2`, listing, user.ID)
		require.NoError(t, err)
		response := ts.DoRequest(http.MethodPut, urlRecoveryOnly, map[string]any{
			"password": testPassword, "methods": []string{"sms"},
		}, testhelpers.AuthHeaders(user.AccessToken))
		require.Equal(t, http.StatusBadRequest, response.Code)
		require.Contains(t, response.Body.String(), "At least one MFA method must remain eligible")
		var restricted bool
		require.NoError(t, ts.DB.QueryRow(`SELECT 'sms'=ANY(recovery_only_methods) FROM users WHERE id=$1`, user.ID).Scan(&restricted))
		require.False(t, restricted)
	}
}

func TestPhoneRecoveryOnlyRepairsDriftBeforeRestricting(t *testing.T) {
	ts, _, user, secret, _ := phoneRecoveryFixture(t, nil)
	_, err := ts.DB.Exec(`UPDATE users SET mfa_methods='{}' WHERE id=$1`, user.ID)
	require.NoError(t, err)
	response := ts.DoRequest(http.MethodPut, urlRecoveryOnly, map[string]any{
		"password": testPassword, "mfa_code": phoneSettingsTOTPCode(t, secret), "methods": []string{"sms"},
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, response.Code)
	var reconciled bool
	require.NoError(t, ts.DB.QueryRow(`SELECT mfa_methods @> ARRAY['totp','sms']::text[]
		AND recovery_only_methods=ARRAY['sms']::text[] FROM users WHERE id=$1`, user.ID).Scan(&reconciled))
	require.True(t, reconciled)
}

func TestPhoneEnrollmentSMTPFailureReturnsRetryableOperation(t *testing.T) {
	provider := &recordingPhoneProvider{}
	host, port, roots, mailCode := captureVerificationEmail(t, true)
	ts := testhelpers.SetupTestServerWithPhoneVerificationProviderAndSMTP(t, provider, host, port, roots)
	user := ts.CreateTestUser(t, "phone-smtp-retry")
	other := ts.CreateTestUser(t, "phone-smtp-other")
	secret, _ := enrollTOTP(t, ts, user)
	code, err := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)

	start := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
		"password": testPassword, "mfa_code": code,
		"phone": "+1 (415) 555-0123", "route": "text",
		"consent_version": "test-phone-consent-v1", "consented": true,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusServiceUnavailable, start.Code, start.Body.String())
	var failure map[string]any
	testhelpers.ParseJSON(t, start, &failure)
	enrollmentID, ok := failure["enrollment_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, enrollmentID)
	assert.NotEmpty(t, failure["expires_at"])
	assert.NotEmpty(t, failure["retry_after"])
	assert.Equal(t, "Email verification is temporarily unavailable", failure["error"])
	assert.NotContains(t, failure, "masked_destination")
	assert.NotContains(t, failure, "route")

	var enabled int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled`, user.ID).Scan(&enabled))
	assert.Zero(t, enabled, "failed email proof must not activate a phone factor")
	starts, checks := provider.callCounts()
	assert.Equal(t, 1, starts)
	assert.Zero(t, checks)

	foreign := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/retry", map[string]any{
		"enrollment_id": enrollmentID, "route": "text",
	}, testhelpers.AuthHeaders(other.AccessToken))
	require.Equal(t, http.StatusForbidden, foreign.Code, foreign.Body.String())
	starts, _ = provider.callCounts()
	assert.Equal(t, 1, starts, "another account must not trigger a retry")

	cooldown := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/retry", map[string]any{
		"enrollment_id": enrollmentID, "route": "text",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusTooManyRequests, cooldown.Code, cooldown.Body.String())
	starts, _ = provider.callCounts()
	assert.Equal(t, 1, starts, "cooldown must not send again")

	_, err = ts.DB.Exec(`UPDATE phone_mfa_operations SET next_send_at = now() - interval '1 second' WHERE operation_id = $1`, enrollmentID)
	require.NoError(t, err)
	retry := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/retry", map[string]any{
		"enrollment_id": enrollmentID, "route": "text",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusAccepted, retry.Code, retry.Body.String())
	starts, checks = provider.callCounts()
	assert.Equal(t, 2, starts)
	assert.Zero(t, checks)

	missingEmailProof := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{
		"enrollment_id": enrollmentID, "code": "123456",
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusForbidden, missingEmailProof.Code, missingEmailProof.Body.String())
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled`, user.ID).Scan(&enabled))
	assert.Zero(t, enabled, "email proof remains mandatory")

	verify := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]any{
		"enrollment_id": enrollmentID, "code": "123456", "email_code": mailCode(),
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, verify.Code, verify.Body.String())
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled`, user.ID).Scan(&enabled))
	assert.Equal(t, 1, enabled)
	starts, checks = provider.callCounts()
	assert.Equal(t, 2, starts)
	assert.Equal(t, 1, checks)
}
