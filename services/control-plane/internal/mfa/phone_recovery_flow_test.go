package mfa_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/devicerecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	phoneRecoveryVerifyCodePath = "/api/v1/auth/recovery/verify-code"
	phoneRecoveryMFAVerifyPath  = "/api/v1/auth/mfa/verify"
	phoneRecoveryPhoneSendPath  = "/api/v1/auth/mfa/phone/send"
	phoneRecoveryResetPath      = "/api/v1/auth/recovery/reset-password"
	phoneRecoveryDevicePath     = "/api/v1/auth/recovery/device-request"
	phoneRecoverySocialPath     = "/api/v1/auth/recovery/social-request"
	phoneRecoveryTestCode       = "764321"
)

// A successful provider check commits before the local proof and token transactions.
func interruptedPhoneRecovery(t *testing.T, fragment string, reserveTOTP bool) (*testhelpers.TestServer, *recordingPhoneProvider, testhelpers.TestUser, string, string) {
	t.Helper()
	ts, hook, provider, user, secret := phoneHandlerFaultFixture(t)
	id := phoneHandlerFaultEnroll(t, ts, user, secret)
	require.Equal(t, http.StatusOK, verifyPhoneEnrollment(ts, user.AccessToken, id, "123456", ""))
	reserved := []string{}
	if reserveTOTP {
		reserved = append(reserved, "totp")
	}
	_, err := ts.DB.Exec(`UPDATE users SET recovery_hardened = TRUE, recovery_only_methods = $1 WHERE id = $2`, pqTextArray(reserved), user.ID)
	require.NoError(t, err)
	challenge := phoneRecoveryChallenge(t, ts, user, "+*******0188")
	sent := ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
		"mfa_challenge_token": challenge, "route": "text",
	}, nil)
	require.Equal(t, http.StatusAccepted, sent.Code, sent.Body.String())
	hook.Arm([]string{fragment}, nil, stmthook.ErrInjected)
	failed := verifyRecoveryPhone(ts, challenge, phoneRecoveryTestCode)
	seen, err := hook.Report()
	require.NoError(t, err)
	require.Equal(t, 1, seen)
	require.Contains(t, []int{http.StatusInternalServerError, http.StatusServiceUnavailable}, failed.Code, failed.Body.String())
	require.NotContains(t, failed.Body.String(), "recovery_token")
	var state string
	require.NoError(t, ts.DB.QueryRow(`SELECT state FROM phone_mfa_operations WHERE user_id=$1 AND purpose='recovery_challenge'`, user.ID).Scan(&state))
	require.Equal(t, "approved", state)
	return ts, provider, user, secret, challenge
}

func verifyRecoveryPhone(ts *testhelpers.TestServer, challenge, code string) *httptest.ResponseRecorder {
	return ts.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]string{
		"mfa_challenge_token": challenge, "method": "sms", "code": code,
	}, nil)
}

func TestPhoneRecoveryResumeAfterLocalFailure(t *testing.T) {
	for _, tc := range []struct{ name, fragment string }{
		{"record phone proof", "SET operation_id = $1::uuid, phone_proved_at"},
		{"check readiness", "email_proved_at IS NOT NULL, phone_proved_at IS NOT NULL"},
		{"consume operation", "SET state = 'consumed', consumed_at"},
		{"consume proof", "SET consumed_at = clock_timestamp(), expires_at = $3, updated_at"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, provider, _, _, challenge := interruptedPhoneRecovery(t, tc.fragment, false)
			retry := verifyRecoveryPhone(ts, challenge, phoneRecoveryTestCode)
			require.Equal(t, http.StatusOK, retry.Code, retry.Body.String())
			var response map[string]any
			testhelpers.ParseJSON(t, retry, &response)
			require.NotEmpty(t, response["recovery_token"])
			require.NotContains(t, response, "access_token")
			replay := verifyRecoveryPhone(ts, challenge, phoneRecoveryTestCode)
			require.NotEqual(t, http.StatusOK, replay.Code)
			require.NotContains(t, replay.Body.String(), "recovery_token")
			starts, checks := provider.callCounts()
			require.Equal(t, 2, starts)
			require.Equal(t, 2, checks)
		})
	}
}

func TestPhoneRecoveryResumeRejectsDifferentChallengeAndCode(t *testing.T) {
	ts, provider, user, _, challenge := interruptedPhoneRecovery(t, "SET state = 'consumed', consumed_at", false)
	other := phoneRecoveryChallenge(t, ts, user, "+*******0188")
	require.NotEqual(t, challenge, other)
	for _, req := range []struct{ token, code string }{{other, phoneRecoveryTestCode}, {challenge, "!"}, {challenge, "000000"}} {
		resp := verifyRecoveryPhone(ts, req.token, req.code)
		require.NotEqual(t, http.StatusOK, resp.Code)
		require.NotContains(t, resp.Body.String(), "recovery_token")
	}
	require.Equal(t, http.StatusOK, verifyRecoveryPhone(ts, challenge, phoneRecoveryTestCode).Code)
	starts, checks := provider.callCounts()
	require.Equal(t, 2, starts)
	require.Equal(t, 2, checks)
}

func TestPhoneRecoveryResumeRevalidatesProof(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"expired operation", `UPDATE phone_mfa_operations SET created_at=clock_timestamp()-interval '6 minutes',
			expires_at=clock_timestamp()-interval '1 second' WHERE user_id=$1 AND purpose='recovery_challenge'`},
		{"expired email proof", `UPDATE mfa_recovery_phone_proofs SET created_at=clock_timestamp()-interval '6 minutes',
			expires_at=clock_timestamp()-interval '1 second' WHERE user_id=$1`},
		{"email changed", `UPDATE users SET email='changed-recovery@example.test' WHERE id=$1`},
		{"consent changed", `UPDATE user_mfa_phone_factors SET consent_version='obsolete' WHERE user_id=$1`},
		{"provider no longer approved", `UPDATE phone_mfa_challenges SET provider_state='expired'
			WHERE operation_id IN (SELECT operation_id FROM phone_mfa_operations WHERE user_id=$1 AND purpose='recovery_challenge')`},
		{"new inline requirement", `UPDATE users SET recovery_only_methods=ARRAY['totp'] WHERE id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, provider, user, _, challenge := interruptedPhoneRecovery(t, "SET state = 'consumed', consumed_at", false)
			res, err := ts.DB.Exec(tc.change, user.ID)
			require.NoError(t, err)
			n, err := res.RowsAffected()
			require.NoError(t, err)
			require.EqualValues(t, 1, n)
			retry := verifyRecoveryPhone(ts, challenge, phoneRecoveryTestCode)
			require.NotContains(t, retry.Body.String(), "recovery_token")
			var consumed bool
			require.NoError(t, ts.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM mfa_recovery_phone_proofs WHERE user_id=$1 AND consumed_at IS NOT NULL)`, user.ID).Scan(&consumed))
			require.False(t, consumed)
			starts, checks := provider.callCounts()
			require.Equal(t, 2, starts)
			require.Equal(t, 2, checks)
		})
	}
}

func TestPhoneRecoveryResumePreservesInlineRequirementAndDeadline(t *testing.T) {
	ts, _, user, secret, challenge := interruptedPhoneRecovery(t, "SET operation_id = $1::uuid, phone_proved_at", true)
	var original struct{ proved, expires time.Time }
	for i := 0; i < 2; i++ {
		partial := verifyRecoveryPhone(ts, challenge, phoneRecoveryTestCode)
		require.Equal(t, http.StatusOK, partial.Code, partial.Body.String())
		require.JSONEq(t, `{"verified":true,"purpose":"recovery_challenge","mfa_required":true}`, partial.Body.String())
		var proved, expires time.Time
		require.NoError(t, ts.DB.QueryRow(`SELECT phone_proved_at, expires_at FROM mfa_recovery_phone_proofs WHERE user_id=$1`, user.ID).Scan(&proved, &expires))
		if i == 0 {
			original.proved, original.expires = proved, expires
		}
		require.Equal(t, original.proved, proved)
		require.Equal(t, original.expires, expires)
	}
	done := ts.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]string{
		"mfa_challenge_token": challenge, "method": "totp", "code": phoneHandlerFaultCode(t, secret, true),
	}, nil)
	require.Equal(t, http.StatusOK, done.Code, done.Body.String())
	require.Contains(t, done.Body.String(), "recovery_token")
}

func TestPhoneRecoveryResumeConsumesOnce(t *testing.T) {
	ts, provider, _, _, challenge := interruptedPhoneRecovery(t, "SET state = 'consumed', consumed_at", false)
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() {
			<-start
			results <- verifyRecoveryPhone(ts, challenge, phoneRecoveryTestCode)
		}()
	}
	close(start)
	successes := 0
	for range 2 {
		response := <-results
		if response.Code == http.StatusOK {
			require.Contains(t, response.Body.String(), "recovery_token")
			successes++
		} else {
			require.NotContains(t, response.Body.String(), "recovery_token")
		}
	}
	require.Equal(t, 1, successes)
	starts, checks := provider.callCounts()
	require.Equal(t, 2, starts)
	require.Equal(t, 2, checks)
}

// TestPhoneRecoveryDefaultHardenedRequiresEmailAndPhone proves the default
// hardened setting becomes a compound recovery ceremony only after a phone is
// verified. The email proof alone receives no recovery authority.
func TestPhoneRecoveryDefaultHardenedRequiresEmailAndPhone(t *testing.T) {
	ts, provider, user, _, challenge := phoneRecoveryFixture(t, nil)

	missing := ts.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]string{
		"mfa_challenge_token": challenge, "method": "sms", "code": phoneRecoveryTestCode,
	}, nil)
	require.NotEqual(t, http.StatusOK, missing.Code, missing.Body.String())
	starts, checks := provider.callCounts()
	assert.Equal(t, 1, starts, "missing recovery proof must not send a second provider verification")
	assert.Equal(t, 1, checks, "missing recovery proof must not check a second provider verification")

	recoveryToken := completePhoneRecovery(t, ts, challenge)
	assert.NotEmpty(t, recoveryToken)
	starts, checks = provider.callCounts()
	assert.Equal(t, 2, starts)
	assert.Equal(t, 2, checks)

	// The proof and its local operation are both terminally consumed. A second
	// provider approval cannot mint a sibling recovery token from this JTI.
	replay := ts.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]string{
		"mfa_challenge_token": challenge, "method": "sms", "code": phoneRecoveryTestCode,
	}, nil)
	assert.NotEqual(t, http.StatusOK, replay.Code, replay.Body.String())
	assert.NotContains(t, replay.Body.String(), "recovery_token")

	var consumedAt time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT consumed_at FROM mfa_recovery_phone_proofs WHERE user_id = $1`, user.ID).Scan(&consumedAt))
	assert.False(t, consumedAt.IsZero())
}

// TestPhoneRecoveryReservedInlineFactorRequiresAllLegs ensures an existing
// reserved factor remains required in addition to email and verified phone.
func TestPhoneRecoveryReservedInlineFactorRequiresAllLegs(t *testing.T) {
	ts, _, _, secret, challenge := phoneRecoveryFixture(t, []string{"totp"})

	phonePending := completePhoneRecoveryResponse(t, ts, challenge)
	require.Equal(t, true, phonePending["verified"])
	require.Equal(t, true, phonePending["mfa_required"])
	assert.NotContains(t, phonePending, "recovery_token")

	// Phone enrollment's step-up spent the current TOTP step. The verifier
	// accepts one forward-skew step, which is the next unspent authenticator
	// proof and avoids turning this recovery test into a timing race.
	code, err := totp.GenerateCodeCustom(secret, time.Now().Add(30*time.Second), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	complete := ts.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]string{
		"mfa_challenge_token": challenge, "method": "totp", "code": code,
	}, nil)
	require.Equal(t, http.StatusOK, complete.Code, complete.Body.String())
	var response map[string]any
	testhelpers.ParseJSON(t, complete, &response)
	assert.NotEmpty(t, response["recovery_token"])
}

// TestPhoneRecoveryReservedInlineAlternativesAcceptTOTP proves the existing
// TOTP/WebAuthn reservation is one alternative group: email, phone, and one
// inline proof are required, not both local authenticators.
func TestPhoneRecoveryReservedInlineAlternativesAcceptTOTP(t *testing.T) {
	ts, _, _, secret, challenge := phoneRecoveryFixture(t, []string{"totp", "webauthn"})

	pending := completePhoneRecoveryResponse(t, ts, challenge)
	require.Equal(t, true, pending["verified"])
	require.Equal(t, true, pending["mfa_required"])
	code, err := totp.GenerateCodeCustom(secret, time.Now().Add(30*time.Second), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	complete := ts.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]string{
		"mfa_challenge_token": challenge, "method": "totp", "code": code,
	}, nil)
	require.Equal(t, http.StatusOK, complete.Code, complete.Body.String())
	var response map[string]any
	testhelpers.ParseJSON(t, complete, &response)
	require.NotEmpty(t, response["recovery_token"])
}

// TestPhoneRecoveryOptInContinuationAfterPhoneProof preserves the strict
// legacy shape by default and exposes only an outstanding inline factor when
// the new presentation flag is requested.
func TestPhoneRecoveryOptInContinuationAfterPhoneProof(t *testing.T) {
	server, _, _, secret, challenge := phoneRecoveryFixture(t, []string{"totp"})
	sent := server.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]any{
		"mfa_challenge_token": challenge, "route": "text",
	}, nil)
	require.Equal(t, http.StatusAccepted, sent.Code, sent.Body.String())
	partial := server.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]any{
		"mfa_challenge_token": challenge, "method": "sms", "code": phoneRecoveryTestCode,
		"include_remaining_methods": true,
	}, nil)
	require.Equal(t, http.StatusOK, partial.Code, partial.Body.String())
	var body map[string]any
	testhelpers.ParseJSON(t, partial, &body)
	require.Equal(t, true, body["verified"])
	require.Equal(t, true, body["mfa_required"])
	require.Equal(t, "recovery_challenge", body["purpose"])
	require.Equal(t, []any{"totp"}, body["methods"])
	assert.NotContains(t, body, "phone_mfa")
	assert.NotContains(t, body, "mfa_challenge_token")
	assert.NotContains(t, body, "recovery_token")

	code, err := totp.GenerateCodeCustom(secret, time.Now().Add(30*time.Second), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	complete := server.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]any{
		"mfa_challenge_token": challenge, "method": "totp", "code": code,
	}, nil)
	require.Equal(t, http.StatusOK, complete.Code, complete.Body.String())
	assert.Contains(t, complete.Body.String(), "recovery_token")
}

// TestPhoneRecoveryOptInContinuationAfterInlineProof proves the reverse order
// presents a masked, route-scoped phone offer without granting recovery authority.
func TestPhoneRecoveryOptInContinuationAfterInlineProof(t *testing.T) {
	server, _, _, secret, challenge := phoneRecoveryFixture(t, []string{"totp"})
	code, err := totp.GenerateCodeCustom(secret, time.Now().Add(30*time.Second), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	partial := server.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]any{
		"mfa_challenge_token": challenge, "method": "totp", "code": code,
		"include_remaining_methods": true,
	}, nil)
	require.Equal(t, http.StatusOK, partial.Code, partial.Body.String())
	var body map[string]any
	testhelpers.ParseJSON(t, partial, &body)
	require.Equal(t, []any{"sms"}, body["methods"])
	offer, ok := body["phone_mfa"].(map[string]any)
	require.True(t, ok, partial.Body.String())
	require.Equal(t, "+*******0123", offer["masked_destination"])
	require.Equal(t, []any{"text"}, offer["routes"])
	assert.Len(t, offer, 2)
	assert.NotContains(t, body, "mfa_challenge_token")
	assert.NotContains(t, body, "recovery_token")
}

// TestPhoneChallengeReceiptExhaustionKeepsTheLastDeliveryVerifiable proves the
// accepted third send is truthfully final for resends, while its code remains
// usable to finish the same recovery ceremony.
func TestPhoneChallengeReceiptExhaustionKeepsTheLastDeliveryVerifiable(t *testing.T) {
	ts, provider, user, _, challenge := phoneRecoveryFixture(t, nil)
	resetPhoneRecoverySendBudget(t, ts, user)
	claims, err := mfa.ValidateChallengeToken(challenge, testhelpers.TestJWTSecret, mfa.PurposeRecoveryChallenge)
	require.NoError(t, err)
	baselineStarts, baselineChecks := provider.callCounts()
	send := func() *httptest.ResponseRecorder {
		t.Helper()
		return ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
			"mfa_challenge_token": challenge, "route": "text",
		}, nil)
	}

	first := send()
	require.Equal(t, http.StatusAccepted, first.Code, first.Body.String())
	var firstReceipt map[string]any
	testhelpers.ParseJSON(t, first, &firstReceipt)
	require.Equal(t, false, firstReceipt["resend_exhausted"])

	for attempt := 2; attempt <= 3; attempt++ {
		_, err = ts.DB.Exec(`UPDATE phone_mfa_operations SET next_send_at=clock_timestamp()-interval '1 second'
			WHERE challenge_jti=$1`, claims.ID)
		require.NoError(t, err)
		receipt := send()
		require.Equal(t, http.StatusAccepted, receipt.Code, receipt.Body.String())
		var body map[string]any
		testhelpers.ParseJSON(t, receipt, &body)
		if attempt == 2 {
			assert.Equal(t, false, body["resend_exhausted"])
			continue
		}
		require.Equal(t, true, body["resend_exhausted"])
		retryAfter, ok := body["retry_after"].(string)
		require.True(t, ok)
		expiresAt, ok := body["expires_at"].(string)
		require.True(t, ok)
		retry, err := time.Parse(time.RFC3339Nano, retryAfter)
		require.NoError(t, err)
		expires, err := time.Parse(time.RFC3339Nano, expiresAt)
		require.NoError(t, err)
		var operationExpiry time.Time
		require.NoError(t, ts.DB.QueryRow("SELECT expires_at FROM phone_mfa_operations WHERE challenge_jti=$1", claims.ID).Scan(&operationExpiry))
		require.True(t, claims.ExpiresAt.Before(operationExpiry))
		assert.True(t, expires.Equal(claims.ExpiresAt.Time), "a receipt cannot outlive the signed challenge")
		assert.True(t, retry.Equal(expires), "the final accepted receipt must cap retry_after at expiry")
	}

	exhausted := send()
	require.Equal(t, http.StatusTooManyRequests, exhausted.Code, exhausted.Body.String())
	assert.NotEmpty(t, exhausted.Header().Get("Retry-After"))
	assert.NotContains(t, exhausted.Body.String(), "retry_after", "429 uses only Retry-After, not an operation receipt")
	assert.NotContains(t, exhausted.Body.String(), "expires_at")

	verified := ts.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]string{
		"mfa_challenge_token": challenge, "method": "sms", "code": phoneRecoveryTestCode,
	}, nil)
	require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())
	assert.Contains(t, verified.Body.String(), "recovery_token", "exhausting resends must not invalidate the final accepted delivery")
	starts, checks := provider.callCounts()
	starts -= baselineStarts
	checks -= baselineChecks
	assert.Equal(t, 3, starts)
	assert.Equal(t, 1, checks)
}

// TestPhoneChallengeReceiptCapsCooldownAtShortRemainingLifetime ensures a
// pending ceremony with less than the send cooldown remaining advertises its
// expiry, never a retry instant that lies beyond its authority.
func TestPhoneChallengeReceiptCapsCooldownAtShortRemainingLifetime(t *testing.T) {
	ts, _, _, _, challenge := phoneRecoveryFixture(t, nil)
	claims, err := mfa.ValidateChallengeToken(challenge, testhelpers.TestJWTSecret, mfa.PurposeRecoveryChallenge)
	require.NoError(t, err)
	first := ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
		"mfa_challenge_token": challenge, "route": "text",
	}, nil)
	require.Equal(t, http.StatusAccepted, first.Code, first.Body.String())
	_, err = ts.DB.Exec(`UPDATE phone_mfa_operations
		SET next_send_at=clock_timestamp()-interval '1 second', expires_at=clock_timestamp()+interval '10 seconds'
		WHERE challenge_jti=$1`, claims.ID)
	require.NoError(t, err)

	short := ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
		"mfa_challenge_token": challenge, "route": "text",
	}, nil)
	require.Equal(t, http.StatusAccepted, short.Code, short.Body.String())
	var receipt map[string]any
	testhelpers.ParseJSON(t, short, &receipt)
	require.Equal(t, true, receipt["resend_exhausted"])
	retryAfter, ok := receipt["retry_after"].(string)
	require.True(t, ok)
	expiresAt, ok := receipt["expires_at"].(string)
	require.True(t, ok)
	retry, err := time.Parse(time.RFC3339Nano, retryAfter)
	require.NoError(t, err)
	expires, err := time.Parse(time.RFC3339Nano, expiresAt)
	require.NoError(t, err)
	assert.True(t, retry.Equal(expires))
}

// TestPhoneChallengeOfferUsesCurrentRecoveryConsent proves the display offer
// comes from the same durable factor and unwithdrawn route grant that the
// recovery send path will later recheck.
func TestPhoneChallengeOfferUsesCurrentRecoveryConsent(t *testing.T) {
	server, provider, user, _, challenge := phoneRecoveryFixture(t, nil)
	claims, err := mfa.ValidateChallengeToken(challenge, testhelpers.TestJWTSecret, mfa.PurposeRecoveryChallenge)
	require.NoError(t, err)
	handler := phoneRecoveryHandler(t, server, provider)

	offer, err := handler.PhoneChallengeOffer(t.Context(), user.ID, claims.ID, true)
	require.NoError(t, err)
	require.NotNil(t, offer)
	require.Equal(t, "+*******0123", offer.MaskedDestination)
	require.Equal(t, []string{"text"}, offer.Routes)

	_, err = server.DB.Exec(`UPDATE phone_mfa_consent_events SET retained_until=clock_timestamp()
		WHERE user_id=$1 AND route='text' AND action='grant'`, user.ID)
	require.NoError(t, err)
	withdrawn, err := handler.PhoneChallengeOffer(t.Context(), user.ID, claims.ID, true)
	require.NoError(t, err)
	assert.Nil(t, withdrawn, "withdrawn consent must remove the advisory offer before a route can be shown")
}

// TestPhoneRecoveryStalePhoneFactorCannotFinish verifies that changing the
// factor incarnation after the email proof and phone send invalidates the
// final composite proof rather than falling back to email recovery.
func TestPhoneRecoveryStalePhoneFactorCannotFinish(t *testing.T) {
	ts, _, user, _, challenge := phoneRecoveryFixture(t, nil)

	sent := ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
		"mfa_challenge_token": challenge, "route": "text",
	}, nil)
	require.Equal(t, http.StatusAccepted, sent.Code, sent.Body.String())
	_, err := ts.DB.Exec(`UPDATE user_mfa_phone_factors SET factor_revision = gen_random_uuid(), updated_at = clock_timestamp() WHERE user_id = $1`, user.ID)
	require.NoError(t, err)

	denied := ts.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]string{
		"mfa_challenge_token": challenge, "method": "sms", "code": phoneRecoveryTestCode,
	}, nil)
	assert.NotEqual(t, http.StatusOK, denied.Code, denied.Body.String())
	assert.NotContains(t, denied.Body.String(), "recovery_token")
}

// TestPhoneRecoveryChallengeBindsCurrentEpoch proves that a recovery challenge
// minted for a previously rotated account carries the stored epoch through the
// real email, phone, final-mint, and consumer path.
func TestPhoneRecoveryChallengeBindsCurrentEpoch(t *testing.T) {
	ts, _, user, _, _ := phoneRecoveryFixture(t, nil)
	const epoch = "phone616-recovery-epoch"
	_, err := ts.DB.Exec(`UPDATE users SET credential_epoch = $1 WHERE id = $2`, epoch, user.ID)
	require.NoError(t, err)

	challenge := phoneRecoveryChallenge(t, ts, user, "+*******0123")
	challengeClaims, err := mfa.ValidateChallengeToken(challenge, testhelpers.TestJWTSecret, mfa.PurposeRecoveryChallenge)
	require.NoError(t, err)
	require.Equal(t, epoch, challengeClaims.CredentialEpoch)

	token := completePhoneRecovery(t, ts, challenge)
	claims, err := mfa.ValidateChallengeToken(token, testhelpers.TestJWTSecret, mfa.PurposeRecovery)
	require.NoError(t, err)
	require.Equal(t, epoch, claims.CredentialEpoch)
	testhelpers.TrustSession(t, ts.DB, user.ID, user.AccessToken)
	consumed := ts.DoRequest(http.MethodPost, phoneRecoveryDevicePath, phoneRecoveryDeviceBody(t, user.ID, token), nil)
	require.Equal(t, http.StatusOK, consumed.Code, consumed.Body.String())
}

// TestPhoneRecoveryRotatedEpochCannotStartPhoneProof makes the epoch rotate
// after email proof. The challenge must not issue a phone operation or fall
// back to email-only authority.
func TestPhoneRecoveryRotatedEpochCannotStartPhoneProof(t *testing.T) {
	ts, _, user, _, challenge := phoneRecoveryFixture(t, nil)
	_, err := ts.DB.Exec(`UPDATE users SET credential_epoch = gen_random_uuid()::text WHERE id = $1`, user.ID)
	require.NoError(t, err)

	denied := ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
		"mfa_challenge_token": challenge, "route": "text",
	}, nil)
	assert.NotEqual(t, http.StatusAccepted, denied.Code, denied.Body.String())
	assert.NotContains(t, denied.Body.String(), "recovery_token")
}

// TestPhoneRecoveryLateInlinePolicyBlocksMint shows that final mint evaluates
// policy as it exists now, not only when email proof opened the ceremony.
func TestPhoneRecoveryLateInlinePolicyBlocksMint(t *testing.T) {
	ts, _, user, _, challenge := phoneRecoveryFixture(t, nil)
	_, err := ts.DB.Exec(`UPDATE users SET recovery_only_methods = ARRAY['totp']::text[] WHERE id = $1`, user.ID)
	require.NoError(t, err)

	sent := ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
		"mfa_challenge_token": challenge, "route": "text",
	}, nil)
	require.Equal(t, http.StatusAccepted, sent.Code, sent.Body.String())
	deniedMint := ts.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]string{
		"mfa_challenge_token": challenge, "method": "sms", "code": phoneRecoveryTestCode,
	}, nil)
	assert.NotEqual(t, http.StatusOK, deniedMint.Code, deniedMint.Body.String())
	assert.NotContains(t, deniedMint.Body.String(), "recovery_token")
}

// TestPhoneRecoveryNewInlinePolicyBlocksConsumer proves a completed compound
// token is also re-evaluated under the users lock before a recovery consumer
// acts. Keep it separate from the mint case because a rejected final mint
// correctly preserves its provider-approved destination reservation.
func TestPhoneRecoveryNewInlinePolicyBlocksConsumer(t *testing.T) {
	ts, _, user, _, challenge := phoneRecoveryFixture(t, nil)
	token := completePhoneRecovery(t, ts, challenge)
	_, err := ts.DB.Exec(`UPDATE users SET recovery_only_methods = ARRAY['totp']::text[] WHERE id = $1`, user.ID)
	require.NoError(t, err)
	testhelpers.TrustSession(t, ts.DB, user.ID, user.AccessToken)
	deniedConsume := ts.DoRequest(http.MethodPost, phoneRecoveryDevicePath, phoneRecoveryDeviceBody(t, user.ID, token), nil)
	assert.NotEqual(t, http.StatusOK, deniedConsume.Code, deniedConsume.Body.String())
}

// TestPhoneRecoveryProviderDisableReenableInvalidatesToken verifies a token
// completed under an old provider generation cannot survive disable and a
// later re-enable on a replacement active generation.
func TestPhoneRecoveryProviderDisableReenableInvalidatesToken(t *testing.T) {
	ts, _, user, _, challenge := phoneRecoveryFixture(t, nil)
	token := completePhoneRecovery(t, ts, challenge)

	var oldGeneration string
	require.NoError(t, ts.DB.QueryRow(`SELECT generation_id::text FROM phone_mfa_deployment_state WHERE singleton`).Scan(&oldGeneration))
	var newGeneration string
	require.NoError(t, ts.DB.QueryRow(`INSERT INTO phone_mfa_provider_generations
		(service_namespace, provider_service_sid, state, activated_at)
		VALUES ('phone-mfa', $1, 'active', clock_timestamp()) RETURNING generation_id::text`, ts.Config.PhoneMFA.ServiceSID).Scan(&newGeneration))
	_, err := ts.DB.Exec(`UPDATE phone_mfa_provider_generations SET state = 'disabled' WHERE generation_id = $1::uuid`, oldGeneration)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE phone_mfa_deployment_state SET generation_id = $1::uuid WHERE singleton`, newGeneration)
	require.NoError(t, err)

	testhelpers.TrustSession(t, ts.DB, user.ID, user.AccessToken)
	denied := ts.DoRequest(http.MethodPost, phoneRecoveryDevicePath, phoneRecoveryDeviceBody(t, user.ID, token), nil)
	assert.NotEqual(t, http.StatusOK, denied.Code, denied.Body.String())
}

// TestPhoneRecoveryStaleRedeemedEmailCannotOpenPhoneProof simulates a primary
// email change after the recovery code was redeemed but before the durable
// email-and-phone proof is written. The old redeemed address cannot bless its
// replacement account email.
func TestPhoneRecoveryStaleRedeemedEmailCannotOpenPhoneProof(t *testing.T) {
	ts, provider, user, _, _ := phoneRecoveryFixture(t, nil)
	verifiedEmail := user.Email
	_, err := ts.DB.Exec(`UPDATE users SET email = $1 WHERE id = $2`, "phone616-changed@example.test", user.ID)
	require.NoError(t, err)

	h := phoneRecoveryHandler(t, ts, provider)
	_, _, err = h.GenerateRecoveryChallenge(context.Background(), user.ID, verifiedEmail)
	require.ErrorIs(t, err, auth.ErrRecoveryProofInvalid)
}

// TestPhoneRecoveryWithdrawalRequiresFreshChallenge prevents a JTI that
// opened as email-and-phone recovery from downgrading to legacy authority when
// the owner authentically withdraws the phone factor mid-ceremony. A fresh
// email recovery ceremony after withdrawal follows the then-current email-only
// policy instead.
func TestPhoneRecoveryWithdrawalRequiresFreshChallenge(t *testing.T) {
	ts, provider, user, secret, oldChallenge := phoneRecoveryFixture(t, nil)
	oldClaims, err := mfa.ValidateChallengeToken(oldChallenge, testhelpers.TestJWTSecret, mfa.PurposeRecoveryChallenge)
	require.NoError(t, err)

	code, err := totp.GenerateCodeCustom(secret, time.Now().Add(30*time.Second), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	withdraw := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/disable", map[string]string{
		"password": testPassword, "mfa_code": code,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusNoContent, withdraw.Code, withdraw.Body.String())

	checker := phoneRecoveryHandler(t, ts, provider)
	tx, err := ts.DB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	_, _, err = checker.IssueRecoveryChallengeTokenTx(context.Background(), tx, user.ID, oldClaims.ID, "email")
	require.Error(t, err)
	require.NoError(t, tx.Rollback())

	// The old JTI is terminally bound to its compound proof, but a new email
	// ceremony correctly reflects the account's now phone-free policy.
	freshToken := phoneRecoveryEmailOnlyToken(t, ts, user)
	require.NotEmpty(t, freshToken)
}

// TestPhoneRecoveryRedisOnlyLegacySMSBlocksEmailOnly ensures the Redis-only
// legacy SMS marker survives the locked policy read. No verified phone factor
// exists here, so email proof must fail closed instead of minting authority.
func TestPhoneRecoveryRedisOnlyLegacySMSBlocksEmailOnly(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "phone616_legacy_sms_test")
	require.NoError(t, ts.Redis.Set(context.Background(), fmt.Sprintf("mfa_emailsms_enabled:%s:sms", user.ID), "1", 0).Err())
	seedPhoneRecoveryCode(t, ts, user.Email, phoneRecoveryTestCode, user.ID)

	denied := ts.DoRequest(http.MethodPost, phoneRecoveryVerifyCodePath, map[string]string{
		"email": user.Email, "code": phoneRecoveryTestCode,
	}, nil)
	assert.NotEqual(t, http.StatusOK, denied.Code, denied.Body.String())
	assert.NotContains(t, denied.Body.String(), "recovery_token")
}

// TestPhoneRecoveryTokenGuardsEveryRecoveryConsumer proves a compound token
// reaches the password, device, and social recovery policy guards. Each flow
// has its own JTI because password reset intentionally consumes its token.
func TestPhoneRecoveryTokenGuardsEveryRecoveryConsumer(t *testing.T) {
	ts, provider, user, _, firstChallenge := phoneRecoveryFixture(t, nil)

	deviceToken := completePhoneRecovery(t, ts, firstChallenge)
	testhelpers.TrustSession(t, ts.DB, user.ID, user.AccessToken)
	device := ts.DoRequest(http.MethodPost, phoneRecoveryDevicePath, phoneRecoveryDeviceBody(t, user.ID, deviceToken), nil)
	require.Equal(t, http.StatusOK, device.Code, device.Body.String())

	socialToken := completePhoneRecovery(t, ts, phoneRecoveryChallenge(t, ts, user, "+*******0123"))
	_, err := ts.DB.Exec(`INSERT INTO recovery_circles (id, user_id, threshold_k, total_shares_n, created_at)
		VALUES ($1, $2, 2, 3, clock_timestamp())`, uuid.NewString(), user.ID)
	require.NoError(t, err)
	social := unpausedSocialRecovery(t, ts, provider, map[string]string{
		"recovery_token": socialToken, "ephemeral_public_key": base64.StdEncoding.EncodeToString([]byte("phone616-social")),
	})
	require.Equal(t, http.StatusOK, social.Code, social.Body.String())

	// This test intentionally creates three independent recovery ceremonies for
	// three different consumers. Reset only this fixture's durable account,
	// destination and source budgets so that the terminal consumer assertion is
	// not obscured by the enrollment and earlier fixture ceremonies.
	resetPhoneRecoverySendBudget(t, ts, user)
	passwordToken := completePhoneRecovery(t, ts, phoneRecoveryChallenge(t, ts, user, "+*******0123"))
	_, wrappedKey, salt := testhelpers.E2EETestKeys()
	reset := ts.DoRequest(http.MethodPost, phoneRecoveryResetPath, map[string]string{
		"recovery_token": passwordToken, "new_password": "Phone616RecoveryPassword!", "wrapped_private_key": wrappedKey,
		"key_derivation_salt": salt, "key_derivation_alg": "argon2id",
	}, nil)
	require.Equal(t, http.StatusOK, reset.Code, reset.Body.String())

	// A reset rotates the credential epoch; replay cannot reach a recovery
	// consumer even though the original composite proof row is durable.
	replay := ts.DoRequest(http.MethodPost, phoneRecoveryResetPath, map[string]string{
		"recovery_token": passwordToken, "new_password": "Phone616RecoveryPassword!", "wrapped_private_key": wrappedKey,
		"key_derivation_salt": salt, "key_derivation_alg": "argon2id",
	}, nil)
	assert.Equal(t, http.StatusUnauthorized, replay.Code, replay.Body.String())
}

func phoneRecoveryFixture(t *testing.T, reserved []string) (*testhelpers.TestServer, *recordingPhoneProvider, testhelpers.TestUser, string, string) {
	t.Helper()
	provider := &recordingPhoneProvider{}
	host, port, roots, enrollmentEmailCode := captureVerificationEmail(t, false)
	ts := testhelpers.SetupTestServerWithPhoneVerificationProviderAndSMTP(t, provider, host, port, roots)
	user := ts.CreateTestUser(t, "phone616_recovery_test")
	secret, _ := enrollTOTP(t, ts, user)

	code, err := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{
		Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	require.NoError(t, err)
	start := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
		"password": testPassword, "mfa_code": code, "phone": "+14155550123", "route": "text",
		"consent_version": "test-phone-consent-v1", "consented": true,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusCreated, start.Code, start.Body.String())
	var operation map[string]any
	testhelpers.ParseJSON(t, start, &operation)
	enrollmentID, ok := operation["enrollment_id"].(string)
	require.True(t, ok)
	emailCode := enrollmentEmailCode()
	verified := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/verify", map[string]string{
		"enrollment_id": enrollmentID, "code": phoneRecoveryTestCode, "email_code": emailCode,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())

	if reserved == nil {
		reserved = []string{}
	}
	if containsString(reserved, "webauthn") {
		_, err = ts.DB.Exec(`INSERT INTO user_mfa_webauthn
			(user_id, credential_id, public_key, sign_count, credential_name, credential_type)
			VALUES ($1, $2, $3, 0, 'Recovery test key', 'hardware')`, user.ID, []byte("phone616-webauthn-"+uuid.NewString()), []byte("phone616-public-key"))
		require.NoError(t, err)
	}
	_, err = ts.DB.Exec(`UPDATE users SET recovery_hardened = TRUE, recovery_only_methods = $1 WHERE id = $2`, pqTextArray(reserved), user.ID)
	require.NoError(t, err)
	return ts, provider, user, secret, phoneRecoveryChallenge(t, ts, user, "+*******0123")
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func phoneRecoveryChallenge(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, wantMask string) string {
	t.Helper()
	seedPhoneRecoveryCode(t, ts, user.Email, phoneRecoveryTestCode, user.ID)
	verified := ts.DoRequest(http.MethodPost, phoneRecoveryVerifyCodePath, map[string]string{
		"email": user.Email, "code": phoneRecoveryTestCode,
	}, nil)
	require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())
	var response map[string]any
	testhelpers.ParseJSON(t, verified, &response)
	require.Equal(t, true, response["mfa_required"])
	challenge, ok := response["mfa_challenge_token"].(string)
	require.True(t, ok)
	require.NotEmpty(t, challenge)
	methods, ok := response["methods"].([]any)
	require.True(t, ok)
	require.Contains(t, methods, "sms")
	offer, ok := response["phone_mfa"].(map[string]any)
	require.True(t, ok, verified.Body.String())
	require.Equal(t, wantMask, offer["masked_destination"])
	require.Equal(t, []any{"text"}, offer["routes"])
	return challenge
}

func phoneRecoveryEmailOnlyToken(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser) string {
	t.Helper()
	seedPhoneRecoveryCode(t, ts, user.Email, phoneRecoveryTestCode, user.ID)
	verified := ts.DoRequest(http.MethodPost, phoneRecoveryVerifyCodePath, map[string]string{
		"email": user.Email, "code": phoneRecoveryTestCode,
	}, nil)
	require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())
	var response map[string]any
	testhelpers.ParseJSON(t, verified, &response)
	require.NotContains(t, response, "mfa_challenge_token")
	token, ok := response["recovery_token"].(string)
	require.True(t, ok)
	return token
}

func completePhoneRecovery(t *testing.T, ts *testhelpers.TestServer, challenge string) string {
	t.Helper()
	response := completePhoneRecoveryResponse(t, ts, challenge)
	token, ok := response["recovery_token"].(string)
	require.True(t, ok)
	return token
}

func completePhoneRecoveryResponse(t *testing.T, ts *testhelpers.TestServer, challenge string) map[string]any {
	t.Helper()
	sent := ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath, map[string]string{
		"mfa_challenge_token": challenge, "route": "text",
	}, nil)
	require.Equal(t, http.StatusAccepted, sent.Code, sent.Body.String())
	verified := ts.DoRequest(http.MethodPost, phoneRecoveryMFAVerifyPath, map[string]string{
		"mfa_challenge_token": challenge, "method": "sms", "code": phoneRecoveryTestCode,
	}, nil)
	require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())
	var response map[string]any
	testhelpers.ParseJSON(t, verified, &response)
	return response
}

func seedPhoneRecoveryCode(t *testing.T, ts *testhelpers.TestServer, email, code, userID string) {
	t.Helper()
	hash := sha256.Sum256([]byte(code))
	record, err := json.Marshal(map[string]any{
		"code_hash": hex.EncodeToString(hash[:]), "user_id": userID, "attempts": 0,
	})
	require.NoError(t, err)
	require.NoError(t, ts.Redis.Set(context.Background(), "recovery_code:"+email, record, 10*time.Minute).Err())
}

// pqTextArray keeps test SQL parameter construction local without exposing a
// phone destination or relying on PostgreSQL array literal interpolation.
func pqTextArray(values []string) any { return pq.Array(values) }

func resetPhoneRecoverySendBudget(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser) {
	t.Helper()
	var destinationDigest string
	require.NoError(t, ts.DB.QueryRow(`SELECT destination_digest FROM user_mfa_phone_factors WHERE user_id = $1 AND enabled`, user.ID).Scan(&destinationDigest))
	mac := hmac.New(sha256.New, []byte(ts.Config.PhoneMFA.DestinationHMACKey))
	_, err := mac.Write([]byte("concord/phone-mfa/source/v1\x00" + "192.0.2.1"))
	require.NoError(t, err)
	prefix := "mfa:{phone-budget}:send:"
	require.NoError(t, ts.Redis.Del(context.Background(), prefix+"account:"+user.ID, prefix+"destination:"+destinationDigest,
		prefix+"source:"+hex.EncodeToString(mac.Sum(nil))).Err())
}

func phoneRecoveryDeviceBody(t *testing.T, userID, token string) devicerecovery.CreateBody {
	t.Helper()
	raw, err := os.ReadFile("../../../../docs/design/trusted-recovery-v2-vectors.json")
	require.NoError(t, err)
	var vector struct {
		Context devicerecovery.Context `json:"context"`
	}
	require.NoError(t, json.Unmarshal(raw, &vector))
	return devicerecovery.CreateBody{
		ProtocolVersion:    2,
		RecoveryToken:      token,
		ServerOrigin:       vector.Context.ServerOrigin,
		AccountBinding:     devicerecovery.AccountBinding(userID),
		RequesterNonce:     vector.Context.RequesterNonce,
		RequesterPublicKey: vector.Context.RequesterPublicKey,
	}
}

// unpausedSocialRecovery mirrors the established social-handler test shape:
// production deliberately pauses public social recovery, so the test mounts
// only the real handler and its real MFA policy checker to exercise the token
// guard rather than asserting the unrelated pause middleware.
func unpausedSocialRecovery(t *testing.T, ts *testhelpers.TestServer, provider *recordingPhoneProvider, body map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	handler := phoneRecoveryHandler(t, ts, provider)
	authHandler := auth.NewHandler(ts.DB, ts.Redis, logger.NewWithWriter(io.Discard), testhelpers.TestJWTSecret, nil)
	authHandler.SetMFAChecker(handler)
	router := gin.New()
	router.POST(phoneRecoverySocialPath, authHandler.CreateSocialRecoveryRequest)
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	request := httptest.NewRequest(http.MethodPost, phoneRecoverySocialPath, bytes.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func phoneRecoveryHandler(t *testing.T, ts *testhelpers.TestServer, provider *recordingPhoneProvider) *mfa.Handler {
	t.Helper()
	keyring, err := mfa.ParseKeyring(ts.Config.MFAEncryptionKey, ts.Config.MFAEncryptionKeyVersion, ts.Config.MFAEncryptionKeysRetired)
	require.NoError(t, err)
	var generationID string
	require.NoError(t, ts.DB.QueryRow(`SELECT generation_id::text FROM phone_mfa_deployment_state WHERE singleton`).Scan(&generationID))
	phone, err := mfa.NewPhoneOperations(ts.DB, keyring, ts.Config.PhoneMFA, provider, generationID, ts.Redis)
	require.NoError(t, err)
	checker := mfa.NewHandler(ts.DB, ts.Redis, logger.NewWithWriter(io.Discard), keyring, testhelpers.TestJWTSecret, nil, "test")
	checker.SetPhoneOperations(phone)
	return checker
}
