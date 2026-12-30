package mfa_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refusingPhoneDelivery refuses sends while refusal is set.
type refusingPhoneDelivery struct {
	scriptedPhoneDelivery
	refusal error
	during  func() // runs while the provider holds the send
}

func (p *refusingPhoneDelivery) Start(ctx context.Context, r phoneverify.StartRequest) (phoneverify.Verification, error) {
	result, err := p.scriptedPhoneDelivery.Start(ctx, r)
	if p.during != nil {
		p.during()
	}
	if p.refusal != nil {
		return phoneverify.Verification{}, p.refusal
	}
	return result, err
}

var landline = &phoneverify.Rejection{Reason: phoneverify.ReasonNumberUnsupported, Code: 60205}

func TestPhoneRefusedFirstSendFreesTheNumber(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	provider := &refusingPhoneDelivery{refusal: landline}
	provider.sid = "VE0123456789abcdef0123456789abcdef"
	ts, engine, request, ctx := newDispatchContractFixture(t, provider)
	var evidenceName string
	var evidenceLine []byte
	mfa.SetPhoneEvidenceWriterForTest(engine, func(name string, line []byte) error {
		evidenceName, evidenceLine = name, append([]byte(nil), line...)
		return nil
	})
	_, err := engine.StartEnrollment(ctx, request)
	var rejection *phoneverify.Rejection
	require.ErrorAs(t, err, &rejection)
	assert.Equal(t, phoneverify.ReasonNumberUnsupported, rejection.Reason)
	assert.Contains(t, logs.String(), "failure_class=phone_provider_rejected")
	assert.NotContains(t, logs.String(), "reason=")
	assert.NotContains(t, logs.String(), "provider_code=")
	assert.NotContains(t, logs.String(), "route=")
	assert.NotContains(t, logs.String(), request.Phone)
	assert.NotContains(t, logs.String(), request.UserID)
	assert.Equal(t, "phone-refusal.jsonl", evidenceName)
	var proof map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(evidenceLine, &proof))
	assert.Len(t, proof, 5, "restricted diagnostic has an allowlisted schema only")
	assert.Contains(t, proof, "time")
	assert.NotContains(t, string(evidenceLine), provider.sid)
	assert.NotContains(t, logs.String(), "60205")
	assert.JSONEq(t, `"phone_provider_rejected"`, string(proof["failure_class"]))
	assert.JSONEq(t, `"phone_number_unsupported"`, string(proof["reason"]))
	assert.JSONEq(t, `60205`, string(proof["provider_code"]))
	assert.JSONEq(t, `"text"`, string(proof["route"]))
	assert.NotContains(t, string(evidenceLine), request.Phone)
	assert.NotContains(t, string(evidenceLine), request.UserID)

	gate, err := phonedispatch.Status(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.Zero(t, gate.Pending)
	var state string
	var cleared, fenced bool
	require.NoError(t, ts.DB.QueryRow(`SELECT o.state, o.phone_ciphertext IS NULL, c.safe_reuse_after > clock_timestamp()
		FROM phone_mfa_operations o JOIN phone_mfa_destination_claims c ON c.owner_operation_id=o.operation_id
		WHERE o.user_id=$1`, request.UserID).Scan(&state, &cleared, &fenced))
	assert.Equal(t, "canceled", state)
	assert.True(t, cleared, "the refused candidate number must not stay")
	assert.False(t, fenced, "a refused send must not reserve the number")
	assert.Empty(t, consentRecords(t, ts), "a number that got no message leaves no consent record")

	provider.refusal = nil
	other := ts.CreateTestUser(t, "phonerefusedother")
	next := request
	next.UserID = other.ID
	next.SessionID = testhelpers.AccessIdentityForToken(t, other.AccessToken).SID.String()
	next.CredentialEpoch = fixturePhoneEpoch(t, ts, other.ID)
	_, err = engine.StartEnrollment(testhelpers.WithAccessIdentity(t.Context(), t, other), next)
	require.NoError(t, err, "another account can use the number at once")
}

// mfa-rekey queues for its table lock behind an open write. It must give up
// before the refused send does, or the number would stay for years.
func TestPhoneRefusedSendDeletesTheNumberBehindAQueuedRekey(t *testing.T) {
	provider := &refusingPhoneDelivery{refusal: landline}
	ts, engine, request, ctx := newDispatchContractFixture(t, provider)
	ring, err := mfa.ParseKeyring(strings.Repeat("02", 32), 2, "1:"+ts.Config.MFAEncryptionKey)
	require.NoError(t, err)
	writer, err := ts.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = writer.Rollback() }()
	rekeyed := make(chan error, 1)
	provider.during = func() {
		_, lockErr := writer.Exec(`UPDATE phone_mfa_consent_events SET retention_days=retention_days WHERE FALSE`)
		assert.NoError(t, lockErr)
		go func() {
			_, rekeyErr := mfa.RekeyPhoneFactors(t.Context(), ts.DB, ring, 10, false)
			rekeyed <- rekeyErr
		}()
		testdb.WaitForRelationLockWaiter(t, ts.DB, "phone_mfa_consent_events", "ShareLock")
	}
	_, err = engine.StartEnrollment(ctx, request)
	require.ErrorIs(t, err, phoneverify.ErrRejected)
	assert.Empty(t, consentRecords(t, ts))
	assert.Error(t, <-rekeyed, "the operator reruns the rekey")
}

// An erasure holds the user and the consent record while the provider refuses.
// The release must wait for it, not deadlock with it.
func TestPhoneRefusedSendDuringAccountErasureLeavesNoNumber(t *testing.T) {
	provider := &refusingPhoneDelivery{refusal: landline}
	ts, engine, request, ctx := newDispatchContractFixture(t, provider)
	erasure, err := ts.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = erasure.Rollback() }()
	var txID int64
	require.NoError(t, erasure.QueryRow(`SELECT txid_current()`).Scan(&txID))
	provider.during = func() {
		for _, lock := range []string{
			`SELECT 1 FROM users WHERE id=$1 FOR UPDATE`,
			`SELECT 1 FROM phone_mfa_consent_events WHERE user_id=$1 FOR UPDATE`,
		} {
			_, lockErr := erasure.Exec(lock, request.UserID)
			assert.NoError(t, lockErr)
		}
	}
	sent := make(chan error, 1)
	go func() {
		_, sendErr := engine.StartEnrollment(ctx, request)
		sent <- sendErr
	}()
	testdb.WaitForRowLockWaiter(t, ts.DB, testdb.TransactionIDForLockProbe(txID))
	_, err = erasure.Exec(`DELETE FROM users WHERE id=$1`, request.UserID)
	require.NoError(t, err, "the erasure must not deadlock with the release")
	require.NoError(t, erasure.Commit())
	require.Error(t, <-sent)
	assert.Empty(t, consentRecords(t, ts))
}

func TestPhoneRefusedSendsStayWithinTheSendBudget(t *testing.T) {
	provider := &refusingPhoneDelivery{refusal: landline}
	_, engine, request, ctx := newDispatchContractFixture(t, provider)
	for range 3 {
		_, err := engine.StartEnrollment(ctx, request)
		require.ErrorIs(t, err, phoneverify.ErrRejected)
	}
	_, err := engine.StartEnrollment(ctx, request)
	require.ErrorIs(t, err, mfa.ErrPhoneMFACooldown)
	assert.Equal(t, 3, provider.starts, "a refusal must not refund the send budget")
}

func TestPhoneRefusedRetryKeepsTheEarlierCode(t *testing.T) {
	provider := &refusingPhoneDelivery{}
	provider.sid = "VE0123456789abcdef0123456789abcdef"
	ts, engine, request, ctx := newDispatchContractFixture(t, provider)
	op, err := engine.StartEnrollment(ctx, request)
	require.NoError(t, err)
	fence := func() (value time.Time) {
		t.Helper()
		require.NoError(t, ts.DB.QueryRow(`SELECT safe_reuse_after FROM phone_mfa_destination_claims WHERE owner_operation_id=$1`, op.ID).Scan(&value))
		return value
	}
	prior := fence()

	readyPhoneResend(t, ts, op.ID)
	provider.refusal = &phoneverify.Rejection{Reason: phoneverify.ReasonRouteUnavailable, Code: 60223}
	_, err = engine.RetryEnrollment(ctx, request.UserID, request.SessionID, op.ID, request.Route)
	require.ErrorIs(t, err, phoneverify.ErrRejected)
	assert.Equal(t, prior, fence(), "the earlier code keeps its exact fence")
	require.Len(t, consentRecords(t, ts), 1, "the delivered code keeps its consent record")
	var state string
	var attempts int
	var cooling bool
	require.NoError(t, ts.DB.QueryRow(`SELECT state, send_attempts, next_send_at > clock_timestamp()+interval '20 seconds'
		FROM phone_mfa_operations WHERE operation_id=$1`, op.ID).Scan(&state, &attempts, &cooling))
	assert.Equal(t, "pending", state)
	assert.Equal(t, 2, attempts, "a refused retry is counted")
	assert.True(t, cooling, "a refused retry starts the cooldown")

	provider.checkStatus = phoneverify.StatusApproved
	_, err = engine.CheckEnrollment(ctx, mfa.PhoneEnrollmentCheck{
		UserID: request.UserID, SessionID: request.SessionID, CredentialEpoch: request.CredentialEpoch,
		OperationID: op.ID, Code: "271301",
	})
	require.NoError(t, err, "the earlier code still works")
}

func TestPhoneRefusedChallengeSendCanSwitchRoute(t *testing.T) {
	for _, purpose := range []string{"login", "recovery"} {
		t.Run(purpose, func(t *testing.T) {
			ts, provider, user, _, challenge := phoneRecoveryFixture(t, nil)
			if purpose == "login" {
				login := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": user.Email, "password": testPassword}, nil)
				require.Equal(t, http.StatusOK, login.Code, login.Body.String())
				var body struct {
					Token string `json:"mfa_challenge_token"`
				}
				testhelpers.ParseJSON(t, login, &body)
				challenge = body.Token
			}
			_, err := ts.DB.Exec(`INSERT INTO phone_mfa_consent_events
				(consent_id,user_id,factor_id,destination_digest,action,route,consent_version,terms_url,privacy_url,retention_days)
				SELECT $2,user_id,factor_id,destination_digest,action,'whatsapp',consent_version,terms_url,privacy_url,retention_days
				FROM phone_mfa_consent_events WHERE user_id=$1 AND action='grant' AND route='text'`, user.ID, uuid.NewString())
			require.NoError(t, err)
			send := func(route string) *httptest.ResponseRecorder {
				return ts.DoRequest(http.MethodPost, phoneRecoveryPhoneSendPath,
					map[string]string{"mfa_challenge_token": challenge, "route": route}, nil)
			}

			provider.refuse = &phoneverify.Rejection{Reason: phoneverify.ReasonRouteUnavailable, Code: 60223}
			refused := send("text")
			require.Equal(t, http.StatusUnprocessableEntity, refused.Code, refused.Body.String())
			assert.Contains(t, refused.Body.String(), `"code":"phone_route_unavailable"`)

			provider.refuse = nil
			switched := send("whatsapp")
			require.Equal(t, http.StatusAccepted, switched.Code, switched.Body.String())
		})
	}
}

// hookedPhoneDelivery runs a step while a refused send is in flight.
type hookedPhoneDelivery struct {
	refusingPhoneDelivery
	during func()
}

func (p *hookedPhoneDelivery) Start(ctx context.Context, r phoneverify.StartRequest) (phoneverify.Verification, error) {
	p.during()
	return p.refusingPhoneDelivery.Start(ctx, r)
}

func TestPhoneRefusalThatCannotBeRecordedKeepsTheFence(t *testing.T) {
	for name, statement := range map[string]string{
		"revoked during the send":       `UPDATE phone_mfa_operations SET state='revoked',phone_ciphertext=NULL,phone_nonce=NULL,encryption_key_version=NULL`,
		"release blocked until it ends": `SELECT 1 FROM phone_mfa_operations FOR UPDATE`,
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			provider := &hookedPhoneDelivery{refusingPhoneDelivery: refusingPhoneDelivery{refusal: landline}}
			ts, engine, request, ctx := newDispatchContractFixture(t, provider)
			tx, err := ts.DB.Begin()
			require.NoError(t, err)
			provider.during = func() {
				_, err := tx.Exec(statement)
				assert.NoError(t, err)
				if name == "revoked during the send" {
					assert.NoError(t, tx.Commit())
				}
			}
			_, err = engine.StartEnrollment(ctx, request)
			require.ErrorIs(t, err, mfa.ErrPhoneMFAUncertain)
			require.NotErrorIs(t, err, phoneverify.ErrRejected)
			_ = tx.Rollback()
			var fenced bool
			require.NoError(t, ts.DB.QueryRow(`SELECT safe_reuse_after > clock_timestamp()+interval '1 hour'
				FROM phone_mfa_destination_claims`).Scan(&fenced))
			assert.True(t, fenced)
			assert.Contains(t, logs.String(), "failure_class=phone_provider_rejected", "the refusal is logged even when it cannot be recorded")
			assert.NotContains(t, logs.String(), "reason=")
			assert.NotContains(t, logs.String(), "provider_code=")
			assert.NotContains(t, logs.String(), "route=")
			assert.Equal(t, name != "revoked during the send", strings.Contains(logs.String(), "phone_dispatch_cancel_commit"))
			assert.NotContains(t, logs.String(), request.Phone)
			assert.NotContains(t, logs.String(), request.UserID)
			assert.NotContains(t, logs.String(), "error=", "cancellation diagnostics must stay within the closed failure class")
		})
	}
}

func TestPhoneRefusedCredentialsFreeTheNumberWithoutAReason(t *testing.T) {
	provider := &refusingPhoneDelivery{refusal: &phoneverify.Rejection{Reason: phoneverify.ReasonCredentials, Code: 20003}}
	provider.sid = "VE0123456789abcdef0123456789abcdef"
	_, engine, request, ctx := newDispatchContractFixture(t, provider)
	_, err := engine.StartEnrollment(ctx, request)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	require.NotErrorIs(t, err, phoneverify.ErrRejected)
	provider.refusal = nil
	_, err = engine.StartEnrollment(ctx, request)
	require.NoError(t, err)
}

func TestPhoneSetupReportsTheRefusalReason(t *testing.T) {
	provider := &refusingPhoneDelivery{refusal: landline}
	host, port, roots, _ := captureVerificationEmail(t, false)
	ts := testhelpers.SetupTestServerWithPhoneVerificationProviderAndSMTP(t, provider, host, port, roots)
	user := ts.CreateTestUser(t, "phonerefusedhttp")
	secret, _ := enrollTOTP(t, ts, user)
	code, err := totp.GenerateCode(secret, time.Now())
	require.NoError(t, err)
	response := ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
		"password": testPassword, "mfa_code": code, "phone": "+14155550123", "route": "text",
		"consent_version": ts.Config.PhoneMFA.ConsentVersion, "consented": true,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusUnprocessableEntity, response.Code, response.Body.String())
	assert.Contains(t, response.Body.String(), `"code":"phone_number_unsupported"`)

	provider.refusal = nil
	provider.sid = "VE0123456789abcdef0123456789abcdef"
	code, err = totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	require.NoError(t, err)
	response = ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/setup", map[string]any{
		"password": testPassword, "mfa_code": code, "phone": "+14155550123", "route": "text",
		"consent_version": ts.Config.PhoneMFA.ConsentVersion, "consented": true,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusCreated, response.Code, response.Body.String())
	var operation struct {
		ID string `json:"enrollment_id"`
	}
	testhelpers.ParseJSON(t, response, &operation)
	readyPhoneResend(t, ts, operation.ID)
	provider.refusal = &phoneverify.Rejection{Reason: phoneverify.ReasonRateLimited, Code: 20429}
	response = ts.DoRequest(http.MethodPost, "/api/v1/mfa/phone/retry",
		map[string]any{"enrollment_id": operation.ID, "route": "text"}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusTooManyRequests, response.Code, response.Body.String())
	assert.Contains(t, response.Body.String(), `"code":"phone_rate_limited"`)
	assert.Equal(t, "30", response.Header().Get("Retry-After"))
}
