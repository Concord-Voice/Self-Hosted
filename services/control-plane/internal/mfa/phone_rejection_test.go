package mfa_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refusingPhoneDelivery refuses sends while refusal is set.
type refusingPhoneDelivery struct {
	scriptedPhoneDelivery
	refusal error
}

func (p *refusingPhoneDelivery) Start(ctx context.Context, r phoneverify.StartRequest) (phoneverify.Verification, error) {
	result, err := p.scriptedPhoneDelivery.Start(ctx, r)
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
	_, err := engine.StartEnrollment(ctx, request)
	var rejection *phoneverify.Rejection
	require.ErrorAs(t, err, &rejection)
	assert.Equal(t, phoneverify.ReasonNumberUnsupported, rejection.Reason)
	assert.Contains(t, logs.String(), "provider_code=60205")
	assert.NotContains(t, logs.String(), request.Phone)
	assert.NotContains(t, logs.String(), request.UserID)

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

	provider.refusal = nil
	other := ts.CreateTestUser(t, "phonerefusedother")
	next := request
	next.UserID = other.ID
	next.SessionID = testhelpers.AccessIdentityForToken(t, other.AccessToken).SID.String()
	next.CredentialEpoch = fixturePhoneEpoch(t, ts, other.ID)
	_, err = engine.StartEnrollment(testhelpers.WithAccessIdentity(t.Context(), t, other), next)
	require.NoError(t, err, "another account can use the number at once")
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

func TestPhoneRefusedLoginSendCanBeRepeated(t *testing.T) {
	ts, _, user, _, _ := phoneRecoveryFixture(t, nil)
	provider := &refusingPhoneDelivery{refusal: &phoneverify.Rejection{Reason: phoneverify.ReasonOptedOut, Code: 21610}}
	provider.sid = "VEaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	engine := phoneReplica(t, ts, provider)
	request := mfa.PhoneChallengeStart{UserID: user.ID, CredentialEpoch: fixturePhoneEpoch(t, ts, user.ID),
		ChallengeJTI: uuid.NewString(), Purpose: mfa.PhonePurposeLogin, Route: config.PhoneMFARouteText}
	_, err := engine.StartChallenge(t.Context(), request)
	require.ErrorIs(t, err, phoneverify.ErrRejected)
	provider.refusal = nil
	op, err := engine.StartChallenge(t.Context(), request)
	require.NoError(t, err, "the same challenge can send again")
	assert.NotEmpty(t, op.ID)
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
}
