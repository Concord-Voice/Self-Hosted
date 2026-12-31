package mfa_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type dispatchContractProvider struct {
	mu             sync.Mutex
	starts, checks int
	start          phoneverify.Verification
	startErr       error
	check          phoneverify.CheckResult
}

func (p *dispatchContractProvider) Start(_ context.Context, _ phoneverify.StartRequest) (phoneverify.Verification, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.starts++
	return p.start, p.startErr
}

func (p *dispatchContractProvider) Check(_ context.Context, _ phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checks++
	return p.check, nil
}

func (p *dispatchContractProvider) counts() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.starts, p.checks
}

func newDispatchContractFixture(t *testing.T, provider phoneverify.Provider) (*testhelpers.TestServer, *mfa.PhoneOperations, mfa.PhoneStartRequest, context.Context) {
	t.Helper()
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, provider)
	engine := phoneReplica(t, ts, provider)
	user := ts.CreateTestUser(t, "dispatchcontract")
	return ts, engine, mfa.PhoneStartRequest{
		UserID:          user.ID,
		SessionID:       testhelpers.AccessIdentityForToken(t, user.AccessToken).SID.String(),
		CredentialEpoch: fixturePhoneEpoch(t, ts, user.ID),
		Purpose:         mfa.PhonePurposeEnrollment,
		Phone:           "+12025550151",
		Route:           config.PhoneMFARouteText,
		ConsentVersion:  ts.Config.PhoneMFA.ConsentVersion,
	}, testhelpers.WithAccessIdentity(t.Context(), t, user)
}

func TestPhoneDispatchContractRejectsLocalInputBeforeProviderEffect(t *testing.T) {
	provider := &dispatchContractProvider{}
	_, engine, request, ctx := newDispatchContractFixture(t, provider)
	for _, tc := range []struct {
		name    string
		request mfa.PhoneStartRequest
	}{
		{"wrong consent", func() mfa.PhoneStartRequest { r := request; r.ConsentVersion = "obsolete"; return r }()},
		{"malformed destination", func() mfa.PhoneStartRequest { r := request; r.Phone = "not-a-number"; return r }()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := engine.StartEnrollment(ctx, tc.request)
			require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
		})
	}
	_, err := engine.RetryEnrollment(ctx, request.UserID, request.SessionID, "not-a-uuid", request.Route)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
	starts, checks := provider.counts()
	assert.Zero(t, starts)
	assert.Zero(t, checks)
}

func TestPhoneDispatchContractUSNumbersOnlyRefusesBeforeProviderEffect(t *testing.T) {
	provider := &dispatchContractProvider{start: phoneverify.Verification{
		SID: "VE0123456789abcdef0123456789abcdef", Status: phoneverify.StatusPending, Channel: phoneverify.ChannelText}}
	ts, _, request, ctx := newDispatchContractFixture(t, provider)
	// A settings change needs phone MFA off first, as the runbook says.
	_, err := mfa.InitializePhoneGeneration(ctx, ts.DB, config.PhoneMFAConfig{})
	require.NoError(t, err)
	ts.Config.PhoneMFA.USNumbersOnly = true
	engine := phoneReplica(t, ts, provider)
	for _, route := range []config.PhoneMFARoute{config.PhoneMFARouteText, config.PhoneMFARouteWhatsApp} {
		for _, number := range []string{"+442079460000", "+14165550151"} {
			foreign := request
			foreign.Phone, foreign.Route = number, route
			_, err := engine.StartEnrollment(ctx, foreign)
			var rejection *phoneverify.Rejection
			require.ErrorAs(t, err, &rejection)
			assert.Equal(t, phoneverify.ReasonNumberUnsupported, rejection.Reason)
		}
	}
	starts, _ := provider.counts()
	assert.Zero(t, starts)
	var stored int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM phone_mfa_operations`).Scan(&stored))
	assert.Zero(t, stored, "a refused number must not be stored")

	_, err = engine.StartEnrollment(ctx, request)
	require.NoError(t, err, "a US number still works")
}

func TestPhoneDispatchContractProviderFailureQuarantinesDestination(t *testing.T) {
	provider := &dispatchContractProvider{startErr: phoneverify.ErrRateLimited}
	ts, engine, request, ctx := newDispatchContractFixture(t, provider)
	_, err := engine.StartEnrollment(ctx, request)
	require.ErrorIs(t, err, mfa.ErrPhoneMFACooldown)
	starts, checks := provider.counts()
	require.Equal(t, 1, starts)
	require.Zero(t, checks)

	var id, state, dispatch string
	var quarantined bool
	require.NoError(t, ts.DB.QueryRow(`SELECT operation_id::text,state,dispatch_state,quarantine_until > now() FROM phone_mfa_operations WHERE user_id=$1`, request.UserID).Scan(&id, &state, &dispatch, &quarantined))
	assert.Equal(t, "send_unknown", state)
	assert.Equal(t, "unknown", dispatch)
	assert.True(t, quarantined)
	var fenced bool
	require.NoError(t, ts.DB.QueryRow(`SELECT safe_reuse_after > now()+interval '24 hours' FROM phone_mfa_destination_claims WHERE owner_operation_id=$1::uuid`, id).Scan(&fenced))
	assert.True(t, fenced)
	_, err = engine.RetryEnrollment(ctx, request.UserID, request.SessionID, id, request.Route)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAConflict)
	starts, _ = provider.counts()
	assert.Equal(t, 1, starts)
}

func TestPhoneDispatchContractCheckResultTransitionsAndAccounting(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status phoneverify.Status
		want   string
	}{
		{"pending completes reservation", phoneverify.StatusPending, "pending"},
		{"terminal expires operation", phoneverify.StatusCanceled, "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &dispatchContractProvider{start: phoneverify.Verification{SID: "VE0123456789abcdef0123456789abcdef", Channel: phoneverify.ChannelText, Status: phoneverify.StatusPending}, check: phoneverify.CheckResult{Status: tc.status}}
			ts, engine, request, ctx := newDispatchContractFixture(t, provider)
			op, err := engine.StartEnrollment(ctx, request)
			require.NoError(t, err)
			_, err = engine.CheckEnrollment(ctx, mfa.PhoneEnrollmentCheck{UserID: request.UserID, SessionID: request.SessionID, CredentialEpoch: request.CredentialEpoch, OperationID: op.ID, Code: "729104"})
			require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
			starts, checks := provider.counts()
			assert.Equal(t, 1, starts)
			assert.Equal(t, 1, checks)
			var state, dispatch string
			var attempts int
			require.NoError(t, ts.DB.QueryRow(`SELECT state,dispatch_state,check_attempts FROM phone_mfa_operations WHERE operation_id=$1`, op.ID).Scan(&state, &dispatch, &attempts))
			assert.Equal(t, tc.want, state)
			assert.Equal(t, "completed", dispatch)
			assert.Equal(t, 1, attempts)
		})
	}
}

func TestPhoneGenerationContractDisableRevokesInFlightDispatch(t *testing.T) {
	provider := &dispatchContractProvider{start: phoneverify.Verification{SID: "VE0123456789abcdef0123456789abcdef", Channel: phoneverify.ChannelText, Status: phoneverify.StatusPending}}
	ts, engine, request, ctx := newDispatchContractFixture(t, provider)
	op, err := engine.StartEnrollment(ctx, request)
	require.NoError(t, err)
	generation, err := mfa.InitializePhoneGeneration(ctx, ts.DB, config.PhoneMFAConfig{})
	require.NoError(t, err)
	assert.Empty(t, generation)
	var state string
	var ciphertext, nonce []byte
	require.NoError(t, ts.DB.QueryRow(`SELECT state,phone_ciphertext,phone_nonce FROM phone_mfa_operations WHERE operation_id=$1`, op.ID).Scan(&state, &ciphertext, &nonce))
	assert.Equal(t, "revoked", state)
	assert.Nil(t, ciphertext)
	assert.Nil(t, nonce)
	_, err = engine.RetryEnrollment(ctx, request.UserID, request.SessionID, op.ID, request.Route)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	starts, checks := provider.counts()
	assert.Equal(t, 1, starts)
	assert.Zero(t, checks)
	var unlinked bool
	require.NoError(t, ts.DB.QueryRow(`SELECT user_id IS NULL FROM phone_mfa_consent_events WHERE destination_digest=(SELECT destination_digest FROM phone_mfa_operations WHERE operation_id=$1)`, op.ID).Scan(&unlinked))
	assert.True(t, unlinked)
}

func TestPhoneDispatchContractProviderErrorIsUncertain(t *testing.T) {
	provider := &dispatchContractProvider{startErr: errors.New("provider transport failed")}
	ts, engine, request, ctx := newDispatchContractFixture(t, provider)
	_, err := engine.StartEnrollment(ctx, request)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUncertain)
	var state string
	var until time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT state,quarantine_until FROM phone_mfa_operations WHERE user_id=$1`, request.UserID).Scan(&state, &until))
	assert.Equal(t, "send_unknown", state)
	assert.True(t, until.After(time.Now()))
}
