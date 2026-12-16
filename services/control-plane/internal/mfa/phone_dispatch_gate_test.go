package mfa_test

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type pausedPolicyProvider struct {
	mu      sync.Mutex
	starts  int
	entered chan struct{}
	release chan struct{}
}

func (p *pausedPolicyProvider) Start(ctx context.Context, _ phoneverify.StartRequest) (phoneverify.Verification, error) {
	p.mu.Lock()
	p.starts++
	p.mu.Unlock()
	select {
	case p.entered <- struct{}{}:
	default:
	}
	select {
	case <-p.release:
		return phoneverify.Verification{SID: "VE0123456789abcdef0123456789abcdef", Channel: phoneverify.ChannelText, Status: phoneverify.StatusPending}, nil
	case <-ctx.Done():
		return phoneverify.Verification{}, ctx.Err()
	}
}

func (p *pausedPolicyProvider) Check(context.Context, phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	return phoneverify.CheckResult{Status: phoneverify.StatusPending}, nil
}

func (p *pausedPolicyProvider) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.starts
}

func allowAllPhonePolicy() mfa.PhonePolicy {
	return mfa.PhonePolicy{Required: true, Allow: func(context.Context, *sql.Tx, mfa.PhonePolicyRequest) (bool, error) { return true, nil }}
}

func policyRequest(t *testing.T, ts *testhelpers.TestServer, suffix, phone string) (mfa.PhoneStartRequest, context.Context) {
	t.Helper()
	user := ts.CreateTestUser(t, suffix)
	return mfa.PhoneStartRequest{
		UserID: user.ID, SessionID: testhelpers.AccessIdentityForToken(t, user.AccessToken).SID.String(), CredentialEpoch: fixturePhoneEpoch(t, ts, user.ID),
		Purpose: mfa.PhonePurposeEnrollment, Phone: phone, Route: config.PhoneMFARouteText, ConsentVersion: ts.Config.PhoneMFA.ConsentVersion,
	}, testhelpers.WithAccessIdentity(t.Context(), t, user)
}

func TestPhoneDispatchGateCloseWaitsForPausedStartAndRequiresExplicitReopen(t *testing.T) {
	provider := &pausedPolicyProvider{entered: make(chan struct{}, 1), release: make(chan struct{})}
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, provider)
	first := policyReplica(t, ts, provider, allowAllPhonePolicy())
	second := policyReplica(t, ts, provider, allowAllPhonePolicy())
	request, requestCtx := policyRequest(t, ts, "gate-pause", "+12025550161")
	result := make(chan error, 1)
	go func() {
		_, err := first.StartEnrollment(requestCtx, request)
		result <- err
	}()

	select {
	case <-provider.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("provider start did not pause")
	}
	closeCtx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	_, err := phonedispatch.Close(closeCtx, ts.DB)
	require.Error(t, err)
	// The deadline may have interrupted the last read. Query durable state
	// independently instead of relying on partial output from the timeout.
	state, err := phonedispatch.Status(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.False(t, state.Open)
	assert.Positive(t, state.Pending)
	_, err = phonedispatch.Reopen(t.Context(), ts.DB, state.Revision)
	require.Error(t, err, "cannot reopen while an admitted sender is paused")

	close(provider.release)
	require.NoError(t, <-result)
	state, err = phonedispatch.Close(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.False(t, state.Open)
	assert.Zero(t, state.Pending)

	blocked, blockedCtx := policyRequest(t, ts, "gate-closed", "+12025550162")
	status, err := second.PhoneStatus(blockedCtx, blocked.UserID)
	require.NoError(t, err)
	assert.False(t, status.EnrollmentAllowed)
	restarted := policyReplica(t, ts, provider, allowAllPhonePolicy())
	_, err = restarted.StartEnrollment(blockedCtx, blocked)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	_, err = second.StartEnrollment(blockedCtx, blocked)
	require.Error(t, err)
	assert.Equal(t, 1, provider.count())

	_, err = phonedispatch.Reopen(t.Context(), ts.DB, state.Revision-1)
	require.Error(t, err)
	_, err = phonedispatch.Reopen(t.Context(), ts.DB, state.Revision)
	require.NoError(t, err)
	_, err = second.StartEnrollment(blockedCtx, blocked)
	require.NoError(t, err)
	assert.Equal(t, 2, provider.count())
}

func TestPhoneDispatchGateRevokedRetryDoesNotCallProvider(t *testing.T) {
	provider := &policyGateProvider{}
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, provider)
	allowed := true
	policy := mfa.PhonePolicy{Required: true, Allow: func(_ context.Context, _ *sql.Tx, request mfa.PhonePolicyRequest) (bool, error) {
		return allowed || request.Phase == mfa.PhonePolicyOffer, nil
	}}
	engine := policyReplica(t, ts, provider, policy)
	request, requestCtx := policyRequest(t, ts, "gate-retry", "+12025550163")
	op, err := engine.StartEnrollment(requestCtx, request)
	require.NoError(t, err)
	require.Equal(t, 1, provider.count())
	readyPhoneResend(t, ts, op.ID)
	allowed = false

	_, err = engine.RetryEnrollment(requestCtx, request.UserID, request.SessionID, op.ID, request.Route)
	require.Error(t, err)
	assert.Equal(t, 1, provider.count())
}

func TestPhoneDispatchGateStaleReservationCannotSurviveCloseAndReopen(t *testing.T) {
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, &policyGateProvider{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stale, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = stale.Rollback() }()
	revision, err := phonedispatch.OpenRevision(ctx, stale)
	require.NoError(t, err)

	closed, err := phonedispatch.Close(ctx, ts.DB)
	require.NoError(t, err)
	require.Zero(t, closed.Pending)
	fresh, err := phonedispatch.Reopen(ctx, ts.DB, closed.Revision)
	require.NoError(t, err)
	require.Greater(t, fresh.Revision, revision)
	err = phonedispatch.Admit(ctx, stale, revision, "8db9d30c-2d23-4286-8346-69118bf01547")
	require.ErrorIs(t, err, sql.ErrNoRows)
	require.NoError(t, stale.Commit())
	state, err := phonedispatch.Status(ctx, ts.DB)
	require.NoError(t, err)
	assert.Equal(t, fresh, state)
}

func TestPhoneDispatchGateRechecksAfterCancellation(t *testing.T) {
	for _, mode := range []string{"revoke policy", "close and reopen"} {
		t.Run(mode, func(t *testing.T) {
			f := newRestartFixture(t)
			f.expire(t)
			allowed := true
			engine := policyReplica(t, f.ts, f.provider, mfa.PhonePolicy{
				Required: true,
				Allow: func(_ context.Context, _ *sql.Tx, r mfa.PhonePolicyRequest) (bool, error) {
					return allowed && r.UserID == f.challenge.UserID && r.Purpose == mfa.PhonePurposeLogin, nil
				},
			})
			f.provider.onCancel = func(ctx context.Context) error {
				if mode == "revoke policy" {
					allowed = false
					return nil
				}
				state, err := phonedispatch.Close(ctx, f.ts.DB)
				require.NoError(t, err)
				_, err = phonedispatch.Reopen(ctx, f.ts.DB, state.Revision)
				require.NoError(t, err)
				return nil
			}
			_, err := engine.StartChallenge(t.Context(), f.fresh())
			require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
			require.Len(t, f.provider.cancellations, 1)
			assert.Equal(t, 1, f.provider.starts)
		})
	}
}
