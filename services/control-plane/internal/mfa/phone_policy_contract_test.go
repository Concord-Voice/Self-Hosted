package mfa_test

import (
	"context"
	"database/sql"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type policyGateProvider struct {
	mu     sync.Mutex
	starts int
}

func (p *policyGateProvider) Start(_ context.Context, _ phoneverify.StartRequest) (phoneverify.Verification, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.starts++
	return phoneverify.Verification{SID: "VE0123456789abcdef0123456789abcdef", Channel: phoneverify.ChannelText, Status: phoneverify.StatusPending}, nil
}

func (p *policyGateProvider) Check(context.Context, phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	return phoneverify.CheckResult{Status: phoneverify.StatusPending}, nil
}

func (p *policyGateProvider) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.starts
}

func policyReplica(t *testing.T, ts *testhelpers.TestServer, provider phoneverify.Provider, policy mfa.PhonePolicy) *mfa.PhoneOperations {
	t.Helper()
	ring, err := mfa.ParseKeyring(ts.Config.MFAEncryptionKey, ts.Config.MFAEncryptionKeyVersion, ts.Config.MFAEncryptionKeysRetired)
	require.NoError(t, err)
	generation, err := mfa.InitializePhoneGeneration(t.Context(), ts.DB, ts.Config.PhoneMFA)
	require.NoError(t, err)
	operations, err := mfa.NewPhoneOperationsWithPolicy(ts.DB, ring, ts.Config.PhoneMFA, provider, generation, ts.Redis, policy)
	require.NoError(t, err)
	return operations
}

func TestPhonePolicyRequiredDenialDoesNotDispatch(t *testing.T) {
	provider := &policyGateProvider{}
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, provider)
	policy := mfa.PhonePolicy{
		Required: true,
		Allow: func(_ context.Context, _ *sql.Tx, request mfa.PhonePolicyRequest) (bool, error) {
			return request.Phase != mfa.PhonePolicyReserve, nil
		},
	}
	engine := policyReplica(t, ts, provider, policy)
	user := ts.CreateTestUser(t, "policy-required-denial")
	ctx := testhelpers.WithAccessIdentity(t.Context(), t, user)
	request := mfa.PhoneStartRequest{UserID: user.ID, SessionID: testhelpers.AccessIdentityForToken(t, user.AccessToken).SID.String(), CredentialEpoch: fixturePhoneEpoch(t, ts, user.ID), Purpose: mfa.PhonePurposeEnrollment, Phone: "+12025550151", Route: "text", ConsentVersion: ts.Config.PhoneMFA.ConsentVersion}

	_, err := engine.StartEnrollment(ctx, request)
	require.Error(t, err)
	assert.Zero(t, provider.count())
	var operations int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM phone_mfa_operations WHERE user_id=$1`, user.ID).Scan(&operations))
	assert.Zero(t, operations)
}

func TestPhonePolicyFinalDispatchRecheckDoesNotCallProvider(t *testing.T) {
	provider := &policyGateProvider{}
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, provider)
	var phasesMu sync.Mutex
	var phases []mfa.PhonePolicyPhase
	policy := mfa.PhonePolicy{
		Required: true,
		Allow: func(_ context.Context, _ *sql.Tx, request mfa.PhonePolicyRequest) (bool, error) {
			phasesMu.Lock()
			defer phasesMu.Unlock()
			phases = append(phases, request.Phase)
			return request.Phase != mfa.PhonePolicyDispatch, nil
		},
	}
	engine := policyReplica(t, ts, provider, policy)
	user := ts.CreateTestUser(t, "policy-final-recheck")
	ctx := testhelpers.WithAccessIdentity(t.Context(), t, user)
	request := mfa.PhoneStartRequest{UserID: user.ID, SessionID: testhelpers.AccessIdentityForToken(t, user.AccessToken).SID.String(), CredentialEpoch: fixturePhoneEpoch(t, ts, user.ID), Purpose: mfa.PhonePurposeEnrollment, Phone: "+12025550152", Route: "text", ConsentVersion: ts.Config.PhoneMFA.ConsentVersion}

	_, err := engine.StartEnrollment(ctx, request)
	require.Error(t, err)
	assert.Zero(t, provider.count())
	phasesMu.Lock()
	defer phasesMu.Unlock()
	assert.Contains(t, phases, mfa.PhonePolicyReserve)
	assert.Contains(t, phases, mfa.PhonePolicyDispatch)
}

func TestPhonePolicyStatusSeparatesEnrollmentFromExistingFactor(t *testing.T) {
	provider := &policyGateProvider{}
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, provider)
	policy := mfa.PhonePolicy{Required: true, Allow: func(context.Context, *sql.Tx, mfa.PhonePolicyRequest) (bool, error) { return false, nil }}
	engine := policyReplica(t, ts, provider, policy)
	user := ts.CreateTestUser(t, "policy-status")

	status, err := engine.PhoneStatus(t.Context(), user.ID)
	require.NoError(t, err)
	assert.False(t, status.EnrollmentAllowed)
	assert.Empty(t, status.Routes)
}

func TestPhonePolicyRevocationPreservesExistingFactorAtActivation(t *testing.T) {
	ts, provider, user, _, _ := phoneRecoveryFixture(t, nil)
	ctx := testhelpers.WithAccessIdentity(t.Context(), t, user)
	sid := testhelpers.AccessIdentityForToken(t, user.AccessToken).SID.String()
	epoch := fixturePhoneEpoch(t, ts, user.ID)
	allowed := true
	var activation mfa.PhonePolicyRequest
	engine := policyReplica(t, ts, provider, mfa.PhonePolicy{
		Required: true,
		Allow: func(_ context.Context, _ *sql.Tx, r mfa.PhonePolicyRequest) (bool, error) {
			if r.Phase == mfa.PhonePolicyActivate {
				activation = r
			}
			return allowed, nil
		},
	})
	before, err := engine.ReadFactor(ctx, user.ID)
	require.NoError(t, err)
	require.True(t, before.Enabled)
	op, err := engine.StartEnrollment(ctx, mfa.PhoneStartRequest{
		UserID: user.ID, SessionID: sid, CredentialEpoch: epoch, Purpose: mfa.PhonePurposeEnrollment,
		Phone: "+12025550154", Route: "text", ConsentVersion: ts.Config.PhoneMFA.ConsentVersion,
	})
	require.NoError(t, err)
	proof, err := engine.CheckEnrollment(ctx, mfa.PhoneEnrollmentCheck{
		UserID: user.ID, SessionID: sid, CredentialEpoch: epoch, OperationID: op.ID, Code: "729104",
	})
	require.NoError(t, err)
	allowed = false
	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, "SELECT id FROM users WHERE id=$1 FOR UPDATE", user.ID)
	require.NoError(t, err)
	require.ErrorIs(t, engine.CompleteEnrollmentTx(ctx, tx, proof, sid), mfa.ErrPhoneMFAUnavailable)
	require.NoError(t, tx.Rollback())
	assert.Equal(t, user.ID, activation.UserID)
	assert.Equal(t, mfa.PhonePurposeEnrollment, activation.Purpose)
	assert.Equal(t, "text", string(activation.Route))
	assert.NotEmpty(t, activation.DestinationDigest)
	assert.NotEqual(t, before.DestinationDigest, activation.DestinationDigest)
	after, err := engine.ReadFactor(ctx, user.ID)
	require.NoError(t, err)
	assert.Equal(t, before, after)
}
