package mfa_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This single-grant fixture models adapter-owned storage. The immutable
// binding and the send permit commit together. Use transactional session
// settings on one connection so the runtime role needs no DDL privileges.
func grantPolicy(t *testing.T, db *sql.DB) mfa.PhonePolicy {
	t.Helper()
	db.SetMaxOpenConns(1)
	_, err := db.Exec(`SELECT set_config('test_grant.revision','1',false),
		set_config('test_grant.expires','infinity',false),
		set_config('test_grant.revoked','false',false),
		set_config('test_grant.denied_route','',false)`)
	require.NoError(t, err)
	return mfa.PhonePolicy{Required: true, Allow: func(ctx context.Context, tx *sql.Tx, r mfa.PhonePolicyRequest) (bool, error) {
		switch r.Phase {
		case mfa.PhonePolicyOffer, mfa.PhonePolicyReserve:
			return true, nil
		case mfa.PhonePolicyDispatch:
			if _, err := tx.ExecContext(ctx, `SELECT set_config('test_grant.binding',
				$1 || ':' || current_setting('test_grant.revision'), false)
				WHERE NULLIF(current_setting('test_grant.binding',true),'') IS NULL`, r.OperationID); err != nil {
				return false, err
			}
		case mfa.PhonePolicyCheck, mfa.PhonePolicyApprove, mfa.PhonePolicyActivate, mfa.PhonePolicyUse:
		default:
			return false, nil
		}
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", r.OperationID); err != nil {
			return false, err
		}
		var ok bool
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(
			current_setting('test_grant.binding',true) = $1 || ':' || current_setting('test_grant.revision')
			AND NOT current_setting('test_grant.revoked')::boolean
			AND current_setting('test_grant.expires')::timestamptz > clock_timestamp()
			AND current_setting('test_grant.denied_route') <> $2,false)`, r.OperationID, r.Route).Scan(&ok)
		return ok, err
	}}
}

func enrollmentCheck(r mfa.PhoneStartRequest, id string) mfa.PhoneEnrollmentCheck {
	return mfa.PhoneEnrollmentCheck{UserID: r.UserID, SessionID: r.SessionID, CredentialEpoch: r.CredentialEpoch, OperationID: id, Code: "271301"}
}

func TestPhoneContinuationPolicyRejectsExpiredWithdrawnAndReplacedGrant(t *testing.T) {
	provider := &scriptedPhoneDelivery{checkStatus: phoneverify.StatusApproved}
	ts, _, r, ctx := newPhoneEngineFixture(t, provider)
	engine := policyReplica(t, ts, provider, grantPolicy(t, ts.DB))
	op, err := engine.StartEnrollment(ctx, r)
	require.NoError(t, err)
	check := enrollmentCheck(r, op.ID)
	for _, change := range []string{
		"SELECT set_config('test_grant.revoked','true',false)",
		"SELECT set_config('test_grant.revoked','false',false),set_config('test_grant.expires','-infinity',false)",
		"SELECT set_config('test_grant.revision','2',false),set_config('test_grant.expires','infinity',false)",
	} {
		_, err = ts.DB.Exec(change)
		require.NoError(t, err)
		_, err = engine.CheckEnrollment(ctx, check)
		require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	}
	readyPhoneResend(t, ts, op.ID)
	_, err = engine.RetryEnrollment(ctx, r.UserID, r.SessionID, op.ID, r.Route)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	assert.Equal(t, 1, provider.starts)
	for _, policy := range []mfa.PhonePolicy{{Required: true}, {Allow: func(context.Context, *sql.Tx, mfa.PhonePolicyRequest) (bool, error) {
		return true, errors.New("private adapter detail")
	}}} {
		_, err = policyReplica(t, ts, provider, policy).CheckEnrollment(ctx, check)
		require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
		assert.NotContains(t, err.Error(), "private adapter detail")
	}
	assert.Zero(t, provider.checks)
	var attempts int
	require.NoError(t, ts.DB.QueryRow("SELECT check_attempts FROM phone_mfa_operations WHERE operation_id=$1", op.ID).Scan(&attempts))
	assert.Zero(t, attempts)
}

func TestPhoneContinuationPolicyChecksEveryRouteDuringSendStop(t *testing.T) {
	provider := &scriptedPhoneDelivery{checkStatus: phoneverify.StatusApproved}
	provider.sid = "VE0123456789abcdef0123456789abcdef"
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, provider)
	user := ts.CreateTestUser(t, "pending-stop")
	enrollTOTP(t, ts, user)
	ctx := testhelpers.WithAccessIdentity(t.Context(), t, user)
	r := mfa.PhoneStartRequest{
		UserID: user.ID, SessionID: testhelpers.AccessIdentityForToken(t, user.AccessToken).SID.String(),
		CredentialEpoch: fixturePhoneEpoch(t, ts, user.ID), Purpose: mfa.PhonePurposeEnrollment,
		Phone: "+12025550151", Route: config.PhoneMFARouteText, ConsentVersion: ts.Config.PhoneMFA.ConsentVersion,
	}
	policy := grantPolicy(t, ts.DB)
	allow := policy.Allow
	var seen []mfa.PhonePolicyRequest
	policy.Allow = func(ctx context.Context, tx *sql.Tx, req mfa.PhonePolicyRequest) (bool, error) {
		seen = append(seen, req)
		return allow(ctx, tx, req)
	}
	engine := policyReplica(t, ts, provider, policy)
	op, err := engine.StartEnrollment(ctx, r)
	require.NoError(t, err)
	readyPhoneResend(t, ts, op.ID)
	_, err = engine.RetryEnrollment(ctx, r.UserID, r.SessionID, strings.ToUpper(op.ID), config.PhoneMFARouteWhatsApp, r.ConsentVersion)
	require.NoError(t, err)
	state, err := phonedispatch.Close(ctx, ts.DB)
	require.NoError(t, err)
	defer func() { _, err := phonedispatch.Reopen(ctx, ts.DB, state.Revision); assert.NoError(t, err) }()
	_, err = engine.RetryEnrollment(ctx, r.UserID, r.SessionID, op.ID, r.Route)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	assert.Equal(t, 2, provider.starts)
	proof, err := engine.CheckEnrollment(ctx, enrollmentCheck(r, op.ID))
	require.NoError(t, err)
	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, "SELECT id FROM users WHERE id=$1 FOR UPDATE", r.UserID)
	require.NoError(t, err)
	require.NoError(t, engine.CompleteEnrollmentTx(ctx, tx, proof, r.SessionID))
	require.NoError(t, tx.Commit())
	factor, err := engine.ReadFactor(ctx, user.ID)
	require.NoError(t, err)
	require.True(t, factor.Enabled)
	routes := map[mfa.PhonePolicyPhase][]config.PhoneMFARoute{}
	var dispatches []string
	for _, req := range seen {
		require.Equal(t, op.ID, req.OperationID)
		routes[req.Phase] = append(routes[req.Phase], req.Route)
		switch req.Phase {
		case mfa.PhonePolicyDispatch:
			dispatches = append(dispatches, req.DispatchID)
		case mfa.PhonePolicyReserve:
			assert.NotEmpty(t, req.DispatchID)
		default:
			assert.Empty(t, req.DispatchID)
		}
	}
	require.Len(t, dispatches, 2)
	assert.NotEmpty(t, dispatches[0])
	assert.NotEqual(t, dispatches[0], dispatches[1])
	for _, phase := range []mfa.PhonePolicyPhase{mfa.PhonePolicyCheck, mfa.PhonePolicyApprove, mfa.PhonePolicyActivate, mfa.PhonePolicyUse} {
		assert.Equal(t, []config.PhoneMFARoute{config.PhoneMFARouteText, config.PhoneMFARouteWhatsApp}, routes[phase], phase)
	}
	// Neither a revoked grant nor a send stop prevents independent withdrawal.
	_, err = ts.DB.Exec("SELECT set_config('test_grant.revoked','true',false)")
	require.NoError(t, err)
	tx, err = ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, "SELECT id FROM users WHERE id=$1 FOR UPDATE", user.ID)
	require.NoError(t, err)
	require.NoError(t, engine.WithdrawTx(ctx, tx, user.ID))
	require.NoError(t, tx.Commit())
	factor, err = engine.ReadFactor(ctx, user.ID)
	require.NoError(t, err)
	assert.False(t, factor.Enabled)
}

type changingGrantProvider struct {
	*scriptedPhoneDelivery
	duringCheck func(context.Context) error
}

func (p changingGrantProvider) Check(ctx context.Context, r phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	if err := p.duringCheck(ctx); err != nil {
		return phoneverify.CheckResult{}, err
	}
	return p.scriptedPhoneDelivery.Check(ctx, r)
}

func TestPhoneContinuationPolicyWithdrawalDuringProviderCheck(t *testing.T) {
	provider := &scriptedPhoneDelivery{checkStatus: phoneverify.StatusApproved}
	ts, _, r, ctx := newPhoneEngineFixture(t, provider)
	engine := policyReplica(t, ts, changingGrantProvider{provider, func(ctx context.Context) error {
		// The provider can lock the reservation and change the last
		// route while Check is running. The preflight transaction must have ended.
		_, err := ts.DB.ExecContext(ctx, `SELECT operation_id FROM phone_mfa_operations FOR UPDATE NOWAIT;
 SELECT set_config('test_grant.denied_route','whatsapp',false)`)
		return err
	}}, grantPolicy(t, ts.DB))
	op, err := engine.StartEnrollment(ctx, r)
	require.NoError(t, err)
	readyPhoneResend(t, ts, op.ID)
	_, err = engine.RetryEnrollment(ctx, r.UserID, r.SessionID, op.ID, config.PhoneMFARouteWhatsApp, r.ConsentVersion)
	require.NoError(t, err)
	_, err = engine.CheckEnrollment(ctx, enrollmentCheck(r, op.ID))
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	require.Equal(t, 1, provider.checks)
	var fenced bool
	require.NoError(t, ts.DB.QueryRow(`SELECT state='pending' AND dispatch_state='in_flight'
 AND NOT EXISTS(SELECT 1 FROM phone_mfa_challenges WHERE operation_id=$1 AND provider_state='approved')
 AND EXISTS(SELECT 1 FROM phone_mfa_destination_claims WHERE owner_operation_id=$1 AND safe_reuse_after>clock_timestamp())
 FROM phone_mfa_operations WHERE operation_id=$1`, op.ID).Scan(&fenced))
	assert.True(t, fenced)
}

func TestPhoneContinuationPolicyLocksGrantThroughLoginCommit(t *testing.T) {
	ts, provider, user, _, _ := phoneRecoveryFixture(t, nil)
	engine := policyReplica(t, ts, provider, grantPolicy(t, ts.DB))
	ctx := testhelpers.WithAccessIdentity(t.Context(), t, user)
	challenge := mfa.PhoneChallengeStart{UserID: user.ID, CredentialEpoch: fixturePhoneEpoch(t, ts, user.ID), ChallengeJTI: uuid.NewString(), Purpose: mfa.PhonePurposeLogin, Route: config.PhoneMFARouteText}
	_, err := engine.StartChallenge(ctx, challenge)
	require.NoError(t, err)
	proof, err := engine.CheckChallenge(ctx, mfa.PhoneChallengeCheck{UserID: user.ID, CredentialEpoch: challenge.CredentialEpoch, ChallengeJTI: challenge.ChallengeJTI, Code: phoneRecoveryTestCode, Purpose: mfa.PhonePurposeLogin})
	require.NoError(t, err)
	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, engine.ValidateProofTx(ctx, tx, proof))
	var unlocked bool
	competing := testhelpers.AdminDB(t)
	require.NoError(t, competing.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))", proof.OperationID).Scan(&unlocked))
	require.False(t, unlocked)
	// A failed session transaction leaves the proof unconsumed. The new
	// grant must not authorize a retry of that saved approval.
	require.NoError(t, tx.Rollback())
	_, err = ts.DB.ExecContext(ctx, "SELECT set_config('test_grant.revision','2',false)")
	require.NoError(t, err)
	tx, err = ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.ErrorIs(t, engine.ValidateProofTx(ctx, tx, proof), mfa.ErrPhoneMFAUnavailable)
	require.NoError(t, tx.Rollback())
}
