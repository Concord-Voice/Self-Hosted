package mfa_test

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type restartPhoneProvider struct {
	scriptedPhoneDelivery
	cancellations []phoneverify.CancelRequest
	onCancel      func(context.Context) error
}

func (p *restartPhoneProvider) Cancel(ctx context.Context, r phoneverify.CancelRequest) error {
	p.cancellations = append(p.cancellations, r)
	p.sid = "VEbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if p.onCancel != nil {
		return p.onCancel(ctx)
	}
	return nil
}

type restartFixture struct {
	ts        *testhelpers.TestServer
	engine    *mfa.PhoneOperations
	provider  *restartPhoneProvider
	challenge mfa.PhoneChallengeStart
	first     mfa.PhoneOperation
}

func newRestartFixture(t *testing.T) restartFixture {
	t.Helper()
	ts, _, user, _, _ := phoneRecoveryFixture(t, nil)
	provider := &restartPhoneProvider{}
	provider.sid = "VEaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	engine := phoneReplica(t, ts, provider)
	challenge := mfa.PhoneChallengeStart{UserID: user.ID, CredentialEpoch: fixturePhoneEpoch(t, ts, user.ID),
		ChallengeJTI: uuid.NewString(), Purpose: mfa.PhonePurposeLogin, Route: config.PhoneMFARouteText}
	first, err := engine.StartChallenge(t.Context(), challenge)
	require.NoError(t, err)
	return restartFixture{ts: ts, engine: engine, provider: provider, challenge: challenge, first: first}
}

func (f restartFixture) expire(t *testing.T) {
	t.Helper()
	_, err := f.ts.DB.Exec(`UPDATE phone_mfa_operations SET created_at=now()-interval '6 minutes',
        next_send_at=NULL,expires_at=now()-interval '1 second' WHERE operation_id=$1`, f.first.ID)
	require.NoError(t, err)
	_, err = mfa.CleanupExpiredPhoneMFA(t.Context(), f.ts.DB, 0)
	require.NoError(t, err)
}

func (f restartFixture) fresh() mfa.PhoneChallengeStart {
	r := f.challenge
	r.ChallengeJTI = uuid.NewString()
	return r
}

func (f restartFixture) check(t *testing.T, r mfa.PhoneChallengeStart) (mfa.PhoneProof, error) {
	t.Helper()
	return f.engine.CheckChallenge(t.Context(), mfa.PhoneChallengeCheck{UserID: r.UserID, ChallengeJTI: r.ChallengeJTI,
		CredentialEpoch: r.CredentialEpoch, Purpose: r.Purpose, Code: "123456"})
}

func TestPhoneRestartExpiredChallengeAfterCleanup(t *testing.T) {
	f := newRestartFixture(t)
	ctx := t.Context()
	fresh := f.fresh()
	_, err := f.engine.StartChallenge(ctx, fresh)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAConflict)
	f.expire(t)
	_, err = f.engine.StartChallenge(ctx, f.challenge)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
	require.Empty(t, f.provider.cancellations)
	originalSID := f.provider.sid
	// A competing request cannot cancel or send while the
	// cancellation is outstanding. No SQL lock may span this call.
	f.provider.onCancel = func(netCtx context.Context) error {
		_, err := f.engine.StartChallenge(netCtx, f.fresh())
		require.ErrorIs(t, err, mfa.ErrPhoneMFAConflict)
		return nil
	}
	op, err := f.engine.StartChallenge(ctx, fresh)
	require.NoError(t, err)
	require.NotEqual(t, f.first.ID, op.ID)
	require.Equal(t, 2, f.provider.starts)
	require.Equal(t, []phoneverify.CancelRequest{{VerificationSID: originalSID, To: "+14155550123",
		AllowedChannels: []phoneverify.Channel{phoneverify.ChannelText}}}, f.provider.cancellations)
	f.provider.checkStatus = phoneverify.StatusApproved
	_, err = f.check(t, f.challenge)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
	require.Zero(t, f.provider.checks)
	proof, err := f.check(t, fresh)
	require.NoError(t, err)
	require.Equal(t, op.ID, proof.OperationID)
	require.Equal(t, fresh.ChallengeJTI, proof.ChallengeJTI)
	_, err = mfa.CleanupExpiredPhoneMFA(ctx, f.ts.DB, 0)
	require.NoError(t, err)
	var remaining int
	require.NoError(t, f.ts.DB.QueryRow("SELECT count(*) FROM phone_mfa_operations WHERE operation_id=$1", f.first.ID).Scan(&remaining))
	require.Zero(t, remaining)
}

func TestPhoneRestartRecoveryRequiresItsOwnEmailProof(t *testing.T) {
	f := newRestartFixture(t)
	f.expire(t)
	recovery := f.fresh()
	recovery.Purpose = mfa.PhonePurposeRecovery
	_, err := f.engine.StartChallenge(t.Context(), recovery)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
	require.Empty(t, f.provider.cancellations)

	require.NoError(t, f.ts.DB.QueryRow(`SELECT recovery_jti FROM mfa_recovery_phone_proofs
		WHERE user_id=$1 AND email_proved_at IS NOT NULL`, recovery.UserID).Scan(&recovery.ChallengeJTI))
	op, err := f.engine.StartChallenge(t.Context(), recovery)
	require.NoError(t, err)
	require.Len(t, f.provider.cancellations, 1)
	require.NotEqual(t, f.first.ID, op.ID)
	f.provider.checkStatus = phoneverify.StatusApproved
	wrongPurpose := recovery
	wrongPurpose.Purpose = mfa.PhonePurposeLogin
	_, err = f.check(t, wrongPurpose)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
	require.Zero(t, f.provider.checks)
	proof, err := f.check(t, recovery)
	require.NoError(t, err)
	require.Equal(t, recovery.ChallengeJTI, proof.ChallengeJTI)
	require.Equal(t, mfa.PhonePurposeRecovery, proof.Purpose)
}

func TestPhoneRestartConfirmedMissingVerificationRetiresOnlyOldChallenge(t *testing.T) {
	f := newRestartFixture(t)
	f.expire(t)
	previousSID := f.provider.sid
	f.provider.onCancel = func(context.Context) error { return phoneverify.ErrVerificationGone }
	fresh := f.fresh()
	op, err := f.engine.StartChallenge(t.Context(), fresh)
	require.NoError(t, err)
	require.NotEqual(t, f.first.ID, op.ID)
	require.Len(t, f.provider.cancellations, 1)
	require.Equal(t, previousSID, f.provider.cancellations[0].VerificationSID)
	require.Equal(t, 2, f.provider.starts)

	var oldState, providerState string
	require.NoError(t, f.ts.DB.QueryRow(`SELECT o.state,c.provider_state FROM phone_mfa_operations o
		JOIN phone_mfa_challenges c USING (operation_id)
		WHERE o.operation_id=$1 AND c.provider_verification_sid=$2`, f.first.ID, previousSID).Scan(&oldState, &providerState))
	require.Equal(t, "expired", oldState)
	require.Equal(t, "deleted", providerState)
	_, err = f.check(t, f.challenge)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
	require.Zero(t, f.provider.checks)
	f.provider.checkStatus = phoneverify.StatusApproved
	proof, err := f.check(t, fresh)
	require.NoError(t, err)
	require.Equal(t, op.ID, proof.OperationID)
}

func TestPhoneRestartUnconfirmedCancellationPreservesFence(t *testing.T) {
	f := newRestartFixture(t)
	f.expire(t)
	f.provider.onCancel = func(context.Context) error { return phoneverify.ErrTerminal }
	_, err := f.engine.StartChallenge(t.Context(), f.fresh())
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUncertain)
	_, err = f.engine.StartChallenge(t.Context(), f.fresh())
	require.ErrorIs(t, err, mfa.ErrPhoneMFAConflict)
	require.Len(t, f.provider.cancellations, 1)
	require.Equal(t, 1, f.provider.starts)
	var fenced bool
	require.NoError(t, f.ts.DB.QueryRow(`SELECT safe_reuse_after > now()+interval '24 hours'
        FROM phone_mfa_destination_claims WHERE owner_operation_id=$1`, f.first.ID).Scan(&fenced))
	require.True(t, fenced)
}

func TestPhoneRestartLateCancellationCannotReleaseNewClaim(t *testing.T) {
	f := newRestartFixture(t)
	f.expire(t)
	replacement := uuid.NewString()
	f.provider.onCancel = func(ctx context.Context) error {
		_, err := f.ts.DB.ExecContext(ctx, `UPDATE phone_mfa_destination_claims SET owner_operation_id=$1
            WHERE owner_operation_id=$2`, replacement, f.first.ID)
		return err
	}
	_, err := f.engine.StartChallenge(t.Context(), f.fresh())
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
	require.Equal(t, 1, f.provider.starts)
	var fenced bool
	require.NoError(t, f.ts.DB.QueryRow(`SELECT safe_reuse_after > now()+interval '24 hours'
        FROM phone_mfa_destination_claims WHERE owner_operation_id=$1`, replacement).Scan(&fenced))
	require.True(t, fenced)
	var state string
	require.NoError(t, f.ts.DB.QueryRow(`SELECT provider_state FROM phone_mfa_challenges WHERE operation_id=$1`, f.first.ID).Scan(&state))
	require.Equal(t, "pending", state)
}

func TestPhoneRestartRevalidatesCurrentPolicy(t *testing.T) {
	f := newRestartFixture(t)
	f.expire(t)
	f.provider.onCancel = func(ctx context.Context) error {
		_, err := f.ts.DB.ExecContext(ctx, `UPDATE users SET recovery_only_methods='{sms}' WHERE id=$1`, f.challenge.UserID)
		return err
	}
	_, err := f.engine.StartChallenge(t.Context(), f.fresh())
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
	require.Len(t, f.provider.cancellations, 1)
	require.Equal(t, 1, f.provider.starts)
}

func TestPhoneRestartRequiresConfirmedTerminalCheck(t *testing.T) {
	for _, tc := range []struct {
		status               phoneverify.Status
		checkErr, restartErr error
	}{
		{phoneverify.StatusExpired, mfa.ErrPhoneMFAInvalid, nil},
		{phoneverify.StatusPending, mfa.ErrPhoneMFAInvalid, mfa.ErrPhoneMFAConflict},
		{phoneverify.StatusApproved, nil, mfa.ErrPhoneMFAConflict},
		{"unknown", mfa.ErrPhoneMFAUncertain, mfa.ErrPhoneMFAConflict},
	} {
		t.Run(string(tc.status), func(t *testing.T) {
			f := newRestartFixture(t)
			f.provider.checkStatus = tc.status
			_, err := f.check(t, f.challenge)
			require.ErrorIs(t, err, tc.checkErr)
			f.provider.sid = "VEcccccccccccccccccccccccccccccccc"
			_, err = f.engine.StartChallenge(t.Context(), f.fresh())
			require.ErrorIs(t, err, tc.restartErr)
			require.Empty(t, f.provider.cancellations)
		})
	}
}
