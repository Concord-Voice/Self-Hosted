package mfa_test

import (
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPhoneSkippedFirstStartReleasesReservationAndPermit(t *testing.T) {
	provider := &scriptedPhoneDelivery{}
	ts, engine, request, ctx := newPhoneEngineFixture(t, provider)

	_, err := engine.SkipEnrollmentForTest(ctx, request, "")
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	assert.Zero(t, provider.starts, "an expired dispatch must not call the provider")

	state, err := phonedispatch.Status(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.Zero(t, state.Pending, "the admitted permit must be released")

	var operationState string
	var activeFence bool
	require.NoError(t, ts.DB.QueryRow(`SELECT o.state, EXISTS (
		SELECT 1 FROM phone_mfa_destination_claims c
		WHERE c.service_namespace='phone-mfa' AND c.owner_operation_id=o.operation_id
			AND c.safe_reuse_after > clock_timestamp()
	) FROM phone_mfa_operations o WHERE o.user_id=$1 ORDER BY o.created_at DESC LIMIT 1`, request.UserID).Scan(&operationState, &activeFence))
	assert.Equal(t, "canceled", operationState)
	assert.False(t, activeFence, "a skipped start must not create a 24-hour destination fence")

	op, err := engine.StartEnrollment(ctx, request)
	require.NoError(t, err, "the same request must be immediately retryable")
	assert.NotEmpty(t, op.ID)
	assert.Equal(t, 1, provider.starts)
}

func TestPhoneSkippedRetryRestoresEarlierVerification(t *testing.T) {
	provider := &scriptedPhoneDelivery{}
	ts, engine, request, ctx := newPhoneEngineFixture(t, provider)
	op, err := engine.StartEnrollment(ctx, request)
	require.NoError(t, err)
	require.Equal(t, 1, provider.starts)

	type delivery struct {
		state, dispatch, sid string
		attempts             int
		fence                time.Time
	}
	snapshot := func() delivery {
		t.Helper()
		var saved delivery
		require.NoError(t, ts.DB.QueryRow(`SELECT o.state, o.dispatch_state, o.send_attempts,
		(SELECT provider_verification_sid FROM phone_mfa_challenges WHERE operation_id=o.operation_id AND route=$2),
		(SELECT safe_reuse_after FROM phone_mfa_destination_claims WHERE service_namespace='phone-mfa'
			AND owner_operation_id=o.operation_id)
		FROM phone_mfa_operations o WHERE o.operation_id=$1`, op.ID, request.Route).Scan(
			&saved.state, &saved.dispatch, &saved.attempts, &saved.sid, &saved.fence))
		return saved
	}
	prior := snapshot()
	require.Equal(t, "pending", prior.state)
	require.Equal(t, "completed", prior.dispatch)
	require.NotEmpty(t, prior.sid)

	readyPhoneResend(t, ts, op.ID)
	_, err = engine.SkipEnrollmentForTest(ctx, request, op.ID)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	assert.Equal(t, 1, provider.starts, "a skipped retry must not call the provider")

	state, err := phonedispatch.Status(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.Zero(t, state.Pending, "the retry permit must be released")

	assert.Equal(t, prior, snapshot(), "restore the original delivery, attempt count and destination fence")

	provider.checkStatus = phoneverify.StatusApproved
	_, err = engine.CheckEnrollment(ctx, mfa.PhoneEnrollmentCheck{
		UserID: request.UserID, SessionID: request.SessionID, CredentialEpoch: request.CredentialEpoch,
		OperationID: op.ID, Code: "271301",
	})
	require.NoError(t, err, "the prior verification SID remains usable after a skipped retry")
}

func TestPhoneSkippedLoginStartReleasesChallenge(t *testing.T) {
	ts, _, user, _, _ := phoneRecoveryFixture(t, nil)
	provider := &scriptedPhoneDelivery{sid: "VEaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	engine := phoneReplica(t, ts, provider)
	request := mfa.PhoneChallengeStart{UserID: user.ID, CredentialEpoch: fixturePhoneEpoch(t, ts, user.ID),
		ChallengeJTI: uuid.NewString(), Purpose: mfa.PhonePurposeLogin, Route: config.PhoneMFARouteText}
	_, err := engine.SkipChallengeForTest(t.Context(), request)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	require.Zero(t, provider.starts)
	op, err := engine.StartChallenge(t.Context(), request)
	require.NoError(t, err)
	assert.NotEmpty(t, op.ID)
	assert.Equal(t, 1, provider.starts)
}
