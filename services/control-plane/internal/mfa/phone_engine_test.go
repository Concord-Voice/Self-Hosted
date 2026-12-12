package mfa_test

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/require"
)

type scriptedPhoneDelivery struct {
	mu             sync.Mutex
	starts, checks int
	sid            string
	checkErr       error
	checkStatus    phoneverify.Status
	checkedRoutes  []phoneverify.Channel
}

func (s *scriptedPhoneDelivery) Start(_ context.Context, r phoneverify.StartRequest) (phoneverify.Verification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.starts++
	return phoneverify.Verification{SID: s.sid, Channel: r.Channel, Status: phoneverify.StatusPending}, nil
}
func (s *scriptedPhoneDelivery) Check(_ context.Context, r phoneverify.CheckRequest) (phoneverify.CheckResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checks++
	s.checkedRoutes = r.AllowedChannels
	status := s.checkStatus
	if status == "" {
		status = phoneverify.StatusPending
	}
	return phoneverify.CheckResult{Status: status}, s.checkErr
}
func newPhoneEngineFixture(t *testing.T, s *scriptedPhoneDelivery) (*testhelpers.TestServer, *mfa.PhoneOperations, mfa.PhoneStartRequest, context.Context) {
	t.Helper()
	s.sid = "VE0123456789abcdef0123456789abcdef"
	ts := testhelpers.SetupTestServerWithPhoneVerificationProvider(t, s)
	engine := phoneReplica(t, ts, s)
	user := ts.CreateTestUser(t, "phoneengine")
	return ts, engine, mfa.PhoneStartRequest{UserID: user.ID, SessionID: testhelpers.AccessIdentityForToken(t, user.AccessToken).SID.String(), CredentialEpoch: fixturePhoneEpoch(t, ts, user.ID),
		Purpose: mfa.PhonePurposeEnrollment, Phone: "+12025550151", Route: config.PhoneMFARouteText, ConsentVersion: ts.Config.PhoneMFA.ConsentVersion}, testhelpers.WithAccessIdentity(t.Context(), t, user)
}
func fixturePhoneEpoch(t *testing.T, ts *testhelpers.TestServer, userID string) string {
	t.Helper()
	var epoch string
	require.NoError(t, ts.DB.QueryRow(`SELECT COALESCE(credential_epoch,'') FROM users WHERE id=$1`, userID).Scan(&epoch))
	return epoch
}
func phoneReplica(t *testing.T, ts *testhelpers.TestServer, s phoneverify.Provider) *mfa.PhoneOperations {
	t.Helper()
	ring, err := mfa.ParseKeyring(ts.Config.MFAEncryptionKey, ts.Config.MFAEncryptionKeyVersion, ts.Config.MFAEncryptionKeysRetired)
	require.NoError(t, err)
	generation, err := mfa.InitializePhoneGeneration(t.Context(), ts.DB, ts.Config.PhoneMFA)
	require.NoError(t, err)
	engine, err := mfa.NewPhoneOperations(ts.DB, ring, ts.Config.PhoneMFA, s, generation, ts.Redis)
	require.NoError(t, err)
	return engine
}
func readyPhoneResend(t *testing.T, ts *testhelpers.TestServer, id string) {
	t.Helper()
	_, err := ts.DB.Exec(`UPDATE phone_mfa_operations SET next_send_at=now()-interval '1 second' WHERE operation_id=$1`, id)
	require.NoError(t, err)
}
func TestPhoneSendKeepsDestinationBoundAcrossAccountsAndRoutes(t *testing.T) {
	provider := &scriptedPhoneDelivery{}
	ts, owner, r, ctx := newPhoneEngineFixture(t, provider)
	other := phoneReplica(t, ts, provider)
	op, err := owner.StartEnrollment(ctx, r)
	require.NoError(t, err)
	require.NotContains(t, op.MaskedPhone, r.Phone)
	user := ts.CreateTestUser(t, "sharedphone")
	r2 := r
	r2.UserID = user.ID
	r2.SessionID = testhelpers.AccessIdentityForToken(t, user.AccessToken).SID.String()
	r2.CredentialEpoch = fixturePhoneEpoch(t, ts, user.ID)
	_, err = other.StartEnrollment(testhelpers.WithAccessIdentity(t.Context(), t, user), r2)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAConflict)
	_, err = other.RetryEnrollment(ctx, r.UserID, r.SessionID, op.ID, r.Route)
	require.ErrorIs(t, err, mfa.ErrPhoneMFACooldown)
	readyPhoneResend(t, ts, op.ID)
	_, err = other.RetryEnrollment(ctx, r.UserID, r.SessionID, op.ID, config.PhoneMFARouteWhatsApp)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
	_, err = other.RetryEnrollment(ctx, r.UserID, r.SessionID, op.ID, config.PhoneMFARouteWhatsApp, r.ConsentVersion)
	require.NoError(t, err)
	readyPhoneResend(t, ts, op.ID)
	_, err = owner.RetryEnrollment(ctx, r.UserID, r.SessionID, op.ID, r.Route)
	require.NoError(t, err)
	readyPhoneResend(t, ts, op.ID)
	_, err = other.RetryEnrollment(ctx, r.UserID, r.SessionID, op.ID, r.Route)
	require.ErrorIs(t, err, mfa.ErrPhoneMFACooldown)
	require.Equal(t, 3, provider.starts)
	provider.checkStatus = phoneverify.StatusApproved
	_, err = other.CheckEnrollment(ctx, mfa.PhoneEnrollmentCheck{
		UserID: r.UserID, SessionID: r.SessionID, CredentialEpoch: r.CredentialEpoch,
		OperationID: op.ID, Code: "271301",
	})
	require.NoError(t, err)
	require.ElementsMatch(t, []phoneverify.Channel{phoneverify.ChannelText, phoneverify.ChannelWhatsApp}, provider.checkedRoutes)
}
func TestPhoneAmbiguousCheckKeepsFenceAfterOwnerDeletion(t *testing.T) {
	provider := &scriptedPhoneDelivery{checkErr: phoneverify.ErrUnavailable}
	ts, engine, r, ctx := newPhoneEngineFixture(t, provider)
	op, err := engine.StartEnrollment(ctx, r)
	require.NoError(t, err)
	var digest string
	var originalOwner, originalGeneration string
	var deadline time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT destination_digest, owner_operation_id::text, owner_generation::text, safe_reuse_after
		FROM phone_mfa_destination_claims
		WHERE service_namespace='phone-mfa' AND owner_operation_id=$1`, op.ID).Scan(&digest, &originalOwner, &originalGeneration, &deadline))
	require.Equal(t, op.ID, originalOwner)
	require.NotEmpty(t, originalGeneration)
	check := mfa.PhoneEnrollmentCheck{UserID: r.UserID, SessionID: r.SessionID, CredentialEpoch: r.CredentialEpoch, OperationID: op.ID, Code: "271301"}
	_, err = engine.CheckEnrollment(ctx, check)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUncertain)
	provider.checkErr = phoneverify.ErrTerminal
	_, err = engine.CheckEnrollment(ctx, check)
	require.Error(t, err)
	require.Equal(t, 1, provider.checks)
	_, err = ts.DB.Exec(`DELETE FROM users WHERE id=$1`, r.UserID)
	require.NoError(t, err)
	var ownerOperationID, ownerGeneration sql.NullString
	var retainedDeadline time.Time
	require.NoError(t, ts.DB.QueryRow(`SELECT owner_operation_id::text, owner_generation::text, safe_reuse_after
		FROM phone_mfa_destination_claims
		WHERE service_namespace='phone-mfa' AND destination_digest=$1`, digest).Scan(&ownerOperationID, &ownerGeneration, &retainedDeadline))
	require.False(t, ownerOperationID.Valid)
	require.False(t, ownerGeneration.Valid)
	require.True(t, retainedDeadline.Equal(deadline), "owner deletion must not shorten the fence deadline")
	user := ts.CreateTestUser(t, "nextphoneowner")
	r.UserID = user.ID
	r.SessionID = testhelpers.AccessIdentityForToken(t, user.AccessToken).SID.String()
	r.CredentialEpoch = fixturePhoneEpoch(t, ts, user.ID)
	_, err = engine.StartEnrollment(testhelpers.WithAccessIdentity(t.Context(), t, user), r)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAConflict)
	var safe bool
	require.NoError(t, ts.DB.QueryRow(`SELECT safe_reuse_after > now()+interval '24 hours' FROM phone_mfa_destination_claims WHERE service_namespace='phone-mfa' AND destination_digest=$1`, digest).Scan(&safe))
	require.True(t, safe)
}
func TestPhoneGenerationRejectsStaleWorkerAfterReenable(t *testing.T) {
	provider := &scriptedPhoneDelivery{}
	ts, old, r, ctx := newPhoneEngineFixture(t, provider)
	op, err := old.StartEnrollment(ctx, r)
	require.NoError(t, err)
	_, err = mfa.InitializePhoneGeneration(t.Context(), ts.DB, config.PhoneMFAConfig{})
	require.NoError(t, err)
	changed := ts.Config.PhoneMFA
	changed.DestinationHMACKey += "-different"
	_, err = mfa.InitializePhoneGeneration(t.Context(), ts.DB, changed)
	require.Error(t, err)
	current := phoneReplica(t, ts, provider)
	_, err = old.RetryEnrollment(ctx, r.UserID, r.SessionID, op.ID, r.Route)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUnavailable)
	_, err = current.StartEnrollment(ctx, r)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAConflict)
	require.Equal(t, 1, provider.starts)
}
func TestPhoneResendRejectsChangedProviderSID(t *testing.T) {
	provider := &scriptedPhoneDelivery{}
	ts, engine, r, ctx := newPhoneEngineFixture(t, provider)
	op, err := engine.StartEnrollment(ctx, r)
	require.NoError(t, err)
	readyPhoneResend(t, ts, op.ID)
	provider.sid = "VEaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	_, err = engine.RetryEnrollment(ctx, r.UserID, r.SessionID, op.ID, r.Route)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUncertain)
	var state string
	require.NoError(t, ts.DB.QueryRow(`SELECT state FROM phone_mfa_operations WHERE operation_id=$1`, op.ID).Scan(&state))
	require.Equal(t, "send_unknown", state)
}

func TestPhoneConcurrentApprovedChecksYieldOneLocalProof(t *testing.T) {
	provider := &scriptedPhoneDelivery{checkStatus: phoneverify.StatusApproved}
	_, engine, request, ctx := newPhoneEngineFixture(t, provider)
	op, err := engine.StartEnrollment(ctx, request)
	require.NoError(t, err)
	check := mfa.PhoneEnrollmentCheck{UserID: request.UserID, SessionID: request.SessionID, CredentialEpoch: request.CredentialEpoch, OperationID: op.ID, Code: "271301"}
	results := make(chan error, 2)
	for range 2 {
		go func() { _, checkErr := engine.CheckEnrollment(ctx, check); results <- checkErr }()
	}
	var successes int
	for range 2 {
		if <-results == nil {
			successes++
		}
	}
	require.Equal(t, 1, successes, "an approved provider response may mint only one local proof")
	require.Equal(t, 1, provider.checks)
}

func TestPhoneExpiredOperationRefusesCheckWithoutProviderCall(t *testing.T) {
	provider := &scriptedPhoneDelivery{checkStatus: phoneverify.StatusApproved}
	ts, engine, request, ctx := newPhoneEngineFixture(t, provider)
	op, err := engine.StartEnrollment(ctx, request)
	require.NoError(t, err)
	_, err = ts.DB.Exec("UPDATE phone_mfa_operations SET created_at=now()-interval '6 minutes',next_send_at=NULL,expires_at=now()-interval '1 second' WHERE operation_id=$1", op.ID)
	require.NoError(t, err)
	_, err = engine.CheckEnrollment(ctx, mfa.PhoneEnrollmentCheck{
		UserID: request.UserID, SessionID: request.SessionID, CredentialEpoch: request.CredentialEpoch, OperationID: op.ID, Code: "271301",
	})
	require.ErrorIs(t, err, mfa.ErrPhoneMFAInvalid)
	require.Zero(t, provider.checks, "an expired local operation must not ask the provider")
}

func TestPhoneRateLimitsDoNotSpendAnUnsentAttempt(t *testing.T) {
	provider := &scriptedPhoneDelivery{checkStatus: phoneverify.StatusApproved}
	ts, engine, request, ctx := newPhoneEngineFixture(t, provider)
	sendKey := "mfa:{phone-budget}:send:account:" + request.UserID
	require.NoError(t, ts.Redis.Set(ctx, sendKey, 3, time.Minute).Err())
	_, err := engine.StartEnrollment(ctx, request)
	require.ErrorIs(t, err, mfa.ErrPhoneMFACooldown)
	require.Zero(t, provider.starts)
	var reservations int
	require.NoError(t, ts.DB.QueryRow(`SELECT count(*) FROM phone_mfa_destination_claims`).Scan(&reservations))
	require.Zero(t, reservations)
	require.NoError(t, ts.Redis.Del(ctx, sendKey).Err())
	op, err := engine.StartEnrollment(ctx, request)
	require.NoError(t, err)

	var digest string
	require.NoError(t, ts.DB.QueryRow(`SELECT destination_digest FROM phone_mfa_operations WHERE operation_id=$1`, op.ID).Scan(&digest))
	checkKey := "mfa:{phone-budget}:check:destination:" + digest
	require.NoError(t, ts.Redis.Set(ctx, checkKey, 5, time.Minute).Err())
	check := mfa.PhoneEnrollmentCheck{UserID: request.UserID, SessionID: request.SessionID, CredentialEpoch: request.CredentialEpoch, OperationID: op.ID, Code: "197823"}
	_, err = engine.CheckEnrollment(ctx, check)
	require.ErrorIs(t, err, mfa.ErrPhoneMFACooldown)
	require.Zero(t, provider.checks)
	var attempts int
	var dispatch string
	require.NoError(t, ts.DB.QueryRow(`SELECT check_attempts,dispatch_state FROM phone_mfa_operations WHERE operation_id=$1`, op.ID).Scan(&attempts, &dispatch))
	require.Zero(t, attempts)
	require.Equal(t, "completed", dispatch)
	require.NoError(t, ts.Redis.Del(ctx, checkKey).Err())
	proof, err := engine.CheckEnrollment(ctx, check)
	require.NoError(t, err)
	require.Equal(t, op.ID, proof.OperationID)
	require.Equal(t, 1, provider.checks)
}

func TestPhoneAmbiguousQuarantineAllowsFreshCeremonyOnlyAfterExpiry(t *testing.T) {
	provider := &scriptedPhoneDelivery{checkErr: phoneverify.ErrUnavailable}
	ts, engine, request, ctx := newPhoneEngineFixture(t, provider)
	op, err := engine.StartEnrollment(ctx, request)
	require.NoError(t, err)
	_, err = engine.CheckEnrollment(ctx, mfa.PhoneEnrollmentCheck{
		UserID: request.UserID, SessionID: request.SessionID, CredentialEpoch: request.CredentialEpoch, OperationID: op.ID, Code: "271301",
	})
	require.ErrorIs(t, err, mfa.ErrPhoneMFAUncertain)
	other := ts.CreateTestUser(t, "afterquarantine")
	fresh := request
	fresh.UserID = other.ID
	fresh.SessionID = testhelpers.AccessIdentityForToken(t, other.AccessToken).SID.String()
	fresh.CredentialEpoch = fixturePhoneEpoch(t, ts, other.ID)
	freshCtx := testhelpers.WithAccessIdentity(t.Context(), t, other)
	_, err = engine.StartEnrollment(freshCtx, fresh)
	require.ErrorIs(t, err, mfa.ErrPhoneMFAConflict)
	_, err = ts.DB.Exec("UPDATE phone_mfa_destination_claims SET claimed_at=now()-interval '25 hours',safe_reuse_after=now()-interval '1 second' WHERE owner_operation_id=$1", op.ID)
	require.NoError(t, err)
	provider.checkErr = nil
	provider.checkStatus = phoneverify.StatusApproved
	provider.sid = "VEaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	freshOp, err := engine.StartEnrollment(freshCtx, fresh)
	require.NoError(t, err)
	require.NotEqual(t, op.ID, freshOp.ID)
	proof, err := engine.CheckEnrollment(freshCtx, mfa.PhoneEnrollmentCheck{UserID: fresh.UserID, SessionID: fresh.SessionID,
		CredentialEpoch: fresh.CredentialEpoch, OperationID: freshOp.ID, Code: "107794"})
	require.NoError(t, err)
	require.Equal(t, freshOp.ID, proof.OperationID)
}
