package erasurehistory

import (
	"context"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepareForAction(t *testing.T, f operationFixture, action Action) Review {
	t.Helper()
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)
	review, err := f.service.Prepare(f.ctx, f.actor, PrepareRequest{
		PreviewID: preview.PreviewID, Revision: preview.Revision,
		CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
		Action: action, OperationNonce: uuid.New(), ContextDecisions: []Decision{},
	})
	require.NoError(t, err)
	return review
}

func confirmReady(t *testing.T, f operationFixture, review Review) Result {
	t.Helper()
	result, err := f.service.Confirm(f.ctx, f.actor, ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof",
	})
	require.NoError(t, err)
	require.Equal(t, string(InProgress), result.State)
	// Mirror the real account adapter's durable revocation in worker fixtures.
	_, err = f.db.Exec(`UPDATE users SET disabled=true,disabled_reason='account_erasure',disabled_at=NOW() WHERE id=$1`, f.actor.UserID)
	require.NoError(t, err)
	return result
}

func TestStatusSurvivesAdmissionAndLostReceiptCannotEnumerate(t *testing.T) {
	f := newOperationFixture(t)
	review := prepareForAction(t, f, KeepEligible)
	confirmReady(t, f, review)

	status, err := f.service.Status(context.Background(), StatusRequest{OperationID: review.OperationID, StatusSecret: review.StatusSecret})
	require.NoError(t, err)
	assert.Equal(t, string(InProgress), status.State)
	assert.Equal(t, KeepEligible, status.Action)

	_, err = f.service.Status(context.Background(), StatusRequest{OperationID: review.OperationID, StatusSecret: ""})
	require.ErrorIs(t, err, ErrUnauthorized)
	_, err = f.service.Status(context.Background(), StatusRequest{OperationID: uuid.New(), StatusSecret: review.StatusSecret})
	require.ErrorIs(t, err, ErrUnauthorized)
}

func TestCancelScrubsCandidateAndPreventsConfirmation(t *testing.T) {
	f := newOperationFixture(t)
	review := prepareForAction(t, f, PurgeAuthored)
	require.NoError(t, f.service.Cancel(f.ctx, f.actor, CancelRequest{OperationID: review.OperationID}))
	_, err := f.service.Confirm(f.ctx, f.actor, ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof",
	})
	require.ErrorIs(t, err, ErrConflict)
	var subject any
	require.NoError(t, f.db.QueryRow(`SELECT subject_id FROM erasure_history_operations WHERE operation_id=$1`, review.OperationID).Scan(&subject))
	assert.Nil(t, subject)
}

func TestBothActionsBecomeStaleWhenRevisionVectorChanges(t *testing.T) {
	for _, action := range []Action{KeepEligible, PurgeAuthored} {
		t.Run(string(action), func(t *testing.T) {
			f := newOperationFixture(t)
			review := prepareForAction(t, f, action)
			_, err := f.db.Exec(`UPDATE erasure_history_revisions SET revision=revision+1 WHERE domain_id=$1`, uuid.Nil)
			require.NoError(t, err)
			_, err = f.service.Review(f.ctx, f.actor)
			require.ErrorIs(t, err, ErrConflict)
			_, err = f.service.Confirm(f.ctx, f.actor, ConfirmRequest{
				OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
				ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof",
			})
			require.ErrorIs(t, err, ErrConflict)
		})
	}
}

func TestWorkerLeaseGenerationAndReplayFences(t *testing.T) {
	f := newOperationFixture(t)
	review := prepareForAction(t, f, PurgeAuthored)
	confirmReady(t, f, review)

	owner := uuid.New()
	lease, err := f.service.Claim(f.ctx, owner)
	require.NoError(t, err)
	require.Equal(t, review.OperationID, lease.OperationID)
	require.Equal(t, owner, lease.Owner)
	require.Positive(t, lease.Token)

	finished, err := f.service.Advance(f.ctx, lease, nil)
	require.NoError(t, err)
	assert.True(t, finished)
	_, err = f.service.Advance(f.ctx, lease, nil)
	require.ErrorIs(t, err, ErrConflict)

	_, err = f.service.Claim(f.ctx, uuid.New())
	require.Error(t, err, "content handoff must prevent replay by a second worker")
}

func TestWorkerRejectsStaleGeneration(t *testing.T) {
	f := newOperationFixture(t)
	review := prepareForAction(t, f, KeepEligible)
	confirmReady(t, f, review)
	_, err := f.db.Exec(`UPDATE erasure_history_jobs SET generation=generation-1 WHERE operation_id=$1`, review.OperationID)
	require.NoError(t, err)
	_, err = f.service.Claim(f.ctx, uuid.New())
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrInvalid))
}

type mailRecorder struct {
	calls int
	token string
}

func (m *mailRecorder) Send(_ context.Context, _ uuid.UUID, _ string, token string) error {
	m.calls++
	m.token = token
	return nil
}

func TestUnverifiedConfirmationSendsMailWithoutDisablingAndStatusRemainsLimited(t *testing.T) {
	f := newOperationFixture(t)
	_, err := f.db.Exec(`UPDATE users SET email_verified=false WHERE id=$1`, f.actor.UserID)
	require.NoError(t, err)
	mailer := &mailRecorder{}
	f.service.Mailer = mailer
	review := prepareForAction(t, f, KeepEligible)

	result, err := f.service.Confirm(f.ctx, f.actor, ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof",
	})
	require.NoError(t, err)
	assert.Equal(t, string(EmailRequired), result.State)
	assert.Equal(t, 1, mailer.calls)
	assert.NotEmpty(t, mailer.token)
	assert.Equal(t, 0, f.authority.disables)

	status, err := f.service.Status(context.Background(), StatusRequest{OperationID: review.OperationID, StatusSecret: review.StatusSecret})
	require.NoError(t, err)
	assert.Equal(t, string(EmailRequired), status.State)
}

func TestExpirePendingScrubsExpiredCandidateWithoutTouchingFreshPreparation(t *testing.T) {
	f := newOperationFixture(t)
	fresh := prepareForAction(t, f, KeepEligible)
	subject := testdb.CreateUser(t, f.db)
	expired := uuid.New()
	_, err := f.db.Exec(
		`INSERT INTO erasure_history_operations(
			operation_id,subject_id,family_id,binding,nonce,action,review_revision,scope_revision,
			capability_version,disclosure_version,manifest,receipt_digest,state,
			created_at,expires_at,receipt_expires_at
		) VALUES(
			$1,$2,$3,$4,$5,'keep_eligible','synthetic-review','synthetic-scope',
			'2','synthetic-disclosure','{}'::jsonb,$6,'ready',
			clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '1 hour'
		)`,
		expired, subject, uuid.New(), make([]byte, 32), uuid.New(), make([]byte, 32),
	)
	require.NoError(t, err)

	expiredOne, err := f.service.ExpirePending(f.ctx)
	require.NoError(t, err)
	assert.True(t, expiredOne)

	var state string
	var subjectID, familyID, binding, manifest any
	require.NoError(t, f.db.QueryRow(
		`SELECT state,subject_id,family_id,binding,manifest FROM erasure_history_operations WHERE operation_id=$1`, expired,
	).Scan(&state, &subjectID, &familyID, &binding, &manifest))
	assert.Equal(t, string(Expired), state)
	assert.Nil(t, subjectID)
	assert.Nil(t, familyID)
	assert.Nil(t, binding)
	assert.Nil(t, manifest)
	var jobs int
	require.NoError(t, f.db.QueryRow(`SELECT count(*) FROM erasure_history_jobs WHERE operation_id=$1`, expired).Scan(&jobs))
	assert.Zero(t, jobs)

	var freshState string
	var freshSubject uuid.UUID
	require.NoError(t, f.db.QueryRow(
		`SELECT state,subject_id FROM erasure_history_operations WHERE operation_id=$1`, fresh.OperationID,
	).Scan(&freshState, &freshSubject))
	assert.Equal(t, string(Ready), freshState)
	assert.Equal(t, f.actor.UserID, freshSubject)
}
