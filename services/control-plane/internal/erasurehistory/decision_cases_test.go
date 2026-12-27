package erasurehistory

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHistoryPrepareRejectsUnsafeChoiceShapeWithoutPersistingIt(t *testing.T) {
	f := newOperationFixture(t)
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)

	cases := []struct {
		name      string
		action    Action
		nonce     uuid.UUID
		decisions []Decision
	}{
		{name: "unsupported action", action: Action("archive"), nonce: uuid.New(), decisions: []Decision{}},
		{name: "nil nonce", action: KeepEligible, decisions: []Decision{}},
		{name: "unapproved retirement", action: KeepEligible, nonce: uuid.New(), decisions: []Decision{{ContextID: uuid.New(), Revision: "1"}}},
		{name: "unordered decisions", action: KeepEligible, nonce: uuid.New(), decisions: []Decision{
			{ContextID: uuid.MustParse("ffffffff-ffff-4fff-8fff-ffffffffffff"), Revision: "1", ApproveRetirement: true},
			{ContextID: uuid.MustParse("00000000-0000-4000-8000-000000000001"), Revision: "1", ApproveRetirement: true},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.service.Prepare(f.ctx, f.actor, PrepareRequest{
				PreviewID: preview.PreviewID, Revision: preview.Revision,
				CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
				Action: tc.action, OperationNonce: tc.nonce, ContextDecisions: tc.decisions,
			})
			require.ErrorIs(t, err, ErrInvalid)
		})
	}

	var operations int
	require.NoError(t, f.db.QueryRow(`SELECT count(*) FROM erasure_history_operations WHERE subject_id=$1`, f.actor.UserID).Scan(&operations))
	assert.Zero(t, operations)
}

func TestHistoryReviewAndCancelKeepTheReceiptSeparate(t *testing.T) {
	f := newOperationFixture(t)
	prepared := prepare(t, f)

	review, err := f.service.Review(f.ctx, f.actor)
	require.NoError(t, err)
	assert.Equal(t, prepared.OperationID, review.OperationID)
	assert.Equal(t, prepared.Action, review.Action)
	assert.Empty(t, review.StatusSecret, "review must not reissue the receipt secret")

	require.NoError(t, f.service.Cancel(f.ctx, f.actor, CancelRequest{OperationID: prepared.OperationID}))
	_, err = f.service.Review(f.ctx, f.actor)
	require.ErrorIs(t, err, ErrConflict)
	_, err = f.service.Status(f.ctx, StatusRequest{OperationID: prepared.OperationID, StatusSecret: prepared.StatusSecret})
	require.ErrorIs(t, err, ErrUnauthorized)
	require.ErrorIs(t, f.service.Cancel(f.ctx, f.actor, CancelRequest{OperationID: prepared.OperationID}), ErrConflict)
}

func TestHistoryStatusRejectsMalformedReceiptBeforeLookingUpOperation(t *testing.T) {
	f := newOperationFixture(t)
	for _, request := range []StatusRequest{
		{OperationID: uuid.Nil, StatusSecret: randomSecret()},
		{OperationID: uuid.New(), StatusSecret: "too-short"},
	} {
		_, err := f.service.Status(f.ctx, request)
		require.ErrorIs(t, err, ErrUnauthorized)
	}
}

func TestHistoryConfirmRejectsChangedReviewBeforeStartingAuthority(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ConfirmRequest)
	}{
		{name: "unexpected email continuation", mutate: func(p *ConfirmRequest) { p.EmailToken = "unused" }},
		{name: "operation", mutate: func(p *ConfirmRequest) { p.OperationID = uuid.New() }},
		{name: "nonce", mutate: func(p *ConfirmRequest) { p.OperationNonce = uuid.New() }},
		{name: "action", mutate: func(p *ConfirmRequest) { p.Action = PurgeAuthored }},
		{name: "revision", mutate: func(p *ConfirmRequest) { p.ReviewRevision = "different" }},
	}

	f := newOperationFixture(t)
	review := prepare(t, f)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := ConfirmRequest{OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
				ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof"}
			tc.mutate(&request)

			_, err := f.service.Confirm(f.ctx, f.actor, request)
			require.ErrorIs(t, err, ErrConflict)
			assert.Zero(t, f.authority.starts, "stale confirmation must fail before consuming account proof")
			assert.Zero(t, f.authority.disables)
		})
	}
}

// A deployment may lose an adapter after preparation. Intake must stop
// while a previously issued receipt still gives limited status.
func TestHistoryDisabledAfterPreparation(t *testing.T) {
	f := newOperationFixture(t)
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)
	r := prepare(t, f)
	receipt := StatusRequest{OperationID: r.OperationID, StatusSecret: r.StatusSecret}
	req := ConfirmRequest{OperationID: r.OperationID, OperationNonce: r.OperationNonce, Action: r.Action, ReviewRevision: r.ReviewRevision, ContextDecisions: r.ContextDecisions, Password: "proof"}
	f.service.Qualify = nil
	_, err = f.service.Preview(f.ctx, f.actor)
	require.ErrorIs(t, err, ErrUnavailable)
	_, err = f.service.Prepare(f.ctx, f.actor, PrepareRequest{PreviewID: preview.PreviewID, Revision: preview.Revision, CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion, Action: r.Action, OperationNonce: r.OperationNonce, ContextDecisions: r.ContextDecisions})
	require.ErrorIs(t, err, ErrUnavailable)
	_, err = f.service.Review(f.ctx, f.actor)
	require.ErrorIs(t, err, ErrUnavailable)
	_, err = f.service.Confirm(f.ctx, f.actor, req)
	require.ErrorIs(t, err, ErrUnavailable)
	require.ErrorIs(t, f.service.Cancel(f.ctx, f.actor, CancelRequest{OperationID: r.OperationID}), ErrUnavailable)
	require.Zero(t, f.authority.starts)
	status, err := f.service.Status(f.ctx, receipt)
	require.NoError(t, err)
	require.Equal(t, Ready, status.State)
}

func TestHistoryOperatorDisclosureChangeInvalidatesOutstandingChoice(t *testing.T) {
	f := newOperationFixture(t)
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)
	r := prepare(t, f)
	f.service.Contract.DisclosureVersion = "revised"
	_, err = f.service.Prepare(f.ctx, f.actor, PrepareRequest{PreviewID: preview.PreviewID, Revision: preview.Revision, CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion, Action: r.Action, OperationNonce: r.OperationNonce, ContextDecisions: r.ContextDecisions})
	require.ErrorIs(t, err, ErrConflict)
	_, err = f.service.Review(f.ctx, f.actor)
	require.ErrorIs(t, err, ErrConflict)
	_, err = f.service.Confirm(f.ctx, f.actor, ConfirmRequest{OperationID: r.OperationID, OperationNonce: r.OperationNonce, Action: r.Action, ReviewRevision: r.ReviewRevision, ContextDecisions: r.ContextDecisions, Password: "proof"})
	require.ErrorIs(t, err, ErrConflict)
	require.Zero(t, f.authority.starts)
}

type failingHistoryProof struct {
	at       string
	finished []error
}

func (p *failingHistoryProof) Start(context.Context, loginfamily.AccessIdentity, ConfirmRequest) (Attempt, error) {
	if p.at == "reserve" {
		return nil, ErrLimited
	}
	return p, nil
}
func (p *failingHistoryProof) Lock(context.Context, *sql.Tx) error {
	if p.at == "lock" {
		return ErrConflict
	}
	return nil
}
func (p *failingHistoryProof) Verify(context.Context, *sql.Tx) error {
	if p.at == "verify" {
		return ErrUnauthorized
	}
	return nil
}
func (p *failingHistoryProof) Disable(context.Context, *sql.Tx, uuid.UUID) error {
	return ErrUnavailable
}
func (p *failingHistoryProof) Finish(_ context.Context, err error) {
	p.finished = append(p.finished, err)
}

func TestHistoryConfirmationFailureKeepsReviewAndRollsBackWork(t *testing.T) {
	f := newOperationFixture(t)
	r := prepare(t, f)
	for _, tc := range []struct {
		stage string
		want  error
	}{
		{"reserve", ErrLimited}, {"lock", ErrConflict}, {"verify", ErrUnauthorized}, {"disable", ErrUnavailable},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			proof := &failingHistoryProof{at: tc.stage}
			f.service.Authority = proof
			_, err := f.service.Confirm(f.ctx, f.actor, ConfirmRequest{OperationID: r.OperationID, OperationNonce: r.OperationNonce, Action: r.Action, ReviewRevision: r.ReviewRevision, ContextDecisions: r.ContextDecisions, Password: "proof"})
			require.ErrorIs(t, err, tc.want)
			if tc.stage == "reserve" {
				require.Empty(t, proof.finished)
			} else {
				require.Len(t, proof.finished, 1)
				require.ErrorIs(t, proof.finished[0], tc.want)
			}
			review, err := f.service.Review(f.ctx, f.actor)
			require.NoError(t, err)
			require.Equal(t, Ready, review.State)
			var queued bool
			require.NoError(t, f.db.QueryRow(`SELECT EXISTS (SELECT FROM erasure_history_jobs WHERE operation_id=$1)
				OR EXISTS (SELECT FROM erasure_history_outbox WHERE operation_id=$1)`, r.OperationID).Scan(&queued))
			require.False(t, queued)
		})
	}
}
