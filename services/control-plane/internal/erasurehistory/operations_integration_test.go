package erasurehistory

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/erasureproof"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testAuthority struct{ starts, disables int }

func (a *testAuthority) Start(context.Context, loginfamily.AccessIdentity, ConfirmRequest) (Attempt, error) {
	a.starts++
	return testAttempt{a}, nil
}

type testAttempt struct{ authority *testAuthority }

func (testAttempt) Lock(context.Context, *sql.Tx) error   { return nil }
func (testAttempt) Verify(context.Context, *sql.Tx) error { return nil }
func (a testAttempt) Disable(context.Context, *sql.Tx, uuid.UUID) error {
	a.authority.disables++
	return nil
}
func (testAttempt) Finish(context.Context, error) {}

type testMailer struct{}

func (testMailer) Send(context.Context, uuid.UUID, string, string) error { return nil }

type operationFixture struct {
	db        *sql.DB
	ctx       context.Context
	actor     loginfamily.AccessIdentity
	service   *Service
	authority *testAuthority
}

func newOperationFixture(t *testing.T) operationFixture {
	t.Helper()
	db, _ := testdb.SetupTestDB(t)
	_, err := db.Exec(`INSERT INTO erasure_history_tracking(id) VALUES(true)`)
	require.NoError(t, err)
	user := testdb.CreateUser(t, db)
	ctx := testdb.ActorContext(context.Background(), t, db, user.String())
	actor, ok := loginfamily.AccessIdentityFromContext(ctx)
	require.True(t, ok)
	_, err = loginfamily.ResolveVerifiedAccess(ctx, db, actor)
	require.NoError(t, err)
	authority := &testAuthority{}
	service := &Service{
		DB:      db,
		Journal: erasureproof.FencedJournal(t, db),
		Contract: Contract{
			Realm: "test", Operator: "operator", PolicyURL: "https://policy.example.test",
			CapabilityVersion: "2", DisclosureVersion: "2026-12-26", Key: make([]byte, 32),
		},
		Authority: authority,
		Mailer:    testMailer{},
		Qualify:   func(context.Context, *sql.Tx, uuid.UUID, Snapshot) error { return nil },
	}
	return operationFixture{db, ctx, actor, service, authority}
}

func prepare(t *testing.T, f operationFixture) Review {
	t.Helper()
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)
	review, err := f.service.Prepare(f.ctx, f.actor, PrepareRequest{
		PreviewID: preview.PreviewID, Revision: preview.Revision,
		CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
		Action: KeepEligible, OperationNonce: uuid.New(), ContextDecisions: []Decision{},
	})
	require.NoError(t, err)
	return review
}

func TestPrepareReplayKeepsOneActionAndDoesNotReissueReceipt(t *testing.T) {
	f := newOperationFixture(t)
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)
	request := PrepareRequest{
		PreviewID: preview.PreviewID, Revision: preview.Revision,
		CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
		Action: KeepEligible, OperationNonce: uuid.New(), ContextDecisions: []Decision{},
	}
	first, err := f.service.Prepare(f.ctx, f.actor, request)
	require.NoError(t, err)
	require.NotEmpty(t, first.StatusSecret)
	replayed, err := f.service.Prepare(f.ctx, f.actor, request)
	require.NoError(t, err)
	assert.Equal(t, first.OperationID, replayed.OperationID)
	assert.Empty(t, replayed.StatusSecret)
	request.Action = PurgeAuthored
	_, err = f.service.Prepare(f.ctx, f.actor, request)
	require.ErrorIs(t, err, ErrConflict)
	var count int
	require.NoError(t, f.db.QueryRow(`SELECT count(*) FROM erasure_history_operations WHERE subject_id=$1`, f.actor.UserID).Scan(&count))
	assert.Equal(t, 1, count)
}

func TestPrepareDuplicateContextHasNoDurableEffect(t *testing.T) {
	f := newOperationFixture(t)
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)
	id := uuid.New()
	_, err = f.service.Prepare(f.ctx, f.actor, PrepareRequest{
		PreviewID: preview.PreviewID, Revision: preview.Revision,
		CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
		Action: KeepEligible, OperationNonce: uuid.New(),
		ContextDecisions: []Decision{{ContextID: id, Revision: "1", ApproveRetirement: true}, {ContextID: id, Revision: "1", ApproveRetirement: true}},
	})
	require.ErrorIs(t, err, ErrInvalid)
	var count int
	require.NoError(t, f.db.QueryRow(`SELECT count(*) FROM erasure_history_operations WHERE subject_id=$1`, f.actor.UserID).Scan(&count))
	assert.Zero(t, count)
}

func TestConfirmReplayDisablesOnlyOnce(t *testing.T) {
	f := newOperationFixture(t)
	review := prepare(t, f)
	request := ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof",
	}
	first, err := f.service.Confirm(f.ctx, f.actor, request)
	require.NoError(t, err)
	assert.Equal(t, string(InProgress), first.State)
	_, err = f.service.Confirm(f.ctx, f.actor, request)
	require.NoError(t, err)
	assert.Equal(t, 1, f.authority.starts)
	assert.Equal(t, 1, f.authority.disables)
}

func TestConfirmWithoutJournalFailsBeforeAuthorityOrAdmission(t *testing.T) {
	f := newOperationFixture(t)
	f.service.Journal = nil
	review := prepare(t, f)

	result, err := f.service.Confirm(f.ctx, f.actor, ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof",
	})
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Zero(t, result)
	assert.Zero(t, f.authority.starts, "a disabled journal must reject before reserving a proof attempt")
	assert.Zero(t, f.authority.disables, "a disabled journal must not disable the account")

	var state string
	require.NoError(t, f.db.QueryRow(`SELECT state FROM erasure_history_operations WHERE operation_id=$1`, review.OperationID).Scan(&state))
	assert.Equal(t, string(Ready), state)
	var jobs int
	require.NoError(t, f.db.QueryRow(`SELECT count(*) FROM erasure_history_jobs WHERE operation_id=$1`, review.OperationID).Scan(&jobs))
	assert.Zero(t, jobs)
	var disabled bool
	require.NoError(t, f.db.QueryRow(`SELECT disabled FROM users WHERE id=$1`, f.actor.UserID).Scan(&disabled))
	assert.False(t, disabled)
}

func TestConfirmReplayRemainsAvailableAfterJournalIsDisabled(t *testing.T) {
	f := newOperationFixture(t)
	review := prepare(t, f)
	request := ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof",
	}
	_, err := f.service.Confirm(f.ctx, f.actor, request)
	require.NoError(t, err)
	f.service.Journal = nil

	result, err := f.service.Confirm(f.ctx, f.actor, request)
	require.NoError(t, err)
	assert.Equal(t, string(InProgress), result.State)
	assert.Equal(t, 1, f.authority.starts, "replay must not reserve a new proof attempt")
	assert.Equal(t, 1, f.authority.disables, "replay must not repeat account disablement")
}

func TestScopedAndLegacyQueuesExcludeEachOther(t *testing.T) {
	t.Run("scoped blocks legacy", func(t *testing.T) {
		f := newOperationFixture(t)
		_ = prepare(t, f)
		_, err := f.db.Exec(`INSERT INTO account_erasure_jobs(user_id) VALUES($1)`, f.actor.UserID)
		require.Error(t, err)
	})
	t.Run("legacy blocks scoped", func(t *testing.T) {
		f := newOperationFixture(t)
		_, err := f.db.Exec(`INSERT INTO account_erasure_jobs(user_id) VALUES($1)`, f.actor.UserID)
		require.NoError(t, err)
		preview, err := f.service.Preview(f.ctx, f.actor)
		require.NoError(t, err)
		_, err = f.service.Prepare(f.ctx, f.actor, PrepareRequest{
			PreviewID: preview.PreviewID, Revision: preview.Revision,
			CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
			Action: KeepEligible, OperationNonce: uuid.New(), ContextDecisions: []Decision{},
		})
		require.True(t, errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable))
	})
}
