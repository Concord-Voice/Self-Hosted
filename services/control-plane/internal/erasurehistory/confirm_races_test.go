package erasurehistory

import (
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func selfDMPreview(t *testing.T, f operationFixture) (Preview, Decision) {
	t.Helper()
	conversation := uuid.New()
	_, err := f.db.Exec(`INSERT INTO dm_conversations(id,is_group,is_personal,created_by) VALUES($1,false,true,$2)`, conversation, f.actor.UserID)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO dm_participants(conversation_id,user_id) VALUES($1,$2)`, conversation, f.actor.UserID)
	require.NoError(t, err)
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)
	require.Len(t, preview.ContextEffects, 1)
	effect := preview.ContextEffects[0]
	require.Equal(t, conversation, effect.ContextID)
	return preview, Decision{ContextID: effect.ContextID, Revision: effect.Revision, ApproveRetirement: true}
}

func TestSelfDMRequiresExactRetirementApprovalAtPrepareAndConfirm(t *testing.T) {
	f := newOperationFixture(t)
	preview, decision := selfDMPreview(t, f)
	request := PrepareRequest{
		PreviewID: preview.PreviewID, Revision: preview.Revision,
		CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
		Action: KeepEligible, OperationNonce: uuid.New(), ContextDecisions: []Decision{},
	}
	_, err := f.service.Prepare(f.ctx, f.actor, request)
	require.ErrorIs(t, err, ErrConflict)

	request = PrepareRequest{
		PreviewID: preview.PreviewID, Revision: preview.Revision,
		CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
		Action: KeepEligible, OperationNonce: uuid.New(), ContextDecisions: []Decision{decision},
	}
	review, err := f.service.Prepare(f.ctx, f.actor, request)
	require.NoError(t, err)
	_, err = f.service.Confirm(f.ctx, f.actor, ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: []Decision{}, Password: "proof",
	})
	require.ErrorIs(t, err, ErrConflict)
	_, err = f.service.Confirm(f.ctx, f.actor, ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof",
	})
	require.NoError(t, err)
}

func TestEmailContinuationIsOneSendOneFreshProofAndStoresNoRawSecret(t *testing.T) {
	f := newOperationFixture(t)
	_, err := f.db.Exec(`UPDATE users SET email_verified=false WHERE id=$1`, f.actor.UserID)
	require.NoError(t, err)
	mailer := &mailRecorder{}
	f.service.Mailer = mailer
	review := prepareForAction(t, f, KeepEligible)
	request := ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof",
	}

	first, err := f.service.Confirm(f.ctx, f.actor, request)
	require.NoError(t, err)
	assert.Equal(t, string(EmailRequired), first.State)
	require.Equal(t, 1, mailer.calls)
	require.NotEmpty(t, mailer.token)
	replay, err := f.service.Confirm(f.ctx, f.actor, request)
	require.NoError(t, err)
	assert.Equal(t, string(EmailRequired), replay.State)
	assert.Equal(t, 1, mailer.calls)
	assert.Equal(t, 1, f.authority.starts)
	assert.Zero(t, f.authority.disables)

	bad := request
	bad.EmailToken = "not-the-issued-token"
	_, err = f.service.Confirm(f.ctx, f.actor, bad)
	require.ErrorIs(t, err, ErrUnauthorized)
	assert.Equal(t, 1, f.authority.starts, "invalid email proof must fail before starting fresh proof")

	good := request
	good.EmailToken = mailer.token
	result, err := f.service.Confirm(f.ctx, f.actor, good)
	require.NoError(t, err)
	assert.Equal(t, string(InProgress), result.State)
	assert.Equal(t, 2, f.authority.starts)
	assert.Equal(t, 1, f.authority.disables)

	var receipt, email []byte
	require.NoError(t, f.db.QueryRow(`SELECT receipt_digest,email_digest FROM erasure_history_operations WHERE operation_id=$1`, review.OperationID).Scan(&receipt, &email))
	assert.NotContains(t, string(receipt), review.StatusSecret)
	assert.NotContains(t, string(receipt), mailer.token)
	assert.Empty(t, email)
}

func TestConcurrentOppositePreparationHasOneWinner(t *testing.T) {
	f := newOperationFixture(t)
	preview, err := f.service.Preview(f.ctx, f.actor)
	require.NoError(t, err)

	start := make(chan struct{})
	type outcome struct{ err error }
	outcomes := make(chan outcome, 2)
	var wg sync.WaitGroup
	for _, action := range []Action{KeepEligible, PurgeAuthored} {
		action := action
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := f.service.Prepare(f.ctx, f.actor, PrepareRequest{
				PreviewID: preview.PreviewID, Revision: preview.Revision,
				CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
				Action: action, OperationNonce: uuid.New(), ContextDecisions: []Decision{},
			})
			outcomes <- outcome{err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(outcomes)

	winners := 0
	for result := range outcomes {
		if result.err == nil {
			winners++
		} else {
			require.True(t, strings.Contains(result.err.Error(), ErrConflict.Error()) || result.err == ErrConflict)
		}
	}
	assert.Equal(t, 1, winners)
}
