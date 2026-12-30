package erasurehistory

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTerminalReceiptDeadlineAnchorsOnceAndStillAuthorizesStatus(t *testing.T) {
	f := newOperationFixture(t)
	review := prepareForAction(t, f, KeepEligible)
	confirmReady(t, f, review)
	lease, err := f.service.Claim(f.ctx, uuid.New())
	require.NoError(t, err)
	done, err := f.service.Advance(f.ctx, lease, nil)
	require.NoError(t, err)
	require.True(t, done)

	var admittedDeadline time.Time
	require.NoError(t, f.db.QueryRow(`SELECT receipt_expires_at FROM erasure_history_operations WHERE operation_id=$1`, review.OperationID).Scan(&admittedDeadline))
	_, err = f.db.Exec(`UPDATE erasure_history_operations
		SET state='completed',active_done=true,subject_id=NULL,family_id=NULL,manifest=NULL,binding=NULL
		WHERE operation_id=$1`, review.OperationID)
	require.NoError(t, err)
	var terminalDeadline time.Time
	require.NoError(t, f.db.QueryRow(`SELECT receipt_expires_at FROM erasure_history_operations WHERE operation_id=$1`, review.OperationID).Scan(&terminalDeadline))
	assert.True(t, terminalDeadline.After(admittedDeadline))
	assert.WithinDuration(t, time.Now().Add(30*24*time.Hour), terminalDeadline, 2*time.Second)

	_, err = f.db.Exec(`UPDATE erasure_history_operations SET state='completed',active_done=true WHERE operation_id=$1`, review.OperationID)
	require.NoError(t, err)
	var repeatedDeadline time.Time
	require.NoError(t, f.db.QueryRow(`SELECT receipt_expires_at FROM erasure_history_operations WHERE operation_id=$1`, review.OperationID).Scan(&repeatedDeadline))
	assert.Equal(t, terminalDeadline, repeatedDeadline)
	status, err := f.service.Status(context.Background(), StatusRequest{OperationID: review.OperationID, StatusSecret: review.StatusSecret})
	require.NoError(t, err)
	assert.Equal(t, string(Completed), status.State)
}

func TestCancelExpiredPreparedOperationIsHarmless(t *testing.T) {
	f := newOperationFixture(t)
	x, err := f.service.actor(f.ctx, f.actor)
	require.NoError(t, err)
	tx, err := f.db.BeginTx(f.ctx, nil)
	require.NoError(t, err)
	require.NoError(t, f.service.bind(f.ctx, tx, f.actor, &x))
	require.NoError(t, tx.Commit())
	id := uuid.New()
	_, err = f.db.Exec(`INSERT INTO erasure_history_operations(operation_id,subject_id,family_id,binding,nonce,action,review_revision,scope_revision,capability_version,disclosure_version,manifest,receipt_digest,state,created_at,expires_at,receipt_expires_at) VALUES($1,$2,$3,$4,$5,'purge_authored','stale-review','stale-scope','2','stale-disclosure','{}'::jsonb,$6,'ready',clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '1 hour')`, id, f.actor.UserID, x.family, x.binding, uuid.New(), make([]byte, 32))
	require.NoError(t, err)
	require.ErrorIs(t, f.service.Cancel(f.ctx, f.actor, CancelRequest{OperationID: id}), ErrConflict)
	var state string
	require.NoError(t, f.db.QueryRow(`SELECT state FROM erasure_history_operations WHERE operation_id=$1`, id).Scan(&state))
	assert.Equal(t, string(Ready), state)
}

func TestAdvanceLeaseLossRollsBackCallbackProgressAndOutboxThenRetries(t *testing.T) {
	f := newDMAudienceFixture(t)
	review := prepareForAction(t, f.operationFixture, KeepEligible)
	confirmReady(t, f.operationFixture, review)
	lease, err := f.service.Claim(f.ctx, uuid.New())
	require.NoError(t, err)

	_, err = f.service.Advance(f.ctx, lease, func(ctx context.Context, tx *sql.Tx, operationID, _ uuid.UUID, _ Context) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO erasure_history_outbox(operation_id,event,event_key) VALUES($1,'test','callback')`, operationID)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE erasure_history_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE operation_id=$1`, operationID)
		return err
	})
	require.ErrorIs(t, err, ErrConflict)
	var completed, callbacks int
	require.NoError(t, f.db.QueryRow(`SELECT count(*) FROM erasure_history_contexts WHERE operation_id=$1 AND completed_at IS NOT NULL`, review.OperationID).Scan(&completed))
	require.NoError(t, f.db.QueryRow(`SELECT count(*) FROM erasure_history_outbox WHERE operation_id=$1 AND event='test'`, review.OperationID).Scan(&callbacks))
	assert.Zero(t, completed)
	assert.Zero(t, callbacks)

	retry := lease
	done, err := f.service.Advance(f.ctx, retry, func(context.Context, *sql.Tx, uuid.UUID, uuid.UUID, Context) error { return nil })
	require.NoError(t, err)
	assert.False(t, done)
	done, err = f.service.Advance(f.ctx, retry, nil)
	require.NoError(t, err)
	assert.True(t, done)
}

func TestAdvanceRejectsMalformedEmptyManifest(t *testing.T) {
	f := newOperationFixture(t)
	id := uuid.New()
	_, err := f.db.Exec(
		`INSERT INTO erasure_history_operations(operation_id,subject_id,family_id,binding,nonce,action,review_revision,scope_revision,capability_version,disclosure_version,manifest,receipt_digest,state,created_at,expires_at,receipt_expires_at,admitted_at)
		VALUES($1,$2,$3,$4,$5,'keep_eligible','malformed-review','malformed-scope','2','malformed-disclosure','{}'::jsonb,$6,'erasure_in_progress',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '30 days',clock_timestamp())`,
		id, f.actor.UserID, uuid.New(), make([]byte, 32), uuid.New(), make([]byte, 32),
	)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO erasure_history_jobs(operation_id,generation) VALUES($1,$2)`, id, workerGeneration)
	require.NoError(t, err)
	lease, err := f.service.Claim(f.ctx, uuid.New())
	require.NoError(t, err)
	require.Equal(t, id, lease.OperationID)
	_, err = f.service.Advance(f.ctx, lease, nil)
	require.ErrorIs(t, err, ErrUnavailable)
}

type failedHistoryMailer struct{ calls int }

func (m *failedHistoryMailer) Send(context.Context, uuid.UUID, string, string) error {
	m.calls++
	return ErrUnavailable
}

func TestMailDeliveryFailureRecoversByReceipt(t *testing.T) {
	f := newOperationFixture(t)
	_, err := f.db.Exec(`UPDATE users SET email_verified=false WHERE id=$1`, f.actor.UserID)
	require.NoError(t, err)
	f.service.Mailer = nil
	_, err = f.service.Preview(f.ctx, f.actor)
	require.ErrorIs(t, err, ErrUnavailable)
	mailer := &failedHistoryMailer{}
	f.service.Mailer = mailer
	review := prepareForAction(t, f, PurgeAuthored)
	request := ConfirmRequest{OperationID: review.OperationID, OperationNonce: review.OperationNonce,
		Action: review.Action, ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof"}
	_, err = f.service.Confirm(f.ctx, f.actor, request)
	require.ErrorIs(t, err, ErrUnavailable)
	receipt := StatusRequest{OperationID: review.OperationID, StatusSecret: review.StatusSecret}
	result, err := f.service.Status(f.ctx, receipt)
	require.NoError(t, err)
	require.Equal(t, EmailRequired, result.State)
	require.Equal(t, PurgeAuthored, result.Action)
	replay, err := f.service.Confirm(f.ctx, f.actor, request)
	require.NoError(t, err)
	require.Equal(t, result, replay)
	assert.Equal(t, 1, mailer.calls)
	assert.Zero(t, f.authority.disables)
	require.NoError(t, f.service.Cancel(f.ctx, f.actor, CancelRequest{OperationID: review.OperationID}))
	_, err = f.service.Status(f.ctx, receipt)
	require.ErrorIs(t, err, ErrUnauthorized)
}

func TestWorkerRejectsReplacedWriterGenerationBeforeHandoff(t *testing.T) {
	f := newOperationFixture(t)
	review := prepareForAction(t, f, KeepEligible)
	confirmReady(t, f, review)
	lease, err := f.service.Claim(f.ctx, uuid.New())
	require.NoError(t, err)
	_, err = f.db.Exec(`UPDATE erasure_history_tracking SET generation=gen_random_uuid() WHERE id`)
	require.NoError(t, err)
	_, err = f.service.Advance(f.ctx, lease, nil)
	require.ErrorIs(t, err, ErrConflict)
	var emitted bool
	require.NoError(t, f.db.QueryRow(`SELECT EXISTS(SELECT FROM erasure_history_outbox WHERE operation_id=$1 AND event='content_handoff')`, review.OperationID).Scan(&emitted))
	assert.False(t, emitted)
}
