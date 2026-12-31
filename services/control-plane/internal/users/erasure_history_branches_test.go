package users_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHistoryDMRejectsInvalidTransitionInputs(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	subject, conversation := uuid.New(), uuid.New()
	valid := erasurehistory.Context{Kind: "dm", ID: conversation, Effect: "survive", Revision: "review", Epoch: 0, Members: []uuid.UUID{subject, uuid.New()}}
	cases := []struct {
		name string
		tx   bool
		op   uuid.UUID
		user uuid.UUID
		item erasurehistory.Context
		err  error
	}{
		{name: "missing transaction", op: uuid.New(), user: subject, item: valid, err: erasurehistory.ErrUnavailable},
		{name: "missing operation", tx: true, user: subject, item: valid, err: erasurehistory.ErrInvalid},
		{name: "missing subject", tx: true, op: uuid.New(), item: valid, err: erasurehistory.ErrInvalid},
		{name: "missing conversation", tx: true, op: uuid.New(), user: subject, item: erasurehistory.Context{Kind: "dm", Effect: "survive", Revision: "review", Members: valid.Members}, err: erasurehistory.ErrInvalid},
		{name: "wrong context kind", tx: true, op: uuid.New(), user: subject, item: erasurehistory.Context{Kind: "channel", ID: conversation, Effect: "survive", Revision: "review", Members: valid.Members}, err: erasurehistory.ErrInvalid},
		{name: "wrong effect", tx: true, op: uuid.New(), user: subject, item: erasurehistory.Context{Kind: "dm", ID: conversation, Effect: "retire", Revision: "review", Members: valid.Members}, err: erasurehistory.ErrInvalid},
		{name: "missing revision", tx: true, op: uuid.New(), user: subject, item: erasurehistory.Context{Kind: "dm", ID: conversation, Effect: "survive", Members: valid.Members}, err: erasurehistory.ErrInvalid},
		{name: "negative epoch", tx: true, op: uuid.New(), user: subject, item: erasurehistory.Context{Kind: "dm", ID: conversation, Effect: "survive", Revision: "review", Epoch: -1, Members: valid.Members}, err: erasurehistory.ErrInvalid},
		{name: "empty reviewed members", tx: true, op: uuid.New(), user: subject, item: erasurehistory.Context{Kind: "dm", ID: conversation, Effect: "survive", Revision: "review"}, err: erasurehistory.ErrConflict},
		{name: "duplicate reviewed members", tx: true, op: uuid.New(), user: subject, item: erasurehistory.Context{Kind: "dm", ID: conversation, Effect: "survive", Revision: "review", Members: []uuid.UUID{subject, subject}}, err: erasurehistory.ErrConflict},
		{name: "subject absent from reviewed members", tx: true, op: uuid.New(), user: subject, item: erasurehistory.Context{Kind: "dm", ID: conversation, Effect: "survive", Revision: "review", Members: []uuid.UUID{uuid.New(), uuid.New()}}, err: erasurehistory.ErrConflict},
		{name: "one reviewed member", tx: true, op: uuid.New(), user: subject, item: erasurehistory.Context{Kind: "dm", ID: conversation, Effect: "survive", Revision: "review", Members: []uuid.UUID{subject}}, err: erasurehistory.ErrConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var tx *sql.Tx
			if tc.tx {
				var err error
				tx, err = db.BeginTx(t.Context(), nil)
				require.NoError(t, err)
				defer func() { _ = tx.Rollback() }()
			}
			err := users.TransitionHistoryDM(t.Context(), tx, tc.op, tc.user, tc.item)
			require.ErrorIs(t, err, tc.err)
		})
	}
}

func TestHistoryDMNonCreatorDeparturePreservesCreatorAndRestrictsOneSurvivor(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	creator := testdb.CreateUser(t, db)
	departing := testdb.CreateUser(t, db)
	conversationID := historyDMFixture(t, db, creator, creator, departing)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.NoError(t, users.TransitionHistoryDM(t.Context(), tx, uuid.New(), departing, erasurehistory.Context{
		Kind: "dm", ID: conversationID, Effect: "survive", Revision: "review", Epoch: 1,
		CreatorID: creator, Members: []uuid.UUID{departing, creator},
	}))
	require.NoError(t, tx.Commit())

	var createdBy uuid.UUID
	var departed, readOnly bool
	require.NoError(t, db.QueryRow(`SELECT created_by,creator_departed,history_read_only FROM dm_conversations WHERE id=$1`, conversationID).Scan(&createdBy, &departed, &readOnly))
	assert.Equal(t, creator, createdBy)
	assert.False(t, departed)
	assert.True(t, readOnly)
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, conversationID, departing))
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_key_revocations WHERE conversation_id=$1 AND revoked_epoch=1 AND successor_epoch=2`, conversationID))
}

func TestHistoryAdvanceHistoryRetiresPersonalContextBeforeContentHandoff(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	require.NoError(t, insertHistoryTrackingRow(context.Background(), db))
	subject := testdb.CreateUser(t, db)
	conversationID := uuid.New()
	_, err := db.Exec(`INSERT INTO dm_conversations(id,is_group,is_personal,name,created_by) VALUES($1,FALSE,TRUE,'private',$2)`, conversationID, subject)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_participants(conversation_id,user_id,role) VALUES($1,$2,'admin')`, conversationID, subject)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_channel_keys(conversation_id,user_id,wrapped_key,key_version) VALUES($1,$2,'private-key',1)`, conversationID, subject)
	require.NoError(t, err)
	service := workerAdapterService(t, db)
	ctx, review, lease := reviewedWorkerAdapterOperation(t, db, subject, service)
	account, resolver := workerAdapterAccount(t, db)

	done, err := account.AdvanceHistory(ctx, service, lease, resolver)
	require.NoError(t, err)
	assert.False(t, done)
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, conversationID, subject))
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_outbox WHERE operation_id=$1 AND event='private_retirement' AND event_key=$2`, review.OperationID, conversationID.String()))

	done, err = account.AdvanceHistory(ctx, service, lease, resolver)
	require.NoError(t, err)
	assert.True(t, done)
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_outbox WHERE operation_id=$1 AND event='content_handoff'`, review.OperationID))
}

func TestHistoryAdvanceHistoryRejectsUnavailableInputs(t *testing.T) {
	var absent *users.AccountService
	done, err := absent.AdvanceHistory(context.Background(), nil, erasurehistory.Lease{}, nil)
	require.ErrorIs(t, err, erasurehistory.ErrUnavailable)
	assert.False(t, done)
}
