package users_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/erasureproof"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type workerAdapterAuthority struct{}

func (workerAdapterAuthority) Start(context.Context, loginfamily.AccessIdentity, erasurehistory.ConfirmRequest) (erasurehistory.Attempt, error) {
	return workerAdapterAttempt{}, nil
}

type workerAdapterAttempt struct{}

func (workerAdapterAttempt) Lock(context.Context, *sql.Tx) error   { return nil }
func (workerAdapterAttempt) Verify(context.Context, *sql.Tx) error { return nil }
func (workerAdapterAttempt) Disable(ctx context.Context, tx *sql.Tx, operationID uuid.UUID) error {
	_, err := tx.ExecContext(ctx, `UPDATE users SET disabled=TRUE, disabled_at=NOW(), disabled_reason='account_erasure'
		WHERE id=(SELECT subject_id FROM erasure_history_operations WHERE operation_id=$1)`, operationID)
	return err
}
func (workerAdapterAttempt) Finish(context.Context, error) {}

func workerAdapterService(t *testing.T, db *sql.DB) *erasurehistory.Service {
	return &erasurehistory.Service{
		Journal: erasureproof.FencedJournal(t, db),
		DB:      db,
		Contract: erasurehistory.Contract{
			Realm: "worker-adapter", Operator: "test operator", PolicyURL: "https://policy.example.test",
			CapabilityVersion: "2", DisclosureVersion: "2026-12-26", Key: make([]byte, 32),
		},
		Authority: workerAdapterAuthority{},
		Qualify:   func(context.Context, *sql.Tx, uuid.UUID, erasurehistory.Snapshot) error { return nil },
	}
}

func workerAdapterServer(t *testing.T, db *sql.DB, owner, subject uuid.UUID) (uuid.UUID, uuid.UUID) {
	t.Helper()
	serverID, channelID := uuid.New(), uuid.New()
	_, err := db.Exec(`INSERT INTO servers (id,name,owner_id) VALUES($1,'worker history',$2)`, serverID, owner)
	require.NoError(t, err)
	for _, member := range []uuid.UUID{owner, subject} {
		_, err = db.Exec(`INSERT INTO server_members(server_id,user_id) VALUES($1,$2)`, serverID, member)
		require.NoError(t, err)
	}
	_, err = db.Exec(`INSERT INTO channels(id,server_id,name,type) VALUES($1,$2,'history','text')`, channelID, serverID)
	require.NoError(t, err)
	for _, member := range []uuid.UUID{owner, subject} {
		_, err = db.Exec(`INSERT INTO channel_keys(channel_id,user_id,wrapped_key,key_version) VALUES($1,$2,'worker-key',1)`, channelID, member)
		require.NoError(t, err)
	}
	return serverID, channelID
}

func reviewedWorkerAdapterOperation(t *testing.T, db *sql.DB, subject uuid.UUID, service *erasurehistory.Service) (context.Context, erasurehistory.Review, erasurehistory.Lease) {
	t.Helper()
	return reviewedWorkerAdapterChoice(t, db, subject, service, erasurehistory.KeepEligible)
}

func reviewedWorkerAdapterChoice(t *testing.T, db *sql.DB, subject uuid.UUID, service *erasurehistory.Service, action erasurehistory.Action) (context.Context, erasurehistory.Review, erasurehistory.Lease) {
	t.Helper()
	ctx := testdb.ActorContext(context.Background(), t, db, subject.String())
	actor, ok := loginfamily.AccessIdentityFromContext(ctx)
	require.True(t, ok)
	preview, err := service.Preview(ctx, actor)
	require.NoError(t, err)
	decisions := make([]erasurehistory.Decision, 0)
	for _, effect := range preview.ContextEffects {
		if effect.Effect == "retire" {
			decisions = append(decisions, erasurehistory.Decision{
				ContextID: effect.ContextID, Revision: effect.Revision, ApproveRetirement: true,
			})
		}
	}
	review, err := service.Prepare(ctx, actor, erasurehistory.PrepareRequest{
		PreviewID: preview.PreviewID, Revision: preview.Revision,
		CapabilityVersion: preview.CapabilityVersion, DisclosureVersion: preview.DisclosureVersion,
		Action: action, OperationNonce: uuid.New(), ContextDecisions: decisions,
	})
	require.NoError(t, err)
	_, err = service.Confirm(ctx, actor, erasurehistory.ConfirmRequest{
		OperationID: review.OperationID, OperationNonce: review.OperationNonce, Action: review.Action,
		ReviewRevision: review.ReviewRevision, ContextDecisions: review.ContextDecisions, Password: "proof",
	})
	require.NoError(t, err)
	lease, err := service.Claim(context.Background(), uuid.New())
	require.NoError(t, err)
	return ctx, review, lease
}

func workerAdapterAccount(t *testing.T, db *sql.DB) (*users.AccountService, *rbac.Resolver) {
	t.Helper()
	redisClient := redistest.Client(t)
	log := logger.New("test")
	cache := rbac.NewPermissionCache(redisClient)
	hub := websocket.NewHub(db, redisClient)
	go hub.Run()
	t.Cleanup(hub.Shutdown)
	resolver := rbac.NewResolver(db, cache, log)
	account := users.NewAccountService(db, log)
	account.SetChannelKeyFencer(rbac.NewHandler(db, log, redisClient, hub, resolver, cache, nil))
	return account, resolver
}

func TestAdvanceHistory_TransitionsReviewedServerDMChannelThenEmitsHandoff(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	require.NoError(t, insertHistoryTrackingRow(context.Background(), db))
	subject := testdb.CreateUser(t, db)
	owner := testdb.CreateUser(t, db)
	peer := testdb.CreateUser(t, db)
	serverID, channelID := workerAdapterServer(t, db, owner, subject)
	conversationID := historyDMFixture(t, db, subject, subject, peer)
	service := workerAdapterService(t, db)
	ctx, review, lease := reviewedWorkerAdapterOperation(t, db, subject, service)
	account, resolver := workerAdapterAccount(t, db)

	done, err := account.AdvanceHistory(ctx, service, lease, resolver)
	require.NoError(t, err)
	assert.False(t, done)
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM server_members WHERE server_id=$1 AND user_id=$2`, serverID, subject))
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM key_revocations WHERE channel_id=$1 AND revoked_epoch=1 AND successor_epoch=2`, channelID))

	done, err = account.AdvanceHistory(ctx, service, lease, resolver)
	require.NoError(t, err)
	assert.False(t, done)
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, conversationID, subject))
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_key_revocations WHERE conversation_id=$1 AND revoked_epoch=1 AND successor_epoch=2`, conversationID))

	done, err = account.AdvanceHistory(ctx, service, lease, resolver)
	require.NoError(t, err)
	assert.False(t, done)
	assert.Equal(t, 3, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_contexts WHERE operation_id=$1 AND completed_at IS NOT NULL`, review.OperationID))

	done, err = account.AdvanceHistory(ctx, service, lease, resolver)
	require.NoError(t, err)
	assert.True(t, done)
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_outbox WHERE operation_id=$1 AND event='content_handoff'`, review.OperationID))
}

func TestAdvanceHistory_RejectsRosterDriftBeforeServerDeparture(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	require.NoError(t, insertHistoryTrackingRow(context.Background(), db))
	subject := testdb.CreateUser(t, db)
	owner := testdb.CreateUser(t, db)
	serverID, channelID := workerAdapterServer(t, db, owner, subject)
	service := workerAdapterService(t, db)
	ctx, review, lease := reviewedWorkerAdapterOperation(t, db, subject, service)
	account, resolver := workerAdapterAccount(t, db)

	newcomer := testdb.CreateUser(t, db)
	_, err := db.Exec(`INSERT INTO server_members(server_id,user_id) VALUES($1,$2)`, serverID, newcomer)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channel_keys(channel_id,user_id,wrapped_key,key_version) VALUES($1,$2,'newcomer-key',1)`, channelID, newcomer)
	require.Error(t, err, "pending revocation must prevent a new channel key grant")

	done, err := account.AdvanceHistory(ctx, service, lease, resolver)
	require.ErrorIs(t, err, erasurehistory.ErrConflict)
	assert.False(t, done)
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM server_members WHERE server_id=$1 AND user_id=$2`, serverID, subject))
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM key_revocations WHERE channel_id=$1`, channelID))
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM erasure_history_contexts WHERE operation_id=$1 AND completed_at IS NOT NULL`, review.OperationID))
}
