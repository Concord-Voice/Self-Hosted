package users_test

import (
	"context"
	"testing"

	eh "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Account removal is one transaction. A fault at any of its statements must
// leave the disabled account, its login families and the operation in place.
func TestFinalizeHistorySurvivesAFaultAtEveryStatement(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	require.NoError(t, insertHistoryTrackingRow(context.Background(), db))
	subject := testdb.CreateUser(t, db)
	service := workerAdapterService(t, db)
	ctx, review, lease := reviewedWorkerAdapterOperation(t, db, subject, service)
	done, err := service.Advance(ctx, lease, nil)
	require.NoError(t, err)
	require.True(t, done)
	work, err := service.ClaimContent(ctx, uuid.New())
	require.NoError(t, err)
	for done = false; !done; {
		done, err = service.AdvanceContent(ctx, work)
		require.NoError(t, err)
	}

	var none *users.AccountService
	require.ErrorIs(t, none.FinalizeHistory(ctx, service, review.OperationID), eh.ErrUnavailable)
	hook, faulty := stmthook.Open(t)
	account := users.NewAccountService(faulty, nil)
	require.ErrorIs(t, account.FinalizeHistory(ctx, service, review.OperationID), eh.ErrUnavailable, "the two services must share one database")
	service.DB = faulty

	state := func() (digest string) {
		require.NoError(t, db.QueryRow(`SELECT md5(string_agg(r, '|' ORDER BY r)) FROM (
 SELECT 'user'||x::text r FROM users x
 UNION ALL SELECT 'family'||x::text FROM login_families x
 UNION ALL SELECT 'operation'||x::text FROM erasure_history_operations x
 UNION ALL SELECT 'outbox'||x::text FROM erasure_history_outbox x
 UNION ALL SELECT 'mutation'||x::text FROM erasure_history_mutations x
 UNION ALL SELECT 'object'||x::text FROM tier1_erasure_delete_obligations x
 UNION ALL SELECT 'audit'||x::text FROM account_deletions x) rows`).Scan(&digest))
		return digest
	}
	swept := stmthook.SweepFaults(t, hook, state, func() error {
		return account.FinalizeHistory(ctx, service, review.OperationID)
	})
	require.Greater(t, swept, 20)
	require.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM users WHERE id=$1`, subject))
}
