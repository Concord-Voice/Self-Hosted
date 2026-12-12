package users

import (
	"context"
	"database/sql"
	"os"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// endedTx returns a transaction that has already rolled back, so every
// statement run on it fails with sql.ErrTxDone. It drives the database-error
// branch of each erasure-job step without a fault-injection trigger.
func endedTx(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())
	return tx
}

// A closed database refuses to open the transaction each job step starts with.
func TestErasureJobStepsFailWhenTheTransactionCannotBegin(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	closed, err := sql.Open("postgres", os.Getenv("DATABASE_URL"))
	require.NoError(t, err)
	require.NoError(t, closed.Close())
	service := newFencedAccountService(t, closed)
	ctx := context.Background()

	assert.ErrorContains(t, service.enqueueAccountErasure(ctx,
		AccountErasureRequest{Actor: loginfamilyIdentityForTest(ctx, erased), testBypassProof: true}, nil), "begin tx")
	_, err = service.runErasureEnumeration(ctx, erased)
	assert.ErrorContains(t, err, "begin tx")
	_, err = service.runErasureFenceBatch(ctx, erased)
	assert.ErrorContains(t, err, "begin tx")
}

// An enumeration or fence batch for a user with no job row reports the job
// missing instead of silently finishing.
func TestErasureJobStepsReportAMissingJob(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	missing := uuid.New()
	service := newFencedAccountService(t, db)
	ctx := context.Background()

	_, err := service.runErasureEnumeration(ctx, missing)
	assert.ErrorContains(t, err, "job missing")

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	_, err = erasureJobStateTx(ctx, tx, missing)
	assert.ErrorContains(t, err, "job missing")
}

// Each transaction-level step surfaces the database error rather than
// swallowing it, so the job retries instead of recording progress it lost.
func TestErasureJobTxStepsSurfaceDatabaseErrors(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	service := newFencedAccountService(t, db)
	ctx := context.Background()

	_, err := recordErasureServerChannelsTx(ctx, endedTx(t, db), erased, []string{uuid.NewString()})
	require.Error(t, err)
	_, err = nextErasureEnumerationServersTx(ctx, endedTx(t, db), erased, uuid.NullUUID{})
	require.Error(t, err)
	_, err = erasureJobStateTx(ctx, endedTx(t, db), erased)
	require.Error(t, err)
	_, err = pendingErasureBatchTx(ctx, endedTx(t, db), erased)
	require.Error(t, err)
	_, err = service.fenceErasureBatchServerTx(ctx, endedTx(t, db), erased, erasureBatchServer{serverID: uuid.NewString()})
	require.Error(t, err)
	_, _, err = lockErasureSubjects(ctx, endedTx(t, db), erased.String(), nil)
	require.Error(t, err)
	_, err = service.fenceErasedServerChannelsTx(ctx, endedTx(t, db), erased.String())
	require.Error(t, err)
}
