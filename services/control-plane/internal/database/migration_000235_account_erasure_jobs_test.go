package database_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

const migration000235Refusal = "an account erasure is pending"

func migration000235SQL(t *testing.T) (up, down string) {
	t.Helper()
	return migrationReadFile(t, "../../migrations/000235_account_erasure_jobs.up.sql"),
		migrationReadFile(t, "../../migrations/000235_account_erasure_jobs.down.sql")
}

func migration000235InsertJob(q migrationExecer, userID uuid.UUID) error {
	_, err := q.Exec(`INSERT INTO account_erasure_jobs (user_id) VALUES ($1)`, userID)
	return err
}

func TestMigration000235AccountErasureJobsUpDownUp(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	upSQL, downSQL := migration000235SQL(t)
	jobsSchema := migrationSchemaSnapshot(t, tx, "account_erasure_jobs")
	progressSchema := migrationSchemaSnapshot(t, tx, "account_erasure_fence_progress")
	for _, line := range []string{
		"column enumerated boolean - NO false",
		"column enumerated_through uuid - YES -",
		"column graph_presence_audience ARRAY - NO '{}'::uuid[]",
	} {
		assert.Contains(t, jobsSchema, line)
	}
	assert.NotEmpty(t, migrationSnapshotLine(progressSchema, "index idx_account_erasure_fence_progress_channel "))
	assert.NotEmpty(t, migrationSnapshotLine(progressSchema, "index idx_account_erasure_fence_progress_pending "))

	_, err = tx.Exec(downSQL)
	require.NoError(t, err)
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "account_erasure_jobs"))
	assert.Empty(t, migrationSchemaSnapshot(t, tx, "account_erasure_fence_progress"))

	_, err = tx.Exec(upSQL)
	require.NoError(t, err)
	assert.Equal(t, jobsSchema, migrationSchemaSnapshot(t, tx, "account_erasure_jobs"))
	assert.Equal(t, progressSchema, migrationSchemaSnapshot(t, tx, "account_erasure_fence_progress"))
}

func TestMigration000235AccountErasureJobsDownRefusesPendingJob(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	userID := testhelpers.CreateUser(t, db)

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, downSQL := migration000235SQL(t)
	jobsSchema := migrationSchemaSnapshot(t, tx, "account_erasure_jobs")
	progressSchema := migrationSchemaSnapshot(t, tx, "account_erasure_fence_progress")

	require.NoError(t, migration000235InsertJob(tx, userID))
	_, err = tx.Exec(`SAVEPOINT account_erasure_jobs_down`)
	require.NoError(t, err)
	_, err = tx.Exec(downSQL)
	migrationRequirePQError(t, err, "55000", "")
	assert.Contains(t, err.Error(), migration000235Refusal)
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT account_erasure_jobs_down`)
	require.NoError(t, err)

	assert.Equal(t, jobsSchema, migrationSchemaSnapshot(t, tx, "account_erasure_jobs"))
	assert.Equal(t, progressSchema, migrationSchemaSnapshot(t, tx, "account_erasure_fence_progress"))
	var jobs int
	require.NoError(t, tx.QueryRow(`SELECT count(*) FROM account_erasure_jobs WHERE user_id = $1`, userID).Scan(&jobs))
	assert.Equal(t, 1, jobs)
}

func TestMigration000235AccountErasureJobsDownSucceedsOnceJobsFinish(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	userID := testhelpers.CreateUser(t, db)

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	upSQL, downSQL := migration000235SQL(t)

	require.NoError(t, migration000235InsertJob(tx, userID))
	_, err = tx.Exec(`DELETE FROM account_erasure_jobs WHERE user_id = $1`, userID)
	require.NoError(t, err)

	_, err = tx.Exec(downSQL)
	require.NoError(t, err)
	var exists bool
	require.NoError(t, tx.QueryRow(`SELECT to_regclass('account_erasure_jobs') IS NOT NULL
		OR to_regclass('account_erasure_fence_progress') IS NOT NULL`).Scan(&exists))
	assert.False(t, exists)

	_, err = tx.Exec(upSQL)
	require.NoError(t, err)
}

// The down locks before it tests: a job enqueued by a transaction still open
// when the down starts commits while the down waits, and the down must then
// refuse it. The enqueue's foreign-key check holds users, so the down parks on
// its users lock, the first one it takes.
func TestMigration000235AccountErasureJobsDownGuardRunsUnderLock(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	userID := testhelpers.CreateUser(t, db)
	_, downSQL := migration000235SQL(t)

	probe, err := sql.Open("postgres", testdb.DatabaseURL())
	require.NoError(t, err)
	defer func() { assert.NoError(t, probe.Close()) }()

	// downTx's rollback is deferred first so it runs last: if the test fails
	// while the down is parked, the blocker's rollback releases the down first.
	downTx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, downTx)
	blocker, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, blocker)
	require.NoError(t, migration000235InsertJob(blocker, userID))

	result := make(chan error, 1)
	go func() {
		_, execErr := downTx.Exec(downSQL)
		result <- execErr
	}()
	testdb.WaitForRelationLockWaiter(t, probe, "users", "AccessExclusiveLock")
	require.NoError(t, blocker.Commit())

	err = <-result
	migrationRequirePQError(t, err, "55000", "")
	assert.Contains(t, err.Error(), migration000235Refusal)
}

func TestMigration000235AccountErasureJobsDownHonorsLockTimeout(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	_, downSQL := migration000235SQL(t)
	blocker, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, blocker)
	_, err = blocker.Exec(`LOCK TABLE account_erasure_jobs IN ACCESS SHARE MODE`)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	attempt, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer migrationRollback(t, attempt)
	start := time.Now()
	_, err = attempt.ExecContext(ctx, downSQL)
	migrationRequirePQError(t, err, "55P03", "")
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, elapsed, 2*time.Second)
	assert.Less(t, elapsed, 6*time.Second)

	var exists bool
	require.NoError(t, blocker.QueryRow(`SELECT to_regclass('account_erasure_jobs') IS NOT NULL`).Scan(&exists))
	assert.True(t, exists)
}
