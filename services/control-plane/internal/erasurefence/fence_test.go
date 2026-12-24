package erasurefence

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func seedServer(t *testing.T, db *sql.DB) (serverID, ownerID uuid.UUID) {
	t.Helper()
	ownerID = testdb.CreateUser(t, db)
	serverID = uuid.New()
	_, err := testdb.AdminDB(t).Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'fence', $2)`, serverID, ownerID)
	require.NoError(t, err)
	return serverID, ownerID
}

func queued(t *testing.T, db *sql.DB, serverID uuid.UUID) (bool, error) {
	t.Helper()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	return OwnerErasureQueuedTx(context.Background(), tx, serverID.String())
}

func TestOwnerErasureQueuedTx(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	serverID, ownerID := seedServer(t, db)

	got, err := queued(t, db, serverID)
	require.NoError(t, err)
	assert.False(t, got, "no queued erasure")

	got, err = queued(t, db, uuid.New())
	require.NoError(t, err)
	assert.False(t, got, "a missing server is left to the caller")

	_, err = testdb.AdminDB(t).Exec(`INSERT INTO account_erasure_jobs (user_id) VALUES ($1)`, ownerID)
	require.NoError(t, err)
	got, err = queued(t, db, serverID)
	require.NoError(t, err)
	assert.True(t, got, "the owner's erasure is queued")

	tx, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = OwnerErasureQueuedTx(cancelled, tx, serverID.String())
	assert.Error(t, err, "a failed read is reported, never read as not queued")
}

// A join whose membership insert runs while the erasure request holds the
// owner's servers waits for the request's commit, and the check after the
// insert then sees the job.
func TestOwnerErasureQueuedTxWaitsForTheErasureRequest(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	serverID, ownerID := seedServer(t, db)
	joinerID := testdb.CreateUser(t, db)

	request, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = request.Rollback() }()
	var txID int64
	require.NoError(t, request.QueryRow(`SELECT txid_current()`).Scan(&txID))
	_, err = request.Exec(`SELECT id FROM servers WHERE owner_id = $1 FOR UPDATE`, ownerID)
	require.NoError(t, err)
	_, err = request.Exec(`INSERT INTO account_erasure_jobs (user_id) VALUES ($1)`, ownerID)
	require.NoError(t, err)

	type result struct {
		queued bool
		err    error
	}
	done := make(chan result, 1)
	go func() {
		tx, err := db.Begin()
		if err != nil {
			done <- result{err: err}
			return
		}
		defer func() { _ = tx.Rollback() }()
		// The membership insert's foreign-key check waits on the request.
		if _, err := tx.Exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2)`, serverID, joinerID); err != nil {
			done <- result{err: err}
			return
		}
		got, err := OwnerErasureQueuedTx(context.Background(), tx, serverID.String())
		done <- result{got, err}
	}()

	testdb.WaitForRowLockWaiter(t, testdb.AdminDB(t), txID)
	require.NoError(t, request.Commit())
	select {
	case r := <-done:
		require.NoError(t, r.err)
		assert.True(t, r.queued, "the join sees the job committed while it waited")
	case <-time.After(10 * time.Second):
		t.Fatal("the join did not finish after the erasure request committed")
	}
}
