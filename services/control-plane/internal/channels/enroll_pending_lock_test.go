package channels_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/channels"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func autoEnrollPendingCount(t *testing.T, ts *testhelpers.TestServer, channelID, userID string) int {
	t.Helper()
	var count int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`,
		channelID, userID).Scan(&count))
	return count
}

func TestAutoEnroll_DeniedMemberGetsNoPendingRow(t *testing.T) {
	ts, _, serverID, channelID := setupEncryptedChannel(t)
	denied := ts.CreateTestUser(t, "autoenrolldenied")
	allowed := ts.CreateTestUser(t, "autoenrollallowed")
	ts.AddMemberToServer(t, serverID, denied.ID, roleMember)
	ts.AddMemberToServer(t, serverID, allowed.ID, roleMember)
	ts.CreateChannelOverride(t, channelID, "user", denied.ID, 0, int64(rbac.PermViewTextChannels))
	require.NoError(t, rbac.NewPermissionCache(ts.Redis).InvalidateServer(context.Background(), serverID))

	deniedFetch := ts.DoRequest("GET", "/api/v1/e2ee/keys/"+channelID, nil, testhelpers.AuthHeaders(denied.AccessToken))
	assert.Equal(t, http.StatusNotFound, deniedFetch.Code, "body: %s", deniedFetch.Body.String())
	assert.Zero(t, autoEnrollPendingCount(t, ts, channelID, denied.ID),
		"a member who cannot view the channel is not auto-enrolled")

	allowedFetch := ts.DoRequest("GET", "/api/v1/e2ee/keys/"+channelID, nil, testhelpers.AuthHeaders(allowed.AccessToken))
	assert.Equal(t, http.StatusNotFound, allowedFetch.Code, "body: %s", allowedFetch.Body.String())
	assert.Equal(t, 1, autoEnrollPendingCount(t, ts, channelID, allowed.ID),
		"a viewer without a wrap is auto-enrolled")
}

func TestAutoEnroll_WaitsForConcurrentViewRemoval(t *testing.T) {
	t.Run("default isolation", func(t *testing.T) { runAutoEnrollViewRemovalRace(t, false) })
	// The enroll pins READ COMMITTED, so a REPEATABLE READ default cannot make
	// the VIEW re-check miss a removal that committed during the lock wait.
	t.Run("repeatable read default", func(t *testing.T) { runAutoEnrollViewRemovalRace(t, true) })
}

// openTestDB opens a separate pool on DATABASE_URL with extra connection
// parameters appended.
func openTestDB(t *testing.T, params string) *sql.DB {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if params != "" {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		dsn += sep + params
	}
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newEnrollHandler(ts *testhelpers.TestServer, db *sql.DB) *channels.Handler {
	log := logger.New("test")
	return channels.NewHandler(db, log, ts.Hub, rbac.NewResolver(db, rbac.NewPermissionCache(ts.Redis), log), ts.Redis)
}

func runAutoEnrollViewRemovalRace(t *testing.T, repeatableRead bool) {
	ts, _, serverID, channelID := setupEncryptedChannel(t)
	ctx := context.Background()
	member := ts.CreateTestUser(t, "autoenrollrace")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	handlerDB := ts.DB
	if repeatableRead {
		handlerDB = openTestDB(t, "default_transaction_isolation=repeatable%20read")
		var iso string
		require.NoError(t, handlerDB.QueryRow(`SHOW default_transaction_isolation`).Scan(&iso))
		require.Equal(t, "repeatable read", iso)
	}
	handler := newEnrollHandler(ts, handlerDB)
	lockKey, err := rbac.ServerVisibilityCaptureAdvisoryKey(serverID)
	require.NoError(t, err)

	blocker, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	type enrollOutcome struct {
		inserted bool
		err      error
	}
	outcome := make(chan enrollOutcome, 1)
	started := false
	defer func() {
		// Release the blocker before joining the worker, so a failed
		// assertion cannot leave it waiting on the lock.
		if rbErr := blocker.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback blocker: %v", rbErr)
		}
		if started {
			select {
			case <-outcome:
			case <-time.After(10 * time.Second):
				t.Errorf("enrollPendingChannel did not return")
			}
		}
	}()
	require.NoError(t, rbac.LockServerVisibilityCapture(ctx, blocker, serverID))
	_, err = blocker.ExecContext(ctx,
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES ($1, $2, 'user', $3, 0, $4)`,
		uuid.New().String(), channelID, member.ID, int64(rbac.PermViewTextChannels))
	require.NoError(t, err)

	started = true
	go func() {
		inserted, enrollErr := handler.EnrollPendingChannelForTest(ctx, channelID, member.ID)
		outcome <- enrollOutcome{inserted: inserted, err: enrollErr}
	}()
	requireVisibilityLockWaiter(t, ts.DB, lockKey)
	select {
	case got := <-outcome:
		started = false
		t.Fatalf("enrollPendingChannel returned while the visibility lock was held: %+v", got)
	default:
	}

	require.NoError(t, blocker.Commit())
	var got enrollOutcome
	select {
	case got = <-outcome:
		started = false
	case <-time.After(10 * time.Second):
		t.Fatal("enrollPendingChannel did not finish after the lock was released")
	}
	require.NoError(t, got.err)
	assert.False(t, got.inserted, "a view removal that commits while the enroll waits wins")
	assert.Zero(t, autoEnrollPendingCount(t, ts, channelID, member.ID))
}

// requireVisibilityLockWaiter waits until a backend is blocked on the advisory
// lock key. PostgreSQL stores a bigint advisory key as classid (high 32 bits)
// and objid (low 32 bits) with objsubid 1.
func requireVisibilityLockWaiter(t *testing.T, db *sql.DB, key int64) {
	t.Helper()
	high := int64(uint64(key) >> 32)       //nolint:gosec // bit split of the advisory key
	low := int64(uint64(key) & 0xffffffff) //nolint:gosec // bit split of the advisory key
	require.Eventually(t, func() bool {
		var waiting int
		err := db.QueryRow(`
			SELECT COUNT(*) FROM pg_locks
			WHERE locktype = 'advisory' AND NOT granted AND objsubid = 1
			  AND classid::bigint = $1 AND objid::bigint = $2`, high, low).Scan(&waiting)
		return err == nil && waiting > 0
	}, 5*time.Second, 10*time.Millisecond, "enrollPendingChannel never waited on the visibility lock")
}

func TestRequestRewrap_WaitsForConcurrentViewRemoval(t *testing.T) {
	ts, _, serverID, channelID := setupEncryptedChannel(t)
	ctx := context.Background()
	member := ts.CreateTestUser(t, "rewraprace")
	allowed := ts.CreateTestUser(t, "rewrapraceallowed")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	ts.AddMemberToServer(t, serverID, allowed.ID, roleMember)
	rewrapPath := "/api/v1/e2ee/keys/" + channelID + "/rewrap"
	lockKey, err := rbac.ServerVisibilityCaptureAdvisoryKey(serverID)
	require.NoError(t, err)

	blocker, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	status := make(chan int, 1)
	started := false
	defer func() {
		// Release the blocker before joining the request, so a failed
		// assertion cannot leave it waiting on the lock.
		if rbErr := blocker.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback blocker: %v", rbErr)
		}
		if started {
			select {
			case <-status:
			case <-time.After(10 * time.Second):
				t.Errorf("the rewrap request did not return")
			}
		}
	}()
	require.NoError(t, rbac.LockServerVisibilityCapture(ctx, blocker, serverID))
	_, err = blocker.ExecContext(ctx,
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES ($1, $2, 'user', $3, 0, $4)`,
		uuid.New().String(), channelID, member.ID, int64(rbac.PermViewTextChannels))
	require.NoError(t, err)

	started = true
	go func() {
		status <- ts.DoRequest("POST", rewrapPath, nil, testhelpers.AuthHeaders(member.AccessToken)).Code
	}()
	requireVisibilityLockWaiter(t, ts.DB, lockKey)
	select {
	case code := <-status:
		started = false
		t.Fatalf("the rewrap request returned %d while the visibility lock was held", code)
	default:
	}

	require.NoError(t, blocker.Commit())
	var code int
	select {
	case code = <-status:
		started = false
	case <-time.After(10 * time.Second):
		t.Fatal("the rewrap request did not finish after the lock was released")
	}
	assert.Equal(t, http.StatusAccepted, code, "the rewrap response is unchanged")
	assert.Zero(t, autoEnrollPendingCount(t, ts, channelID, member.ID),
		"a view removal that commits while the rewrap enroll waits leaves no request")

	// Control: a member who can still view the channel is enrolled.
	enroll := ts.DoRequest("POST", rewrapPath, nil, testhelpers.AuthHeaders(allowed.AccessToken))
	assert.Equal(t, http.StatusAccepted, enroll.Code, "body: %s", enroll.Body.String())
	assert.Equal(t, 1, autoEnrollPendingCount(t, ts, channelID, allowed.ID))
}

// visibilityLockWaiters counts backends blocked on the advisory lock key.
func visibilityLockWaiters(t *testing.T, db *sql.DB, key int64) int {
	t.Helper()
	high := int64(uint64(key) >> 32)       //nolint:gosec // bit split of the advisory key
	low := int64(uint64(key) & 0xffffffff) //nolint:gosec // bit split of the advisory key
	var waiting int
	require.NoError(t, db.QueryRow(`
		SELECT COUNT(*) FROM pg_locks
		WHERE locktype = 'advisory' AND NOT granted AND objsubid = 1
		  AND classid::bigint = $1 AND objid::bigint = $2`, high, low).Scan(&waiting))
	return waiting
}

// A member key fetch must not hold a pool connection for as long as another
// transaction holds the server visibility lock.
func TestAutoEnroll_ReleasesPoolWhileLockStaysHeld(t *testing.T) {
	ts, _, serverID, channelID := setupEncryptedChannel(t)
	ctx := context.Background()
	member := ts.CreateTestUser(t, "autoenrollpool")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	const poolSize = 4
	small := openTestDB(t, "")
	small.SetMaxOpenConns(poolSize)
	handler := newEnrollHandler(ts, small)
	lockKey, err := rbac.ServerVisibilityCaptureAdvisoryKey(serverID)
	require.NoError(t, err)

	holder, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	var wg sync.WaitGroup
	defer func() {
		if rbErr := holder.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback holder: %v", rbErr)
		}
		wg.Wait()
	}()
	require.NoError(t, rbac.LockServerVisibilityCapture(ctx, holder, serverID))

	errs := make(chan error, poolSize)
	for i := 0; i < poolSize; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, enrollErr := handler.EnrollPendingChannelForTest(ctx, channelID, member.ID)
			errs <- enrollErr
		}()
	}
	require.Eventually(t, func() bool { return visibilityLockWaiters(t, ts.DB, lockKey) == poolSize },
		5*time.Second, 10*time.Millisecond, "every enroll should queue on the lock")

	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("enrolls still hold the pool while the lock is held")
	}
	close(errs)
	for enrollErr := range errs {
		assert.Error(t, enrollErr, "a timed-out enroll reports an error")
	}
	qctx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	var one int
	require.NoError(t, small.QueryRowContext(qctx, `SELECT 1`).Scan(&one), "the pool is free while the lock is still held")
	assert.Zero(t, autoEnrollPendingCount(t, ts, channelID, member.ID))
}

// A repeated fetch while a request already waits for a key takes no lock.
func TestAutoEnroll_ExistingRequestSkipsLock(t *testing.T) {
	ts, _, serverID, channelID := setupEncryptedChannel(t)
	ctx := context.Background()
	member := ts.CreateTestUser(t, "autoenrollskip")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	_, err := ts.DB.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, channelID, member.ID)
	require.NoError(t, err)
	handler := newEnrollHandler(ts, ts.DB)

	holder, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() {
		if rbErr := holder.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback holder: %v", rbErr)
		}
	}()
	require.NoError(t, rbac.LockServerVisibilityCapture(ctx, holder, serverID))

	start := time.Now()
	inserted, err := handler.EnrollPendingChannelForTest(ctx, channelID, member.ID)
	require.NoError(t, err)
	assert.False(t, inserted)
	assert.Less(t, time.Since(start), time.Second, "an existing request must not wait on the lock")
	assert.Equal(t, 1, autoEnrollPendingCount(t, ts, channelID, member.ID))
}

func TestEnrollPendingChannel_FailsClosed(t *testing.T) {
	ts, _, serverID, channelID := setupEncryptedChannel(t)
	ctx := context.Background()
	member := ts.CreateTestUser(t, "enrollfailclosed")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)

	t.Run("nil resolver", func(t *testing.T) {
		handler := channels.NewHandler(ts.DB, logger.New("test"), ts.Hub, nil, ts.Redis)
		inserted, err := handler.EnrollPendingChannelForTest(ctx, channelID, member.ID)
		require.ErrorContains(t, err, "resolver unavailable")
		assert.False(t, inserted)
	})
	t.Run("viewer check fails", func(t *testing.T) {
		_, err := ts.DB.Exec(`ALTER TABLE channel_permission_overrides RENAME TO channel_permission_overrides_hidden_for_enroll_test`)
		require.NoError(t, err)
		restored := false
		restore := func() {
			if restored {
				return
			}
			restored = true
			if _, revertErr := ts.DB.Exec(`ALTER TABLE channel_permission_overrides_hidden_for_enroll_test RENAME TO channel_permission_overrides`); revertErr != nil {
				t.Errorf("restore channel_permission_overrides: %v", revertErr)
			}
		}
		t.Cleanup(restore)
		inserted, err := newEnrollHandler(ts, ts.DB).EnrollPendingChannelForTest(ctx, channelID, member.ID)
		restore()
		require.ErrorContains(t, err, "check viewer")
		assert.False(t, inserted)
	})
	for _, tc := range []struct {
		name, wantErr string
		atCommit      bool
	}{
		{"insert fails", "insert", false},
		{"commit fails", "commit", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restore := testhelpers.RefusePendingKeyRequestInserts(t, ts.DB, tc.atCommit)
			inserted, err := newEnrollHandler(ts, ts.DB).EnrollPendingChannelForTest(ctx, channelID, member.ID)
			restore()
			require.ErrorContains(t, err, "enroll pending channel: "+tc.wantErr)
			assert.False(t, inserted)
		})
	}
	assert.Zero(t, autoEnrollPendingCount(t, ts, channelID, member.ID))
}
