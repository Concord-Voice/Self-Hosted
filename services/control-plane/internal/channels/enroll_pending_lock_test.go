package channels_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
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
	ts, _, serverID, channelID := setupEncryptedChannel(t)
	ctx := context.Background()
	member := ts.CreateTestUser(t, "autoenrollrace")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	log := logger.New("test")
	handler := channels.NewHandler(ts.DB, log, ts.Hub, rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), log), ts.Redis)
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
