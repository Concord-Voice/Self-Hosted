package channels_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// An enroll holds the server visibility lock until it commits, so a row lock
// that its pending-row insert waits on must not hold every RBAC writer behind
// it for the whole enroll bound.
func TestEnrollPendingChannel_RowLockWaitDoesNotHoldServerVisibilityLock(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query func(channelID, userID string) (string, []any)
	}{
		{"members users row", func(_, userID string) (string, []any) {
			return `SELECT id FROM users WHERE id = $1 FOR UPDATE`, []any{userID}
		}},
		{"channel row", func(channelID, _ string) (string, []any) {
			return `SELECT id FROM channels WHERE id = $1 FOR UPDATE`, []any{channelID}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, _, serverID, channelID := setupEncryptedChannel(t)
			ctx := context.Background()
			member := ts.CreateTestUser(t, "enrolllockbound")
			ts.AddMemberToServer(t, serverID, member.ID, roleMember)
			require.NoError(t, rbac.NewPermissionCache(ts.Redis).InvalidateServer(ctx, serverID))
			lockKey, err := rbac.ServerVisibilityCaptureAdvisoryKey(serverID)
			require.NoError(t, err)
			handler := newEnrollHandler(ts, ts.DB)

			rowLock, err := ts.DB.BeginTx(ctx, nil)
			require.NoError(t, err)
			enrollDone := make(chan error, 1)
			started := false
			defer func() {
				if rbErr := rowLock.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
					t.Errorf("rollback row lock: %v", rbErr)
				}
				if started {
					select {
					case enrollErr := <-enrollDone:
						t.Logf("enroll returned during cleanup: %v", enrollErr)
					case <-time.After(10 * time.Second):
						t.Errorf("the enroll did not return")
					}
				}
			}()
			query, args := tc.query(channelID, member.ID)
			_, err = rowLock.ExecContext(ctx, query, args...)
			require.NoError(t, err)

			started = true
			go func() {
				_, enrollErr := handler.EnrollPendingChannelForTest(ctx, channelID, member.ID)
				enrollDone <- enrollErr
			}()
			testhelpers.RequireAdvisoryLockHeld(t, ts.DB, lockKey, "the enroll never took the visibility lock")

			// Stand-in for an RBAC writer (role change, VIEW deny, kick): it
			// takes the visibility lock first.
			writerCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			writer, err := ts.DB.BeginTx(writerCtx, nil)
			require.NoError(t, err)
			defer func() {
				if rbErr := writer.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
					t.Errorf("rollback writer: %v", rbErr)
				}
			}()
			begin := time.Now()
			require.NoError(t, rbac.LockServerVisibilityCapture(writerCtx, writer, serverID))
			assert.Less(t, time.Since(begin), 2*time.Second,
				"a writer must get the visibility lock well before the enroll's 3 s bound")

			require.NoError(t, rowLock.Rollback())
			select {
			case enrollErr := <-enrollDone:
				started = false
				require.Error(t, enrollErr, "the enroll gave up on the row lock")
			case <-time.After(10 * time.Second):
				t.Fatal("the enroll did not return")
			}
			assert.Zero(t, autoEnrollPendingCount(t, ts, channelID, member.ID))
		})
	}
}

// The 500 ms row-lock bound starts after the visibility lock is taken, so an
// enroll that waits longer than that for the lock, but within its 3 s bound,
// still enrolls.
func TestEnrollPendingChannel_LockWaitBeyondRowLockBoundStillEnrolls(t *testing.T) {
	ts, _, serverID, channelID := setupEncryptedChannel(t)
	ctx := context.Background()
	member := ts.CreateTestUser(t, "enrolllockorder")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	require.NoError(t, rbac.NewPermissionCache(ts.Redis).InvalidateServer(ctx, serverID))
	lockKey, err := rbac.ServerVisibilityCaptureAdvisoryKey(serverID)
	require.NoError(t, err)
	handler := newEnrollHandler(ts, ts.DB)

	holder, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	type outcome struct {
		inserted bool
		err      error
	}
	done := make(chan outcome, 1)
	started := false
	defer func() {
		if rbErr := holder.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback holder: %v", rbErr)
		}
		if started {
			select {
			case got := <-done:
				t.Logf("enroll returned during cleanup: %+v", got)
			case <-time.After(10 * time.Second):
				t.Errorf("the enroll did not return")
			}
		}
	}()
	require.NoError(t, rbac.LockServerVisibilityCapture(ctx, holder, serverID))

	started = true
	go func() {
		inserted, enrollErr := handler.EnrollPendingChannelForTest(ctx, channelID, member.ID)
		done <- outcome{inserted: inserted, err: enrollErr}
	}()
	testhelpers.RequireAdvisoryLockWaiters(t, ts.DB, lockKey, 1, "the enroll never waited on the visibility lock")
	time.Sleep(time.Second) // past the 500 ms row-lock bound, inside the 3 s enroll bound
	require.NoError(t, holder.Rollback())

	select {
	case got := <-done:
		started = false
		require.NoError(t, got.err, "a lock wait longer than 500 ms must not time the enroll out")
		assert.True(t, got.inserted)
	case <-time.After(10 * time.Second):
		t.Fatal("the enroll did not return after the lock was released")
	}
	assert.Equal(t, 1, autoEnrollPendingCount(t, ts, channelID, member.ID))
}

// While another transaction holds the visibility lock, a member with VIEW and
// no pending row cannot be enrolled: the key fetch still answers 404 pending,
// and the rewrap answers 500, and neither leaves a row.
func TestKeyRoutes_EnrollLockTimeoutLeavesNoPendingRow(t *testing.T) {
	ts, _, serverID, channelID := setupEncryptedChannel(t)
	ctx := context.Background()
	member := ts.CreateTestUser(t, "enrolllocktimeout")
	ts.AddMemberToServer(t, serverID, member.ID, roleMember)
	require.NoError(t, rbac.NewPermissionCache(ts.Redis).InvalidateServer(ctx, serverID))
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

	headers := testhelpers.AuthHeaders(member.AccessToken)
	var fetchCode, rewrapCode int
	var fetchBody string
	wg.Add(2)
	go func() {
		defer wg.Done()
		w := ts.DoRequest("GET", "/api/v1/e2ee/keys/"+channelID, nil, headers)
		fetchCode, fetchBody = w.Code, w.Body.String()
	}()
	go func() {
		defer wg.Done()
		rewrapCode = ts.DoRequest("POST", "/api/v1/e2ee/keys/"+channelID+"/rewrap", nil, headers).Code
	}()
	testhelpers.RequireAdvisoryLockWaiters(t, ts.DB, lockKey, 2, "both requests should queue on the lock")
	wg.Wait()

	assert.Equal(t, http.StatusNotFound, fetchCode, "body: %s", fetchBody)
	assert.Contains(t, fetchBody, `"pending":true`)
	assert.Equal(t, http.StatusInternalServerError, rewrapCode)
	assert.Zero(t, autoEnrollPendingCount(t, ts, channelID, member.ID))
}
