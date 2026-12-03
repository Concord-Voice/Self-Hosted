package invites_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// The 500 ms row-lock bound starts after the visibility lock is taken, so a
// join step that waits longer than that for the lock, but within its 5 s
// bound, still records its requests.
func TestCreatePendingKeyRequests_LockWaitBeyondRowLockBoundStillRecords(t *testing.T) {
	ts := setupTS(t)
	ctx := context.Background()
	owner := ts.CreateTestUser(t, "jkrorderowner")
	joiner := ts.CreateTestUser(t, "jkrorderjoiner")
	serverID := ts.CreateTestServer(t, owner.ID, "Join Key Lock Order")
	channelID := ts.CreateTestChannel(t, serverID, "jkr-order-a")
	ts.AddMemberToServer(t, serverID, joiner.ID, "member")
	require.NoError(t, rbac.NewPermissionCache(ts.Redis).InvalidateServer(ctx, serverID))
	lockKey, err := rbac.ServerVisibilityCaptureAdvisoryKey(serverID)
	require.NoError(t, err)
	handler := newKeyRequestHandler(ts, ts.DB)

	holder, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	done := make(chan struct{})
	started := false
	defer func() {
		if rbErr := holder.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback holder: %v", rbErr)
		}
		if started {
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Errorf("the join step did not return")
			}
		}
	}()
	require.NoError(t, rbac.LockServerVisibilityCapture(ctx, holder, serverID))

	started = true
	go func() {
		defer close(done)
		handler.CreatePendingKeyRequestsForTest(ctx, serverID, joiner.ID)
	}()
	testhelpers.RequireAdvisoryLockWaiters(t, ts.DB, lockKey, 1, "the join step never waited on the visibility lock")
	time.Sleep(time.Second) // past the 500 ms row-lock bound, inside the 5 s join bound
	require.NoError(t, holder.Rollback())

	select {
	case <-done:
		started = false
	case <-time.After(10 * time.Second):
		t.Fatal("the join step did not return after the lock was released")
	}
	assert.Contains(t, pendingChannelsFor(t, ts, joiner.ID), channelID,
		"a lock wait longer than 500 ms must not time the join step out")
}

// The join holds the server visibility lock until it commits, so a row lock
// that its pending-row insert waits on must not hold every RBAC writer behind
// it for the whole join bound.
func TestCreatePendingKeyRequests_RowLockWaitDoesNotHoldServerVisibilityLock(t *testing.T) {
	for _, tc := range []string{"joiners users row", "channel row"} {
		t.Run(tc, func(t *testing.T) {
			ts := setupTS(t)
			ctx := context.Background()
			owner := ts.CreateTestUser(t, "jkrlockowner")
			joiner := ts.CreateTestUser(t, "jkrlockjoiner")
			serverID := ts.CreateTestServer(t, owner.ID, "Join Key Lock Bound")
			channelID := ts.CreateTestChannel(t, serverID, "jkr-lock-a")
			ts.AddMemberToServer(t, serverID, joiner.ID, "member")
			require.NoError(t, rbac.NewPermissionCache(ts.Redis).InvalidateServer(ctx, serverID))
			lockKey, err := rbac.ServerVisibilityCaptureAdvisoryKey(serverID)
			require.NoError(t, err)
			handler := newKeyRequestHandler(ts, ts.DB)

			rowLock, err := ts.DB.BeginTx(ctx, nil)
			require.NoError(t, err)
			done := make(chan struct{})
			started := false
			defer func() {
				if rbErr := rowLock.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
					t.Errorf("rollback row lock: %v", rbErr)
				}
				if started {
					select {
					case <-done:
					case <-time.After(10 * time.Second):
						t.Errorf("the join step did not return")
					}
				}
			}()
			if tc == "channel row" {
				_, err = rowLock.ExecContext(ctx, `SELECT id FROM channels WHERE id = $1 FOR UPDATE`, channelID)
			} else {
				_, err = rowLock.ExecContext(ctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, joiner.ID)
			}
			require.NoError(t, err)

			started = true
			go func() {
				defer close(done)
				handler.CreatePendingKeyRequestsForTest(ctx, serverID, joiner.ID)
			}()
			testhelpers.RequireAdvisoryLockHeld(t, ts.DB, lockKey, "the join never took the visibility lock")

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
				"a writer must get the visibility lock well before the join's 5 s bound")

			require.NoError(t, rowLock.Rollback())
			select {
			case <-done:
				started = false
			case <-time.After(10 * time.Second):
				t.Fatal("the join step did not return")
			}
			assert.Empty(t, pendingChannelsFor(t, ts, joiner.ID), "the timed-out join left no request")
		})
	}
}
