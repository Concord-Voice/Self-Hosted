package rbac_test

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestWithServerAuthorizedWriteTx_Runtime(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	resolver := rbac.NewResolver(ts.DB, nil, logger.New("test"))
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "authz_tx_owner_"+uuid.NewString()[:8]+"@example.com")
	actor := ts.CreateTestUser(t, "authz_tx_actor_"+uuid.NewString()[:8]+"@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "authz-tx-srv")
	ts.AddMemberToServer(t, serverID, actor.ID, "member")
	roleID := ts.CreateTestRole(t, serverID, "inviter", 5, int64(rbac.PermInvite))
	ts.AssignRoleToUser(t, serverID, actor.ID, roleID)
	actorCtx := testhelpers.WithAccessIdentity(ctx, t, actor)
	tokenEpoch := testhelpers.AccessIdentityForToken(t, actor.AccessToken).CredentialEpoch

	t.Run("happy path commits write", func(t *testing.T) {
		called := false
		err := rbac.WithServerAuthorizedWriteTx(actorCtx, ts.DB, resolver, rbac.AuthorizedWriteRequest{
			ServerID:   serverID,
			ActorID:    actor.ID,
			TokenEpoch: tokenEpoch,
			Perm:       rbac.PermInvite,
		}, func(_ context.Context, _ *sql.Tx) error {
			called = true
			return nil
		})
		require.NoError(t, err)
		assert.True(t, called)
	})

	t.Run("concurrent shared callers do not block each other", func(t *testing.T) {
		var wg sync.WaitGroup
		wg.Add(2)
		barrier := make(chan struct{})
		var mu sync.Mutex
		entered := 0
		errs := make([]error, 2)
		for i := range errs {
			go func(idx int) {
				defer wg.Done()
				errs[idx] = rbac.WithServerAuthorizedWriteTx(actorCtx, ts.DB, resolver, rbac.AuthorizedWriteRequest{
					ServerID:   serverID,
					ActorID:    actor.ID,
					TokenEpoch: tokenEpoch,
					Perm:       rbac.PermInvite,
				}, func(_ context.Context, _ *sql.Tx) error {
					mu.Lock()
					entered++
					if entered == 2 {
						close(barrier)
					}
					mu.Unlock()
					select {
					case <-barrier:
						return nil
					case <-time.After(3 * time.Second):
						return context.DeadlineExceeded
					}
				})
			}(i)
		}
		wg.Wait()
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
	})

	t.Run("waits behind exclusive lock and observes revocation", func(t *testing.T) {
		locked := make(chan struct{})
		tx1Done := make(chan error, 1)
		go func() {
			tx, err := ts.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
			if err != nil {
				tx1Done <- err
				return
			}
			defer func() { _ = tx.Rollback() }()
			if err := rbac.LockServerVisibilityCapture(ctx, tx, serverID); err != nil {
				tx1Done <- err
				return
			}
			close(locked)
			time.Sleep(150 * time.Millisecond)
			if _, err := tx.ExecContext(ctx, `DELETE FROM member_roles WHERE server_id = $1 AND user_id = $2 AND role_id = $3`,
				serverID, actor.ID, roleID); err != nil {
				tx1Done <- err
				return
			}
			tx1Done <- tx.Commit()
		}()

		<-locked
		called := false
		err := rbac.WithServerAuthorizedWriteTx(actorCtx, ts.DB, resolver, rbac.AuthorizedWriteRequest{
			ServerID:   serverID,
			ActorID:    actor.ID,
			TokenEpoch: tokenEpoch,
			Perm:       rbac.PermInvite,
		}, func(_ context.Context, _ *sql.Tx) error {
			called = true
			return nil
		})
		require.NoError(t, <-tx1Done)
		assert.ErrorIs(t, err, rbac.ErrAuthorizedWriteDenied)
		assert.False(t, called)
	})

	t.Run("denied after demotion", func(t *testing.T) {
		called := false
		err := rbac.WithServerAuthorizedWriteTx(actorCtx, ts.DB, resolver, rbac.AuthorizedWriteRequest{
			ServerID:   serverID,
			ActorID:    actor.ID,
			TokenEpoch: tokenEpoch,
			Perm:       rbac.PermInvite,
		}, func(_ context.Context, _ *sql.Tx) error {
			called = true
			return nil
		})
		assert.ErrorIs(t, err, rbac.ErrAuthorizedWriteDenied)
		assert.False(t, called)
	})
}

func TestWithServerAuthorizedWriteTx_ErrorBranches(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	resolver := rbac.NewResolver(ts.DB, nil, logger.New("test"))
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "authz_err_owner_"+uuid.NewString()[:8]+"@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "authz-err-srv")

	// Nil tx and invalid serverID on LockServerVisibilityCaptureShared.
	require.Error(t, rbac.LockServerVisibilityCaptureShared(ctx, nil, serverID))
	tx, err := ts.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.Error(t, rbac.LockServerVisibilityCaptureShared(ctx, tx, "not-a-uuid"))

	// Missing access identity returns ErrEpochMismatch.
	err = rbac.WithServerAuthorizedWriteTx(ctx, ts.DB, resolver, rbac.AuthorizedWriteRequest{
		ServerID: serverID,
		ActorID:  owner.ID,
		Perm:     rbac.PermInvite,
	}, func(_ context.Context, _ *sql.Tx) error {
		return nil
	})
	assert.ErrorIs(t, err, credepoch.ErrEpochMismatch)

	// Invalid serverID fails lock acquisition before calling write.
	ownerCtx := testhelpers.WithAccessIdentity(ctx, t, owner)
	epoch := testhelpers.AccessIdentityForToken(t, owner.AccessToken).CredentialEpoch
	err = rbac.WithServerAuthorizedWriteTx(ownerCtx, ts.DB, resolver, rbac.AuthorizedWriteRequest{
		ServerID:   "not-a-uuid",
		ActorID:    owner.ID,
		TokenEpoch: epoch,
		Perm:       rbac.PermInvite,
	}, func(_ context.Context, _ *sql.Tx) error {
		return nil
	})
	require.Error(t, err)

	// Error returned by write callback propagates without commit.
	sentinel := errors.New("write failed")
	err = rbac.WithServerAuthorizedWriteTx(ownerCtx, ts.DB, resolver, rbac.AuthorizedWriteRequest{
		ServerID:   serverID,
		ActorID:    owner.ID,
		TokenEpoch: epoch,
		Perm:       rbac.PermInvite,
	}, func(_ context.Context, _ *sql.Tx) error {
		return sentinel
	})
	assert.ErrorIs(t, err, sentinel)
}
