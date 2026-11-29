package rbac_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A plain channel VIEW deny written through the override
// route purges the denied member's wrapped key and pending key request in the
// same transaction and records a revocation. A member who keeps VIEW keeps both.
func TestUpsertChannelOverride_ViewDenyPurgesKeysAndPending(t *testing.T) {
	ts, owner, denied, serverID := setupOwnerAndMember(t)
	kept := ts.CreateTestUser(t, "hkept"+uuid.New().String()[:6])
	ts.AddMemberToServer(t, serverID, kept.ID, "member")
	channelID := ts.CreateTestChannel(t, serverID, "view-deny-purge")

	for _, userID := range []string{denied.ID, kept.ID} {
		_, err := ts.DB.Exec(
			`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'wrapped', 1)`,
			channelID, userID,
		)
		require.NoError(t, err)
		_, err = ts.DB.Exec(
			`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, channelID, userID,
		)
		require.NoError(t, err)
	}

	w := ts.DoRequest("PUT", channelOverridesPath(channelID), map[string]interface{}{
		"target_type": "user",
		"target_id":   denied.ID,
		"allow":       "0",
		"deny":        bitsJSON(int64(rbac.PermViewTextChannels)),
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	count := func(query string, args ...interface{}) int {
		t.Helper()
		var n int
		require.NoError(t, ts.DB.QueryRow(query, args...).Scan(&n))
		return n
	}
	const keysQ = `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`
	const pendingQ = `SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`

	assert.Zero(t, count(keysQ, channelID, denied.ID), "denied member keeps a wrapped key")
	assert.Zero(t, count(pendingQ, channelID, denied.ID), "denied member keeps a pending key request")
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, channelID))
	assert.Equal(t, 1, count(keysQ, channelID, kept.ID), "kept member lost its wrapped key")
	assert.Equal(t, 1, count(pendingQ, channelID, kept.ID), "kept member lost its pending key request")
}

// A VIEW deny written for a role the member holds purges that member's wrapped
// key and pending request, and leaves a member without the role untouched.
func TestUpsertChannelOverride_RoleViewDenyPurgesKeysAndPending(t *testing.T) {
	ts, owner, denied, serverID := setupOwnerAndMember(t)
	kept := ts.CreateTestUser(t, "hkeptrole"+uuid.New().String()[:6])
	ts.AddMemberToServer(t, serverID, kept.ID, "member")
	channelID := ts.CreateTestChannel(t, serverID, "role-view-deny-purge")
	denyRole := ts.CreateTestRole(t, serverID, "view-deny-role", 5, 0)
	ts.AssignRoleToUser(t, serverID, denied.ID, denyRole)

	for _, userID := range []string{denied.ID, kept.ID} {
		_, err := ts.DB.Exec(
			`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'wrapped', 1)`,
			channelID, userID)
		require.NoError(t, err)
		_, err = ts.DB.Exec(
			`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, channelID, userID)
		require.NoError(t, err)
	}

	w := ts.DoRequest("PUT", channelOverridesPath(channelID), map[string]interface{}{
		"target_type": "role",
		"target_id":   denyRole,
		"allow":       "0",
		"deny":        bitsJSON(int64(rbac.PermViewTextChannels)),
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	count := func(query string, args ...interface{}) int {
		t.Helper()
		var n int
		require.NoError(t, ts.DB.QueryRow(query, args...).Scan(&n))
		return n
	}
	const keysQ = `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`
	const pendingQ = `SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`

	assert.Zero(t, count(keysQ, channelID, denied.ID), "the role-denied member keeps a wrapped key")
	assert.Zero(t, count(pendingQ, channelID, denied.ID), "the role-denied member keeps a pending key request")
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, channelID))
	assert.Equal(t, 1, count(keysQ, channelID, kept.ID), "a member without the role lost its wrapped key")
	assert.Equal(t, 1, count(pendingQ, channelID, kept.ID), "a member without the role lost its pending key request")
}

// The reverse of a VIEW removal that commits first: a join or enroll that
// already holds the server visibility lock and writes a pending request makes
// the VIEW deny wait, and the deny's purge then removes that request.
func TestUpsertChannelOverride_ViewDenyWaitsForHolderThenPurgesItsPendingRow(t *testing.T) {
	ts, owner, denied, serverID := setupOwnerAndMember(t)
	ctx := context.Background()
	channelID := ts.CreateTestChannel(t, serverID, "view-deny-reverse-race")
	lockKey, err := rbac.ServerVisibilityCaptureAdvisoryKey(serverID)
	require.NoError(t, err)

	holder, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	status := make(chan int, 1)
	started := false
	defer func() {
		// Release the lock before joining the request, so a failed assertion
		// cannot leave the PUT waiting on it.
		if rbErr := holder.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback holder: %v", rbErr)
		}
		if started {
			select {
			case <-status:
			case <-time.After(10 * time.Second):
				t.Errorf("the override request did not return")
			}
		}
	}()
	require.NoError(t, rbac.LockServerVisibilityCapture(ctx, holder, serverID))
	_, err = holder.ExecContext(ctx,
		`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, channelID, denied.ID)
	require.NoError(t, err)

	started = true
	go func() {
		status <- ts.DoRequest("PUT", channelOverridesPath(channelID), map[string]interface{}{
			"target_type": "user",
			"target_id":   denied.ID,
			"allow":       "0",
			"deny":        bitsJSON(int64(rbac.PermViewTextChannels)),
		}, testhelpers.AuthHeaders(owner.AccessToken)).Code
	}()
	testhelpers.RequireAdvisoryLockWaiters(t, ts.DB, lockKey, 1, "the VIEW deny never waited on the visibility lock")
	select {
	case code := <-status:
		started = false
		t.Fatalf("the VIEW deny returned %d while the visibility lock was held", code)
	default:
	}

	require.NoError(t, holder.Commit())
	select {
	case code := <-status:
		started = false
		require.Equal(t, http.StatusOK, code)
	case <-time.After(10 * time.Second):
		t.Fatal("the VIEW deny did not finish after the lock was released")
	}

	var pending, revocations int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`,
		channelID, denied.ID).Scan(&pending))
	require.NoError(t, ts.DB.QueryRow(
		`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, channelID).Scan(&revocations))
	assert.Zero(t, pending, "the row the lock holder committed is purged by the deny that waited")
	assert.Equal(t, 1, revocations, "the deny records a revocation")
}
