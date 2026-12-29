//go:build integration

package voice_test

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedChannelOverrideTargets(t *testing.T, ts *testhelpers.TestServer, serverID, channelID string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		roleID := ts.CreateTestRole(t, serverID, "capacity-"+uuid.NewString(), 1, 0)
		ts.CreateChannelOverride(t, channelID, "role", roleID, 0, 0)
	}
}

func channelOverrideTargetCount(t *testing.T, db *sql.DB, channelID string) int {
	t.Helper()
	var count int
	require.NoError(t, db.QueryRow(
		`SELECT COUNT(*) FROM channel_permission_overrides WHERE channel_id = $1`, channelID,
	).Scan(&count))
	return count
}

func TestTemporaryGrant_ChannelTargetCapacity_AdmissionAndRecovery(t *testing.T) {
	ts := setupTS(t)
	mgr := newTempGrantManager(t, ts)
	owner := ts.CreateTestUser(t, "temp-capacity-owner")
	first := ts.CreateTestUser(t, "temp-capacity-first")
	second := ts.CreateTestUser(t, "temp-capacity-second")
	third := ts.CreateTestUser(t, "temp-capacity-third")
	serverID := ts.CreateTestServer(t, owner.ID, "Temporary grant capacity")
	for _, userID := range []string{first.ID, second.ID, third.ID} {
		ts.AddMemberToServer(t, serverID, userID, roleMember)
	}
	channelID := ts.CreateVoiceChannel(t, serverID, "capacity-voice")
	seedChannelOverrideTargets(t, ts, serverID, channelID, rbac.OverrideTargetLimit-1)
	ctx := collection.WithEnforcement(context.Background())
	require.NoError(t, mgr.Grant(ctx, serverID, channelID, first.ID))
	require.Equal(t, rbac.OverrideTargetLimit, channelOverrideTargetCount(t, ts.DB, channelID))
	// Refreshing the same target is neutral at capacity.
	require.NoError(t, mgr.Grant(ctx, serverID, channelID, first.ID))
	require.Equal(t, rbac.OverrideTargetLimit, channelOverrideTargetCount(t, ts.DB, channelID))
	err := mgr.Grant(ctx, serverID, channelID, second.ID)
	require.ErrorIs(t, err, rbac.ErrOverrideTargetLimit)
	require.Equal(t, rbac.OverrideTargetLimit, channelOverrideTargetCount(t, ts.DB, channelID))
	assert.False(t, tempOverrideExists(t, ts.DB, channelID, second.ID))
	// Dedicated lifecycle cleanup remains available while full.
	require.NoError(t, mgr.Revoke(ctx, serverID, channelID, first.ID, owner.ID))
	require.Equal(t, rbac.OverrideTargetLimit-1, channelOverrideTargetCount(t, ts.DB, channelID))
	require.NoError(t, mgr.Grant(ctx, serverID, channelID, third.ID))
	require.Equal(t, rbac.OverrideTargetLimit, channelOverrideTargetCount(t, ts.DB, channelID))
}

func TestTemporaryGrant_ChannelTargetCapacity_ConcurrentFinalSlot(t *testing.T) {
	ts := setupTS(t)
	mgr := newTempGrantManager(t, ts)
	owner := ts.CreateTestUser(t, "temp-concurrent-owner")
	left := ts.CreateTestUser(t, "temp-concurrent-left")
	right := ts.CreateTestUser(t, "temp-concurrent-right")
	serverID := ts.CreateTestServer(t, owner.ID, "Temporary grant concurrent capacity")
	for _, userID := range []string{left.ID, right.ID} {
		ts.AddMemberToServer(t, serverID, userID, roleMember)
	}
	channelID := ts.CreateVoiceChannel(t, serverID, "concurrent-capacity-voice")
	seedChannelOverrideTargets(t, ts, serverID, channelID, rbac.OverrideTargetLimit-1)
	ctx := collection.WithEnforcement(context.Background())
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, userID := range []string{left.ID, right.ID} {
		wg.Add(1)
		go func(userID string) {
			defer wg.Done()
			<-start
			errs <- mgr.Grant(ctx, serverID, channelID, userID)
		}(userID)
	}
	close(start)
	wg.Wait()
	close(errs)
	var succeeded, limited int
	for err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, rbac.ErrOverrideTargetLimit):
			limited++
		default:
			t.Fatalf("unexpected competing grant result: %v", err)
		}
	}
	assert.Equal(t, 1, succeeded)
	assert.Equal(t, 1, limited)
	assert.Equal(t, rbac.OverrideTargetLimit, channelOverrideTargetCount(t, ts.DB, channelID))
}
