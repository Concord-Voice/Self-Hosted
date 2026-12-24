package entitlements_test

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingServerTierNotifier struct {
	calls []struct {
		serverID uuid.UUID
		oldTier  string
		newTier  string
	}
	fail bool
}

func (r *recordingServerTierNotifier) BroadcastServerTierChangedContext(_ context.Context, serverID uuid.UUID, oldTier, newTier string) bool {
	if r.fail {
		return false
	}
	r.calls = append(r.calls, struct {
		serverID uuid.UUID
		oldTier  string
		newTier  string
	}{serverID: serverID, oldTier: oldTier, newTier: newTier})
	return true
}

func TestServerRankAndIsServerDowngrade(t *testing.T) {
	assert.Equal(t, 0, entitlements.ServerRank(entitlements.TierGroundspeed))
	assert.Equal(t, 0, entitlements.ServerRank("unknown"))
	assert.Equal(t, 1, entitlements.ServerRank(entitlements.TierMach1))
	assert.Equal(t, 2, entitlements.ServerRank(entitlements.TierMach2))
	assert.Equal(t, 3, entitlements.ServerRank(entitlements.TierMach3))
	assert.Equal(t, 4, entitlements.ServerRank(entitlements.TierSelfHost))

	assert.False(t, entitlements.IsServerDowngrade(entitlements.TierGroundspeed, entitlements.TierMach1))
	assert.False(t, entitlements.IsServerDowngrade(entitlements.TierMach1, entitlements.TierMach2))
	assert.False(t, entitlements.IsServerDowngrade(entitlements.TierMach2, entitlements.TierMach2))
	assert.True(t, entitlements.IsServerDowngrade(entitlements.TierMach3, entitlements.TierMach1))
	assert.True(t, entitlements.IsServerDowngrade(entitlements.TierMach1, entitlements.TierGroundspeed))
	assert.True(t, entitlements.IsServerDowngrade(entitlements.TierMach1, "unknown"))
}

func TestOnServerTierChange_InvalidatesAndNotifies(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	cache := entitlements.NewServerCache(ts.Redis, ts.DB)
	sid := uuid.New()
	ctx := context.Background()

	require.NoError(t, cache.SetServerTier(ctx, sid.String(), entitlements.TierMach1))
	notifier := &recordingServerTierNotifier{}

	err := entitlements.OnServerTierChange(ctx, cache, notifier, sid, entitlements.TierMach1, entitlements.TierMach2)
	require.NoError(t, err)

	exists, err := ts.Redis.Exists(ctx, "ent:server:"+sid.String()).Result()
	require.NoError(t, err)
	assert.Equal(t, int64(0), exists)

	require.Len(t, notifier.calls, 1)
	assert.Equal(t, sid, notifier.calls[0].serverID)
	assert.Equal(t, entitlements.TierMach1, notifier.calls[0].oldTier)
	assert.Equal(t, entitlements.TierMach2, notifier.calls[0].newTier)

	// Nil cache and nil-redis cache do not panic.
	require.NoError(t, entitlements.OnServerTierChange(ctx, nil, notifier, sid, entitlements.TierMach2, entitlements.TierMach3))
	require.NoError(t, entitlements.OnServerTierChange(ctx, entitlements.NewServerCache(nil, nil), notifier, sid, entitlements.TierMach2, entitlements.TierMach3))

	// Notifier failure returns an error.
	failing := &recordingServerTierNotifier{fail: true}
	err = entitlements.OnServerTierChange(ctx, cache, failing, sid, entitlements.TierMach2, entitlements.TierGroundspeed)
	require.Error(t, err)
}
