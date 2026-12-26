package rbac_test

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestPermissionCache_InFlightRoleRevocationIsNotServed(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	r := rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test"))
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "fence_race_owner_"+uuid.NewString()[:8]+"@example.com")
	member := ts.CreateTestUser(t, "fence_race_member_"+uuid.NewString()[:8]+"@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "fence-race-srv")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	roleID := ts.CreateTestRole(t, serverID, "mod", 5, int64(rbac.PermKick))
	ts.AssignRoleToUser(t, serverID, member.ID, roleID)
	testhelpers.SeedPermissionGenerations(t, ts.Redis, serverID, member.ID)

	fired := false
	rbac.SetAfterComputeForTest(r, func() {
		if fired {
			return
		}
		fired = true
		_, err := ts.DB.Exec(`DELETE FROM member_roles WHERE server_id = $1 AND user_id = $2 AND role_id = $3`,
			serverID, member.ID, roleID)
		require.NoError(t, err)
		require.NoError(t, r.PublishPermissionInputChange(context.Background(), rbac.UserPermissionChange(serverID, member.ID)))
	})

	kick, err := r.HasPermission(ctx, serverID, member.ID, "", rbac.PermKick)
	require.NoError(t, err)
	require.True(t, fired)
	require.True(t, kick, "in-flight compute observed permission before concurrent revocation")

	// Next read must observe the revocation rather than serving the stale write.
	kickAfter, err := r.HasPermission(ctx, serverID, member.ID, "", rbac.PermKick)
	require.NoError(t, err)
	assert.False(t, kickAfter, "stale permission must never be served after generation bump")
}

func TestPermissionCache_PublishBumpsGenerationOnCancelledContext(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	cache := rbac.NewPermissionCache(ts.Redis)
	resolver := rbac.NewResolver(ts.DB, cache, logger.New("test"))

	owner := ts.CreateTestUser(t, "fence_cancel_owner_"+uuid.NewString()[:8]+"@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "fence-cancel-srv")
	testhelpers.SeedPermissionGenerations(t, ts.Redis, serverID, owner.ID)
	serverGenKey := "permgen:s:" + serverID
	beforeGen, err := ts.Redis.Get(context.Background(), serverGenKey).Result()
	require.NoError(t, err)

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, resolver.PublishPermissionInputChange(cancelledCtx, rbac.ServerPermissionChange(serverID)))

	afterGen, err := ts.Redis.Get(context.Background(), serverGenKey).Result()
	require.NoError(t, err)
	assert.NotEqual(t, beforeGen, afterGen, "PublishPermissionInputChange must bump generation even when caller context is cancelled")
}

func TestPermissionCache_TotalRedisFailureEngagesLocalBypass(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	log := logger.New("test")
	cache := rbac.NewPermissionCache(rdb)
	resolver := rbac.NewResolver(ts.DB, cache, log)
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "fence_bypass_owner_"+uuid.NewString()[:8]+"@example.com")
	member := ts.CreateTestUser(t, "fence_bypass_member_"+uuid.NewString()[:8]+"@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "fence-bypass-srv")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	roleID := ts.CreateTestRole(t, serverID, "kicker", 5, int64(rbac.PermKick))
	ts.AssignRoleToUser(t, serverID, member.ID, roleID)

	// Seed generation keys and warm the Redis cache while member still holds PermKick.
	testhelpers.SeedPermissionGenerations(t, rdb, serverID, member.ID)
	hasKick, err := resolver.HasPermission(ctx, serverID, member.ID, "", rbac.PermKick)
	require.NoError(t, err)
	require.True(t, hasKick)

	// Revoke in DB, then fail all Redis commands during the bump so local bypass engages.
	_, err = ts.DB.Exec(`DELETE FROM member_roles WHERE server_id = $1 AND user_id = $2 AND role_id = $3`,
		serverID, member.ID, roleID)
	require.NoError(t, err)

	mr.SetError("ERR simulated redis outage")
	bumpErr := resolver.PublishPermissionInputChange(ctx, rbac.UserPermissionChange(serverID, member.ID))
	require.Error(t, bumpErr)

	// Redis recovers still holding the stale cached entry (no bump succeeded).
	mr.SetError("")
	cached, ok, _ := cache.Get(ctx, serverID, member.ID, "")
	require.True(t, ok, "stale entry must still exist in Redis to prove local bypass skipped it")
	require.True(t, cached.Has(rbac.PermKick))

	// Local bypass must serve DB truth instead of the stale Redis entry.
	after, err := resolver.HasPermission(ctx, serverID, member.ID, "", rbac.PermKick)
	require.NoError(t, err)
	assert.False(t, after, "local bypass must serve DB truth when Redis bump, retry, and unlink all failed")
}
