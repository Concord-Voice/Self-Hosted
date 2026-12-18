package entitlements_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every server resolves to Groundspeed today (inert Mach hook); the cache
// read-through populates ent:server:{id} with the 5-min TTL.
func TestServerCache_GetServerTier_MissReadsThroughGroundspeed(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	cache := entitlements.NewServerCache(ts.Redis, ts.DB)
	sid := uuid.New().String()
	ctx := context.Background()

	assert.Equal(t, entitlements.TierGroundspeed, cache.GetServerTier(ctx, sid))
	ttl, err := ts.Redis.TTL(ctx, "ent:server:"+sid).Result()
	require.NoError(t, err)
	assert.True(t, ttl > 0 && ttl <= 5*time.Minute, "populated key carries the 5-min TTL")
}

func TestServerCache_GetServerTier_SelfHostedReturnsSelfHostWithoutDBOrRedis(t *testing.T) {
	cache := entitlements.NewServerCacheForInstance(nil, nil, " self-hosted ")

	assert.Equal(t, entitlements.TierSelfHost, cache.GetServerTier(context.Background(), uuid.New().String()))
}

// A cache hit is honored verbatim — GetServerTier must not re-resolve when a
// value is already cached (this is how a future Mach value survives the TTL).
func TestServerCache_HitHonorsCachedValue(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	cache := entitlements.NewServerCache(ts.Redis, ts.DB)
	sid := uuid.New().String()
	ctx := context.Background()

	require.NoError(t, cache.SetServerTier(ctx, sid, entitlements.TierMach1))
	assert.Equal(t, entitlements.TierMach1, cache.GetServerTier(ctx, sid))
}

// Invalidate clears the key so the next read re-resolves (fail-closed to free).
func TestServerCache_InvalidateForcesReResolve(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	cache := entitlements.NewServerCache(ts.Redis, ts.DB)
	sid := uuid.New().String()
	ctx := context.Background()

	require.NoError(t, cache.SetServerTier(ctx, sid, entitlements.TierMach1))
	require.NoError(t, cache.Invalidate(ctx, sid))
	assert.Equal(t, entitlements.TierGroundspeed, cache.GetServerTier(ctx, sid))
}

// *ServerCache satisfies the ServerTierResolver interface (compile-time + behavioral).
func TestServerCache_SatisfiesServerTierResolver(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	var r entitlements.ServerTierResolver = entitlements.NewServerCache(ts.Redis, ts.DB)
	assert.Equal(t, entitlements.TierGroundspeed, r.GetServerTier(context.Background(), uuid.New().String()))
}

func TestResolveServerTiers_DeduplicatesAndFiltersEmpty(t *testing.T) {
	ctx := context.Background()

	assert.Nil(t, entitlements.ResolveServerTiers(ctx, nil, nil))
	assert.Nil(t, entitlements.ResolveServerTiers(ctx, nil, []string{}))
	assert.Nil(t, entitlements.ResolveServerTiers(ctx, nil, []string{"", ""}))

	got := entitlements.ResolveServerTiers(ctx, nil, []string{"srv-1", "", "srv-2", "srv-1", "srv-3", ""})
	assert.Equal(t, map[string]string{
		"srv-1": entitlements.TierGroundspeed,
		"srv-2": entitlements.TierGroundspeed,
		"srv-3": entitlements.TierGroundspeed,
	}, got)

	// Typed nil *sql.DB and *sql.Tx must not panic.
	var nilDB *sql.DB
	var nilTx *sql.Tx
	gotDB, err := entitlements.ResolveServerTiersChecked(ctx, nilDB, []string{uuid.New().String()})
	assert.NoError(t, err)
	assert.Len(t, gotDB, 1)
	gotTx, err := entitlements.ResolveServerTiersChecked(ctx, nilTx, []string{uuid.New().String()})
	assert.NoError(t, err)
	assert.Len(t, gotTx, 1)
}

func TestServerCache_GetServerTiers_EmptyOrOnlyEmptyIDsReturnsNil(t *testing.T) {
	ctx := context.Background()
	caches := []struct {
		name  string
		cache *entitlements.ServerCache
	}{
		{name: "saas_nil_redis", cache: entitlements.NewServerCache(nil, nil)},
		{name: "self_hosted", cache: entitlements.NewServerCacheForInstance(nil, nil, " self-hosted ")},
	}

	for _, c := range caches {
		t.Run(c.name, func(t *testing.T) {
			assert.Nil(t, c.cache.GetServerTiers(ctx, nil))
			assert.Nil(t, c.cache.GetServerTiers(ctx, []string{}))
			assert.Nil(t, c.cache.GetServerTiers(ctx, []string{"", ""}))
		})
	}
}

func TestServerCache_GetServerTiers_SelfHostedReturnsSelfHostWithoutDBOrRedis(t *testing.T) {
	cache := entitlements.NewServerCacheForInstance(nil, nil, " self-hosted ")
	got := cache.GetServerTiers(context.Background(), []string{"srv-1", "", "srv-2", "srv-1"})

	assert.Equal(t, map[string]string{
		"srv-1": entitlements.TierSelfHost,
		"srv-2": entitlements.TierSelfHost,
	}, got)
}

func TestServerCache_GetServerTiers_NilRedisFailsClosedToGroundspeed(t *testing.T) {
	cache := entitlements.NewServerCache(nil, nil)
	assert.Equal(t, entitlements.TierGroundspeed, cache.GetServerTier(context.Background(), "srv-1"))
	got := cache.GetServerTiers(context.Background(), []string{"srv-1", "", "srv-2", "srv-1"})

	assert.Equal(t, map[string]string{
		"srv-1": entitlements.TierGroundspeed,
		"srv-2": entitlements.TierGroundspeed,
	}, got)
}

func TestServerCache_GetServerTiers_HitMissAndPopulatesTTL(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	cache := entitlements.NewServerCache(client, nil)
	ctx := context.Background()

	require.NoError(t, cache.SetServerTier(ctx, "srv-hit", entitlements.TierMach2))

	got := cache.GetServerTiers(ctx, []string{"srv-hit", "srv-miss", "srv-hit", ""})
	assert.Equal(t, map[string]string{
		"srv-hit":  entitlements.TierMach2,
		"srv-miss": entitlements.TierGroundspeed,
	}, got)

	cachedHit, err := client.Get(ctx, "ent:server:srv-hit").Result()
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierMach2, cachedHit)

	cachedMiss, err := client.Get(ctx, "ent:server:srv-miss").Result()
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierGroundspeed, cachedMiss)

	ttl, err := client.TTL(ctx, "ent:server:srv-miss").Result()
	require.NoError(t, err)
	assert.True(t, ttl > 0 && ttl <= 5*time.Minute, "populated miss key carries the 5-min TTL")
}

func TestServerCache_GetServerTiers_RedisErrorFailsClosedToGroundspeed(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{
		Addr:          mr.Addr(),
		MaxRetries:    -1,
		DialerRetries: 1,
	})
	t.Cleanup(func() { _ = client.Close() })
	mr.Close()

	cache := entitlements.NewServerCache(client, nil)
	got := cache.GetServerTiers(context.Background(), []string{"srv-1", "srv-2", "srv-1", ""})

	assert.Equal(t, map[string]string{
		"srv-1": entitlements.TierGroundspeed,
		"srv-2": entitlements.TierGroundspeed,
	}, got)
}

// failServerFillHook fails the generation-checked fill script (the only
// command that names a value key alongside its generation key).
type failServerFillHook struct{ err error }

func (failServerFillHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h failServerFillHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if name := cmd.Name(); name == "eval" || name == "evalsha" {
			for _, arg := range cmd.Args() {
				if s, ok := arg.(string); ok && strings.HasPrefix(s, "ent:server:") {
					cmd.SetErr(h.err)
					return h.err
				}
			}
		}
		return next(ctx, cmd)
	}
}
func (failServerFillHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func TestServerCache_GetServerTiers_FillFailureStillReturnsResolvedTiers(t *testing.T) {
	mr := miniredis.RunT(t)
	require.NoError(t, mr.Set("ent:server:srv-hit", entitlements.TierMach2))

	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	client.AddHook(failServerFillHook{err: errors.New("injected fill failure")})

	cache := entitlements.NewServerCache(client, nil)
	ctx := context.Background()

	got := cache.GetServerTiers(ctx, []string{"srv-hit", "srv-miss"})
	assert.Equal(t, map[string]string{
		"srv-hit":  entitlements.TierMach2,
		"srv-miss": entitlements.TierGroundspeed,
	}, got)

	exists, err := client.Exists(ctx, "ent:server:srv-miss").Result()
	require.NoError(t, err)
	assert.Zero(t, exists)
}
