package entitlements_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log"
	"log/slog"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// invalidateBeforeFillHook runs fire once, just before the first command that
// writes valueKey. That is the race window: the fill has already resolved the
// database, and a tier change commits and invalidates before its write lands.
type invalidateBeforeFillHook struct {
	valueKey string
	fire     func()
	fired    bool
}

func (h *invalidateBeforeFillHook) maybeFire(cmds []redis.Cmder) {
	if h.fired {
		return
	}
	for _, cmd := range cmds {
		switch cmd.Name() {
		case "set", "eval", "evalsha":
		default:
			continue
		}
		for _, arg := range cmd.Args() {
			if arg == h.valueKey {
				h.fired = true
				h.fire()
				return
			}
		}
	}
}

func (h *invalidateBeforeFillHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *invalidateBeforeFillHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		h.maybeFire([]redis.Cmder{cmd})
		return next(ctx, cmd)
	}
}
func (h *invalidateBeforeFillHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		h.maybeFire(cmds)
		return next(ctx, cmds)
	}
}

// An Invalidate that lands between a fill's database read and its cache write
// wins: the fill must not write the pre-change tier back for the TTL.
func TestServerCache_InvalidateDuringFillWins(t *testing.T) {
	paths := map[string]func(*entitlements.ServerCache, string){
		"GetServerTier":  func(c *entitlements.ServerCache, sid string) { c.GetServerTier(context.Background(), sid) },
		"GetServerTiers": func(c *entitlements.ServerCache, sid string) { c.GetServerTiers(context.Background(), []string{sid}) },
	}
	for name, read := range paths {
		t.Run(name, func(t *testing.T) {
			mr := miniredis.RunT(t)
			client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			cache := entitlements.NewServerCache(client, nil)
			sid := uuid.New().String()

			hook := &invalidateBeforeFillHook{valueKey: "ent:server:" + sid}
			hook.fire = func() { require.NoError(t, cache.Invalidate(context.Background(), sid)) }
			client.AddHook(hook)

			read(cache, sid)

			require.True(t, hook.fired, "the read reached its cache write")
			assert.False(t, mr.Exists("ent:server:"+sid), "the invalidation won: no pre-change tier is cached")

			// A fill that starts after the invalidation caches normally.
			read(cache, sid)
			got, err := mr.Get("ent:server:" + sid)
			require.NoError(t, err)
			assert.Equal(t, entitlements.TierGroundspeed, got)
		})
	}
}

// A cached value that is not a tier this cache writes is a miss, not an answer:
// a stray "selfhost" must never grant a SaaS server the uncapped tier.
func TestServerCache_UnrecognizedCachedValueIsAMiss(t *testing.T) {
	for _, stray := range []string{entitlements.TierSelfHost, "mach9", "MACH3", ""} {
		t.Run("value="+stray, func(t *testing.T) {
			mr := miniredis.RunT(t)
			client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			cache := entitlements.NewServerCache(client, nil)
			ctx := context.Background()
			single, batch := uuid.New().String(), uuid.New().String()
			require.NoError(t, mr.Set("ent:server:"+single, stray))
			require.NoError(t, mr.Set("ent:server:"+batch, stray))

			assert.Equal(t, entitlements.TierGroundspeed, cache.GetServerTier(ctx, single))
			assert.Equal(t, map[string]string{batch: entitlements.TierGroundspeed}, cache.GetServerTiers(ctx, []string{batch}))

			for _, sid := range []string{single, batch} {
				got, err := mr.Get("ent:server:" + sid)
				require.NoError(t, err)
				assert.Equal(t, entitlements.TierGroundspeed, got, "the read-through replaced the stray value")
			}
		})
	}
}

// The subscription change has committed before OnServerTierChange runs, so a
// caller whose request was already cancelled still invalidates.
func TestOnServerTierChange_InvalidatesAfterRequestCancel(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	cache := entitlements.NewServerCache(client, nil)
	sid := uuid.New()
	require.NoError(t, cache.SetServerTier(context.Background(), sid.String(), entitlements.TierMach2))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	require.NoError(t, entitlements.OnServerTierChange(ctx, cache, nil, sid, entitlements.TierMach2, entitlements.TierGroundspeed))
	assert.False(t, mr.Exists("ent:server:"+sid.String()), "the old tier is no longer cached")
}

// A failed invalidation leaves the old tier enforced from the cache, so no
// server_tier_changed may announce the new tier; the error goes to the caller.
func TestOnServerTierChange_InvalidateFailureSuppressesBroadcast(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1, DialerRetries: 1})
	t.Cleanup(func() { _ = client.Close() })
	mr.Close()
	cache := entitlements.NewServerCache(client, nil)
	notifier := &recordingServerTierNotifier{}

	err := entitlements.OnServerTierChange(context.Background(), cache, notifier, uuid.New(), entitlements.TierMach1, entitlements.TierMach3)

	require.ErrorContains(t, err, "invalidate server tier cache")
	assert.Empty(t, notifier.calls, "nothing announced while the cache still holds the old tier")
}

// A resolve failure logs one fixed message with a failure_class and keeps the
// request-derived server id out of the line.
func TestResolveServerTier_DBFailureLogsFixedClassWithoutServerID(t *testing.T) {
	var logged bytes.Buffer
	prevSlog, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() {
		slog.SetDefault(prevSlog)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})

	db, err := sql.Open("postgres", "postgres://unused.invalid/none")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	sid := uuid.New().String()
	ctx := context.Background()

	_, singleErr := entitlements.ResolveServerTierChecked(ctx, db, sid)
	require.Error(t, singleErr)
	_, batchErr := entitlements.ResolveServerTiersChecked(ctx, db, []string{sid})
	require.Error(t, batchErr)

	out := logged.String()
	assert.Contains(t, out, `msg="entitlements: server tier resolve failed"`)
	assert.Contains(t, out, "failure_class=server_tier_query")
	assert.Contains(t, out, "failure_class=server_tiers_query")
	assert.NotContains(t, out, sid)
}

// A failed generation must not leave the old tier cached, nor let a fill that
// read the old generation write it back: Invalidate drops the value and still
// replaces the generation, with a sentinel.
func TestServerCache_InvalidateGenerationFailureStillDropsCachedTier(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	cache := entitlements.NewServerCache(client, nil)
	sid := uuid.New().String()
	require.NoError(t, mr.Set("ent:server:"+sid, entitlements.TierMach3))
	require.NoError(t, mr.Set("ent:server-gen:"+sid, "seeded-before-the-change"))

	restore := entitlements.SetServerTierGenerationForTest(func() (string, error) { return "", errors.New("entropy unavailable") })
	t.Cleanup(restore)

	require.NoError(t, cache.Invalidate(context.Background(), sid))
	assert.False(t, mr.Exists("ent:server:"+sid), "the cached tier is dropped even without a new generation")
	first, err := mr.Get("ent:server-gen:" + sid)
	require.NoError(t, err)
	assert.NotEqual(t, "seeded-before-the-change", first, "an in-flight fill's generation no longer matches")

	require.NoError(t, cache.Invalidate(context.Background(), sid))
	second, err := mr.Get("ent:server-gen:" + sid)
	require.NoError(t, err)
	assert.NotEqual(t, first, second, "a second failure still changes the generation")
}
