package entitlements_test

import (
	"bytes"
	"context"
	"database/sql"
	"log"
	"log/slog"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// userInvalidateBeforeFillHook runs fire once, just before the first command
// that writes valueKey: the fill has resolved the database, and a tier change
// commits and invalidates before its write lands.
type userInvalidateBeforeFillHook struct {
	valueKey string
	fire     func()
	fired    bool
}

func (h *userInvalidateBeforeFillHook) maybeFire(cmds []redis.Cmder) {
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

func (h *userInvalidateBeforeFillHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *userInvalidateBeforeFillHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		h.maybeFire([]redis.Cmder{cmd})
		return next(ctx, cmd)
	}
}
func (h *userInvalidateBeforeFillHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		h.maybeFire(cmds)
		return next(ctx, cmds)
	}
}

// An Invalidate that lands between a fill's database read and its cache write
// wins: the fill must not write the pre-change tier back for the TTL.
func TestCache_InvalidateDuringFillWins(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	paths := map[string]func(*entitlements.Cache, string){
		"GetTier": func(c *entitlements.Cache, uid string) { c.GetTier(context.Background(), uid) },
		"GetTierChecked": func(c *entitlements.Cache, uid string) {
			_, err := c.GetTierChecked(context.Background(), uid)
			require.NoError(t, err)
		},
	}
	for name, read := range paths {
		t.Run(name, func(t *testing.T) {
			uid := insertUser(t, ts)
			insertSub(t, ts, uid, "premium", "active", nil)
			opts := *ts.Redis.Options()
			client := redis.NewClient(&opts)
			t.Cleanup(func() { _ = client.Close() })
			cache := entitlements.NewCache(client, ts.DB)
			ctx := context.Background()

			hook := &userInvalidateBeforeFillHook{valueKey: "ent:" + uid}
			hook.fire = func() { require.NoError(t, cache.Invalidate(ctx, uid)) }
			client.AddHook(hook)

			read(cache, uid)

			require.True(t, hook.fired, "the read reached its cache write")
			exists, err := ts.Redis.Exists(ctx, "ent:"+uid).Result()
			require.NoError(t, err)
			assert.Zero(t, exists, "the invalidation won: no pre-change tier is cached")

			// A fill that starts after the invalidation caches normally.
			read(cache, uid)
			got, err := ts.Redis.Get(ctx, "ent:"+uid).Result()
			require.NoError(t, err)
			assert.Equal(t, entitlements.TierPremium, got)
		})
	}
}

// A cached value that is not a user tier is a miss, not an answer: a stray
// value must never stand in for what the database holds.
func TestCache_UnrecognizedCachedValueIsAMiss(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	cache := entitlements.NewCache(ts.Redis, ts.DB)
	ctx := context.Background()
	for _, stray := range []string{"selfhost", "mach3", "PREMIUM", ""} {
		t.Run("value="+stray, func(t *testing.T) {
			uid := insertUser(t, ts) // no subscription -> free
			require.NoError(t, ts.Redis.Set(ctx, "ent:"+uid, stray, 0).Err())
			assert.Equal(t, entitlements.TierFree, cache.GetTier(ctx, uid))

			require.NoError(t, ts.Redis.Set(ctx, "ent:"+uid, stray, 0).Err())
			tier, err := cache.GetTierChecked(ctx, uid)
			require.NoError(t, err)
			assert.Equal(t, entitlements.TierFree, tier)

			got, err := ts.Redis.Get(ctx, "ent:"+uid).Result()
			require.NoError(t, err)
			assert.Equal(t, entitlements.TierFree, got, "the read-through replaced the stray value")
		})
	}
}

// The subscription change has committed before OnTierChange runs, so a caller
// whose request was already cancelled still invalidates.
func TestOnTierChange_InvalidatesAfterRequestCancel(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	cache := entitlements.NewCache(client, nil)
	uid := uuid.New()
	require.NoError(t, cache.SetTier(context.Background(), uid.String(), entitlements.TierPremium))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := entitlements.OnTierChange(ctx, cache, &fakeNotifier{}, uid, entitlements.TierPremium, entitlements.TierFree)
	require.Error(t, err, "the cancelled notifier enqueue is still reported")
	assert.NotContains(t, err.Error(), "invalidate tier cache")
	assert.False(t, mr.Exists("ent:"+uid.String()), "the old tier is no longer cached")
}

// Cache and resolve failures log one fixed message with a failure_class and
// keep the request-derived user id out of the line.
func TestCache_FailuresLogFixedClassWithoutUserID(t *testing.T) {
	var logged bytes.Buffer
	prevSlog, prevOut := slog.Default(), log.Writer()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	log.SetOutput(&logged)
	t.Cleanup(func() {
		slog.SetDefault(prevSlog)
		log.SetOutput(prevOut)
	})

	db, err := sql.Open("postgres", "postgres://unused.invalid/none")
	require.NoError(t, err)
	require.NoError(t, db.Close())
	down := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialerRetries: 1})
	t.Cleanup(func() { _ = down.Close() })
	uid := uuid.New().String()

	assert.Equal(t, entitlements.TierFree, entitlements.NewCache(down, db).GetTier(context.Background(), uid))

	out := logged.String()
	assert.Contains(t, out, `msg="entitlements: user tier cache read failed"`)
	assert.Contains(t, out, "failure_class=user_tier_cache_read")
	assert.Contains(t, out, `msg="entitlements: user tier resolve failed"`)
	assert.Contains(t, out, "failure_class=user_tier_query")
	assert.NotContains(t, out, uid)
}
