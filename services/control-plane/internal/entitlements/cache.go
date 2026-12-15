package entitlements

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/permgen"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/redis/go-redis/v9"
)

const cacheTTL = 5 * time.Minute

// userTierGenPrefix keys each user's fill generation. It differs from the value
// prefix "ent:" at byte 3, so no user id can make a value key collide with a
// generation key.
const userTierGenPrefix = "ent-gen:"

// userTierGenTTL bounds an idle user's generation. A fill that outlives it finds
// the generation gone or reseeded and skips its write, so the bound costs at
// most one uncached read, never a stale value.
const userTierGenTTL = 2 * cacheTTL

// userTierGenerationScript returns the user's fill generation, seeding an
// absent one with the caller's fresh random value. KEYS[1] is the generation
// key; ARGV[1] the generation TTL in ms, ARGV[2] the seed.
var userTierGenerationScript = redis.NewScript(`
local gen = redis.call('GET', KEYS[1])
if not gen then
	gen = ARGV[2]
	redis.call('SET', KEYS[1], gen, 'PX', ARGV[1])
end
return gen
`)

// userTierFillScript caches the resolved tier only while the user's generation
// still equals the one read before the database resolve. KEYS[1] is the value
// key, KEYS[2] the generation key; ARGV[1] the value TTL in ms, ARGV[2] the
// generation, ARGV[3] the tier.
var userTierFillScript = redis.NewScript(`
if redis.call('GET', KEYS[2]) == ARGV[2] then
	redis.call('SET', KEYS[1], ARGV[3], 'PX', ARGV[1])
end
return 0
`)

// Cache is a Redis-backed, read-through cache of a user's entitlement tier.
// Modeled on internal/rbac/cache.go (5-min TTL, Unlink invalidation). One key
// per user (ent:{userID}) so Invalidate needs no SCAN. GetTier never errors —
// every failure path fails closed to TierFree (least privilege).
//
// A read-through fill races Invalidate: a fill that read the database before a
// tier change committed would otherwise write the old tier back after the
// change's invalidation and serve it for the TTL. Each user therefore has a
// random fill generation (ent-gen:{userID}), random rather than a counter for
// the reason permgen gives. A fill reads it before the database resolve and
// writes only while it is unchanged; Invalidate replaces it in the same MULTI
// as the Unlink, so an invalidation always wins.
type Cache struct {
	redis        *redis.Client
	db           *sql.DB
	ttl          time.Duration
	instanceType string
}

// NewCache builds the cache from the existing Redis + DB handles.
func NewCache(redisClient *redis.Client, db *sql.DB) *Cache {
	return NewCacheForInstance(redisClient, db, config.InstanceTypeSaaS)
}

// NewCacheForInstance builds the cache with the deployment-mode seam. In
// self-hosted mode, all users resolve to the maximal current entitlement tier.
func NewCacheForInstance(redisClient *redis.Client, db *sql.DB, instanceType string) *Cache {
	return &Cache{redis: redisClient, db: db, ttl: cacheTTL, instanceType: instanceType}
}

func (c *Cache) key(userID string) string { return "ent:" + userID }

func (c *Cache) genKey(userID string) string { return userTierGenPrefix + userID }

// isCachedUserTier reports whether a value read back from Redis is a tier this
// cache writes. Anything else is a miss, so a stray value can never stand in
// for what the database holds.
func isCachedUserTier(tier string) bool {
	return tier == TierFree || tier == TierPremium
}

// IsSelfHosted reports whether this cache resolves every user to the maximal
// tier (self-hosted deployment mode). Callers that resolve a post-change tier
// outside GetTier (e.g. the expiry sweeper) use this to mirror GetTier's
// self-hosted short-circuit instead of a DB resolve, which would otherwise read
// TierFree and manufacture a spurious downgrade on self-hosted instances.
func (c *Cache) IsSelfHosted() bool {
	return config.IsSelfHostedInstance(c.instanceType)
}

// GetTier returns the user's tier, reading through to the subscriptions table on
// a cache miss and populating the cache. On a Redis error (other than a miss) it
// degrades to a direct DB resolve rather than failing open. A database failure
// returns TierFree for THIS call and is never cached: a cached fallback would
// hold a paying user to free for the TTL after the database recovers, and
// GetTierChecked would read it back as an answer.
func (c *Cache) GetTier(ctx context.Context, userID string) string {
	if config.IsSelfHostedInstance(c.instanceType) {
		return TierPremium
	}

	val, err := c.redis.Get(ctx, c.key(userID)).Result()
	switch {
	case err == nil:
		if isCachedUserTier(val) {
			return val
		}
		// an unrecognized cached value is a miss — the read-through overwrites it
	case errors.Is(err, redis.Nil):
		// genuine cache miss — continue past the switch to the read-through below
	default:
		slog.Warn("entitlements: user tier cache read failed", "failure_class", "user_tier_cache_read", "error", err)
		return ResolveTier(ctx, c.db, userID)
	}

	gen, genErr := c.fillGeneration(ctx, userID)
	tier, resolveErr := ResolveTierChecked(ctx, c.db, userID)
	if resolveErr != nil {
		slog.Warn("entitlements: user tier resolve failed", "failure_class", "user_tier_query", "error", resolveErr)
		return TierFree
	}
	c.fill(ctx, userID, gen, genErr, tier)
	return tier
}

// GetTierChecked is GetTier for a caller that PUSHES the tier rather than
// enforcing with it (#1308's resync). It returns ("", err) when the tier could
// not be read, where GetTier returns its fail-closed TierFree: least privilege
// for one request, but a wrong set for a client to hold. A cached value and a
// database answer, including "no live row" (TierFree), are both returned with
// a nil error, and a database answer is cached as GetTier caches it. A failed
// read is returned, not logged -- the caller owns that line; a failed cache
// fill is logged as GetTier logs it, since the read itself succeeded.
func (c *Cache) GetTierChecked(ctx context.Context, userID string) (string, error) {
	if config.IsSelfHostedInstance(c.instanceType) {
		return TierPremium, nil
	}
	val, err := c.redis.Get(ctx, c.key(userID)).Result()
	if err == nil && isCachedUserTier(val) {
		return val, nil
	}
	// A miss, or an unrecognized value, is filled as GetTier fills it; after a
	// Redis error the write would fail the same way, so it is not attempted.
	fillable := err == nil || errors.Is(err, redis.Nil)
	var gen string
	var genErr error
	if fillable {
		gen, genErr = c.fillGeneration(ctx, userID)
	}
	tier, dbErr := ResolveTierChecked(ctx, c.db, userID)
	if dbErr != nil {
		return "", dbErr
	}
	if fillable {
		c.fill(ctx, userID, gen, genErr, tier)
	}
	return tier, nil
}

// fillGeneration reads the user's fill generation, seeding an absent one. It
// must run before the database resolve whose result fill writes.
func (c *Cache) fillGeneration(ctx context.Context, userID string) (string, error) {
	seed, err := permgen.New()
	if err != nil {
		return "", fmt.Errorf("seed user tier generation: %w", err)
	}
	gen, err := userTierGenerationScript.Run(ctx, c.redis, []string{c.genKey(userID)}, userTierGenTTL.Milliseconds(), seed).Text()
	if err != nil {
		return "", fmt.Errorf("read user tier generation: %w", err)
	}
	return gen, nil
}

// fill caches tier while the user's generation is still gen. A failure is
// logged, not returned: the caller already holds the resolved tier, and an
// unwritten fill is only a later miss.
func (c *Cache) fill(ctx context.Context, userID, gen string, genErr error, tier string) {
	err := genErr
	if err == nil {
		err = userTierFillScript.Run(ctx, c.redis, []string{c.key(userID), c.genKey(userID)}, c.ttl.Milliseconds(), gen, tier).Err()
	}
	if err != nil {
		slog.Warn("entitlements: user tier cache fill failed", "failure_class", "user_tier_cache_fill", "error", err)
	}
}

// SetTier stores the tier string with the cache TTL, unconditionally. The
// read-through paths do not use it: they fill through the generation check.
func (c *Cache) SetTier(ctx context.Context, userID, tier string) error {
	return c.redis.Set(ctx, c.key(userID), tier, c.ttl).Err()
}

// newUserTierGeneration makes a fill generation. Tests replace it to reach
// the failure path.
var newUserTierGeneration = permgen.New

// Invalidate removes the cached tier (called on any subscription change) and
// replaces the user's fill generation in the same MULTI, so a fill that
// resolved the database before the change can no longer write its tier back.
func (c *Cache) Invalidate(ctx context.Context, userID string) error {
	gen, genErr := newUserTierGeneration()
	if genErr != nil {
		// Drop the cached tier even when no new generation can be made, so a
		// stale tier never outlives the invalidation. A fill already in flight
		// can still write it back; the error tells the caller to treat the
		// invalidation as failed.
		genErr = fmt.Errorf("new user tier generation: %w", genErr)
		if err := c.redis.Unlink(ctx, c.key(userID)).Err(); err != nil {
			return errors.Join(genErr, err)
		}
		return genErr
	}
	_, err := c.redis.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Set(ctx, c.genKey(userID), gen, userTierGenTTL)
		pipe.Unlink(ctx, c.key(userID))
		return nil
	})
	return err
}
