package entitlements

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/permgen"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/redis/go-redis/v9"
)

// serverTierGenPrefix keys each server's fill generation. It differs from the
// value prefix "ent:server:" at byte 10, so no spelling of a server id can make
// a value key collide with a generation key.
const serverTierGenPrefix = "ent:server-gen:"

// serverTierGenTTL bounds an idle server's generation. A fill that outlives it
// finds the generation gone or reseeded and skips its write, so the bound costs
// at most one uncached read, never a stale value.
const serverTierGenTTL = 2 * cacheTTL

// serverTierGenerationsScript returns each server's fill generation, seeding an
// absent one with the caller's fresh random value. KEYS are generation keys;
// ARGV[1] is the generation TTL in ms and ARGV[i+1] the seed for KEYS[i].
var serverTierGenerationsScript = redis.NewScript(`
local out = {}
for i = 1, #KEYS do
	local gen = redis.call('GET', KEYS[i])
	if not gen then
		gen = ARGV[i + 1]
		redis.call('SET', KEYS[i], gen, 'PX', ARGV[1])
	end
	out[i] = gen
end
return out
`)

// serverTierFillScript caches resolved tiers, each only while its server's
// generation still equals the one read before the database resolve. KEYS
// alternate value key, generation key; ARGV[1] is the value TTL in ms, then
// ARGV alternates generation, tier.
var serverTierFillScript = redis.NewScript(`
for i = 1, #KEYS, 2 do
	if redis.call('GET', KEYS[i + 1]) == ARGV[i + 1] then
		redis.call('SET', KEYS[i], ARGV[i + 2], 'PX', ARGV[1])
	end
end
return 0
`)

// ServerCache is a Redis-backed, read-through cache of a server's entitlement
// tier. It mirrors Cache (the user axis): one key per server
// (ent:server:{serverID}), the shared 5-min cacheTTL, and Unlink invalidation.
// GetServerTier never errors. SaaS failure paths fail closed to
// TierGroundspeed (least privilege), so a Redis/DB hiccup can never escalate a
// server to a Mach tier; self-hosted instances short-circuit to TierSelfHost
// (uncapped) by deployment mode.
//
// A read-through fill races Invalidate: a fill that read the database before a
// tier change committed would otherwise write the old tier back after the
// change's invalidation and serve it for the TTL. Each server therefore has a
// random fill generation (ent:server-gen:{serverID}), random rather than a
// counter for the reason permgen gives. A fill reads it before the database
// resolve and writes only while it is unchanged; Invalidate replaces it in the
// same MULTI as the Unlink, so an invalidation always wins.
type ServerCache struct {
	redis        *redis.Client
	db           *sql.DB
	ttl          time.Duration
	instanceType string
}

// NewServerCache builds the server-tier cache from the existing Redis + DB handles.
func NewServerCache(redisClient *redis.Client, db *sql.DB) *ServerCache {
	return NewServerCacheForInstance(redisClient, db, config.InstanceTypeSaaS)
}

// NewServerCacheForInstance builds the server-tier cache with the deployment-mode seam.
func NewServerCacheForInstance(redisClient *redis.Client, db *sql.DB, instanceType string) *ServerCache {
	return &ServerCache{redis: redisClient, db: db, ttl: cacheTTL, instanceType: instanceType}
}

func canonicalServerKeyID(serverID string) string {
	if canonicalID, ok := canonicalServerUUID(serverID); ok {
		return canonicalID
	}
	return serverID
}

func (c *ServerCache) key(serverID string) string {
	return "ent:server:" + canonicalServerKeyID(serverID)
}

func (c *ServerCache) genKey(serverID string) string {
	return serverTierGenPrefix + canonicalServerKeyID(serverID)
}

// isCachedServerTier reports whether a value read back from Redis is a tier
// this cache writes. Anything else, including TierSelfHost (a deployment mode
// the SaaS cache never stores) and any unknown string, is a miss, so a stray
// value can never grant a tier the database does not hold.
func isCachedServerTier(tier string) bool {
	switch tier {
	case TierGroundspeed, TierMach1, TierMach2, TierMach3:
		return true
	default:
		return false
	}
}

// GetServerTier returns the server's tier, reading through to ResolveServerTier
// on a cache miss and populating the cache. On a Redis error (other than a miss)
// it degrades to a direct resolve rather than failing open. On self-hosted
// instances, every server resolves to TierSelfHost.
func (c *ServerCache) GetServerTier(ctx context.Context, serverID string) string {
	if config.IsSelfHostedInstance(c.instanceType) {
		return TierSelfHost
	}
	if c.redis == nil {
		return ResolveServerTier(ctx, c.db, serverID)
	}

	val, err := c.redis.Get(ctx, c.key(serverID)).Result()
	switch {
	case err == nil:
		if isCachedServerTier(val) {
			return val
		}
		// an unrecognized cached value is a miss — the read-through overwrites it
	case errors.Is(err, redis.Nil):
		// genuine cache miss — continue past the switch to the read-through below
	default:
		slog.Warn("entitlements: server tier cache read failed", "failure_class", "server_tier_cache_read", "error", err)
		return ResolveServerTier(ctx, c.db, serverID)
	}

	ids := []string{serverID}
	gens, genErr := c.fillGenerations(ctx, ids)
	tier, dbErr := ResolveServerTierChecked(ctx, c.db, serverID)
	if dbErr != nil {
		return TierGroundspeed
	}
	c.fill(ctx, ids, gens, genErr, map[string]string{serverID: tier})
	return tier
}

// SetServerTier stores the tier string with the cache TTL, unconditionally. The
// read-through paths do not use it: they fill through the generation check.
func (c *ServerCache) SetServerTier(ctx context.Context, serverID, tier string) error {
	if c == nil || c.redis == nil {
		return nil
	}
	return c.redis.Set(ctx, c.key(serverID), tier, c.ttl).Err()
}

// GetServerTiers resolves subscription tiers for a batch of server IDs.
// Duplicate and empty IDs are ignored; returns nil when no non-empty IDs are
// provided. On self-hosted instances every unique ID resolves to TierSelfHost
// without touching Redis or the database. On SaaS instances it issues a single
// Redis MGET, reads through misses via ResolveServerTiers, populates misses in
// one generation-checked write with the cache TTL, and fails closed to
// TierGroundspeed on any error or missing entry.
func (c *ServerCache) GetServerTiers(ctx context.Context, serverIDs []string) map[string]string {
	unique := dedupeServerIDs(serverIDs)
	if len(unique) == 0 {
		return nil
	}
	if config.IsSelfHostedInstance(c.instanceType) {
		res := make(map[string]string, len(unique))
		for _, id := range unique {
			res[id] = TierSelfHost
		}
		return res
	}
	if c.redis == nil {
		return c.resolveServerTiersFailClosed(ctx, unique)
	}

	keys := make([]string, len(unique))
	for i, id := range unique {
		keys[i] = c.key(id)
	}
	vals, err := c.redis.MGet(ctx, keys...).Result()
	if err != nil {
		slog.Warn("entitlements: server tier cache read failed", "failure_class", "server_tier_cache_read", "count", len(unique), "error", err)
		return c.resolveServerTiersFailClosed(ctx, unique)
	}

	res := make(map[string]string, len(unique))
	var misses []string
	for i, id := range unique {
		if s, ok := cachedStringAt(vals, i); ok && isCachedServerTier(s) {
			res[id] = s
			continue
		}
		misses = append(misses, id)
	}
	if len(misses) > 0 {
		c.populateMisses(ctx, misses, res)
	}
	return res
}

func (c *ServerCache) resolveServerTiersFailClosed(ctx context.Context, ids []string) map[string]string {
	resolved := ResolveServerTiers(ctx, c.db, ids)
	res := make(map[string]string, len(ids))
	for _, id := range ids {
		tier := resolved[id]
		if tier == "" {
			tier = TierGroundspeed
		}
		res[id] = tier
	}
	return res
}

func (c *ServerCache) populateMisses(ctx context.Context, misses []string, res map[string]string) {
	gens, genErr := c.fillGenerations(ctx, misses)
	resolved, dbErr := ResolveServerTiersChecked(ctx, c.db, misses)
	for _, id := range misses {
		tier := resolved[id]
		if tier == "" {
			tier = TierGroundspeed
		}
		res[id] = tier
	}
	if dbErr != nil {
		return
	}
	c.fill(ctx, misses, gens, genErr, res)
}

// fillGenerations reads each server's fill generation, seeding any absent one.
// It must run before the database resolve whose result fill writes.
func (c *ServerCache) fillGenerations(ctx context.Context, ids []string) ([]string, error) {
	keys := make([]string, len(ids))
	args := make([]any, 0, len(ids)+1)
	args = append(args, serverTierGenTTL.Milliseconds())
	for i, id := range ids {
		keys[i] = c.genKey(id)
		seed, err := permgen.New()
		if err != nil {
			return nil, fmt.Errorf("seed server tier generation: %w", err)
		}
		args = append(args, seed)
	}
	gens, err := serverTierGenerationsScript.Run(ctx, c.redis, keys, args...).StringSlice()
	if err != nil {
		return nil, fmt.Errorf("read server tier generations: %w", err)
	}
	if len(gens) != len(ids) {
		return nil, fmt.Errorf("read server tier generations: got %d for %d servers", len(gens), len(ids))
	}
	return gens, nil
}

// fill caches tiers[id] for each id whose generation is still gens[i]. A
// failure is logged, not returned: the caller already holds the resolved tiers,
// and an unwritten fill is only a later miss.
func (c *ServerCache) fill(ctx context.Context, ids, gens []string, genErr error, tiers map[string]string) {
	err := genErr
	if err == nil {
		keys := make([]string, 0, 2*len(ids))
		args := make([]any, 0, 2*len(ids)+1)
		args = append(args, c.ttl.Milliseconds())
		for i, id := range ids {
			keys = append(keys, c.key(id), c.genKey(id))
			args = append(args, gens[i], tiers[id])
		}
		err = serverTierFillScript.Run(ctx, c.redis, keys, args...).Err()
	}
	if err != nil {
		slog.Warn("entitlements: server tier cache fill failed", "failure_class", "server_tier_cache_fill", "count", len(ids), "error", err)
	}
}

func dedupeServerIDs(serverIDs []string) []string {
	if len(serverIDs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(serverIDs))
	unique := make([]string, 0, len(serverIDs))
	for _, id := range serverIDs {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	return unique
}

func cachedStringAt(vals []any, idx int) (string, bool) {
	if idx >= len(vals) {
		return "", false
	}
	s, ok := vals[idx].(string)
	return s, ok
}

// newServerTierGeneration is a variable so a test can make it fail.
var newServerTierGeneration = permgen.New

// Invalidate removes the cached tier (called on any server-subscription change)
// and replaces the server's fill generation in the same MULTI, so a fill that
// resolved the database before the change can no longer write its tier back.
func (c *ServerCache) Invalidate(ctx context.Context, serverID string) error {
	if c == nil || c.redis == nil {
		return nil
	}
	gen, err := newServerTierGeneration()
	if err != nil {
		// Without entropy, still replace the generation: a timestamped sentinel
		// differs from every permgen value and from any earlier sentinel, so a
		// fill that read the old generation is rejected all the same.
		gen = "invalidated:" + strconv.FormatInt(time.Now().UnixNano(), 10)
		slog.Warn("entitlements: server tier generation failed, using sentinel",
			"failure_class", "server_tier_generation", "error", err)
	}
	_, err = c.redis.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Set(ctx, c.genKey(serverID), gen, serverTierGenTTL)
		pipe.Unlink(ctx, c.key(serverID))
		return nil
	})
	return err
}
