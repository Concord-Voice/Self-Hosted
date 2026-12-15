package entitlements

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/redis/go-redis/v9"
)

// ServerCache is a Redis-backed, read-through cache of a server's entitlement
// tier. It mirrors Cache (the user axis): one key per server
// (ent:server:{serverID}), the shared 5-min cacheTTL, and Unlink invalidation.
// GetServerTier never errors. SaaS failure paths fail closed to
// TierGroundspeed (least privilege), so a Redis/DB hiccup can never escalate a
// server to a Mach tier; self-hosted instances short-circuit to TierSelfHost
// (uncapped) by deployment mode.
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

func (c *ServerCache) key(serverID string) string {
	if canonicalID, ok := canonicalServerUUID(serverID); ok {
		serverID = canonicalID
	}
	return "ent:server:" + serverID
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
		return val
	case errors.Is(err, redis.Nil):
		// genuine cache miss — continue past the switch to the read-through below
	default:
		log.Printf("entitlements: server cache GetServerTier redis error for server %q: %v", serverID, err)
		return ResolveServerTier(ctx, c.db, serverID)
	}

	tier, dbErr := ResolveServerTierChecked(ctx, c.db, serverID)
	if dbErr != nil {
		return TierGroundspeed
	}
	if setErr := c.SetServerTier(ctx, serverID, tier); setErr != nil {
		log.Printf("entitlements: server cache SetServerTier failed for server %q: %v", serverID, setErr)
	}
	return tier
}

// SetServerTier stores the tier string with the cache TTL.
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
// one pipeline with the cache TTL, and fails closed to TierGroundspeed on any
// error or missing entry.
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
		log.Printf("entitlements: server cache GetServerTiers redis MGet error (count=%d): %v", len(unique), err)
		return c.resolveServerTiersFailClosed(ctx, unique)
	}

	res := make(map[string]string, len(unique))
	var misses []string
	for i, id := range unique {
		if s, ok := cachedStringAt(vals, i); ok {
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
	resolved, dbErr := ResolveServerTiersChecked(ctx, c.db, misses)
	var pipe redis.Pipeliner
	if dbErr == nil {
		pipe = c.redis.Pipeline()
	}
	for _, id := range misses {
		tier := resolved[id]
		if tier == "" {
			tier = TierGroundspeed
		}
		res[id] = tier
		if pipe != nil {
			pipe.Set(ctx, c.key(id), tier, c.ttl)
		}
	}
	if pipe != nil {
		if _, err := pipe.Exec(ctx); err != nil {
			log.Printf("entitlements: server cache GetServerTiers pipeline Set failed (count=%d): %v", len(misses), err)
		}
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

// Invalidate removes the cached tier (called on any server-subscription change).
func (c *ServerCache) Invalidate(ctx context.Context, serverID string) error {
	if c == nil || c.redis == nil {
		return nil
	}
	return c.redis.Unlink(ctx, c.key(serverID)).Err()
}
