package rbac

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/permgen"
)

// PermissionCache provides Redis-backed caching for computed permissions
// to avoid expensive database queries on every permission check.
// Cache TTL: 5 minutes (balance between consistency and performance)
//
// Generation tags and fences. Every cached value carries the user generation
// (permgen:u:{userID}) and the server generation (permgen:s:{serverID}) that
// were current BEFORE the compute that produced it began. Every role,
// membership, override, and MFA writer bumps its generation AFTER commit via
// Resolver.PublishPermissionInputChange / PublishUserMFAChange /
// PublishServerMFAChange. Step-up graces use separate MFA-only generations
// (permgen:mu / permgen:ms) so routine permission changes do not re-prompt.
//
// Generations are 64 random bits, NEVER a counter. A generation that
// disappears (TTL, eviction, Redis loss) and is re-seeded must not equal the
// one it replaced, or an entry tagged with the old value matches again; a
// counter restarts where it started. When a tag was absent at read time, Set
// seeds it with SET NX and writes no value (seed-and-skip): the compute cannot
// be pinned to a generation that did not exist when it began. A publishing Set
// refreshes both generations with EXPIRE, which cannot change a value and so
// cannot revive a replaced generation (the #3328 argument).
//
// perm: and permgen: first differ at byte 5, so the perm:-anchored SCAN
// patterns in Invalidate, InvalidateServer and InvalidateChannel never match a
// generation key.
type PermissionCache struct {
	redis *redis.Client
	ttl   time.Duration
}

const (
	// Version 3 computes parent denies before applying member overrides.
	// Reject v2 cache entries that could retain a denied any-rank bit.
	permValueVersion = "3"
)

// GenTags are the generations a value is tagged with. An empty field means the
// generation was absent or unreadable.
type GenTags struct {
	User   string
	Server string
}

func (t GenTags) complete() bool {
	return t.User != "" && t.Server != ""
}

// NewPermissionCache creates a new permission cache
func NewPermissionCache(redisClient *redis.Client) *PermissionCache {
	return &PermissionCache{
		redis: redisClient,
		ttl:   5 * time.Minute,
	}
}

// cacheKey generates a Redis key for caching user permissions
// Format: "perm:{serverID}:{userID}:{channelID}"
// If channelID is empty, caches server-level permissions only
func (c *PermissionCache) cacheKey(serverID, userID, channelID string) string {
	if channelID == "" {
		return fmt.Sprintf("perm:%s:%s", permgen.CanonicalID(serverID), permgen.CanonicalID(userID))
	}
	return fmt.Sprintf("perm:%s:%s:%s", permgen.CanonicalID(serverID), permgen.CanonicalID(userID), permgen.CanonicalID(channelID))
}

// Get retrieves cached permissions with one MGET of the value and both
// generations. It is a hit only when the value parses as v2 and both
// generations exist and equal its tags. Anything else — including a Redis
// error — is a miss that returns the generations it read, which the caller
// must hand to Set so the compute is tagged with what was current before it.
func (c *PermissionCache) Get(ctx context.Context, serverID, userID, channelID string) (Permission, bool, GenTags) {
	vals, err := c.redis.MGet(ctx,
		c.cacheKey(serverID, userID, channelID), permgen.UserKey(userID), permgen.ServerKey(serverID),
	).Result()
	if err != nil || len(vals) != 3 {
		return 0, false, GenTags{}
	}
	current := GenTags{User: redisString(vals[1]), Server: redisString(vals[2])}
	perm, tagged, ok := parseCachedValue(redisString(vals[0]))
	if !ok || !current.complete() || tagged != current {
		return 0, false, current
	}
	return perm, true, current
}

// Generations reads both generations in one MGET, for a caller that computes
// without calling Get first (ResolveEffectivePermissionsFresh). It must run
// BEFORE that compute. A Redis error yields empty tags, so Set seeds and skips.
func (c *PermissionCache) Generations(ctx context.Context, serverID, userID string) GenTags {
	vals, err := c.redis.MGet(ctx, permgen.UserKey(userID), permgen.ServerKey(serverID)).Result()
	if err != nil || len(vals) != 2 {
		return GenTags{}
	}
	return GenTags{User: redisString(vals[0]), Server: redisString(vals[1])}
}

// Set publishes perm tagged with tags, which must have been read before perm
// was computed. When either tag is absent it seeds the missing generation(s)
// with SET NX and writes NO value. Otherwise it pipelines the value SET with an
// EXPIRE on both generations.
func (c *PermissionCache) Set(ctx context.Context, serverID, userID, channelID string, perm Permission, tags GenTags) error {
	if !tags.complete() {
		return c.seedGenerations(ctx, serverID, userID, tags)
	}
	value := strings.Join([]string{
		permValueVersion, strconv.FormatInt(int64(perm), 10), tags.User, tags.Server,
	}, "|")
	_, err := c.redis.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Set(ctx, c.cacheKey(serverID, userID, channelID), value, c.ttl)
		pipe.Expire(ctx, permgen.UserKey(userID), permgen.TTL)
		pipe.Expire(ctx, permgen.ServerKey(serverID), permgen.TTL)
		return nil
	})
	return err
}

// seedGenerations creates each generation absent from tags, never overwriting
// one another writer created in the meantime (SET NX).
func (c *PermissionCache) seedGenerations(ctx context.Context, serverID, userID string, tags GenTags) error {
	var absent []string
	if tags.User == "" {
		absent = append(absent, permgen.UserKey(userID))
	}
	if tags.Server == "" {
		absent = append(absent, permgen.ServerKey(serverID))
	}
	_, err := c.redis.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for _, key := range absent {
			gen, err := permgen.New()
			if err != nil {
				return err
			}
			pipe.SetNX(ctx, key, gen, permgen.TTL)
		}
		return nil
	})
	return err
}

// BumpUser replaces the user's generation, so every entry tagged with the old
// one misses. Call it after the commit that changed the user's inputs.
func (c *PermissionCache) BumpUser(ctx context.Context, userID string) error {
	return c.bump(ctx, permgen.UserKey(userID))
}

// BumpServer replaces the server's generation, so every entry tagged with the
// old one misses. Call it after the commit that changed the server's inputs.
func (c *PermissionCache) BumpServer(ctx context.Context, serverID string) error {
	return c.bump(ctx, permgen.ServerKey(serverID))
}

func (c *PermissionCache) bump(ctx context.Context, key string) error {
	gen, err := permgen.New()
	if err != nil {
		return err
	}
	return c.redis.Set(ctx, key, gen, permgen.TTL).Err()
}

// BumpUserWithMFA replaces both the user's permission generation and MFA-only
// grace generation atomically in one MULTI/EXEC transaction.
func (c *PermissionCache) BumpUserWithMFA(ctx context.Context, userID string) error {
	return c.bumpPair(ctx, permgen.UserKey(userID), permgen.MFAUserKey(userID))
}

// BumpServerWithMFA replaces both the server's permission generation and
// MFA-only grace generation atomically in one MULTI/EXEC transaction.
func (c *PermissionCache) BumpServerWithMFA(ctx context.Context, serverID string) error {
	return c.bumpPair(ctx, permgen.ServerKey(serverID), permgen.MFAServerKey(serverID))
}

func (c *PermissionCache) bumpPair(ctx context.Context, keyA, keyB string) error {
	genA, err := permgen.New()
	if err != nil {
		return err
	}
	genB, err := permgen.New()
	if err != nil {
		return err
	}
	_, err = c.redis.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Set(ctx, keyA, genA, permgen.TTL)
		pipe.Set(ctx, keyB, genB, permgen.TTL)
		return nil
	})
	return err
}

// DropUserGeneration is BumpUser's fallback. It deletes the user's generation
// key, then every cached value for userID (InvalidateUser).
//
// Deleting the generation is what invalidates. A cache read with a missing
// generation is a miss, and Set reseeds a fresh one with SET NX; a step-up
// grace read with one is not covered (stepup.GraceRead.gensComplete). So
// nothing tagged or stamped before the drop can match again, including a value
// a compute already in flight publishes afterwards. Deleting only the values,
// as the fallback once did, left in place the generation every grace is
// stamped against: a grace taken before an MFA factor change outlived it
// (Codex review of #3454). The values are deleted too so they stop holding
// memory; if that half fails they are already unreadable, and the error is
// still returned for the caller to log.
func (c *PermissionCache) DropUserGeneration(ctx context.Context, userID string) error {
	if err := c.redis.Unlink(ctx, permgen.UserKey(userID), permgen.MFAUserKey(userID)).Err(); err != nil {
		return err
	}
	return c.invalidateUser(ctx, userID)
}

// DropServerGeneration is BumpServer's fallback, DropUserGeneration's
// counterpart for the server generation and every value cached on serverID.
func (c *PermissionCache) DropServerGeneration(ctx context.Context, serverID string) error {
	if err := c.redis.Unlink(ctx, permgen.ServerKey(serverID), permgen.MFAServerKey(serverID)).Err(); err != nil {
		return err
	}
	return c.invalidateServer(ctx, serverID)
}

// invalidateUser deletes every cached value for userID across all servers
// (fallback-only, called by DropUserGeneration after unlinking generations).
func (c *PermissionCache) invalidateUser(ctx context.Context, userID string) error {
	userID = permgen.CanonicalID(userID)
	return c.scanAndUnlink(ctx, "perm:*:"+userID, "perm:*:"+userID+":*")
}

// scanAndUnlink deletes every key matching any of patterns, in one UNLINK
// round trip once every pattern has been scanned.
func (c *PermissionCache) scanAndUnlink(ctx context.Context, patterns ...string) error {
	var keys []string
	for _, pattern := range patterns {
		iter := c.redis.Scan(ctx, 0, pattern, 100).Iterator()
		for key := range iter.Vals(ctx) {
			keys = append(keys, key)
		}
		if err := iter.Err(); err != nil {
			return err
		}
	}
	if len(keys) > 0 {
		return c.redis.Unlink(ctx, keys...).Err()
	}
	return nil
}

// parseCachedValue accepts exactly "3|<int64>|<ugen>|<sgen>". A bare integer
// (the pre-#3453 format) and anything else is rejected.
func parseCachedValue(s string) (Permission, GenTags, bool) {
	parts := strings.Split(s, "|")
	if len(parts) != 4 || parts[0] != permValueVersion {
		return 0, GenTags{}, false
	}
	n, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return 0, GenTags{}, false
	}
	return Permission(n), GenTags{User: parts[2], Server: parts[3]}, true
}

// redisString returns an MGET element as a string, "" for a missing key.
func redisString(v any) string {
	s, _ := v.(string)
	return s
}

// invalidateServer removes all cached permissions for a server (fallback-only,
// called by DropServerGeneration after unlinking generations).
func (c *PermissionCache) invalidateServer(ctx context.Context, serverID string) error {
	return c.scanAndUnlink(ctx, fmt.Sprintf("perm:%s:*", permgen.CanonicalID(serverID)))
}
