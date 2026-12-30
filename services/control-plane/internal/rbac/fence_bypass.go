package rbac

import (
	"sync"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/permgen"
)

const (
	cacheBypassMaxScopes          = 4096
	cacheBypassSafetyMargin       = 30 * time.Second
	failureClassPermGenBumpFailed = "permission_generation_bump_failed"
)

// cacheBypass remembers permission scopes whose generation bump, retry, and
// fallback all failed in Redis, so this instance serves database truth instead
// of stale cache entries for at least cache TTL + 30s.
// It is bounded to cacheBypassMaxScopes; overflow activates a global bypass
// until the latest expiry so memory stays bounded while failing closed.
type cacheBypass struct {
	mu          sync.Mutex
	now         func() time.Time
	servers     map[string]time.Time
	users       map[string]time.Time
	globalUntil time.Time
}

func newCacheBypass() *cacheBypass {
	return &cacheBypass{
		now:     time.Now,
		servers: make(map[string]time.Time),
		users:   make(map[string]time.Time),
	}
}

func (b *cacheBypass) clock() time.Time {
	if b.now != nil {
		return b.now()
	}
	return time.Now()
}

func (b *cacheBypass) markServer(serverID string, until time.Time) {
	if b == nil || serverID == "" {
		return
	}
	id := permgen.CanonicalID(serverID)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.markLocked(b.servers, id, until)
}

func (b *cacheBypass) markUser(userID string, until time.Time) {
	if b == nil || userID == "" {
		return
	}
	id := permgen.CanonicalID(userID)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.markLocked(b.users, id, until)
}

func (b *cacheBypass) markLocked(target map[string]time.Time, id string, until time.Time) {
	now := b.clock()
	b.pruneLocked(now)
	if existing, ok := target[id]; ok {
		if until.After(existing) {
			target[id] = until
		}
		return
	}
	if len(b.servers)+len(b.users) >= cacheBypassMaxScopes {
		b.extendGlobalBypassLocked(until)
		return
	}
	target[id] = until
}

func (b *cacheBypass) extendGlobalBypassLocked(until time.Time) {
	if until.After(b.globalUntil) {
		b.globalUntil = until
	}
	for _, exp := range b.servers {
		if exp.After(b.globalUntil) {
			b.globalUntil = exp
		}
	}
	for _, exp := range b.users {
		if exp.After(b.globalUntil) {
			b.globalUntil = exp
		}
	}
	clear(b.servers)
	clear(b.users)
}

func (b *cacheBypass) pruneLocked(now time.Time) {
	for id, exp := range b.servers {
		if !now.Before(exp) {
			delete(b.servers, id)
		}
	}
	for id, exp := range b.users {
		if !now.Before(exp) {
			delete(b.users, id)
		}
	}
}

func (b *cacheBypass) active(serverID, userID string, now time.Time) bool {
	if b == nil {
		return false
	}
	sID := permgen.CanonicalID(serverID)
	uID := permgen.CanonicalID(userID)
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Before(b.globalUntil) {
		return true
	}
	if exp, ok := b.servers[sID]; ok {
		if now.Before(exp) {
			return true
		}
		delete(b.servers, sID)
	}
	if exp, ok := b.users[uID]; ok {
		if now.Before(exp) {
			return true
		}
		delete(b.users, uID)
	}
	return false
}

func (r *Resolver) bypassDuration() time.Duration {
	if r.cache != nil && r.cache.ttl > 0 {
		return r.cache.ttl + cacheBypassSafetyMargin
	}
	return 5*time.Minute + cacheBypassSafetyMargin
}

func (r *Resolver) ensureBypass() *cacheBypass {
	if r.bypass == nil {
		r.bypass = newCacheBypass()
	}
	return r.bypass
}

func (r *Resolver) isBypassed(serverID, userID string) bool {
	if r.bypass == nil {
		return false
	}
	return r.bypass.active(serverID, userID, r.bypass.clock())
}

func (r *Resolver) engageServerBypass(serverID string, err error) {
	b := r.ensureBypass()
	b.markServer(serverID, b.clock().Add(r.bypassDuration()))
	if r.log != nil {
		r.log.Error("permission generation bump failed; bypassing local cache for server",
			"failure_class", failureClassPermGenBumpFailed, "server_id", serverID, "error", err)
	}
}

func (r *Resolver) engageUserBypass(userID string, err error) {
	b := r.ensureBypass()
	b.markUser(userID, b.clock().Add(r.bypassDuration()))
	if r.log != nil {
		r.log.Error("permission generation bump failed; bypassing local cache for user",
			"failure_class", failureClassPermGenBumpFailed, "user_id", userID, "error", err)
	}
}
