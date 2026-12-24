package entitlements

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// ServerTierNotifier pushes live server_tier_changed events to connected
// clients subscribed to a server. Declared here (rather than importing
// websocket) to avoid an import cycle. The concrete adapter lives in
// internal/api (entitlements_wiring.go).
type ServerTierNotifier interface {
	BroadcastServerTierChangedContext(ctx context.Context, serverID uuid.UUID, oldTier, newTier string) bool
}

// ServerRank orders server tiers for downgrade detection. Unknown tiers rank 0
// (fail-closed).
func ServerRank(tier string) int {
	switch tier {
	case TierMach1:
		return 1
	case TierMach2:
		return 2
	case TierMach3:
		return 3
	case TierSelfHost:
		return 4
	default:
		return 0
	}
}

// IsServerDowngrade reports whether moving oldTier -> newTier loses privilege
// on the server axis.
func IsServerDowngrade(oldTier, newTier string) bool {
	return ServerRank(newTier) < ServerRank(oldTier)
}

// OnServerTierChange invalidates the server's cached tier and then broadcasts a
// server_tier_changed event via notifier.
//
// The subscription change has already committed when this runs, so the
// invalidation must not die with the caller's request: it runs on
// context.WithoutCancel(ctx), bounded by tierCacheInvalidationTimeout. When it
// fails, nothing is broadcast and the error is returned. The event tells
// clients the new tier is in effect, which is untrue while enforcement still
// reads the old tier from the cache, and the server axis has no revocation
// riding on the event (unlike OnTierChange's downgrade disconnect), so holding
// it back costs nothing a retry by the caller does not restore.
func OnServerTierChange(ctx context.Context, cache *ServerCache, notifier ServerTierNotifier, serverID uuid.UUID, oldTier, newTier string) error {
	if cache != nil {
		invalidateCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tierCacheInvalidationTimeout)
		err := cache.Invalidate(invalidateCtx, serverID.String())
		cancel()
		if err != nil {
			return fmt.Errorf("invalidate server tier cache: %w", err)
		}
	}

	if notifier != nil && !notifier.BroadcastServerTierChangedContext(ctx, serverID, oldTier, newTier) {
		return errors.Join(errors.New("enqueue server tier change"), ctx.Err())
	}
	return nil
}
