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

// OnServerTierChange invalidates the server's cached tier and broadcasts a
// server_tier_changed event via notifier. Cache invalidation errors are captured
// and returned alongside any notification error without short-circuiting the
// live broadcast.
func OnServerTierChange(ctx context.Context, cache *ServerCache, notifier ServerTierNotifier, serverID uuid.UUID, oldTier, newTier string) error {
	var invalidateErr error
	if cache != nil {
		invalidateCtx, cancel := context.WithTimeout(ctx, tierCacheInvalidationTimeout)
		invalidateErr = cache.Invalidate(invalidateCtx, serverID.String())
		cancel()
	}

	var notifyErr error
	if notifier != nil {
		if !notifier.BroadcastServerTierChangedContext(ctx, serverID, oldTier, newTier) {
			notifyErr = errors.Join(notifyErr, errors.New("enqueue server tier change"), ctx.Err())
		}
	}

	if invalidateErr != nil {
		return errors.Join(fmt.Errorf("invalidate server tier cache: %w", invalidateErr), notifyErr)
	}
	return notifyErr
}
