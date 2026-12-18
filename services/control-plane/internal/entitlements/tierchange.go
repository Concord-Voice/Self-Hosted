package entitlements

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Cache invalidation must leave the billing notification budget time to revoke sessions.
const tierCacheInvalidationTimeout = 5 * time.Second

// ErrNATSUnavailable indicates that the notifier has no NATS connection
// configured (standalone/test deployment) and local-hub delivery should run
// synchronously without treating missing NATS as a failure.
var ErrNATSUnavailable = errors.New("nats unavailable")

// TierChangeEventPublisher is an optional capability implemented by
// NATS-backed SessionNotifiers. When PublishTierChange succeeds,
// OnTierChangeVersioned relies on the NATS subscriber fan-out (origin
// included) so every replica acts once without double-notifying.
type TierChangeEventPublisher interface {
	PublishTierChange(ctx context.Context, userID uuid.UUID, changeVersion int64, isDowngrade bool) error
}

// LocalVersionRecorder is an optional hook implemented alongside
// TierChangeEventPublisher so synchronous fallback delivery records the
// handled version in the replica's local dedup watermark.
type LocalVersionRecorder interface {
	RecordLocalTierChangeVersion(userID uuid.UUID, changeVersion int64, isDowngrade bool)
}

// SessionNotifier is the subset of the WebSocket hub the tier-change path needs:
// force-disconnect (downgrade revocation) and a soft entitlements_changed push.
// Declaring the interface here (rather than importing websocket) keeps the
// entitlements package free of a websocket import — websocket already depends on
// entitlements, so the reverse edge would be an import cycle. The concrete
// adapter lives in internal/api (see entitlements_wiring.go).
type SessionNotifier interface {
	DisconnectUserContext(ctx context.Context, userID uuid.UUID) bool
	BroadcastEntitlementsContext(ctx context.Context, userID uuid.UUID, dto EntitlementDTO) bool
}

// Rank orders tiers for downgrade detection. Unknown tiers rank 0 (fail-closed:
// an unrecognized new tier is treated as least-privileged, so a change INTO it
// counts as a downgrade and forces re-auth).
func Rank(tier string) int {
	if tier == TierPremium {
		return 1
	}
	return 0
}

// IsDowngrade reports whether moving oldTier -> newTier loses privilege.
func IsDowngrade(oldTier, newTier string) bool {
	return Rank(newTier) < Rank(oldTier)
}

// OnTierChange invalidates the user's cached tier, pushes entitlements_changed
// with the NEW capability set on EVERY change (live client update), and on a
// DOWNGRADE additionally force-disconnects (forced re-auth -> fresh free claim).
// Legacy callers without a monotonic entitlement_version pass changeVersion=0
// via this wrapper, running local-hub delivery directly.
func OnTierChange(ctx context.Context, cache *Cache, notifier SessionNotifier, userID uuid.UUID, oldTier, newTier string) error {
	return OnTierChangeVersioned(ctx, cache, notifier, userID, oldTier, newTier, 0)
}

// OnTierChangeVersioned invalidates the user's cached tier and fans out the
// tier-change notification across replicas when a NATS-backed
// TierChangeEventPublisher is configured and changeVersion > 0.
func OnTierChangeVersioned(
	ctx context.Context,
	cache *Cache,
	notifier SessionNotifier,
	userID uuid.UUID,
	oldTier, newTier string,
	changeVersion int64,
) error {
	// Attempt cache invalidation but CAPTURE the error rather than returning early:
	// on a downgrade the eager disconnect (revocation) is the fail-closed priority
	// and MUST run even when Redis is unavailable. Returning early on an invalidate
	// error would skip the disconnect, leaving a downgraded user on a stale premium
	// session during a Redis hiccup (fail-open). The error is still surfaced below.
	// The subscription change has already committed, so the invalidation must not
	// die with the caller's request.
	invalidateCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tierCacheInvalidationTimeout)
	invalidateErr := cache.Invalidate(invalidateCtx, userID.String())
	cancel()
	var notifyErr error

	if notifier != nil {
		downgrade := IsDowngrade(oldTier, newTier)
		handled, pubErr := tryPublishTierChange(ctx, notifier, userID, changeVersion, downgrade)
		if !handled {
			notifyErr = errors.Join(pubErr, deliverTierChangeLocally(ctx, notifier, userID, newTier, downgrade))
		}
	}

	if invalidateErr != nil {
		return errors.Join(fmt.Errorf("invalidate tier cache: %w", invalidateErr), notifyErr)
	}
	return notifyErr
}

func tryPublishTierChange(
	ctx context.Context,
	notifier SessionNotifier,
	userID uuid.UUID,
	changeVersion int64,
	downgrade bool,
) (handled bool, err error) {
	if changeVersion <= 0 {
		return false, nil
	}
	pub, ok := notifier.(TierChangeEventPublisher)
	if !ok {
		return false, nil
	}
	pubErr := pub.PublishTierChange(ctx, userID, changeVersion, downgrade)
	if pubErr == nil {
		return true, nil
	}
	if rec, ok := notifier.(LocalVersionRecorder); ok {
		rec.RecordLocalTierChangeVersion(userID, changeVersion, downgrade)
	}
	if errors.Is(pubErr, ErrNATSUnavailable) {
		return false, nil
	}
	return false, pubErr
}

func deliverTierChangeLocally(
	ctx context.Context,
	notifier SessionNotifier,
	userID uuid.UUID,
	newTier string,
	downgrade bool,
) error {
	var notifyErr error
	if downgrade && !notifier.DisconnectUserContext(ctx, userID) {
		notifyErr = errors.Join(notifyErr, errors.New("enqueue tier downgrade disconnect"), ctx.Err())
	}
	// Push the NEW capability set to all of the user's connected clients so the
	// UI live-updates without a re-fetch round-trip (works for upgrade, lateral,
	// and downgrade alike).
	if !notifier.BroadcastEntitlementsContext(ctx, userID, ToDTO(For(newTier))) {
		notifyErr = errors.Join(notifyErr, errors.New("enqueue entitlement change"), ctx.Err())
	}
	return notifyErr
}
