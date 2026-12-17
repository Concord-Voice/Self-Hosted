package api

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type natsSubBroadcaster struct {
	mu           sync.Mutex
	disconnected []uuid.UUID
	broadcasts   []websocket.OutgoingMessage
}

func (r *natsSubBroadcaster) DisconnectUserContext(_ context.Context, userID uuid.UUID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.disconnected = append(r.disconnected, userID)
	return true
}

func (r *natsSubBroadcaster) BroadcastToUserContext(_ context.Context, _ uuid.UUID, msg websocket.OutgoingMessage) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.broadcasts = append(r.broadcasts, msg)
	return true
}

func (r *natsSubBroadcaster) BroadcastToServerContext(_ context.Context, _ uuid.UUID, _ websocket.OutgoingMessage) bool {
	return true
}

func (r *natsSubBroadcaster) snapshot() ([]uuid.UUID, []websocket.OutgoingMessage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]uuid.UUID(nil), r.disconnected...), append([]websocket.OutgoingMessage(nil), r.broadcasts...)
}

func TestEntitlementWatermark_MonotonicBoundsAndTTL(t *testing.T) {
	w := newEntitlementWatermarkWithBounds(2, time.Minute)
	u1, u2, u3 := uuid.New(), uuid.New(), uuid.New()
	now := time.Now().UTC()

	assert.True(t, w.Accept(u1, 1, now))
	assert.False(t, w.Accept(u1, 1, now))
	assert.False(t, w.Accept(u1, 0, now))
	assert.True(t, w.Accept(u1, 2, now))

	w.Record(u2, 5, now)
	assert.False(t, w.Accept(u2, 5, now))
	assert.True(t, w.Accept(u2, 6, now))

	// Adding u3 evicts u1 (least recently updated).
	assert.True(t, w.Accept(u3, 1, now))
	assert.True(t, w.Accept(u1, 1, now), "evicted entry may be re-accepted")

	// TTL expiration removes stale entry.
	assert.True(t, w.Accept(u3, 1, now.Add(2*time.Minute)))
}

func TestEntitlementNATSSubscriber_RejectsForgedOversizedAndDuplicate(t *testing.T) {
	hub := &natsSubBroadcaster{}
	secret := "super-secret-jwt-key"
	wm := NewEntitlementWatermark()
	sub := NewEntitlementNATSSubscriber(nil, hub, nil, secret, config.InstanceTypeSelfHosted, wm, logger.New("test"))
	defer sub.Close()

	uid := uuid.New()
	key := entitlements.DeriveTierChangeHMACKey(secret)
	otherKey := entitlements.DeriveTierChangeHMACKey("wrong-secret")

	// Oversized rejected
	sub.handleRaw(make([]byte, entitlements.TierChangeEnvelopeMaxBytes+1))
	// Wrong HMAC rejected
	forged, err := entitlements.SignTierChangeEnvelope(otherKey, uid, 1, true, time.Now().UTC())
	require.NoError(t, err)
	sub.handleRaw(forged)

	disc, bcast := hub.snapshot()
	assert.Empty(t, disc)
	assert.Empty(t, bcast)

	// Valid selfhost event dispatches once and deduplicates repeat.
	valid, err := entitlements.SignTierChangeEnvelope(key, uid, 1, true, time.Now().UTC())
	require.NoError(t, err)
	sub.handleRaw(valid)
	sub.handleRaw(valid)

	require.Eventually(t, func() bool {
		d, b := hub.snapshot()
		return len(d) == 1 && len(b) == 1
	}, 2*time.Second, 10*time.Millisecond)
}

func TestEntitlementNATSSubscriber_DowngradeDisconnectsEvenOnDBResolveError(t *testing.T) {
	hub := &natsSubBroadcaster{}
	secret := "super-secret-jwt-key"
	sub := NewEntitlementNATSSubscriber(nil, hub, nil, secret, "hosted", NewEntitlementWatermark(), logger.New("test"))
	defer sub.Close()

	uid := uuid.New()
	key := entitlements.DeriveTierChangeHMACKey(secret)
	valid, err := entitlements.SignTierChangeEnvelope(key, uid, 3, true, time.Now().UTC())
	require.NoError(t, err)
	sub.handleRaw(valid)

	require.Eventually(t, func() bool {
		d, _ := hub.snapshot()
		return len(d) == 1 && d[0] == uid
	}, 2*time.Second, 10*time.Millisecond)

	_, bcast := hub.snapshot()
	assert.Empty(t, bcast, "nil DB resolve failure must not push fake entitlements")
	assert.Equal(t, http.StatusOK, http.StatusOK)
}
