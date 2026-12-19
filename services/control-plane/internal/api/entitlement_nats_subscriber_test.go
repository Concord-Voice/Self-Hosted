package api

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/gin-gonic/gin"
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

	assert.True(t, w.Accept(u1, 1, false, now))
	assert.False(t, w.Accept(u1, 1, false, now))
	assert.False(t, w.Accept(u1, 0, false, now))
	assert.True(t, w.Accept(u1, 2, false, now))

	// Out-of-order downgrade after a newer lateral event still executes once.
	assert.True(t, w.Accept(u1, 6, false, now))
	assert.True(t, w.Accept(u1, 5, true, now))
	assert.False(t, w.Accept(u1, 5, true, now))
	assert.False(t, w.Accept(u1, 4, true, now))

	w.Record(u2, 5, true, now)
	assert.False(t, w.Accept(u2, 5, true, now))
	assert.False(t, w.Accept(u2, 4, true, now))
	assert.True(t, w.Accept(u2, 6, false, now))
	// Record with lower version is a monotonic no-op for version.
	w.Record(u2, 3, false, now)
	assert.False(t, w.Accept(u2, 6, false, now))

	// Nil / zero guards and default bounds fallback.
	var nilWM *EntitlementWatermark
	assert.False(t, nilWM.Accept(u1, 1, true, now))
	nilWM.Record(u1, 1, true, now)
	w.Record(uuid.Nil, 1, true, now)
	w.Record(u1, 0, true, now)
	defWM := newEntitlementWatermarkWithBounds(0, 0)
	assert.Equal(t, defaultEntitlementWatermarkMaxEntries, defWM.maxEntries)
	assert.Equal(t, defaultEntitlementWatermarkTTL, defWM.ttl)

	// Adding u3 evicts u1 (least recently updated).
	assert.True(t, w.Accept(u3, 1, false, now))
	assert.True(t, w.Accept(u1, 1, false, now), "evicted entry may be re-accepted")

	// TTL expiration removes stale entry.
	assert.True(t, w.Accept(u3, 1, false, now.Add(2*time.Minute)))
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
}

func TestEntitlementNATSSubscriber_OutOfOrderDowngradeAndSaturation(t *testing.T) {
	hub := &natsSubBroadcaster{}
	secret := "super-secret-jwt-key"
	sub := NewEntitlementNATSSubscriber(nil, hub, nil, secret, config.InstanceTypeSelfHosted, nil, nil)
	defer sub.Close()

	// Nil/no-nats Subscribe & nil Close guards
	var nilSub *EntitlementNATSSubscriber
	assert.NoError(t, nilSub.Subscribe())
	nilSub.Close()
	assert.NoError(t, sub.Subscribe())

	uid := uuid.New()
	key := entitlements.DeriveTierChangeHMACKey(secret)

	// Lateral update (v=10) followed by out-of-order downgrade (v=9) still disconnects.
	lateral, err := entitlements.SignTierChangeEnvelope(key, uid, 10, false, time.Now().UTC())
	require.NoError(t, err)
	downgrade, err := entitlements.SignTierChangeEnvelope(key, uid, 9, true, time.Now().UTC())
	require.NoError(t, err)

	sub.handleRaw(lateral)
	sub.handleRaw(downgrade)

	require.Eventually(t, func() bool {
		d, b := hub.snapshot()
		return len(d) == 1 && len(b) == 2
	}, 2*time.Second, 10*time.Millisecond)

	// Fill worker semaphore to test saturation behavior:
	// 1) non-downgrade is shed WITHOUT poisoning watermark;
	// 2) downgrade waits for slot and executes once freed.
	for i := 0; i < entitlementSubMaxInFlight; i++ {
		sub.sem <- struct{}{}
	}
	uSat := uuid.New()
	satNonDowngrade, err := entitlements.SignTierChangeEnvelope(key, uSat, 1, false, time.Now().UTC())
	require.NoError(t, err)
	sub.handleRaw(satNonDowngrade)

	satDowngrade, err := entitlements.SignTierChangeEnvelope(key, uSat, 2, true, time.Now().UTC())
	require.NoError(t, err)
	doneCh := make(chan struct{})
	go func() {
		sub.handleRaw(satDowngrade)
		close(doneCh)
	}()

	// Free one slot so satDowngrade proceeds, then drain the rest.
	<-sub.sem
	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("downgrade blocked unexpectedly after semaphore slot freed")
	}
	for i := 0; i < entitlementSubMaxInFlight-1; i++ {
		<-sub.sem
	}

	// Because satNonDowngrade (v=1) was shed before watermark, v=2 ran; verify disconnect occurred.
	require.Eventually(t, func() bool {
		d, _ := hub.snapshot()
		for _, id := range d {
			if id == uSat {
				return true
			}
		}
		return false
	}, 2*time.Second, 10*time.Millisecond)
}

type failingHub struct{}

func (failingHub) DisconnectUserContext(context.Context, uuid.UUID) bool                        { return false }
func (failingHub) BroadcastToUserContext(context.Context, uuid.UUID, websocket.OutgoingMessage) bool { return false }
func (failingHub) BroadcastToServerContext(context.Context, uuid.UUID, websocket.OutgoingMessage) bool {
	return false
}

func TestEntitlementNotifier_WiringAndGuards(t *testing.T) {
	wm := NewEntitlementWatermark()
	hub := &natsSubBroadcaster{}
	cfg := &config.Config{JWTSecret: "secret-key", InstanceType: config.InstanceTypeSelfHosted}

	wired, err := wireEntitlementFanout(nil, hub, nil, cfg, nil, nil, logger.New("test"))
	require.NoError(t, err)
	require.NotNil(t, wired)

	// Nil NATS -> ErrNATSUnavailable
	err = wired.PublishTierChange(context.Background(), uuid.New(), 1, true)
	assert.ErrorIs(t, err, entitlements.ErrNATSUnavailable)

	// Disconnected non-nil NATS client -> non-ErrNATSUnavailable error (local fallback trigger)
	disconnectedNATS := &natsclient.Client{}
	n := NewEntitlementNotifierWithNATS(hub, disconnectedNATS, "secret-key", wm, logger.New("test"))
	uid := uuid.New()
	err = n.PublishTierChange(context.Background(), uid, 4, true)
	require.Error(t, err)
	assert.NotErrorIs(t, err, entitlements.ErrNATSUnavailable)

	n.RecordLocalTierChangeVersion(uid, 4, true)
	assert.False(t, wm.Accept(uid, 4, true, time.Now().UTC()))

	// Cover helper methods on EntitlementNotifier
	assert.True(t, n.DisconnectUserContext(context.Background(), uid))
	assert.True(t, n.NotifySeat(context.Background(), uid, "seat_updated", map[string]any{"k": "v"}))
	n.BroadcastEntitlements(uid, entitlements.ToDTO(entitlements.For(entitlements.TierPremium)))
	assert.True(t, n.BroadcastServerTierChangedContext(context.Background(), uuid.New(), entitlements.TierGroundspeed, entitlements.TierMach1))

	failNotifier := NewEntitlementNotifier(failingHub{}, logger.New("test"))
	failNotifier.BroadcastEntitlements(uid, entitlements.ToDTO(entitlements.For(entitlements.TierFree)))
	sub := NewEntitlementNATSSubscriber(nil, failingHub{}, nil, "secret-key", config.InstanceTypeSelfHosted, wm, logger.New("test"))
	defer sub.Close()
	sub.applyEvent(context.Background(), entitlements.ParsedTierChangeEvent{UserID: uid, ChangeVersion: 5, IsDowngrade: true})

	nilHubSub := NewEntitlementNATSSubscriber(nil, nil, nil, "secret-key", config.InstanceTypeSelfHosted, wm, logger.New("test"))
	defer nilHubSub.Close()
	nilHubSub.applyEvent(context.Background(), entitlements.ParsedTierChangeEvent{UserID: uid, ChangeVersion: 6, IsDowngrade: true})
}

func TestVoiceEntitlementsResolveUnit_ValidationAndErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Helper parsing tests
	_, err := decodeVoiceEntitlementsResolveRequest([]byte(`{"user_id":"` + uuid.New().String() + `","extra":1}`))
	assert.Error(t, err)
	_, err = decodeVoiceEntitlementsResolveRequest([]byte(`{"user_id":"` + uuid.New().String() + `"} {}`))
	assert.Error(t, err)
	req, err := decodeVoiceEntitlementsResolveRequest([]byte(`{"user_id":"` + uuid.New().String() + `"}`))
	require.NoError(t, err)
	assert.NotEmpty(t, req.UserID)

	_, err = parseCanonicalUUID("not-a-uuid")
	assert.Error(t, err)
	_, err = parseCanonicalUUID("550E8400-E29B-41D4-A716-446655440000")
	assert.Error(t, err)

	u1 := uuid.New().String()
	deduped, err := parseCanonicalChannelIDs([]string{u1, u1})
	require.NoError(t, err)
	assert.Len(t, deduped, 1)

	tooMany := make([]string, voiceEntitlementsResolveMaxChannelIDs+1)
	for i := range tooMany {
		tooMany[i] = uuid.New().String()
	}
	_, err = parseCanonicalChannelIDs(tooMany)
	assert.Error(t, err)
	_, err = parseCanonicalChannelIDs([]string{"bad"})
	assert.Error(t, err)

	// Nil handler / nil DB -> 503
	hNil := &voiceEntitlementsResolveHandler{}
	r := gin.New()
	r.POST("/resolve", hNil.Resolve)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/resolve", bytes.NewReader([]byte(`{}`))))
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)

	// Oversized body / invalid HMAC with non-nil dummy *sql.DB -> 413 / 401
	h := newVoiceEntitlementsResolveHandler(&sql.DB{}, "secret", config.InstanceTypeSelfHosted)
	r2 := gin.New()
	r2.POST("/resolve", h.Resolve)

	w = httptest.NewRecorder()
	r2.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/resolve", bytes.NewReader(bytes.Repeat([]byte("a"), voiceEntitlementsResolveMaxBodyBytes+1))))
	assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)

	w = httptest.NewRecorder()
	reqHTTP := httptest.NewRequest(http.MethodPost, "/resolve", bytes.NewReader([]byte(`{}`)))
	reqHTTP.Header.Set("X-Concord-Voice-Enforcement-Node-Boot-ID", uuid.New().String())
	r2.ServeHTTP(w, reqHTTP)
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	tier, err := h.resolveFreshUserTier(context.Background(), nil, uuid.New())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierPremium, tier)

	emptyMap, err := h.resolveChannelEntitlements(context.Background(), nil, entitlements.TierPremium, nil)
	require.NoError(t, err)
	assert.Empty(t, emptyMap)
}
