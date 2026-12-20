//nolint:revive // "api" is the established package name shared with router.go; renaming is out of scope for this PR.
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/billing"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// entitlementBroadcaster is the subset of *websocket.Hub the notifier needs.
// Declared as an interface (rather than depending on the concrete *Hub) so the
// adapter can be exercised with a recording fake in tests — the literal
// "entitlements_changed" wire string and the DTO->map shape are the live-update
// contract the client keys on. *websocket.Hub satisfies it (compile-time
// asserted below).
type entitlementBroadcaster interface {
	DisconnectUserContext(ctx context.Context, userID uuid.UUID) bool
	BroadcastToUserContext(ctx context.Context, userID uuid.UUID, msg websocket.OutgoingMessage) bool
	BroadcastToServerContext(ctx context.Context, serverID uuid.UUID, msg websocket.OutgoingMessage) bool
}

var _ entitlementBroadcaster = (*websocket.Hub)(nil)

// The #1308 recorder takes the narrower EntitlementPusher, which has no
// DisconnectUser: the same adapter, structurally unable to disconnect.
var _ entitlements.EntitlementPusher = (*EntitlementNotifier)(nil)

// Compile-time proof the adapter is a valid entitlements.SessionNotifier, i.e.
// it can be injected into entitlements.OnTierChange by #1303/#1306.
var _ entitlements.SessionNotifier = (*EntitlementNotifier)(nil)

// The same adapter carries billing's seat events.
var _ billing.SeatNotifier = (*EntitlementNotifier)(nil)

// Compile-time proof the adapter is a valid entitlements.ServerTierNotifier.
var _ entitlements.ServerTierNotifier = (*EntitlementNotifier)(nil)
var _ entitlements.TierChangeEventPublisher = (*EntitlementNotifier)(nil)
var _ entitlements.LocalVersionRecorder = (*EntitlementNotifier)(nil)

func websocketOutgoingMessage(data map[string]any) websocket.OutgoingMessage {
	return websocket.OutgoingMessage{Type: "entitlements_changed", Data: data}
}

// EntitlementNotifier adapts *websocket.Hub (plus optional NATS fan-out and
// per-replica version watermark) to entitlements.SessionNotifier,
// billing.SeatNotifier, entitlements.ServerTierNotifier,
// entitlements.TierChangeEventPublisher, and entitlements.LocalVersionRecorder
// without the entitlements package importing websocket.
type EntitlementNotifier struct {
	hub       entitlementBroadcaster
	log       *logger.Logger
	nats      *natsclient.Client
	hmacKey   []byte
	watermark *EntitlementWatermark
}

// NewEntitlementNotifier builds the adapter. The concrete *websocket.Hub passed
// by router wiring satisfies entitlementBroadcaster; tests inject a fake.
func NewEntitlementNotifier(hub entitlementBroadcaster, log *logger.Logger) *EntitlementNotifier {
	return &EntitlementNotifier{hub: hub, log: log}
}

// NewEntitlementNotifierWithNATS builds an adapter that publishes versioned
// tier-change events to NATS and shares watermark with the replica's subscriber.
func NewEntitlementNotifierWithNATS(
	hub entitlementBroadcaster,
	natsClient *natsclient.Client,
	jwtSecret string,
	watermark *EntitlementWatermark,
	log *logger.Logger,
) *EntitlementNotifier {
	return &EntitlementNotifier{
		hub:       hub,
		log:       log,
		nats:      natsClient,
		hmacKey:   entitlements.DeriveTierChangeHMACKey(jwtSecret),
		watermark: watermark,
	}
}

// PublishTierChange publishes a signed entitlements.tier_changed NATS envelope.
// Returns entitlements.ErrNATSUnavailable when NATS is not configured, and an
// error when the connection is currently disconnected/reconnecting so the caller
// executes local synchronous delivery instead of relying on reconnect buffering.
func (n *EntitlementNotifier) PublishTierChange(_ context.Context, userID uuid.UUID, changeVersion int64, isDowngrade bool) error {
	if n == nil || n.nats == nil {
		return entitlements.ErrNATSUnavailable
	}
	if !n.nats.IsConnected() {
		return errors.New("entitlements: nats connection unavailable; falling back locally")
	}
	raw, err := entitlements.SignTierChangeEnvelope(n.hmacKey, userID, changeVersion, isDowngrade, time.Now().UTC())
	if err != nil {
		return err
	}
	return n.nats.Publish(entitlements.NATSSubjectTierChanged, json.RawMessage(raw))
}

// RecordLocalTierChangeVersion records a locally fallen-back version in the
// replica watermark so a delayed NATS echo does not double-act.
func (n *EntitlementNotifier) RecordLocalTierChangeVersion(userID uuid.UUID, changeVersion int64, isDowngrade bool) {
	if n == nil || n.watermark == nil {
		return
	}
	n.watermark.Record(userID, changeVersion, isDowngrade, time.Now().UTC())
}

// DisconnectUserContext bounds the downgrade enqueue by the notification budget.
func (n *EntitlementNotifier) DisconnectUserContext(ctx context.Context, userID uuid.UUID) bool {
	return n.hub.DisconnectUserContext(ctx, userID)
}

// NotifySeat pushes a Wing seat event (#2033 PR-5) to all of the user's
// connected clients. billing builds the id-only payload; this only enqueues it.
func (n *EntitlementNotifier) NotifySeat(ctx context.Context, userID uuid.UUID, event string, data map[string]any) bool {
	return n.hub.BroadcastToUserContext(ctx, userID, websocket.OutgoingMessage{Type: event, Data: data})
}

// BroadcastEntitlements pushes the new capability set to all of the user's
// connected clients as an entitlements_changed event.
func (n *EntitlementNotifier) BroadcastEntitlements(userID uuid.UUID, dto entitlements.EntitlementDTO) {
	if !n.BroadcastEntitlementsContext(context.Background(), userID, dto) {
		n.log.Error("entitlements: enqueue capability push failed")
	}
}

// BroadcastEntitlementsContext bounds the capability enqueue by the notification budget.
func (n *EntitlementNotifier) BroadcastEntitlementsContext(ctx context.Context, userID uuid.UUID, dto entitlements.EntitlementDTO) bool {
	data, err := entitlements.DTOToMap(dto)
	if err != nil {
		n.log.Error("entitlements: marshal DTO for push failed", "error", err)
		return false
	}
	return n.hub.BroadcastToUserContext(ctx, userID, websocket.OutgoingMessage{Type: "entitlements_changed", Data: data})
}

// BroadcastServerTierChangedContext pushes a server_tier_changed event to all
// clients subscribed to the server.
func (n *EntitlementNotifier) BroadcastServerTierChangedContext(ctx context.Context, serverID uuid.UUID, oldTier, newTier string) bool {
	return n.hub.BroadcastToServerContext(ctx, serverID, websocket.OutgoingMessage{
		Type: "server_tier_changed",
		Data: map[string]any{
			"server_id":     serverID.String(),
			"tier":          newTier,
			"previous_tier": oldTier,
		},
	})
}

// NotifyAfterburnerPoolUpdated pushes an afterburner_pool_updated event
// (IDs and state only) to all clients subscribed to serverID.
func (n *EntitlementNotifier) NotifyAfterburnerPoolUpdated(ctx context.Context, serverID, poolID uuid.UUID, state string) bool {
	return n.hub.BroadcastToServerContext(ctx, serverID, websocket.OutgoingMessage{
		Type: "afterburner_pool_updated",
		Data: map[string]any{
			"server_id": serverID.String(),
			"pool_id":   poolID.String(),
			"state":     state,
		},
	})
}

// newViolationRecorder builds #1308's misbehaviour recorder. Its threshold
// resync rides the same entitlements_changed push as a tier change, through
// this file's adapter, and reads the tier through the SAME cache the upload
// handlers enforce with. For an upload refusal that is the set that refused;
// for a media-plane report it is the current set, since the media plane
// enforces the set it read at join.
// One recorder serves both counted doors (the media upload handlers and the
// voice.tier_violation NATS door), so both share one window per user.
func newViolationRecorder(
	rdb *redis.Client,
	log *logger.Logger,
	tiers entitlements.CheckedTierResolver,
	hub entitlementBroadcaster,
	events securityevent.Emitter,
) *entitlements.ViolationRecorder {
	return entitlements.NewViolationRecorder(rdb, log, tiers, NewEntitlementNotifier(hub, log), events)
}

func wireEntitlementFanout(
	db *sql.DB,
	hub entitlementBroadcaster,
	natsClient *natsclient.Client,
	cfg *config.Config,
	watermark *EntitlementWatermark,
	voicePermEnforcer interface{ AddCloseHook(func()) },
	log *logger.Logger,
) (*EntitlementNotifier, error) {
	if watermark == nil {
		watermark = NewEntitlementWatermark()
	}
	notifier := NewEntitlementNotifierWithNATS(hub, natsClient, cfg.JWTSecret, watermark, log)
	if natsClient == nil {
		return notifier, nil
	}
	sub := NewEntitlementNATSSubscriber(db, hub, natsClient, cfg.JWTSecret, cfg.InstanceType, watermark, log)
	if err := sub.Subscribe(); err != nil {
		return nil, fmt.Errorf("subscribe to entitlement NATS fan-out: %w", err)
	}
	if voicePermEnforcer != nil {
		voicePermEnforcer.AddCloseHook(sub.Close)
	}
	return notifier, nil
}
