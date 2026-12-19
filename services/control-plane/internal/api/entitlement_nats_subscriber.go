//nolint:revive // "api" is the established package name shared with router.go.
package api

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
)

const (
	entitlementSubMaxInFlight      = 32
	entitlementSubHandleTimeout    = 5 * time.Second
	entitlementSubShedLogInterval  = 10 * time.Second
)

type entitlementShedState struct {
	mu      sync.Mutex
	lastLog time.Time
	counts  map[string]int
}

func (s *entitlementShedState) record(log *logger.Logger, failureClass string, now time.Time) {
	if log == nil {
		return
	}
	s.mu.Lock()
	if s.counts == nil {
		s.counts = make(map[string]int)
	}
	s.counts[failureClass]++
	if !s.lastLog.IsZero() && now.Sub(s.lastLog) < entitlementSubShedLogInterval {
		s.mu.Unlock()
		return
	}
	snapshot := s.counts
	s.counts = make(map[string]int)
	s.lastLog = now
	s.mu.Unlock()

	for cls, count := range snapshot {
		log.Warn("entitlements: NATS fan-out events dropped", "failure_class", cls, "count", count)
	}
}

type userSerializeEntry struct {
	mu   sync.Mutex
	refs int
}

// EntitlementNATSSubscriber listens for signed entitlements.tier_changed events
// on core NATS and applies WebSocket disconnect + fresh capability pushes to
// this replica's local hub.
type EntitlementNATSSubscriber struct {
	db           *sql.DB
	hub          entitlementBroadcaster
	nats         *natsclient.Client
	hmacKey      []byte
	instanceType string
	watermark    *EntitlementWatermark
	log          *logger.Logger

	subMu      sync.Mutex
	sub        *nats.Subscription
	lifeMu     sync.Mutex
	closed     bool
	stopCh     chan struct{}
	stopOnce   sync.Once
	sem        chan struct{}
	wg         sync.WaitGroup
	shed       entitlementShedState
	userLocksM sync.Mutex
	userLocks  map[uuid.UUID]*userSerializeEntry
}

// NewEntitlementNATSSubscriber constructs the cross-replica entitlement fan-out subscriber.
func NewEntitlementNATSSubscriber(
	db *sql.DB,
	hub entitlementBroadcaster,
	natsClient *natsclient.Client,
	jwtSecret, instanceType string,
	watermark *EntitlementWatermark,
	log *logger.Logger,
) *EntitlementNATSSubscriber {
	if watermark == nil {
		watermark = NewEntitlementWatermark()
	}
	if log == nil {
		log = logger.New("production")
	}
	return &EntitlementNATSSubscriber{
		db:           db,
		hub:          hub,
		nats:         natsClient,
		hmacKey:      entitlements.DeriveTierChangeHMACKey(jwtSecret),
		instanceType: instanceType,
		watermark:    watermark,
		log:          log,
		stopCh:       make(chan struct{}),
		sem:          make(chan struct{}, entitlementSubMaxInFlight),
	}
}

// Subscribe registers the NATS broadcast subscription for entitlements.tier_changed.
func (s *EntitlementNATSSubscriber) Subscribe() error {
	if s == nil || s.nats == nil {
		return nil
	}
	s.subMu.Lock()
	defer s.subMu.Unlock()
	if s.sub != nil {
		return nil
	}
	sub, err := s.nats.Subscribe(entitlements.NATSSubjectTierChanged, s.handleRaw)
	if err != nil {
		return err
	}
	s.sub = sub
	return nil
}

// Close unsubscribes from NATS, cancels in-flight handlers, and waits for completion.
func (s *EntitlementNATSSubscriber) Close() {
	if s == nil {
		return
	}
	s.subMu.Lock()
	sub := s.sub
	s.sub = nil
	s.subMu.Unlock()
	if sub != nil {
		if err := sub.Unsubscribe(); err != nil && !errors.Is(err, nats.ErrConnectionClosed) {
			s.log.Warn("entitlements: NATS unsubscribe error", "error", err)
		}
	}
	s.lifeMu.Lock()
	s.closed = true
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.lifeMu.Unlock()
	s.wg.Wait()
}

func (s *EntitlementNATSSubscriber) lockUser(userID uuid.UUID) func() {
	s.userLocksM.Lock()
	if s.userLocks == nil {
		s.userLocks = make(map[uuid.UUID]*userSerializeEntry)
	}
	entry, ok := s.userLocks[userID]
	if !ok {
		entry = &userSerializeEntry{}
		s.userLocks[userID] = entry
	}
	entry.refs++
	s.userLocksM.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.userLocksM.Lock()
		entry.refs--
		if entry.refs == 0 && s.userLocks[userID] == entry {
			delete(s.userLocks, userID)
		}
		s.userLocksM.Unlock()
	}
}

func (s *EntitlementNATSSubscriber) eventContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), entitlementSubHandleTimeout)
	done := make(chan struct{})
	go func() {
		select {
		case <-s.stopCh:
			cancel()
		case <-done:
		}
	}()
	return ctx, func() {
		close(done)
		cancel()
	}
}

func (s *EntitlementNATSSubscriber) handleRaw(data []byte) {
	now := time.Now().UTC()
	parsed, err := entitlements.VerifyTierChangeEnvelope(s.hmacKey, data)
	if err != nil {
		failureClass := "invalid_envelope"
		if errors.Is(err, entitlements.ErrTierChangeEnvelopeTooLarge) {
			failureClass = "oversized"
		}
		s.shed.record(s.log, failureClass, now)
		return
	}
	if parsed.IsDowngrade {
		select {
		case s.sem <- struct{}{}:
		case <-s.stopCh:
			return
		}
	} else {
		select {
		case s.sem <- struct{}{}:
		default:
			s.shed.record(s.log, "worker_saturated", now)
			return
		}
	}
	if !s.watermark.Accept(parsed.UserID, parsed.ChangeVersion, parsed.IsDowngrade, now) {
		<-s.sem
		return
	}
	s.lifeMu.Lock()
	if s.closed {
		s.lifeMu.Unlock()
		<-s.sem
		return
	}
	s.wg.Add(1)
	s.lifeMu.Unlock()
	go func() {
		defer func() {
			<-s.sem
			s.wg.Done()
		}()
		s.applyEventWithBudget(parsed)
	}()
}

func (s *EntitlementNATSSubscriber) applyEventWithBudget(ev entitlements.ParsedTierChangeEvent) {
	if s.hub == nil {
		return
	}
	unlock := s.lockUser(ev.UserID)
	defer unlock()
	select {
	case <-s.stopCh:
		return
	default:
	}
	ctx, cancel := s.eventContext()
	defer cancel()
	s.applyEventLocked(ctx, ev)
}

func (s *EntitlementNATSSubscriber) applyEvent(ctx context.Context, ev entitlements.ParsedTierChangeEvent) {
	if s.hub == nil {
		return
	}
	unlock := s.lockUser(ev.UserID)
	defer unlock()
	s.applyEventLocked(ctx, ev)
}

func (s *EntitlementNATSSubscriber) applyEventLocked(ctx context.Context, ev entitlements.ParsedTierChangeEvent) {
	if ev.IsDowngrade {
		if !s.hub.DisconnectUserContext(ctx, ev.UserID) {
			s.log.Warn("entitlements: NATS fan-out disconnect enqueue failed", "failure_class", "hub_disconnect_failed")
		}
	}

	freshTier, err := s.resolveFreshTier(ctx, ev.UserID)
	if err != nil {
		s.log.Warn("entitlements: NATS fan-out fresh tier resolve failed", "failure_class", "db_resolve_failed")
		return
	}
	dto := entitlements.ToDTO(entitlements.For(freshTier))
	payload, err := entitlements.DTOToMap(dto)
	if err != nil {
		s.log.Error("entitlements: marshal DTO for NATS fan-out push failed", "error", err)
		return
	}
	if !s.hub.BroadcastToUserContext(ctx, ev.UserID, websocketOutgoingMessage(payload)) {
		s.log.Warn("entitlements: NATS fan-out push enqueue failed", "failure_class", "hub_broadcast_failed")
	}
}

func (s *EntitlementNATSSubscriber) resolveFreshTier(ctx context.Context, userID uuid.UUID) (string, error) {
	if config.IsSelfHostedInstance(s.instanceType) {
		return entitlements.TierPremium, nil
	}
	if s.db == nil {
		return "", errors.New("nil db")
	}
	return entitlements.ResolveTierChecked(ctx, s.db, userID.String())
}
