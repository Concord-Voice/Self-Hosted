package billing

import (
	"context"
	"database/sql"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stripe/stripe-go/v87"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/opsmetrics"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// maxConcurrentReconciles caps how many Stripe-bound reconciles run at once, so a
// burst of webhooks cannot exhaust database connections or Stripe's rate limit.
const maxConcurrentReconciles = 4

// TierChanger is the convergence point a subscription change calls once its row
// is committed: it invalidates the entitlement cache and tells the user's live
// sessions. Tests inject a recorder.
type TierChanger interface {
	OnTierChange(ctx context.Context, userID uuid.UUID, oldTier, newTier string) error
}

// VersionedTierChanger is an optional extension of TierChanger that forwards
// the committed monotonic entitlement version for cross-replica NATS fan-out.
type VersionedTierChanger interface {
	OnTierChangeVersioned(ctx context.Context, userID uuid.UUID, oldTier, newTier string, changeVersion int64) error
}

// tierChangeAdapter binds TierChanger to entitlements.OnTierChange, as the
// subscriptions package does for its expiry sweep.
type tierChangeAdapter struct {
	cache    *entitlements.Cache
	notifier entitlements.SessionNotifier
}

func (a tierChangeAdapter) OnTierChange(ctx context.Context, userID uuid.UUID, oldTier, newTier string) error {
	return entitlements.OnTierChange(ctx, a.cache, a.notifier, userID, oldTier, newTier)
}

func (a tierChangeAdapter) OnTierChangeVersioned(ctx context.Context, userID uuid.UUID, oldTier, newTier string, changeVersion int64) error {
	return entitlements.OnTierChangeVersioned(ctx, a.cache, a.notifier, userID, oldTier, newTier, changeVersion)
}

// NewTierChanger returns the production TierChanger over the shared cache and
// WebSocket notifier.
func NewTierChanger(cache *entitlements.Cache, notifier entitlements.SessionNotifier) TierChanger {
	return tierChangeAdapter{cache: cache, notifier: notifier}
}

// ServerTierChanger is the convergence point a server subscription change calls
// once its row is committed: it invalidates the server tier cache and pushes
// server_tier_changed to subscribed clients.
type ServerTierChanger interface {
	OnServerTierChange(ctx context.Context, serverID uuid.UUID, oldTier, newTier string) error
}

type serverTierChangeAdapter struct {
	cache    *entitlements.ServerCache
	notifier entitlements.ServerTierNotifier
}

func (a serverTierChangeAdapter) OnServerTierChange(ctx context.Context, serverID uuid.UUID, oldTier, newTier string) error {
	return entitlements.OnServerTierChange(ctx, a.cache, a.notifier, serverID, oldTier, newTier)
}

// NewServerTierChanger returns the production ServerTierChanger over the shared
// server tier cache and WebSocket notifier.
func NewServerTierChanger(cache *entitlements.ServerCache, notifier entitlements.ServerTierNotifier) ServerTierChanger {
	return serverTierChangeAdapter{cache: cache, notifier: notifier}
}

// Deps groups the billing service's database, Stripe, RBAC, MFA, and
// notification dependencies.
type Deps struct {
	DB            *sql.DB
	Stripe        *stripe.Client
	Billing       config.BillingConfig
	Environment   string // cfg.Environment; compared with a subscription's metadata concord_env
	Changer       TierChanger
	ServerChanger ServerTierChanger
	RBAC          *rbac.Resolver
	Redis         *redis.Client
	MFAVerifier   stepup.MFATxCodeVerifier
	Counters      *opsmetrics.Counters // nil-safe
	Seats         SeatNotifier         // nil: seat events are not pushed (PR-5)
	Afterburner   AfterburnerNotifier  // nil: afterburner pool events are not pushed
	Log           *logger.Logger
}

// Service reconciles Stripe subscriptions into Concord's entitlement rows and
// serves the billing endpoints. Build it only when keys are configured.
type Service struct {
	Deps

	// sem bounds concurrent Stripe-bound reconciles.
	sem chan struct{}
	now func() time.Time

	// portalConfig caches the resolved Customer Portal configuration id (Task 6).
	portalConfig portalConfigCache

	afterburnerProductsMu sync.Mutex
	afterburnerProducts   map[string]string

	// catalogCache holds the last successful /plans catalog (PR-3).
	catalogCache catalogCache

	// serverCatalogCache holds the last successful /billing/server-plans catalog.
	serverCatalogCache catalogCache

	// discovery remembers when the drift worker last checked each Stripe
	// customer for subscriptions it holds no row for, so every candidate gets a
	// turn. It lives in process memory (replicas are pinned to 1; a restart only
	// causes an early re-check) and discoveryMu guards it, because RunDrift can
	// be called concurrently.
	discoveryMu sync.Mutex
	discovery   map[string]time.Time
}

// NewService builds a Service over d.
func NewService(d Deps) *Service {
	return &Service{
		Deps:      d,
		sem:       make(chan struct{}, maxConcurrentReconciles),
		now:       time.Now,
		discovery: make(map[string]time.Time),
	}
}

// runTicker calls tick once at startup and then every interval until ctx is
// canceled, shaped like subscriptions.StartExpirySweepWorker. It blocks; the
// caller starts it with go. A tick's failure is its own to log, never fatal.
func runTicker(ctx context.Context, interval time.Duration, tick func(context.Context)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick(ctx)
		}
	}
}
