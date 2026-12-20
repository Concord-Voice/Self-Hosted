package api

import (
	"context"
	"database/sql"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/billing"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/opsmetrics"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/subscriptions"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/redis/go-redis/v9"
)

// Stripe billing wiring (#2033 PR-2). Billing is dormant by default: with no
// keys, or on a self-hosted instance, no route and no worker exists and
// /subscriptions/me reports why.

// billingState is the value /subscriptions/me carries in its billing field.
// Keys alone make it "available"; whether a purchase can start is /plans (PR-3).
func billingState(cfg *config.Config) string {
	switch {
	case config.IsSelfHostedInstance(cfg.InstanceType):
		return subscriptions.BillingSelfHosted
	case cfg.Billing.KeyMode == config.StripeKeyModeNone:
		return subscriptions.BillingNotConfigured
	default:
		return subscriptions.BillingAvailable
	}
}

type billingWiringDeps struct {
	cfg          *config.Config
	db           *sql.DB
	rdb          *redis.Client
	cache        *entitlements.Cache
	serverCache  *entitlements.ServerCache
	notifier     *EntitlementNotifier
	rbacResolver *rbac.Resolver
	mfaVerifier  stepup.MFATxCodeVerifier
	counters     *opsmetrics.Counters
	log          *logger.Logger
}

// wireBilling builds the billing Service, or returns nil when billing is not
// configured or the instance is self-hosted. It starts nothing: the caller
// starts the workers with startBillingWorkers once the dependencies are live,
// so constructing a Service never spawns a goroutine against a database it
// was not given.
func wireBilling(d billingWiringDeps) *billing.Service {
	if billingState(d.cfg) != subscriptions.BillingAvailable {
		return nil
	}
	return billing.NewService(billing.Deps{
		DB:            d.db,
		Stripe:        billing.NewClient(d.cfg.Billing.SecretKey, ""),
		Billing:       d.cfg.Billing,
		Environment:   d.cfg.Environment,
		Changer:       billing.NewTierChanger(d.cache, d.notifier),
		ServerChanger: billing.NewServerTierChanger(d.serverCache, d.notifier),
		RBAC:          d.rbacResolver,
		Redis:         d.rdb,
		MFAVerifier:   d.mfaVerifier,
		Counters:      d.counters,
		Seats:         d.notifier,
		Afterburner:   d.notifier,
		Log:           d.log,
	})
}

// startBillingWorkers runs the outbox, drift, and Afterburner cycle workers
// until ctx is cancelled, whatever the purchase mode. Each blocks, so each gets
// its own goroutine. A nil svc starts nothing.
func startBillingWorkers(ctx context.Context, svc *billing.Service) {
	if svc == nil {
		return
	}
	go svc.RunOutboxWorker(ctx)
	go svc.RunDriftWorker(ctx)
	go svc.RunAfterburnerWorker(ctx)
}

// erasedSeatNotifier adapts billing's post-erasure seat pushes to the users
// package's callback, so neither package imports the other.
func erasedSeatNotifier(svc *billing.Service) users.ErasedSeatNotifier {
	return func(ctx context.Context, seats []users.ErasedSeat) {
		out := make([]billing.ErasedSeat, 0, len(seats))
		for _, seat := range seats {
			out = append(out, billing.ErasedSeat{
				SeatID:     seat.SeatID,
				Survivor:   seat.Survivor,
				Holder:     seat.Holder,
				SourcePlan: seat.SourcePlan,
				GraceUntil: seat.GraceUntil,
			})
		}
		svc.OnSeatsErased(ctx, out)
	}
}

func erasedBoostSlotNotifier(svc *billing.Service) users.ErasedBoostSlotNotifier {
	return func(ctx context.Context, slots []users.ErasedBoostSlot) {
		out := make([]billing.ErasedBoostSlot, 0, len(slots))
		for _, sl := range slots {
			out = append(out, billing.ErasedBoostSlot{ServerID: sl.ServerID, OldTier: sl.OldTier})
		}
		svc.OnBoostSlotsErased(ctx, out)
	}
}
