//nolint:revive // "api" is the established package name shared with router.go; renaming is out of scope for this PR.
package api

import (
	"context"
	"database/sql"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/billing"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/redemption"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
)

// redemptionTierNotifier adapts entitlements.OnTierChange to the
// redemption.Notifier interface the redeem engine calls AFTER a premium grant
// commits. It carries the read-through entitlement Cache (for invalidation) and
// the WS SessionNotifier (for the entitlements_changed push + downgrade kick),
// exactly the two args OnTierChange needs. Declared here so the redemption
// package stays free of websocket/cache wiring (mirrors EntitlementNotifier).
type redemptionTierNotifier struct {
	cache    *entitlements.Cache
	notifier entitlements.SessionNotifier
}

// compile-time proof the adapter satisfies the engine's Notifier interface.
var _ redemption.Notifier = (*redemptionTierNotifier)(nil)

// OnTierChange invalidates the user's cached tier and pushes the live update
// (and force-disconnects on a downgrade — not expected for a code grant, but
// the convergence point handles it uniformly). A redeem only ever upgrades or
// extends premium, so this is the invalidate + push path in practice.
func (n *redemptionTierNotifier) OnTierChange(ctx context.Context, userID uuid.UUID, oldTier, newTier string) error {
	return entitlements.OnTierChange(ctx, n.cache, n.notifier, userID, oldTier, newTier)
}

func (n *redemptionTierNotifier) OnTierChangeVersioned(ctx context.Context, userID uuid.UUID, oldTier, newTier string, changeVersion int64) error {
	return entitlements.OnTierChangeVersioned(ctx, n.cache, n.notifier, userID, oldTier, newTier, changeVersion)
}

type redemptionServerTierNotifier struct {
	cache    *entitlements.ServerCache
	notifier entitlements.ServerTierNotifier
	log      *logger.Logger
}

var _ redemption.ServerNotifier = (*redemptionServerTierNotifier)(nil)

func (n *redemptionServerTierNotifier) OnServerTierChange(ctx context.Context, serverID uuid.UUID, oldTier, newTier string) {
	if err := entitlements.OnServerTierChange(ctx, n.cache, n.notifier, serverID, oldTier, newTier); err != nil && n.log != nil {
		n.log.Warn("redemption: post-commit server tier change notify failed", "error", err)
	}
}

// buildRedemptionHandler constructs the #1303 redemption HTTP handler: the
// engine (atomic /redeem + grant catalog + post-commit tier notify), the issuer
// (admin generation + DB audit sink), and the admin-token gate.
//
// The grant-effect catalog is the default set (premium:subscription, feature:*,
// cosmetic:*). The notifier wires the same entitlements convergence point used
// by #1297/#1306 so a premium grant live-updates the client. adminToken comes
// from REDEMPTION_ADMIN_TOKEN (config); empty disables the HTTP generation
// endpoint (the AdminGate returns 503) — see redemption.NewHandler. billingSvc,
// when not nil, turns a premium code redeemed on a live Stripe subscription
// into customer-balance credit (#2033 D1).
func buildRedemptionHandler(db *sql.DB, entCache *entitlements.Cache, serverCache *entitlements.ServerCache, entNotifier entitlements.SessionNotifier, billingSvc *billing.Service, cfg *config.Config, log *logger.Logger) *redemption.Handler {
	catalog := redemption.NewCatalog()
	tierNotifier := &redemptionTierNotifier{cache: entCache, notifier: entNotifier}
	engine := redemption.NewEngine(db, catalog, tierNotifier)
	if serverCache != nil && !config.IsSelfHostedInstance(cfg.InstanceType) {
		if sn, ok := entNotifier.(entitlements.ServerTierNotifier); ok {
			engine.SetServerNotifier(&redemptionServerTierNotifier{cache: serverCache, notifier: sn, log: log})
		}
	}
	if billingSvc != nil { // a nil *Service in the interface would not read as nil
		engine.SetCrediter(billingSvc)
	}
	issuer := redemption.NewIssuer(db, catalog, redemption.NewDBAuditSink())
	return redemption.NewHandler(engine, issuer, cfg.RedemptionAdminToken, log)
}
