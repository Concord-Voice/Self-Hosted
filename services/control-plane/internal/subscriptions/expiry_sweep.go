package subscriptions

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
)

// DefaultExpirySweepInterval is the cadence for the subscription-expiry sweep.
// It MUST stay ≤ the entitlement cache TTL (entitlements.cacheTTL, 5 min) so the
// server-side tier and the client converge within one cache window of a grant
// lapsing. The sweep query is cheap (one bounded scan of a small table), so a
// short interval costs little; the real convergence lever is the OnTierChange
// disconnect it fires, which forces an immediate re-auth to the free claim.
const DefaultExpirySweepInterval = 5 * time.Minute

// TierChanger fires the entitlements convergence point (cache invalidate +
// entitlements_changed push + downgrade disconnect) for one user. Production
// binds it to entitlements.OnTierChange over the shared Cache + WS notifier (see
// tierChangeAdapter); tests inject a recorder, so the sweep's select/flip logic
// is exercised without a live Redis (the OnTierChange path has its own suite).
type TierChanger interface {
	OnTierChange(ctx context.Context, userID uuid.UUID, oldTier, newTier string) error
}

// VersionedTierChanger is an optional extension of TierChanger that forwards
// the committed monotonic entitlement version for cross-replica NATS fan-out.
type VersionedTierChanger interface {
	OnTierChangeVersioned(ctx context.Context, userID uuid.UUID, oldTier, newTier string, changeVersion int64) error
}

// tierChangeAdapter binds TierChanger to entitlements.OnTierChange over the
// shared Cache + WS notifier — the production implementation.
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

// ServerTierChanger runs post-commit server cache invalidation and WebSocket
// broadcast when a code-sourced boost slot detaches on subscription expiry.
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

// ExpirySweeper flips lapsed subscriptions to a terminal 'expired' status and
// fires the tier-change convergence point so a downgrade actually reaches the
// client. When wired with a NATS-backed SessionNotifier, OnTierChangeVersioned
// fans out the versioned notification across every control-plane replica and
// media-plane node after the DB transaction commits.
type ExpirySweeper struct {
	db            *sql.DB
	log           *logger.Logger
	changer       TierChanger
	serverChanger ServerTierChanger
	// selfHosted mirrors entitlements.Cache's deployment-mode seam. On a
	// self-hosted instance every user resolves to the maximal tier, so the
	// post-flip tier MUST short-circuit to premium exactly as Cache.GetTier does;
	// a DB resolve would read TierFree and fire a bogus premium->free downgrade
	// (forced disconnect) for a user who is still premium (#2158 self-hosted).
	selfHosted bool
	// resolveTier reads the post-flip tier with its error kept. It is
	// entitlements.ResolveTierChecked; tests replace it to fail the read.
	resolveTier func(ctx context.Context, q entitlements.Querier, userID string) (string, error)
}

// SetServerTierChanger wires post-commit server tier invalidation/broadcast for
// code-sourced bundle boost slots detached during expiry.
func (s *ExpirySweeper) SetServerTierChanger(c ServerTierChanger) {
	s.serverChanger = c
}

// NewExpirySweeper binds the sweeper to the shared entitlement Cache (for
// invalidation) and the WS SessionNotifier (for the push + downgrade kick),
// exactly the two args entitlements.OnTierChange needs. The Cache also carries
// the deployment mode, so the sweeper's post-flip tier resolution matches
// GetTier's self-hosted short-circuit.
func NewExpirySweeper(db *sql.DB, log *logger.Logger, cache *entitlements.Cache, notifier entitlements.SessionNotifier) *ExpirySweeper {
	s := NewExpirySweeperWith(db, log, tierChangeAdapter{cache: cache, notifier: notifier})
	s.selfHosted = cache.IsSelfHosted()
	return s
}

// NewExpirySweeperWith builds the sweeper against an injected TierChanger in SaaS
// mode. The dependency-injection seam used by tests (a recorder) and by any
// future caller that already holds a convergence-point adapter.
func NewExpirySweeperWith(db *sql.DB, log *logger.Logger, changer TierChanger) *ExpirySweeper {
	return &ExpirySweeper{db: db, log: log, changer: changer, resolveTier: entitlements.ResolveTierChecked}
}

// expiredSubscription is one subscription row that has passed its period end but
// is still marked live.
type expiredSubscription struct {
	id      uuid.UUID
	userID  uuid.UUID
	oldTier string
}

// SweepExpired flips every past-period live subscription to
// 'expired' and fires OnTierChange(oldTier -> resolved) so the client is
// invalidated / disconnected. Returns the count actually expired. One bad row is
// logged and skipped so it cannot strand the rest of the sweep.
func (s *ExpirySweeper) SweepExpired(ctx context.Context) (int, error) {
	expired, err := s.selectExpiredSubscriptions(ctx)
	if err != nil {
		return 0, err
	}
	swept := 0
	for _, e := range expired {
		if err := s.expireOne(ctx, e); err != nil {
			s.log.Error("subscription expiry sweep: expire row",
				"error", err, "subscription_id", sanitizeID(e.id.String()), "user_id", sanitizeID(e.userID.String()))
			continue
		}
		swept++
	}
	return swept, nil
}

// selectExpiredSubscriptions returns live code-sourced subscriptions whose
// period has ended. The status predicate matches the live set (the status half
// of entitlements.LiveRowPredicate) so an already-'expired'/'canceled' row is
// never re-selected — this is what makes the sweep idempotent across restarts.
//
// The source predicate scopes the sweep to code-owned grants ('code') and
// deliberately excludes 'stripe'. A Stripe subscription's lifecycle (renewal,
// past_due grace, terminal cancel) is owned by the Stripe webhook path and
// Reconcile (#2033). Its local current_period_end can lag a delayed renewal
// webhook, which is why entitlements.LiveRowPredicate gives a Stripe row a
// 6-hour buffer past its period end; expiring a stripe row here would fire a
// premium->free downgrade/disconnect before Stripe has declared the
// subscription terminal. The redemption grant path (redemption/grants.go)
// likewise reads and writes only source='code' rows, so neither path ever
// writes a Stripe row.
func (s *ExpirySweeper) selectExpiredSubscriptions(ctx context.Context) ([]expiredSubscription, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, tier
		  FROM subscriptions
		 WHERE status IN ('active', 'trialing', 'past_due')
		   AND source = 'code'
		   AND current_period_end IS NOT NULL
		   AND current_period_end <= NOW()`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []expiredSubscription
	for rows.Next() {
		var e expiredSubscription
		if scanErr := rows.Scan(&e.id, &e.userID, &e.oldTier); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// expireOne flips a single row to 'expired' and, only if that flip actually took,
// resolves the post-expiry tier, bumps users.entitlement_version, and commits the
// transaction under the redemption path's user lock, then fires the tier-change
// notification post-commit so peer replicas and media-plane see committed state.
func (s *ExpirySweeper) expireOne(ctx context.Context, e expiredSubscription) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin expiry tx: %w", err)
	}
	// Rollback is a no-op after a successful Commit; on any early return it
	// discards the flip so the row stays live for the next sweep to retry.
	defer func() { _ = tx.Rollback() }()

	// Serialize with the redemption grant path (redemption/grants.go), which locks
	// the users row FOR UPDATE before it reads/writes the subscription. Taking the
	// SAME lock here means a concurrent code redemption that extends the period
	// cannot interleave between our flip, post-expiry tier resolution, and version
	// bump prior to commit (it would otherwise let us expire — and emit a spurious
	// premium→free downgrade for — a subscription the user just re-upped). The lock
	// order is identical (users row only), so it cannot deadlock with the
	// redemption path.
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, e.userID); err != nil {
		return fmt.Errorf("lock user for expiry: %w", err)
	}

	// Inspect any bundled boost slot belonging to this subscription while
	// holding the user lock. If assigned, lock the server row FOR SHARE before
	// mutating subscriptions/server_subscriptions to preserve canonical
	// users -> servers lock order.
	var (
		slotID           uuid.UUID
		assignedServerID uuid.NullUUID
		hasSlot          bool
		oldServerTier    string
		newServerTier    string
	)
	slotErr := tx.QueryRowContext(ctx, `
		SELECT id, assigned_server_id
		  FROM bundle_boost_slots
		 WHERE subscription_id = $1`, e.id).Scan(&slotID, &assignedServerID)
	switch {
	case errors.Is(slotErr, sql.ErrNoRows):
		hasSlot = false
	case slotErr != nil:
		return fmt.Errorf("read bundle boost slot for expiry: %w", slotErr)
	default:
		hasSlot = true
	}
	if hasSlot && assignedServerID.Valid {
		if _, err := tx.ExecContext(ctx, `SELECT 1 FROM servers WHERE id = $1 FOR SHARE`, assignedServerID.UUID); err != nil {
			return fmt.Errorf("lock boosted server for expiry: %w", err)
		}
		oldServerTier, err = entitlements.ResolveServerTierCheckedTx(ctx, tx, assignedServerID.UUID.String())
		if err != nil {
			return fmt.Errorf("resolve boosted server tier before expiry: %w", err)
		}
	}

	// Conditionally flip ONLY if still live AND still past period end. The status
	// predicate makes this idempotent (a concurrent sweep or restart that already
	// expired the row updates 0 rows). The current_period_end re-check, now under
	// the user lock, is authoritative: an extended (still-valid) subscription
	// updates 0 rows and is never expired.
	res, err := tx.ExecContext(ctx, `
		UPDATE subscriptions
		   SET status = 'expired', updated_at = NOW()
		 WHERE id = $1
		   AND status IN ('active', 'trialing', 'past_due')
		   AND source = 'code'
		   AND current_period_end IS NOT NULL
		   AND current_period_end <= NOW()`, e.id)
	if err != nil {
		return fmt.Errorf("flip subscription to expired: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if n == 0 {
		// Concurrent extend/flip won under the lock — nothing to expire or notify.
		return nil
	}

	if hasSlot && assignedServerID.Valid {
		newServerTier, err = detachExpiredBoostSlotTx(ctx, tx, slotID, assignedServerID.UUID, oldServerTier)
		if err != nil {
			return err
		}
	}

	// Resolve the post-expiry tier (normally free; premium under the self-hosted
	// short-circuit), bump users.entitlement_version, and commit BEFORE firing
	// OnTierChangeVersioned so peer replicas and media-plane resolvers never
	// observe an uncommitted status='active' row when handling the fan-out.
	// Post-commit notify failures are logged and do not abort the sweep.
	newTier, err := s.resolveNewTier(ctx, tx, e.userID)
	if err != nil {
		return fmt.Errorf("resolve tier after expiry: %w", err)
	}
	changeVersion, err := entitlements.BumpUserEntitlementVersionTx(ctx, tx, e.userID)
	if err != nil {
		return fmt.Errorf("bump entitlement version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit expiry: %w", err)
	}

	var notifyErr error
	if vc, ok := s.changer.(VersionedTierChanger); ok && changeVersion > 0 {
		notifyErr = vc.OnTierChangeVersioned(ctx, e.userID, e.oldTier, newTier, changeVersion)
	} else {
		notifyErr = s.changer.OnTierChange(ctx, e.userID, e.oldTier, newTier)
	}
	if notifyErr != nil {
		// Commit already succeeded; log and continue so subsequent rows still sweep.
		s.log.Warn("subscriptions: post-commit tier change notify failed", "error", notifyErr)
	}
	if !s.selfHosted && s.serverChanger != nil && hasSlot && assignedServerID.Valid && oldServerTier != newServerTier {
		if err := s.serverChanger.OnServerTierChange(ctx, assignedServerID.UUID, oldServerTier, newServerTier); err != nil {
			s.log.Warn("subscriptions: post-commit server tier change notify failed", "error", err)
		}
	}
	return nil
}

func detachExpiredBoostSlotTx(ctx context.Context, tx *sql.Tx, slotID, serverID uuid.UUID, oldServerTier string) (string, error) {
	if _, err := tx.ExecContext(ctx, `
		UPDATE bundle_boost_slots
		   SET assigned_server_id = NULL,
		       requested_by_user_id = NULL,
		       updated_at = NOW()
		 WHERE id = $1`, slotID); err != nil {
		return "", fmt.Errorf("clear expired bundle boost slot: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_subscriptions
		   SET server_id = NULL,
		       status = 'canceled',
		       updated_at = NOW()
		 WHERE bundle_slot_id = $1
		   AND source = 'bundle_slot'
		   AND status <> 'canceled'`, slotID); err != nil {
		return "", fmt.Errorf("cancel expired bundle server subscription: %w", err)
	}
	newServerTier, err := entitlements.ResolveServerTierCheckedTx(ctx, tx, serverID.String())
	if err != nil {
		return "", fmt.Errorf("resolve boosted server tier after expiry: %w", err)
	}
	if entitlements.ForServer(oldServerTier).AllowVanityInvite && !entitlements.ForServer(newServerTier).AllowVanityInvite {
		if _, err := tx.ExecContext(ctx, `
			UPDATE server_vanity_invites
			   SET grace_expires_at = NOW() + INTERVAL '30 days',
			       updated_at = NOW()
			 WHERE server_id = $1
			   AND slug IS NOT NULL
			   AND grace_expires_at IS NULL`, serverID); err != nil {
			return "", fmt.Errorf("start vanity grace after boost expiry: %w", err)
		}
	}
	return newServerTier, nil
}

// resolveNewTier returns the tier the user holds AFTER the expiring row was
// flipped. It mirrors entitlements.Cache.GetTier's deployment-mode branch: on a
// self-hosted instance every user is premium regardless of subscription rows, so
// short-circuit to TierPremium (an expired row there yields premium->premium, a
// no-op notification rather than a spurious downgrade/disconnect). On SaaS,
// DB-resolve the remaining live entitlement (normally none → free) inside the
// expiry transaction. A failed read is an error, not free: since migration
// 000179 a user can hold a live Stripe row beside the expiring code row, and a
// fail-closed free here would push free entitlements to, and disconnect, a
// paying user. The error rolls the flip back for the next sweep to retry.
func (s *ExpirySweeper) resolveNewTier(ctx context.Context, tx *sql.Tx, userID uuid.UUID) (string, error) {
	if s.selfHosted {
		return entitlements.TierPremium, nil
	}
	return s.resolveTier(ctx, tx, userID.String())
}

// ServerExpiryDeps bundles the optional server-axis cache and notifier used
// when detaching code-sourced bundle boost slots during expiry sweeps.
type ServerExpiryDeps struct {
	Cache    *entitlements.ServerCache
	Notifier entitlements.ServerTierNotifier
}

// StartExpirySweepWorker launches a goroutine that runs the expiry sweep once at
// startup (catching expiries that occurred while the process was down — the
// across-restart idempotency requirement) and then on a fixed interval. It stops
// cleanly when ctx is cancelled. Mirrors voice.StartTempGrantSweepWorker (the
// established background-job pattern); failures are logged, never fatal.
func StartExpirySweepWorker(
	ctx context.Context,
	db *sql.DB,
	log *logger.Logger,
	cache *entitlements.Cache,
	notifier entitlements.SessionNotifier,
	interval time.Duration,
) {
	StartExpirySweepWorkerWithServer(ctx, db, log, cache, notifier, ServerExpiryDeps{}, interval)
}

// StartExpirySweepWorkerWithServer launches the subscription-expiry sweeper
// with optional server-axis cache invalidation and broadcast for code-sourced
// bundle boost slots detached during expiry.
func StartExpirySweepWorkerWithServer(
	ctx context.Context,
	db *sql.DB,
	log *logger.Logger,
	cache *entitlements.Cache,
	notifier entitlements.SessionNotifier,
	serverDeps ServerExpiryDeps,
	interval time.Duration,
) {
	sweeper := NewExpirySweeper(db, log, cache, notifier)
	if serverDeps.Cache != nil || serverDeps.Notifier != nil {
		sweeper.SetServerTierChanger(serverTierChangeAdapter{cache: serverDeps.Cache, notifier: serverDeps.Notifier})
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		if n, err := sweeper.SweepExpired(ctx); err != nil {
			log.Warn("subscription expiry sweep: startup sweep failed", "error", err)
		} else if n > 0 {
			log.Info("subscription expiry sweep: startup", "expired", n)
		}
		for {
			select {
			case <-ctx.Done():
				log.Info("subscription expiry sweep worker stopped")
				return
			case <-ticker.C:
				if n, err := sweeper.SweepExpired(ctx); err != nil {
					log.Warn("subscription expiry sweep: sweep failed", "error", err)
				} else if n > 0 {
					log.Info("subscription expiry sweep: expired subscriptions", "expired", n)
				}
			}
		}
	}()
}
