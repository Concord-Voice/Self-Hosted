package billing

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const (
	afterburnerTierMach2 = PlanMach2
	afterburnerTierMach3 = PlanMach3

	afterburnerTargetMach2Cents         int64 = 1499
	afterburnerTargetMach3Cents         int64 = 3499
	afterburnerTargetMach2FoundersCents int64 = 749
	afterburnerTargetMach3FoundersCents int64 = 1749

	afterburnerMinPledgeRegularCents  int64 = 500
	afterburnerMinPledgeFoundersCents int64 = 250

	afterburnerStatePledging   = "pledging"
	afterburnerStateActivating = "activating"
	afterburnerStateActive     = "active"
	afterburnerStateDissolving = "dissolving"
	afterburnerStateDissolved  = "dissolved"
	afterburnerStateCanceled   = "canceled"

	afterburnerPledgeSetupPending    = "setup_pending"
	afterburnerPledgePledged         = "pledged"
	afterburnerPledgeQueuedNextCycle = "queued_next_cycle"
	afterburnerPledgeActive          = "active"
	afterburnerPledgeCanceling       = "canceling"
	afterburnerPledgeCanceled        = "canceled"
	afterburnerPledgeExpired         = "expired"
	afterburnerPledgePaymentFailed   = "payment_failed"

	afterburnerOutboxCreateSub           = "create_sub"
	afterburnerOutboxCancelSubNow        = "cancel_sub_now"
	afterburnerOutboxCancelSubAtCycleEnd = "cancel_sub_at_period_end"
	afterburnerOutboxRefundAndCancel     = "refund_and_cancel"

	afterburnerErrDisabled        = "afterburner_disabled"
	afterburnerErrForbidden       = "insufficient_permissions"
	afterburnerErrActiveSub       = "active_subscription_exists"
	afterburnerErrPoolExists      = "afterburner_pool_exists"
	afterburnerErrPoolNotFound    = "afterburner_pool_not_found"
	afterburnerErrNotPledgeable   = "pool_not_pledgeable"
	afterburnerErrInvalidTier     = "invalid_tier"
	afterburnerErrInvalidPledge   = "invalid_pledge_amount"
	afterburnerErrAlreadyPledged  = "already_pledged"
	afterburnerErrPledgeNotFound  = "pledge_not_found"
	afterburnerErrPoolClosed      = "pool_not_open"
	afterburnerErrInvalidServerID = "invalid_server_id"
	afterburnerErrInvalidPoolID   = "invalid_pool_id"
)

// AfterburnerNotifier pushes an afterburner_pool_updated event (IDs and state
// only) to every client subscribed to serverID.
type AfterburnerNotifier interface {
	NotifyAfterburnerPoolUpdated(ctx context.Context, serverID, poolID uuid.UUID, state string) bool
}

// GrossChargeCents computes the smallest integer-cent gross charge G such that
// G - (roundHalfUp(G * 29 / 1000) + 30) >= netCents, passing through Stripe's
// 2.9% + $0.30 US card fee per contributor without going margin-negative.
func GrossChargeCents(netCents int64) int64 {
	if netCents <= 0 {
		return 0
	}
	g := ((netCents+30)*1000 - 500) / 971
	if g < netCents+30 {
		g = netCents + 30
	}
	for g-((g*29+500)/1000+30) < netCents {
		g++
	}
	return g
}

func afterburnerTargetNetCents(tier string, founders bool) (int64, bool) {
	switch tier {
	case afterburnerTierMach2:
		if founders {
			return afterburnerTargetMach2FoundersCents, true
		}
		return afterburnerTargetMach2Cents, true
	case afterburnerTierMach3:
		if founders {
			return afterburnerTargetMach3FoundersCents, true
		}
		return afterburnerTargetMach3Cents, true
	default:
		return 0, false
	}
}

func afterburnerMinPledgeCents(founders bool) int64 {
	if founders {
		return afterburnerMinPledgeFoundersCents
	}
	return afterburnerMinPledgeRegularCents
}

func (s *Service) lockAfterburnerPool(ctx context.Context, poolID uuid.UUID) (*sql.Conn, error) {
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return nil, withStage("lock_pool_conn", fmt.Errorf("billing: afterburner: acquire conn: %w", err))
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtextextended('concord.afterburner_pool:' || $1, 0))`, poolID.String()); err != nil {
		discardConn(conn)
		return nil, withStage("lock_pool", fmt.Errorf("billing: afterburner: advisory lock: %w", err))
	}
	return conn, nil
}

func unlockAfterburnerPool(conn *sql.Conn, poolID uuid.UUID) {
	if conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var released bool
	err := conn.QueryRowContext(ctx, `SELECT pg_advisory_unlock(hashtextextended('concord.afterburner_pool:' || $1, 0))`, poolID.String()).Scan(&released)
	if err != nil || !released {
		discardConn(conn)
		return
	}
	_ = conn.Close()
}

func (s *Service) notifyAfterburnerPoolUpdated(ctx context.Context, serverID, poolID uuid.UUID, state string) {
	if s.Afterburner == nil {
		return
	}
	notifyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tierNotificationTimeout)
	defer cancel()
	if !s.Afterburner.NotifyAfterburnerPoolUpdated(notifyCtx, serverID, poolID, state) && s.Log != nil {
		s.Log.Warn("billing: afterburner pool update push was not enqueued", "pool_state", state)
	}
}
