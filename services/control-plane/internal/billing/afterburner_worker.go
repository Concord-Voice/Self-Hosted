package billing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/stripe/stripe-go/v87"
)

const (
	afterburnerCycleInterval = 5 * time.Minute

	claimAfterburnerOutboxSQL = `
		UPDATE afterburner_stripe_outbox
		SET leased_until = NOW() + make_interval(secs => $1),
		    updated_at = NOW()
		WHERE id IN (
			SELECT id FROM afterburner_stripe_outbox
			WHERE completed_at IS NULL
			  AND next_attempt_at <= NOW()
			  AND (leased_until IS NULL OR leased_until <= NOW())
			ORDER BY next_attempt_at
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		RETURNING id, pool_id, pledge_id, action, idempotency_key, attempts`

	completeAfterburnerOutboxSQL = `
		UPDATE afterburner_stripe_outbox
		SET completed_at = NOW(), leased_until = NULL, updated_at = NOW()
		WHERE id = $1`

	failAfterburnerOutboxSQL = `
		UPDATE afterburner_stripe_outbox
		SET attempts = attempts + 1,
		    next_attempt_at = NOW() + make_interval(secs => $2),
		    leased_until = NULL,
		    last_error_class = $3,
		    updated_at = NOW()
		WHERE id = $1`
)

type afterburnerOutboxRow struct {
	id             uuid.UUID
	poolID         uuid.UUID
	pledgeID       uuid.UUID
	action         string
	idempotencyKey string
	attempts       int
}

type afterburnerOutboxCtx struct {
	serverID       uuid.UUID
	userID         uuid.NullUUID
	targetTier     string
	targetNetCents int64
	poolState      string
	dissolveAtEnd  bool
	anchor         sql.NullTime
	cycleEnd       sql.NullTime
	pledgeState    string
	pledgeNetCents int64
	grossCents     int64
	customerID     sql.NullString
	pmID           sql.NullString
	subID          sql.NullString
	latestInvID    sql.NullString
}

// RunAfterburnerWorker evaluates due Afterburner cycle rollovers and
// dissolutions on a 5-minute cadence until ctx is canceled.
func (s *Service) RunAfterburnerWorker(ctx context.Context) {
	runTicker(ctx, afterburnerCycleInterval, func(ctx context.Context) {
		updated, err := s.EvaluateAfterburnerCycles(ctx)
		switch {
		case err != nil && ctx.Err() == nil && s.Log != nil:
			s.Log.Warn("billing: afterburner cycle rollover pass failed",
				logKeyErrorClass, errorClass(err), logKeyStage, errorStage(err))
		case updated > 0 && s.Log != nil:
			s.Log.Info("billing: evaluated afterburner pool cycles", "updated", updated)
		}
	})
}

// ProcessAfterburnerOutbox claims up to outboxBatch due Afterburner outbox rows
// and executes their Stripe mutations with no SQL transaction held across HTTP.
func (s *Service) ProcessAfterburnerOutbox(ctx context.Context) (processed int, err error) {
	rows, err := s.claimAfterburnerOutbox(ctx)
	if err != nil {
		return 0, err
	}
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return processed, err
		}
		if s.processAfterburnerOutboxRow(ctx, row) {
			processed++
		}
	}
	return processed, nil
}

func (s *Service) claimAfterburnerOutbox(ctx context.Context) ([]afterburnerOutboxRow, error) {
	rows, err := s.DB.QueryContext(ctx, claimAfterburnerOutboxSQL, int(outboxLease/time.Second), outboxBatch)
	if err != nil {
		return nil, withStage("claim_afterburner_outbox", fmt.Errorf("billing: afterburner outbox: claim: %w", err))
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && s.Log != nil {
			s.Log.Warn("billing: close afterburner outbox rows failed", logKeyErrorClass, errorClass(closeErr))
		}
	}()

	var out []afterburnerOutboxRow
	for rows.Next() {
		var r afterburnerOutboxRow
		if scanErr := rows.Scan(&r.id, &r.poolID, &r.pledgeID, &r.action, &r.idempotencyKey, &r.attempts); scanErr != nil {
			return nil, withStage("claim_afterburner_outbox", fmt.Errorf("billing: afterburner outbox: scan: %w", scanErr))
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, withStage("claim_afterburner_outbox", fmt.Errorf("billing: afterburner outbox: iterate: %w", err))
	}
	return out, nil
}

func (s *Service) processAfterburnerOutboxRow(ctx context.Context, row afterburnerOutboxRow) bool {
	var err error
	switch row.action {
	case afterburnerOutboxCreateSub:
		err = s.processAfterburnerCreateSub(ctx, row)
	case afterburnerOutboxCancelSubNow:
		err = s.processAfterburnerCancelSubNow(ctx, row)
	case afterburnerOutboxCancelSubAtCycleEnd:
		err = s.processAfterburnerCancelSubAtEnd(ctx, row)
	case afterburnerOutboxRefundAndCancel:
		err = s.processAfterburnerRefundAndCancel(ctx, row)
	default:
		if s.Log != nil {
			s.Log.Warn("billing: unknown afterburner outbox action", "action", row.action)
		}
		return s.completeAfterburnerOutboxRow(ctx, row.id) == nil
	}
	if err == nil {
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	s.recordAfterburnerOutboxFailure(ctx, row, err)
	return false
}

func (s *Service) completeAfterburnerOutboxRow(ctx context.Context, rowID uuid.UUID) error {
	if _, err := s.DB.ExecContext(ctx, completeAfterburnerOutboxSQL, rowID); err != nil {
		if s.Log != nil {
			s.Log.Warn("billing: complete afterburner outbox row failed", logKeyErrorClass, errorClass(err))
		}
		return err
	}
	return nil
}

func (s *Service) recordAfterburnerOutboxFailure(ctx context.Context, row afterburnerOutboxRow, err error) {
	cls := boundString(errorClass(err), 64)
	delay := int(outboxBackoff(row.attempts) / time.Second)
	if _, dbErr := s.DB.ExecContext(ctx, failAfterburnerOutboxSQL, row.id, delay, cls); dbErr != nil && s.Log != nil {
		s.Log.Warn("billing: record afterburner outbox failure failed", logKeyErrorClass, errorClass(dbErr))
	}
}

func (s *Service) loadAfterburnerOutboxContext(ctx context.Context, poolID, pledgeID uuid.UUID) (afterburnerOutboxCtx, bool, error) {
	var info afterburnerOutboxCtx
	err := s.DB.QueryRowContext(ctx, `
		SELECT p.server_id, pl.user_id, p.target_tier, p.target_net_cents, p.state, p.dissolve_at_cycle_end,
		       p.billing_cycle_anchor, p.current_cycle_end,
		       pl.state, pl.pledge_net_cents, pl.charge_gross_cents,
		       pl.stripe_customer_id, pl.stripe_payment_method_id, pl.stripe_subscription_id, pl.stripe_latest_invoice_id
		FROM afterburner_pools p
		JOIN afterburner_pledges pl ON pl.pool_id = p.id
		WHERE p.id = $1 AND pl.id = $2
	`, poolID, pledgeID).Scan(
		&info.serverID, &info.userID, &info.targetTier, &info.targetNetCents, &info.poolState, &info.dissolveAtEnd,
		&info.anchor, &info.cycleEnd,
		&info.pledgeState, &info.pledgeNetCents, &info.grossCents,
		&info.customerID, &info.pmID, &info.subID, &info.latestInvID,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return afterburnerOutboxCtx{}, false, nil
	}
	if err != nil {
		return afterburnerOutboxCtx{}, false, err
	}
	return info, true, nil
}

func (s *Service) resolveAfterburnerProductID(ctx context.Context, tier string) (string, error) {
	var planKey string
	switch tier {
	case afterburnerTierMach2:
		planKey = ProductAfterburnerMach2
	case afterburnerTierMach3:
		planKey = ProductAfterburnerMach3
	default:
		return "", fmt.Errorf("billing: afterburner: unknown tier %q", tier)
	}

	s.afterburnerProductsMu.Lock()
	if s.afterburnerProducts != nil {
		if id := s.afterburnerProducts[planKey]; id != "" {
			s.afterburnerProductsMu.Unlock()
			return id, nil
		}
	}
	s.afterburnerProductsMu.Unlock()

	products, err := findProducts(ctx, s.Stripe)
	if err != nil {
		return "", withStage("list_products", err)
	}
	s.afterburnerProductsMu.Lock()
	if s.afterburnerProducts == nil {
		s.afterburnerProducts = make(map[string]string, 2)
	}
	for k, p := range products {
		if p != nil && p.ID != "" {
			s.afterburnerProducts[k] = p.ID
		}
	}
	id := s.afterburnerProducts[planKey]
	s.afterburnerProductsMu.Unlock()
	if id == "" {
		return "", fmt.Errorf("billing: afterburner: catalog product %q not found in Stripe", planKey)
	}
	return id, nil
}

func shouldSkipAfterburnerCreateSub(info afterburnerOutboxCtx) bool {
	if info.subID.Valid && info.subID.String != "" {
		return true
	}
	if info.poolState != afterburnerStateActivating && info.poolState != afterburnerStateActive {
		return true
	}
	return info.pledgeState != afterburnerPledgePledged && info.pledgeState != afterburnerPledgeQueuedNextCycle
}

func (s *Service) buildAfterburnerSubParams(row afterburnerOutboxRow, info afterburnerOutboxCtx, prodID string) *stripe.SubscriptionCreateParams {
	md := map[string]string{
		metadataKeyKind:                kindAfterburner,
		metadataKeyEnv:                 s.Environment,
		metadataKeyServerID:            info.serverID.String(),
		metadataKeyAfterburnerPoolID:   row.poolID.String(),
		metadataKeyAfterburnerPledgeID: row.pledgeID.String(),
	}
	if info.userID.Valid {
		md[metadataKeyUserID] = info.userID.UUID.String()
	}
	params := &stripe.SubscriptionCreateParams{
		Customer:             stripe.String(info.customerID.String),
		DefaultPaymentMethod: stripe.String(info.pmID.String),
		OffSession:           stripe.Bool(true),
		ProrationBehavior:    stripe.String("none"),
		Metadata:             md,
		Items: []*stripe.SubscriptionCreateItemParams{{
			Quantity: stripe.Int64(1),
			PriceData: &stripe.SubscriptionCreateItemPriceDataParams{
				Currency:   stripe.String(catalogCurrency),
				Product:    stripe.String(prodID),
				UnitAmount: stripe.Int64(info.grossCents),
				Recurring:  &stripe.SubscriptionCreateItemPriceDataRecurringParams{Interval: stripe.String("month")},
			},
		}},
	}
	params.AddExpand("latest_invoice.payments")
	params.SetIdempotencyKey(row.idempotencyKey)

	if info.poolState == afterburnerStateActive && info.pledgeState == afterburnerPledgeQueuedNextCycle {
		if strings.HasPrefix(row.idempotencyKey, "ab:rollover_sub:") {
			// The rollover already advanced cycleEnd, so this subscription funds the
			// cycle in progress. Send no future billing_cycle_anchor: with
			// proration_behavior=none Stripe makes the time before the anchor free.
			// Without one, Stripe charges the full first month at creation. The renewal
			// date normally trails the pool's cycle end by the rollover delay. For a
			// cycle ending on the 29th to 31st it can fall before it, because AddDate
			// overflows a short month and Stripe uses that month's last day.
			params.PaymentBehavior = stripe.String("error_if_incomplete")
			return params
		}
		params.PaymentBehavior = stripe.String("default_incomplete")
		if info.cycleEnd.Valid && info.cycleEnd.Time.After(s.now()) {
			params.TrialEnd = stripe.Int64(info.cycleEnd.Time.Unix())
		}
		return params
	}
	params.PaymentBehavior = stripe.String("error_if_incomplete")
	if info.anchor.Valid && info.anchor.Time.After(s.now()) {
		params.BillingCycleAnchor = stripe.Int64(info.anchor.Time.Unix())
	}
	return params
}

func (s *Service) processAfterburnerCreateSub(ctx context.Context, row afterburnerOutboxRow) error {
	info, found, err := s.loadAfterburnerOutboxContext(ctx, row.poolID, row.pledgeID)
	if err != nil {
		return err
	}
	if !found || shouldSkipAfterburnerCreateSub(info) || !info.customerID.Valid || !info.pmID.Valid {
		if found && info.poolState == afterburnerStateActivating {
			return s.reconcileActivatingCohortAfterSkip(ctx, row.id, row.poolID, info.serverID)
		}
		return s.completeAfterburnerOutboxRow(ctx, row.id)
	}
	prodID, err := s.resolveAfterburnerProductID(ctx, info.targetTier)
	if err != nil {
		return err
	}
	sub, err := s.Stripe.V1Subscriptions.Create(ctx, s.buildAfterburnerSubParams(row, info, prodID))
	if err != nil {
		if isAfterburnerPaymentFailure(err) {
			return s.handleAfterburnerCohortFailure(ctx, row, info)
		}
		return withStage("create_afterburner_sub", err)
	}
	return s.completeAfterburnerCreateSub(ctx, row, info, sub)
}

func (s *Service) reconcileActivatingCohortAfterSkip(ctx context.Context, rowID, poolID, serverID uuid.UUID) error {
	conn, err := s.lockAfterburnerPool(ctx, poolID)
	if err != nil {
		return err
	}
	defer unlockAfterburnerPool(conn, poolID)

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, completeAfterburnerOutboxSQL, rowID); err != nil {
		return err
	}

	var poolState string
	var targetNet int64
	err = tx.QueryRowContext(ctx, `
		SELECT state, target_net_cents FROM afterburner_pools WHERE id = $1 FOR UPDATE
	`, poolID).Scan(&poolState, &targetNet)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && poolState != afterburnerStateActivating) {
		return tx.Commit()
	}
	if err != nil {
		return err
	}

	reverted, promoted, beforeTier, afterTier, err := s.reconcileActivatingCohortTx(ctx, tx, poolID, serverID, targetNet, nil)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if reverted {
		s.notifyAfterburnerPoolUpdated(ctx, serverID, poolID, afterburnerStatePledging)
	} else if promoted {
		s.notifyAfterburnerTierAndPool(ctx, serverID, poolID, beforeTier, afterTier, afterburnerStateActive)
	}
	return nil
}

func (s *Service) reconcileActivatingCohortTx(
	ctx context.Context,
	tx *sql.Tx,
	poolID, serverID uuid.UUID,
	targetNet int64,
	sub *stripe.Subscription,
) (reverted, promoted bool, beforeTier, afterTier string, err error) {
	var remainingNet int64
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(pledge_net_cents), 0)
		FROM afterburner_pledges
		WHERE pool_id = $1 AND state IN ('pledged', 'active')
	`, poolID).Scan(&remainingNet); err != nil {
		return false, false, "", "", err
	}
	if remainingNet < targetNet {
		if err := revertActivatingCohortTx(ctx, tx, poolID); err != nil {
			return false, false, "", "", err
		}
		return true, false, "", "", nil
	}
	promoted, beforeTier, afterTier, err = s.maybePromoteAfterburnerPoolTx(ctx, tx, poolID, afterburnerOutboxCtx{serverID: serverID}, sub)
	return false, promoted, beforeTier, afterTier, err
}

func isAfterburnerPaymentFailure(err error) bool {
	var se *stripe.Error
	if !errors.As(err, &se) {
		return false
	}
	if se.HTTPStatusCode == http.StatusTooManyRequests || se.Code == stripe.ErrorCodeRateLimit {
		return false
	}
	return se.Type == stripe.ErrorTypeCard || se.HTTPStatusCode == http.StatusPaymentRequired
}

func isAfterburnerSubPaidOrTrialing(sub *stripe.Subscription) bool {
	if sub == nil {
		return false
	}
	return sub.Status == stripe.SubscriptionStatusActive || sub.Status == stripe.SubscriptionStatusTrialing
}

func isActivatablePledgeState(poolState, pledgeState string, dissolveAtEnd bool) bool {
	return (poolState == afterburnerStateActivating && pledgeState == afterburnerPledgePledged) ||
		(poolState == afterburnerStateActive && !dissolveAtEnd && pledgeState == afterburnerPledgeQueuedNextCycle)
}

func (s *Service) completeAfterburnerCreateSub(ctx context.Context, row afterburnerOutboxRow, info afterburnerOutboxCtx, sub *stripe.Subscription) error {
	conn, err := s.lockAfterburnerPool(ctx, row.poolID)
	if err != nil {
		return err
	}
	defer unlockAfterburnerPool(conn, row.poolID)

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Lock afterburner_pools before afterburner_pledges to preserve canonical lock order.
	var poolState string
	var dissolveAtEnd bool
	if err := tx.QueryRowContext(ctx, `
		SELECT state, dissolve_at_cycle_end FROM afterburner_pools WHERE id = $1 FOR UPDATE
	`, row.poolID).Scan(&poolState, &dissolveAtEnd); err != nil {
		return err
	}
	var pledgeState string
	if err := tx.QueryRowContext(ctx, `
		SELECT state FROM afterburner_pledges WHERE id = $1 AND pool_id = $2 FOR UPDATE
	`, row.pledgeID, row.poolID).Scan(&pledgeState); err != nil {
		return err
	}

	var latestInv sql.NullString
	if sub.LatestInvoice != nil && sub.LatestInvoice.ID != "" {
		latestInv = sql.NullString{String: sub.LatestInvoice.ID, Valid: true}
	}
	if !isActivatablePledgeState(poolState, pledgeState, dissolveAtEnd) || !isAfterburnerSubPaidOrTrialing(sub) {
		return s.handleStaleOrIncompleteCreateSubTx(ctx, tx, row, info, poolState, sub, latestInv)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET state = 'active',
		    stripe_subscription_id = $2,
		    stripe_latest_invoice_id = COALESCE($3, stripe_latest_invoice_id),
		    updated_at = NOW()
		WHERE id = $1
	`, row.pledgeID, sub.ID, latestInv); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, completeAfterburnerOutboxSQL, row.id); err != nil {
		return err
	}

	promoted, beforeTier, afterTier, err := s.maybePromoteAfterburnerPoolTx(ctx, tx, row.poolID, info, sub)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if promoted {
		s.notifyAfterburnerTierAndPool(ctx, info.serverID, row.poolID, beforeTier, afterTier, afterburnerStateActive)
	}
	return nil
}

func (s *Service) handleStaleOrIncompleteCreateSubTx(
	ctx context.Context,
	tx *sql.Tx,
	row afterburnerOutboxRow,
	info afterburnerOutboxCtx,
	poolState string,
	sub *stripe.Subscription,
	latestInv sql.NullString,
) error {
	paidOrTrialing := isAfterburnerSubPaidOrTrialing(sub)
	if !paidOrTrialing && (poolState == afterburnerStateActivating || poolState == afterburnerStateActive) {
		if _, err := tx.ExecContext(ctx, `
			UPDATE afterburner_pledges
			SET state = CASE WHEN state = 'canceled' THEN 'canceled' ELSE 'payment_failed' END,
			    stripe_subscription_id = COALESCE(stripe_subscription_id, $2),
			    stripe_latest_invoice_id = COALESCE(stripe_latest_invoice_id, $3),
			    updated_at = NOW()
			WHERE id = $1
		`, row.pledgeID, sub.ID, latestInv); err != nil {
			return err
		}
	} else if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET stripe_subscription_id = COALESCE(stripe_subscription_id, $2),
		    stripe_latest_invoice_id = COALESCE(stripe_latest_invoice_id, $3),
		    updated_at = NOW()
		WHERE id = $1
	`, row.pledgeID, sub.ID, latestInv); err != nil {
		return err
	}

	action := afterburnerOutboxCancelSubNow
	if paidOrTrialing && (latestInv.Valid || sub.Status == stripe.SubscriptionStatusActive) {
		action = afterburnerOutboxRefundAndCancel
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (idempotency_key) DO NOTHING
	`, row.poolID, row.pledgeID, action, "ab:inflight_rev:"+row.poolID.String()+":"+row.pledgeID.String()+":"+sub.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, completeAfterburnerOutboxSQL, row.id); err != nil {
		return err
	}

	var reverted, promoted bool
	var beforeTier, afterTier string
	if poolState == afterburnerStateActivating {
		var recErr error
		reverted, promoted, beforeTier, afterTier, recErr = s.reconcileActivatingCohortTx(ctx, tx, row.poolID, info.serverID, info.targetNetCents, sub)
		if recErr != nil {
			return recErr
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if reverted {
		s.notifyAfterburnerPoolUpdated(ctx, info.serverID, row.poolID, afterburnerStatePledging)
	} else if promoted {
		s.notifyAfterburnerTierAndPool(ctx, info.serverID, row.poolID, beforeTier, afterTier, afterburnerStateActive)
	}
	return nil
}

func (s *Service) maybePromoteAfterburnerPoolTx(
	ctx context.Context,
	tx *sql.Tx,
	poolID uuid.UUID,
	info afterburnerOutboxCtx,
	sub *stripe.Subscription,
) (promoted bool, beforeTier, afterTier string, err error) {
	var poolState string
	var targetNet int64
	var targetTier string
	if err := tx.QueryRowContext(ctx, `
		SELECT state, target_net_cents, target_tier
		FROM afterburner_pools WHERE id = $1 FOR UPDATE
	`, poolID).Scan(&poolState, &targetNet, &targetTier); err != nil {
		return false, "", "", err
	}
	if poolState != afterburnerStateActivating {
		return false, "", "", nil
	}

	var activeNet int64
	var pendingPledged int
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(pledge_net_cents) FILTER (WHERE state = 'active'), 0),
		       COUNT(*) FILTER (WHERE state = 'pledged')
		FROM afterburner_pledges WHERE pool_id = $1
	`, poolID).Scan(&activeNet, &pendingPledged); err != nil {
		return false, "", "", err
	}
	if pendingPledged > 0 || activeNet < targetNet {
		return false, "", "", nil
	}

	cycleStart, cycleEnd := resolveCycleBounds(s.now(), sub)
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pools
		SET state = 'active',
		    current_cycle_start = $2,
		    current_cycle_end = $3,
		    dissolve_reason = NULL,
		    updated_at = NOW()
		WHERE id = $1 AND state = 'activating'
	`, poolID, cycleStart, cycleEnd); err != nil {
		return false, "", "", err
	}
	beforeTier, err = resolveServerTierTx(ctx, tx, info.serverID)
	if err != nil {
		return false, "", "", err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO server_subscriptions
			(server_id, tier, status, source, afterburner_pool_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'active', 'afterburner', $3, $4, $5)
		ON CONFLICT (afterburner_pool_id) WHERE afterburner_pool_id IS NOT NULL AND status IN ('active', 'trialing', 'past_due')
		DO UPDATE SET tier = EXCLUDED.tier, status = 'active', current_period_start = EXCLUDED.current_period_start, current_period_end = EXCLUDED.current_period_end, updated_at = NOW()
	`, info.serverID, targetTier, poolID, cycleStart, cycleEnd); err != nil {
		return false, "", "", err
	}
	afterTier, err = resolveServerTierTx(ctx, tx, info.serverID)
	if err != nil {
		return false, "", "", err
	}
	if err := syncVanityInviteGraceTx(ctx, tx, info.serverID, beforeTier, afterTier); err != nil {
		return false, "", "", err
	}
	return true, beforeTier, afterTier, nil
}

func resolveCycleBounds(now time.Time, sub *stripe.Subscription) (start, end time.Time) {
	start = now.UTC()
	end = start.AddDate(0, 1, 0)
	if sub != nil && sub.Items != nil && len(sub.Items.Data) > 0 && sub.Items.Data[0] != nil {
		item := sub.Items.Data[0]
		if item.CurrentPeriodStart > 0 {
			start = time.Unix(item.CurrentPeriodStart, 0).UTC()
		}
		if item.CurrentPeriodEnd > 0 {
			end = time.Unix(item.CurrentPeriodEnd, 0).UTC()
		}
	}
	return start, end
}

func (s *Service) handleAfterburnerCohortFailure(ctx context.Context, row afterburnerOutboxRow, info afterburnerOutboxCtx) error {
	conn, err := s.lockAfterburnerPool(ctx, row.poolID)
	if err != nil {
		return err
	}
	defer unlockAfterburnerPool(conn, row.poolID)

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Lock afterburner_pools before afterburner_pledges to preserve canonical lock order.
	var poolState string
	var targetNet int64
	if err := tx.QueryRowContext(ctx, `
		SELECT state, target_net_cents FROM afterburner_pools WHERE id = $1 FOR UPDATE
	`, row.poolID).Scan(&poolState, &targetNet); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, completeAfterburnerOutboxSQL, row.id); err != nil {
		return err
	}
	if poolState != afterburnerStateActivating && poolState != afterburnerStateActive {
		return tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET state = 'payment_failed', updated_at = NOW()
		WHERE id = $1 AND state <> 'canceled'
	`, row.pledgeID); err != nil {
		return err
	}
	if poolState != afterburnerStateActivating {
		return tx.Commit()
	}

	var remainingNet int64
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(pledge_net_cents), 0)
		FROM afterburner_pledges
		WHERE pool_id = $1 AND state IN ('pledged', 'active')
	`, row.poolID).Scan(&remainingNet); err != nil {
		return err
	}
	if remainingNet >= targetNet {
		return tx.Commit()
	}

	if err := revertActivatingCohortTx(ctx, tx, row.poolID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.notifyAfterburnerPoolUpdated(ctx, info.serverID, row.poolID, afterburnerStatePledging)
	return nil
}

func revertActivatingCohortTx(ctx context.Context, tx *sql.Tx, poolID uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		SELECT pool_id, id, 'refund_and_cancel', 'ab:refund_cancel:' || pool_id::text || ':' || id::text
		FROM afterburner_pledges
		WHERE pool_id = $1 AND state = 'active' AND stripe_subscription_id IS NOT NULL
		ON CONFLICT (idempotency_key) DO NOTHING
	`, poolID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET state = 'canceled', updated_at = NOW()
		WHERE pool_id = $1 AND state = 'active'
	`, poolID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_stripe_outbox
		SET completed_at = NOW(),
		    leased_until = NULL,
		    idempotency_key = LEFT(idempotency_key || ':rev:' || id::text, 128),
		    updated_at = NOW()
		WHERE pool_id = $1 AND action = 'create_sub' AND completed_at IS NULL
	`, poolID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pools
		SET state = 'pledging', billing_cycle_anchor = NULL, dissolve_reason = 'activation_failed', updated_at = NOW()
		WHERE id = $1 AND state = 'activating'
	`, poolID)
	return err
}

func (s *Service) processAfterburnerCancelSubNow(ctx context.Context, row afterburnerOutboxRow) error {
	info, found, err := s.loadAfterburnerOutboxContext(ctx, row.poolID, row.pledgeID)
	if err != nil {
		return err
	}
	if !found || !info.subID.Valid || info.subID.String == "" {
		return s.completeAfterburnerOutboxRow(ctx, row.id)
	}
	if err := s.cancelStripeSubNow(ctx, info.subID.String, "ab:cancel_now:"+row.idempotencyKey); err != nil {
		return err
	}
	if _, err := s.DB.ExecContext(ctx, `
		UPDATE afterburner_pledges SET state = 'canceled', updated_at = NOW() WHERE id = $1
	`, row.pledgeID); err != nil {
		return err
	}
	return s.completeAfterburnerOutboxRow(ctx, row.id)
}

func (s *Service) processAfterburnerCancelSubAtEnd(ctx context.Context, row afterburnerOutboxRow) error {
	info, found, err := s.loadAfterburnerOutboxContext(ctx, row.poolID, row.pledgeID)
	if err != nil {
		return err
	}
	if !found || !info.subID.Valid || info.subID.String == "" {
		return s.completeAfterburnerOutboxRow(ctx, row.id)
	}
	params := &stripe.SubscriptionUpdateParams{CancelAtPeriodEnd: stripe.Bool(true)}
	params.SetIdempotencyKey("ab:cancel_end:" + row.idempotencyKey)
	_, err = s.Stripe.V1Subscriptions.Update(ctx, info.subID.String, params)
	if err != nil && !isSubscriptionAlreadyEndedOrMissing(ctx, s.Stripe, info.subID.String, err) {
		return withStage("cancel_afterburner_sub_at_end", err)
	}
	return s.completeAfterburnerOutboxRow(ctx, row.id)
}

func (s *Service) processAfterburnerRefundAndCancel(ctx context.Context, row afterburnerOutboxRow) error {
	info, found, err := s.loadAfterburnerOutboxContext(ctx, row.poolID, row.pledgeID)
	if err != nil {
		return err
	}
	if !found {
		return s.completeAfterburnerOutboxRow(ctx, row.id)
	}
	if info.latestInvID.Valid && info.latestInvID.String != "" {
		if err := s.refundInvoicePayment(ctx, info.latestInvID.String, "ab:refund:"+row.idempotencyKey); err != nil {
			return err
		}
	}
	if info.subID.Valid && info.subID.String != "" {
		if err := s.cancelStripeSubNow(ctx, info.subID.String, "ab:refund_cancel_sub:"+row.idempotencyKey); err != nil {
			return err
		}
	}
	if _, err := s.DB.ExecContext(ctx, `
		UPDATE afterburner_pledges SET state = 'canceled', updated_at = NOW() WHERE id = $1
	`, row.pledgeID); err != nil {
		return err
	}
	return s.completeAfterburnerOutboxRow(ctx, row.id)
}

func (s *Service) refundInvoicePayment(ctx context.Context, invoiceID, idempotencyKey string) error {
	params := &stripe.InvoiceRetrieveParams{}
	params.AddExpand("payments")
	inv, err := s.Stripe.V1Invoices.Retrieve(ctx, invoiceID, params)
	if err != nil {
		if isResourceMissing(err) {
			return nil
		}
		return withStage("retrieve_afterburner_invoice", err)
	}
	piID, chargeID := extractInvoicePaymentTarget(inv)
	if piID == "" && chargeID == "" {
		return nil
	}
	refParams := &stripe.RefundCreateParams{}
	if piID != "" {
		refParams.PaymentIntent = stripe.String(piID)
	} else {
		refParams.Charge = stripe.String(chargeID)
	}
	refParams.SetIdempotencyKey(idempotencyKey)
	if _, err := s.Stripe.V1Refunds.Create(ctx, refParams); err != nil {
		var se *stripe.Error
		if errors.As(err, &se) && se.Code == stripe.ErrorCodeChargeAlreadyRefunded {
			return nil
		}
		return withStage("refund_afterburner_invoice", err)
	}
	return nil
}

func extractInvoicePaymentTarget(inv *stripe.Invoice) (piID, chargeID string) {
	if inv == nil || inv.Payments == nil {
		return "", ""
	}
	for _, p := range inv.Payments.Data {
		if p == nil || p.Status != "paid" || p.Payment == nil {
			continue
		}
		if p.Payment.PaymentIntent != nil && p.Payment.PaymentIntent.ID != "" {
			return p.Payment.PaymentIntent.ID, ""
		}
		if p.Payment.Charge != nil && p.Payment.Charge.ID != "" {
			return "", p.Payment.Charge.ID
		}
	}
	return "", ""
}

func (s *Service) cancelStripeSubNow(ctx context.Context, subID, idempotencyKey string) error {
	params := &stripe.SubscriptionCancelParams{}
	params.SetIdempotencyKey(idempotencyKey)
	_, err := s.Stripe.V1Subscriptions.Cancel(ctx, subID, params)
	if err == nil || isSubscriptionAlreadyEndedOrMissing(ctx, s.Stripe, subID, err) {
		return nil
	}
	return withStage("cancel_afterburner_sub_now", err)
}

func isSubscriptionAlreadyEndedOrMissing(ctx context.Context, client *stripe.Client, subID string, err error) bool {
	if isResourceMissing(err) {
		return true
	}
	var se *stripe.Error
	if !errors.As(err, &se) || se.Type != stripe.ErrorTypeInvalidRequest {
		return false
	}
	sub, retErr := client.V1Subscriptions.Retrieve(ctx, subID, nil)
	return isResourceMissing(retErr) || (retErr == nil && sub != nil && sub.Status == stripe.SubscriptionStatusCanceled)
}

// EvaluateAfterburnerCycles evaluates active pools whose cycle has ended (or is
// scheduled to dissolve at cycle end) and either dissolves or renews them.
func (s *Service) EvaluateAfterburnerCycles(ctx context.Context) (updated int, err error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id FROM afterburner_pools
		WHERE state = 'active'
		  AND current_cycle_end IS NOT NULL
		  AND (
			(dissolve_at_cycle_end = TRUE AND current_cycle_end <= $1)
			OR current_cycle_end <= $1 - INTERVAL '6 hours'
		  )
		ORDER BY current_cycle_end
		LIMIT $2
	`, s.now().UTC(), outboxBatch)
	if err != nil {
		return 0, withStage("query_afterburner_cycles", err)
	}
	var poolIDs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if scanErr := rows.Scan(&id); scanErr != nil {
			_ = rows.Close()
			return 0, withStage("scan_afterburner_cycles", scanErr)
		}
		poolIDs = append(poolIDs, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, withStage("iterate_afterburner_cycles", err)
	}
	if err := rows.Close(); err != nil {
		return 0, withStage("close_afterburner_cycles", err)
	}

	for _, poolID := range poolIDs {
		if ctx.Err() != nil {
			return updated, ctx.Err()
		}
		didUpdate, evalErr := s.evaluateSingleAfterburnerCycle(ctx, poolID)
		if evalErr != nil {
			return updated, evalErr
		}
		if didUpdate {
			updated++
		}
	}
	return updated, nil
}

func (s *Service) evaluateSingleAfterburnerCycle(ctx context.Context, poolID uuid.UUID) (bool, error) {
	conn, err := s.lockAfterburnerPool(ctx, poolID)
	if err != nil {
		return false, err
	}
	defer unlockAfterburnerPool(conn, poolID)

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var serverID uuid.UUID
	var poolState string
	var targetNet int64
	var dissolveAtEnd bool
	var cycleEnd sql.NullTime
	err = tx.QueryRowContext(ctx, `
		SELECT server_id, state, target_net_cents, dissolve_at_cycle_end, current_cycle_end
		FROM afterburner_pools WHERE id = $1 FOR UPDATE
	`, poolID).Scan(&serverID, &poolState, &targetNet, &dissolveAtEnd, &cycleEnd)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, withStage("load_afterburner_cycle", err)
	}
	if err != nil || poolState != afterburnerStateActive || !cycleEnd.Valid {
		return false, nil
	}

	now := s.now().UTC()
	due := (dissolveAtEnd && !cycleEnd.Time.After(now)) || !cycleEnd.Time.After(now.Add(-6*time.Hour))
	if !due {
		return false, nil
	}

	var renewingNet int64
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(pledge_net_cents), 0)
		FROM afterburner_pledges
		WHERE pool_id = $1
		  AND state IN ('active', 'queued_next_cycle')
		  AND cancel_at_period_end = FALSE
	`, poolID).Scan(&renewingNet); err != nil {
		return false, err
	}

	if dissolveAtEnd || renewingNet < targetNet {
		return s.dissolvePoolCycleTx(ctx, tx, serverID, poolID)
	}
	return s.advancePoolCycleTx(ctx, tx, serverID, poolID, cycleEnd.Time)
}

func (s *Service) dissolvePoolCycleTx(ctx context.Context, tx *sql.Tx, serverID, poolID uuid.UUID) (bool, error) {
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pools
		SET state = 'dissolved',
		    dissolve_reason = COALESCE(dissolve_reason, 'underfunded_at_rollover'),
		    updated_at = NOW()
		WHERE id = $1
	`, poolID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		SELECT pool_id, id, 'cancel_sub_now', 'ab:dissolve_cancel:' || pool_id::text || ':' || id::text
		FROM afterburner_pledges
		WHERE pool_id = $1
		  AND state IN ('active', 'canceling', 'payment_failed')
		  AND stripe_subscription_id IS NOT NULL
		ON CONFLICT (idempotency_key) DO NOTHING
	`, poolID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET state = 'canceled', updated_at = NOW()
		WHERE pool_id = $1 AND state IN ('setup_pending', 'pledged', 'queued_next_cycle', 'active', 'canceling', 'payment_failed')
	`, poolID); err != nil {
		return false, err
	}
	beforeTier, err := resolveServerTierTx(ctx, tx, serverID)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_subscriptions
		SET status = 'canceled', updated_at = NOW()
		WHERE afterburner_pool_id = $1 AND status IN ('active', 'trialing', 'past_due')
	`, poolID); err != nil {
		return false, err
	}
	afterTier, err := resolveServerTierTx(ctx, tx, serverID)
	if err != nil {
		return false, err
	}
	if err := syncVanityInviteGraceTx(ctx, tx, serverID, beforeTier, afterTier); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	s.notifyAfterburnerTierAndPool(ctx, serverID, poolID, beforeTier, afterTier, afterburnerStateDissolved)
	return true, nil
}

func (s *Service) advancePoolCycleTx(ctx context.Context, tx *sql.Tx, serverID, poolID uuid.UUID, cycleEnd time.Time) (bool, error) {
	nextEnd := cycleEnd.AddDate(0, 1, 0)
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pools
		SET current_cycle_start = $2,
		    current_cycle_end = $3,
		    updated_at = NOW()
		WHERE id = $1
	`, poolID, cycleEnd, nextEnd); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_subscriptions
		SET current_period_start = $2,
		    current_period_end = $3,
		    updated_at = NOW()
		WHERE afterburner_pool_id = $1 AND status IN ('active', 'trialing', 'past_due')
	`, poolID, cycleEnd, nextEnd); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		SELECT pool_id, id, 'cancel_sub_now', 'ab:rollover_fail_cancel:' || pool_id::text || ':' || id::text
		FROM afterburner_pledges
		WHERE pool_id = $1 AND state = 'payment_failed' AND stripe_subscription_id IS NOT NULL
		ON CONFLICT (idempotency_key) DO NOTHING
	`, poolID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET state = 'canceled', updated_at = NOW()
		WHERE pool_id = $1 AND (state = 'canceling' OR state = 'payment_failed' OR (state = 'active' AND cancel_at_period_end = TRUE))
	`, poolID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_stripe_outbox
		SET completed_at = NOW(), leased_until = NULL, updated_at = NOW()
		WHERE pool_id = $1 AND action = 'create_sub' AND completed_at IS NULL
	`, poolID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		SELECT pool_id, id, 'create_sub', 'ab:rollover_sub:' || pool_id::text || ':' || id::text
		FROM afterburner_pledges
		WHERE pool_id = $1 AND state = 'queued_next_cycle' AND stripe_subscription_id IS NULL
		ON CONFLICT (idempotency_key) DO NOTHING
	`, poolID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	s.notifyAfterburnerPoolUpdated(ctx, serverID, poolID, afterburnerStateActive)
	return true, nil
}

func (s *Service) notifyAfterburnerTierAndPool(ctx context.Context, serverID, poolID uuid.UUID, beforeTier, afterTier, poolState string) {
	if s.ServerChanger != nil && beforeTier != afterTier {
		notifyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tierNotificationTimeout)
		defer cancel()
		if err := s.ServerChanger.OnServerTierChange(notifyCtx, serverID, beforeTier, afterTier); err != nil && s.Log != nil {
			s.Log.Warn("billing: afterburner server tier change push failed", logKeyErrorClass, errorClass(err))
		}
	}
	s.notifyAfterburnerPoolUpdated(ctx, serverID, poolID, poolState)
}
