package billing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stripe/stripe-go/v87"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
)

const (
	selectServerSubServerIDUnlockedSQL = `SELECT server_id
		FROM server_subscriptions
		WHERE stripe_subscription_id = $1`

	selectServerSubByStripeIDSQL = `SELECT id, server_id, payer_user_id, tier, status, current_period_end, cancel_at_period_end
		FROM server_subscriptions
		WHERE stripe_subscription_id = $1
		FOR UPDATE`

	upsertServerSubSQL = `INSERT INTO server_subscriptions
		(server_id, payer_user_id, tier, status, source, stripe_customer_id, stripe_subscription_id,
		 current_period_start, current_period_end, cancel_at_period_end)
		VALUES ($1, $2, $3, $4, 'stripe', $5, $6, $7, $8, $9)
		ON CONFLICT (stripe_subscription_id) WHERE stripe_subscription_id IS NOT NULL DO UPDATE SET
		 tier = EXCLUDED.tier,
		 status = EXCLUDED.status,
		 stripe_customer_id = EXCLUDED.stripe_customer_id,
		 current_period_start = EXCLUDED.current_period_start,
		 current_period_end = EXCLUDED.current_period_end,
		 cancel_at_period_end = EXCLUDED.cancel_at_period_end,
		 updated_at = NOW()`

	enqueueServerCancelOutboxSQL = `INSERT INTO server_billing_cancel_outbox (stripe_subscription_id)
		VALUES ($1)
		ON CONFLICT (stripe_subscription_id) DO NOTHING`
)

func subPlanFromStripe(sub *stripe.Subscription) string {
	if sub == nil || sub.Items == nil || len(sub.Items.Data) == 0 || sub.Items.Data[0] == nil || sub.Items.Data[0].Price == nil {
		return ""
	}
	return sub.Items.Data[0].Price.Metadata[PlanMetadataKey]
}

func isServerSubscription(sub *stripe.Subscription) bool {
	if sub == nil {
		return false
	}
	return sub.Metadata[metadataKeyServerID] != "" || isServerPlan(subPlanFromStripe(sub))
}

func isLiveServerSubStatus(status string) bool {
	switch status {
	case string(stripe.SubscriptionStatusActive),
		string(stripe.SubscriptionStatusTrialing),
		string(stripe.SubscriptionStatusPastDue):
		return true
	default:
		return false
	}
}

func parseServerSubFields(sub *stripe.Subscription, env string) (tier string, periodStart, periodEnd time.Time, cusID string, err error) {
	if sub.Metadata[metadataKeyEnv] != env {
		return "", time.Time{}, time.Time{}, "", fmt.Errorf("%w: environment mismatch", ErrUnactionable)
	}
	if sub.Customer == nil || sub.Customer.ID == "" {
		return "", time.Time{}, time.Time{}, "", fmt.Errorf("%w: no customer", ErrUnactionable)
	}
	if sub.Items == nil || len(sub.Items.Data) != 1 || sub.Items.Data[0] == nil {
		return "", time.Time{}, time.Time{}, "", fmt.Errorf("%w: invalid subscription items", ErrUnactionable)
	}
	first := sub.Items.Data[0]
	if first.Quantity != 1 || first.CurrentPeriodEnd <= 0 || first.Price == nil {
		return "", time.Time{}, time.Time{}, "", fmt.Errorf("%w: invalid item or period end", ErrUnactionable)
	}
	plan := first.Price.Metadata[PlanMetadataKey]
	if !isServerPlan(plan) {
		return "", time.Time{}, time.Time{}, "", fmt.Errorf("%w: unknown server plan", ErrUnactionable)
	}
	periodEnd = time.Unix(first.CurrentPeriodEnd, 0).UTC()
	if first.CurrentPeriodStart > 0 {
		periodStart = time.Unix(first.CurrentPeriodStart, 0).UTC()
	} else {
		periodStart = time.Now().UTC()
	}
	return plan, periodStart, periodEnd, sub.Customer.ID, nil
}

func resolveServerTierTx(ctx context.Context, tx *sql.Tx, serverID uuid.UUID) (string, error) {
	var tier string
	err := tx.QueryRowContext(ctx, `
		SELECT tier
		FROM server_subscriptions
		WHERE server_id = $1
		  AND status IN ('active', 'trialing', 'past_due')
		  AND (
			(source = 'stripe' AND current_period_end > NOW() - INTERVAL '6 hours')
			OR (source <> 'stripe' AND (current_period_end IS NULL OR current_period_end > NOW()))
		  )
		ORDER BY CASE tier
			WHEN 'mach3' THEN 3
			WHEN 'mach2' THEN 2
			WHEN 'mach1' THEN 1
			ELSE 0
		END DESC
		LIMIT 1
	`, serverID).Scan(&tier)
	if errors.Is(err, sql.ErrNoRows) {
		return entitlements.TierGroundspeed, nil
	}
	if err != nil {
		return entitlements.TierGroundspeed, err
	}
	return tier, nil
}

func (s *Service) writeServerSubscription(ctx context.Context, conn *sql.Conn, sub *stripe.Subscription, eventID, eventType string) (reconcileOutcome, error) {
	tier, periodStart, periodEnd, cusID, err := parseServerSubFields(sub, s.Environment)
	if err != nil {
		return reconcileOutcome{}, err
	}
	status := string(sub.Status)

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return reconcileOutcome{}, withStage(stageBegin, fmt.Errorf("billing: server reconcile: begin: %w", err))
	}
	defer func() {
		s.logRollback(tx.Rollback(), "billing: server reconcile rollback failed", logKeySubID, sub.ID)
	}()

	// Resolve payer (canonical users -> servers -> server_subscriptions order).
	var payerNullUUID uuid.NullUUID
	var mappedUserID string
	err = tx.QueryRowContext(ctx, payerByCustomerSQL, cusID).Scan(&mappedUserID)
	if err == nil {
		if parsed, pErr := uuid.Parse(mappedUserID); pErr == nil {
			payerNullUUID = uuid.NullUUID{UUID: parsed, Valid: true}
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return reconcileOutcome{}, withStage(stageReadMapping, fmt.Errorf("billing: server reconcile: read customer mapping: %w", err))
	}
	if !payerNullUUID.Valid && sub.Metadata[metadataKeyUserID] != "" {
		if parsed, pErr := uuid.Parse(sub.Metadata[metadataKeyUserID]); pErr == nil {
			payerNullUUID = uuid.NullUUID{UUID: parsed, Valid: true}
		}
	}
	if payerNullUUID.Valid {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 FOR SHARE)`, payerNullUUID.UUID).Scan(&exists); err != nil {
			return reconcileOutcome{}, withStage(stageLockPayer, fmt.Errorf("billing: server reconcile: lock payer: %w", err))
		}
		if !exists {
			payerNullUUID = uuid.NullUUID{}
		}
	}

	// Read candidate server_id WITHOUT locking server_subscriptions first, so
	// we always lock in canonical users -> servers -> server_subscriptions order.
	var candidateServerID uuid.NullUUID
	serverDeleted := false
	err = tx.QueryRowContext(ctx, selectServerSubServerIDUnlockedSQL, sub.ID).Scan(&candidateServerID)
	switch {
	case err == nil:
		if !candidateServerID.Valid {
			serverDeleted = true
		}
	case errors.Is(err, sql.ErrNoRows):
		parsedServer, pErr := uuid.Parse(sub.Metadata[metadataKeyServerID])
		if pErr != nil {
			return reconcileOutcome{}, fmt.Errorf("%w: missing or invalid server metadata", ErrUnactionable)
		}
		candidateServerID = uuid.NullUUID{UUID: parsedServer, Valid: true}
	default:
		return reconcileOutcome{}, withStage(stageReadStoredRow, fmt.Errorf("billing: server reconcile: probe stored row: %w", err))
	}

	// Lock servers BEFORE server_subscriptions (matches DeleteServer lock order).
	targetServerID := candidateServerID
	if targetServerID.Valid {
		var srvExists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1 FOR SHARE)`, targetServerID.UUID).Scan(&srvExists); err != nil {
			return reconcileOutcome{}, withStage(stageReadStoredRow, fmt.Errorf("billing: server reconcile: lock server: %w", err))
		}
		if !srvExists {
			targetServerID = uuid.NullUUID{}
			serverDeleted = true
		}
	}

	// Now lock server_subscriptions (FOR UPDATE) and re-check stored state.
	var existingID string
	var existingServerID uuid.NullUUID
	var existingPayerID uuid.NullUUID
	var existingTier, existingStatus string
	var existingPeriodEnd sql.NullTime
	var existingCancelAtEnd bool
	foundExisting := false
	err = tx.QueryRowContext(ctx, selectServerSubByStripeIDSQL, sub.ID).Scan(
		&existingID, &existingServerID, &existingPayerID, &existingTier, &existingStatus, &existingPeriodEnd, &existingCancelAtEnd,
	)
	switch {
	case err == nil:
		foundExisting = true
	case errors.Is(err, sql.ErrNoRows):
	default:
		return reconcileOutcome{}, withStage(stageReadStoredRow, fmt.Errorf("billing: server reconcile: read stored row: %w", err))
	}

	if foundExisting {
		if !existingServerID.Valid {
			// Concurrent DeleteServer detached the row before we locked it.
			targetServerID = uuid.NullUUID{}
			serverDeleted = true
		} else if !candidateServerID.Valid {
			targetServerID = existingServerID
			serverDeleted = false
		}
		if existingPayerID.Valid {
			payerNullUUID = existingPayerID
		}
	}

	out := reconcileOutcome{
		isServer:     true,
		statusBefore: existingStatus,
		statusAfter:  status,
	}

	if targetServerID.Valid {
		out.serverID = targetServerID.UUID
		out.serverBefore, err = resolveServerTierTx(ctx, tx, targetServerID.UUID)
		if err != nil {
			return reconcileOutcome{}, withStage(stageTierBefore, fmt.Errorf("billing: server reconcile: tier before: %w", err))
		}
	}

	if _, err := tx.ExecContext(ctx, `SAVEPOINT sp_server_sub_upsert`); err != nil {
		return reconcileOutcome{}, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: savepoint: %w", err))
	}
	if _, err := tx.ExecContext(ctx, upsertServerSubSQL,
		targetServerID, payerNullUUID, tier, status, cusID, sub.ID,
		periodStart, periodEnd, sub.CancelAtPeriodEnd,
	); err != nil {
		var pqErr *pq.Error
		if targetServerID.Valid && errors.As(err, &pqErr) && pqErr.Code == "23505" {
			// Another live subscription already owns this server's active slot:
			// detach this duplicate row and enqueue cancellation so webhooks never loop.
			if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT sp_server_sub_upsert`); rbErr != nil {
				return reconcileOutcome{}, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: rollback savepoint: %w", rbErr))
			}
			s.Log.Error("billing: duplicate live server subscription conflicted with active slot; detaching for cancel",
				logKeySubID, sub.ID, "server_id", targetServerID.UUID.String())
			targetServerID = uuid.NullUUID{}
			serverDeleted = true
			out.serverID = uuid.Nil
			out.serverBefore = ""
			if _, retryErr := tx.ExecContext(ctx, upsertServerSubSQL,
				targetServerID, payerNullUUID, tier, status, cusID, sub.ID,
				periodStart, periodEnd, sub.CancelAtPeriodEnd,
			); retryErr != nil {
				return reconcileOutcome{}, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: upsert detached: %w", retryErr))
			}
		} else {
			return reconcileOutcome{}, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: upsert: %w", err))
		}
	}
	if _, err := tx.ExecContext(ctx, `RELEASE SAVEPOINT sp_server_sub_upsert`); err != nil {
		return reconcileOutcome{}, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: release savepoint: %w", err))
	}

	if serverDeleted && isLiveServerSubStatus(status) && !sub.CancelAtPeriodEnd {
		if _, err := tx.ExecContext(ctx, enqueueServerCancelOutboxSQL, sub.ID); err != nil {
			return reconcileOutcome{}, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: enqueue cancel outbox: %w", err))
		}
	}

	if eventID != "" {
		if err := insertDedupe(ctx, tx, eventID, eventType); err != nil {
			return reconcileOutcome{}, withStage(stageDedupeInsert, fmt.Errorf("billing: server reconcile: dedupe: %w", err))
		}
	}

	if targetServerID.Valid {
		out.serverAfter, err = resolveServerTierTx(ctx, tx, targetServerID.UUID)
		if err != nil {
			return reconcileOutcome{}, withStage(stageTierAfter, fmt.Errorf("billing: server reconcile: tier after: %w", err))
		}
	} else {
		out.serverBefore = entitlements.TierGroundspeed
		out.serverAfter = entitlements.TierGroundspeed
	}

	out.changed = !foundExisting ||
		existingTier != tier ||
		existingStatus != status ||
		existingCancelAtEnd != sub.CancelAtPeriodEnd ||
		!existingPeriodEnd.Valid ||
		!existingPeriodEnd.Time.Equal(periodEnd)

	if err := tx.Commit(); err != nil {
		return reconcileOutcome{}, withStage(stageCommit, fmt.Errorf("billing: server reconcile: commit: %w", err))
	}
	return out, nil
}

func (s *Service) pushServerTier(ctx context.Context, subID string, serverID uuid.UUID, before, after string) {
	if s.ServerChanger == nil {
		return
	}
	notifyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), tierNotificationTimeout)
	defer cancel()
	if err := s.ServerChanger.OnServerTierChange(notifyCtx, serverID, before, after); err != nil {
		s.Log.Error("billing: server tier change push failed after reconcile",
			logKeySubID, subID, "server_id", serverID.String(), logKeyErrorClass, errorClass(err), logKeyStage, stageTierPush)
	}
}
