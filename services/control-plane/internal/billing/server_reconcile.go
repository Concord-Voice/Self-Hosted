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

func isAfterburnerSubscription(sub *stripe.Subscription) bool {
	return sub != nil && sub.Metadata[metadataKeyKind] == kindAfterburner
}

func isServerSubscription(sub *stripe.Subscription) bool {
	if sub == nil || isAfterburnerSubscription(sub) {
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
	return entitlements.ResolveServerTierCheckedTx(ctx, tx, serverID.String())
}

func syncVanityInviteGraceTx(ctx context.Context, tx *sql.Tx, serverID uuid.UUID, before, after string) error {
	beforeAllowed := entitlements.ForServer(before).AllowVanityInvite
	afterAllowed := entitlements.ForServer(after).AllowVanityInvite
	if beforeAllowed == afterAllowed {
		return nil
	}
	if afterAllowed {
		_, err := tx.ExecContext(ctx, `
			UPDATE server_vanity_invites
			SET grace_expires_at = NULL, updated_at = NOW()
			WHERE server_id = $1 AND grace_expires_at IS NOT NULL
		`, serverID)
		return err
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE server_vanity_invites
		SET grace_expires_at = NOW() + INTERVAL '30 days',
		    updated_at = NOW()
		WHERE server_id = $1 AND slug IS NOT NULL AND grace_expires_at IS NULL
	`, serverID)
	return err
}

type storedServerSub struct {
	id          string
	serverID    uuid.NullUUID
	payerID     uuid.NullUUID
	tier        string
	status      string
	periodEnd   sql.NullTime
	cancelAtEnd bool
}

func (s *Service) resolveAndLockPayerTx(ctx context.Context, tx *sql.Tx, cusID, metaUserID string) (uuid.NullUUID, error) {
	var payerNullUUID uuid.NullUUID
	var mappedUserID string
	err := tx.QueryRowContext(ctx, payerByCustomerSQL, cusID).Scan(&mappedUserID)
	if err == nil {
		if parsed, pErr := uuid.Parse(mappedUserID); pErr == nil {
			payerNullUUID = uuid.NullUUID{UUID: parsed, Valid: true}
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return uuid.NullUUID{}, withStage(stageReadMapping, fmt.Errorf("billing: server reconcile: read customer mapping: %w", err))
	}
	if !payerNullUUID.Valid && metaUserID != "" {
		if parsed, pErr := uuid.Parse(metaUserID); pErr == nil {
			payerNullUUID = uuid.NullUUID{UUID: parsed, Valid: true}
		}
	}
	if !payerNullUUID.Valid {
		return uuid.NullUUID{}, nil
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 FOR SHARE)`, payerNullUUID.UUID).Scan(&exists); err != nil {
		return uuid.NullUUID{}, withStage(stageLockPayer, fmt.Errorf("billing: server reconcile: lock payer: %w", err))
	}
	if !exists {
		return uuid.NullUUID{}, nil
	}
	return payerNullUUID, nil
}

func probeAndLockTargetServerTx(ctx context.Context, tx *sql.Tx, sub *stripe.Subscription) (candidateID, targetID uuid.NullUUID, serverDeleted bool, err error) {
	err = tx.QueryRowContext(ctx, selectServerSubServerIDUnlockedSQL, sub.ID).Scan(&candidateID)
	switch {
	case err == nil:
		if !candidateID.Valid {
			serverDeleted = true
		}
	case errors.Is(err, sql.ErrNoRows):
		parsedServer, pErr := uuid.Parse(sub.Metadata[metadataKeyServerID])
		if pErr != nil {
			return uuid.NullUUID{}, uuid.NullUUID{}, false, fmt.Errorf("%w: missing or invalid server metadata", ErrUnactionable)
		}
		candidateID = uuid.NullUUID{UUID: parsedServer, Valid: true}
	default:
		return uuid.NullUUID{}, uuid.NullUUID{}, false, withStage(stageReadStoredRow, fmt.Errorf("billing: server reconcile: probe stored row: %w", err))
	}

	targetID = candidateID
	if !targetID.Valid {
		return candidateID, targetID, serverDeleted, nil
	}
	var srvExists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1 FOR SHARE)`, targetID.UUID).Scan(&srvExists); err != nil {
		return uuid.NullUUID{}, uuid.NullUUID{}, false, withStage(stageReadStoredRow, fmt.Errorf("billing: server reconcile: lock server: %w", err))
	}
	if !srvExists {
		return candidateID, uuid.NullUUID{}, true, nil
	}
	return candidateID, targetID, serverDeleted, nil
}

// mergeInto lets the stored row win: a detached row stays detached, a stored
// server stands when the event names none, and a stored payer is kept.
func (e storedServerSub) mergeInto(candidate, target uuid.NullUUID, deleted bool, payer uuid.NullUUID) (uuid.NullUUID, bool, uuid.NullUUID) {
	if !e.serverID.Valid {
		target, deleted = uuid.NullUUID{}, true
	} else if !candidate.Valid {
		target, deleted = e.serverID, false
	}
	if e.payerID.Valid {
		payer = e.payerID
	}
	return target, deleted, payer
}

func lockExistingServerSubTx(ctx context.Context, tx *sql.Tx, subID string) (storedServerSub, bool, error) {
	var existing storedServerSub
	err := tx.QueryRowContext(ctx, selectServerSubByStripeIDSQL, subID).Scan(
		&existing.id, &existing.serverID, &existing.payerID, &existing.tier, &existing.status, &existing.periodEnd, &existing.cancelAtEnd,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return storedServerSub{}, false, nil
	}
	if err != nil {
		return storedServerSub{}, false, withStage(stageReadStoredRow, fmt.Errorf("billing: server reconcile: read stored row: %w", err))
	}
	return existing, true, nil
}

type serverSubUpsert struct {
	targetServerID uuid.NullUUID
	payerID        uuid.NullUUID
	tier           string
	status         string
	cusID          string
	sub            *stripe.Subscription
	periodStart    time.Time
	periodEnd      time.Time
}

func isLiveServerSlotConflict(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505" && pqErr.Constraint == "idx_server_subscriptions_live_server"
}

// displaceBundleBoostTx frees serverID's live slot when a bundle boost holds it
// and returns the unassigned slot, or nil when no assigned slot was cleared. It
// starts no cooldown, because the booster did not choose to move. The caller
// syncs vanity-invite grace across the whole write, so this must not.
// Locks the slot row before server_subscriptions, like every boost-slot path.
func displaceBundleBoostTx(ctx context.Context, tx *sql.Tx, serverID uuid.UUID) (*boostSlotRow, error) {
	var slotID uuid.UUID
	err := tx.QueryRowContext(ctx, `
		SELECT bundle_slot_id FROM server_subscriptions
		WHERE server_id = $1 AND source = 'bundle_slot' AND status IN ('active', 'trialing', 'past_due')
	`, serverID).Scan(&slotID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("billing: server reconcile: find bundle boost: %w", err)
	}
	displaced := &boostSlotRow{slotID: slotID}
	err = tx.QueryRowContext(ctx, `
		UPDATE bundle_boost_slots
		SET assigned_server_id = NULL,
		    requested_by_user_id = NULL,
		    updated_at = NOW()
		WHERE id = $1 AND assigned_server_id = $2
		RETURNING owner_user_id, tier, cooldown_until
	`, slotID, serverID).Scan(&displaced.ownerUserID, &displaced.tier, &displaced.cooldownUntil)
	if errors.Is(err, sql.ErrNoRows) {
		displaced = nil // moved or revoked while this waited for the slot
	} else if err != nil {
		return nil, fmt.Errorf("billing: server reconcile: unassign bundle boost: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE server_subscriptions
		SET server_id = NULL, status = 'canceled', updated_at = NOW()
		WHERE bundle_slot_id = $1 AND server_id = $2 AND source = 'bundle_slot' AND status <> 'canceled'
	`, slotID, serverID); err != nil {
		return nil, fmt.Errorf("billing: server reconcile: cancel bundle boost: %w", err)
	}
	return displaced, nil
}

func (s *Service) upsertServerSubTx(ctx context.Context, tx *sql.Tx, u serverSubUpsert) (uuid.NullUUID, bool, *boostSlotRow, error) {
	if _, err := tx.ExecContext(ctx, `SAVEPOINT sp_server_sub_upsert`); err != nil {
		return u.targetServerID, false, nil, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: savepoint: %w", err))
	}
	detached := false
	var displaced *boostSlotRow
	upsert := func() error {
		_, err := tx.ExecContext(ctx, upsertServerSubSQL,
			u.targetServerID, u.payerID, u.tier, u.status, u.cusID, u.sub.ID,
			u.periodStart, u.periodEnd, u.sub.CancelAtPeriodEnd,
		)
		return err
	}
	err := upsert()
	if u.targetServerID.Valid && isLiveServerSlotConflict(err) {
		// A paid subscription outranks a member's bundle boost: free the slot and
		// retry once. Any other holder conflicts again and is handled below.
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT sp_server_sub_upsert`); rbErr != nil {
			return u.targetServerID, false, nil, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: rollback savepoint: %w", rbErr))
		}
		var dErr error
		if displaced, dErr = displaceBundleBoostTx(ctx, tx, u.targetServerID.UUID); dErr != nil {
			return u.targetServerID, false, nil, withStage(stageUpsert, dErr)
		}
		err = upsert()
	}
	if err != nil {
		var pqErr *pq.Error
		if !u.targetServerID.Valid || !errors.As(err, &pqErr) || pqErr.Code != "23505" {
			return u.targetServerID, false, nil, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: upsert: %w", err))
		}
		// Another live subscription already owns this server's active slot:
		// detach this duplicate row and enqueue cancellation so webhooks never loop.
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT sp_server_sub_upsert`); rbErr != nil {
			return u.targetServerID, false, nil, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: rollback savepoint: %w", rbErr))
		}
		s.Log.Error("billing: duplicate live server subscription conflicted with active slot; detaching for cancel",
			logKeySubID, u.sub.ID, "server_id", u.targetServerID.UUID.String())
		u.targetServerID = uuid.NullUUID{}
		detached = true
		displaced = nil // the rollback above restored the boost
		if retryErr := upsert(); retryErr != nil {
			return u.targetServerID, false, nil, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: upsert detached: %w", retryErr))
		}
	}
	if _, err := tx.ExecContext(ctx, `RELEASE SAVEPOINT sp_server_sub_upsert`); err != nil {
		return u.targetServerID, detached, nil, withStage(stageUpsert, fmt.Errorf("billing: server reconcile: release savepoint: %w", err))
	}
	return u.targetServerID, detached, displaced, nil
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

	// Lock in canonical users -> servers -> server_subscriptions order.
	payerNullUUID, err := s.resolveAndLockPayerTx(ctx, tx, cusID, sub.Metadata[metadataKeyUserID])
	if err != nil {
		return reconcileOutcome{}, err
	}
	candidateServerID, targetServerID, serverDeleted, err := probeAndLockTargetServerTx(ctx, tx, sub)
	if err != nil {
		return reconcileOutcome{}, err
	}
	existing, foundExisting, err := lockExistingServerSubTx(ctx, tx, sub.ID)
	if err != nil {
		return reconcileOutcome{}, err
	}
	if foundExisting {
		targetServerID, serverDeleted, payerNullUUID = existing.mergeInto(candidateServerID, targetServerID, serverDeleted, payerNullUUID)
	}

	out := reconcileOutcome{isServer: true, statusBefore: existing.status, statusAfter: status}
	if targetServerID.Valid {
		out.serverID = targetServerID.UUID
		out.serverBefore, err = resolveServerTierTx(ctx, tx, targetServerID.UUID)
		if err != nil {
			return reconcileOutcome{}, withStage(stageTierBefore, fmt.Errorf("billing: server reconcile: tier before: %w", err))
		}
	}

	targetServerID, detached, displaced, err := s.upsertServerSubTx(ctx, tx, serverSubUpsert{
		targetServerID: targetServerID,
		payerID:        payerNullUUID,
		tier:           tier,
		status:         status,
		cusID:          cusID,
		sub:            sub,
		periodStart:    periodStart,
		periodEnd:      periodEnd,
	})
	if err != nil {
		return reconcileOutcome{}, err
	}
	out.displacedBoost = displaced
	if detached {
		serverDeleted = true
		out.serverID = uuid.Nil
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
		if err := syncVanityInviteGraceTx(ctx, tx, targetServerID.UUID, out.serverBefore, out.serverAfter); err != nil {
			return reconcileOutcome{}, withStage(stageTierAfter, fmt.Errorf("billing: server reconcile: vanity grace: %w", err))
		}
	} else {
		out.serverBefore = entitlements.TierGroundspeed
		out.serverAfter = entitlements.TierGroundspeed
	}

	out.changed = !foundExisting ||
		existing.tier != tier ||
		existing.status != status ||
		existing.cancelAtEnd != sub.CancelAtPeriodEnd ||
		!existing.periodEnd.Valid ||
		!existing.periodEnd.Time.Equal(periodEnd)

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
	// OnServerTierChange broadcasts only after the cache invalidation succeeds,
	// so a retry is what delivers the event a failed invalidation held back.
	// ponytail: fixed attempts inside the notify budget; a durable outbox is the
	// upgrade if a whole budget of failures ever matters.
	err := retryTierPush(notifyCtx, func(ctx context.Context) error {
		return s.ServerChanger.OnServerTierChange(ctx, serverID, before, after)
	})
	if err != nil {
		s.Log.Error("billing: server tier change push failed after reconcile",
			logKeySubID, subID, "server_id", serverID.String(), logKeyErrorClass, errorClass(err), logKeyStage, stageTierPush)
	}
}

// retryTierPush calls push up to serverTierPushAttempts times with a growing
// backoff. It starts no attempt once ctx is done, even mid-backoff: the push
// detaches its own cancellation, so a late attempt would overrun the budget
// while Reconcile still holds its connection and lock.
func retryTierPush(ctx context.Context, push func(context.Context) error) error {
	var err error
	for attempt := range serverTierPushAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return err
			case <-time.After(time.Duration(attempt) * serverTierPushBackoff):
			}
		}
		if err = push(ctx); err == nil || ctx.Err() != nil {
			return err
		}
	}
	return err
}

const (
	serverTierPushAttempts = 3
	serverTierPushBackoff  = 200 * time.Millisecond
)
