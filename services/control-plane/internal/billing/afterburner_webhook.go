package billing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/stripe/stripe-go/v87"
)

func (s *Service) reconcileAfterburnerSetupCompleted(ctx context.Context, sessionID, eventID, eventType string) error {
	params := &stripe.CheckoutSessionRetrieveParams{}
	params.AddExpand("setup_intent")
	sess, err := s.Stripe.V1CheckoutSessions.Retrieve(ctx, sessionID, params)
	if err != nil {
		if isResourceMissing(err) {
			return fmt.Errorf("%w: afterburner checkout session missing in Stripe", ErrUnactionable)
		}
		return withStage(stageFetchSub, fmt.Errorf("billing: afterburner: retrieve checkout session: %w", err))
	}
	poolUUID, pledgeUUID, setupIntentID, pmID, ok := s.validateAfterburnerSetupSession(sess)
	if !ok {
		return fmt.Errorf("%w: afterburner setup session incomplete or invalid metadata", ErrUnactionable)
	}

	conn, err := s.lockAfterburnerPool(ctx, poolUUID)
	if err != nil {
		return err
	}
	defer unlockAfterburnerPool(conn, poolUUID)

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	serverID, newPoolState, notify, err := s.applyAfterburnerSetupTx(ctx, tx, poolUUID, pledgeUUID, sessionID, setupIntentID, pmID)
	if err != nil {
		return err
	}
	if eventID != "" {
		if err := insertDedupe(ctx, tx, eventID, eventType); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if notify {
		s.notifyAfterburnerPoolUpdated(ctx, serverID, poolUUID, newPoolState)
	}
	return nil
}

func (s *Service) validateAfterburnerSetupSession(sess *stripe.CheckoutSession) (poolUUID, pledgeUUID uuid.UUID, setupIntentID, pmID string, ok bool) {
	if sess == nil || sess.Metadata[metadataKeyKind] != kindAfterburner || sess.Metadata[metadataKeyEnv] != s.Environment {
		return uuid.Nil, uuid.Nil, "", "", false
	}
	if sess.SetupIntent == nil || sess.SetupIntent.Status != stripe.SetupIntentStatusSucceeded || sess.SetupIntent.PaymentMethod == nil || sess.SetupIntent.PaymentMethod.ID == "" {
		return uuid.Nil, uuid.Nil, "", "", false
	}
	poolUUID, err := uuid.Parse(sess.Metadata[metadataKeyAfterburnerPoolID])
	if err != nil {
		return uuid.Nil, uuid.Nil, "", "", false
	}
	pledgeUUID, err = uuid.Parse(sess.Metadata[metadataKeyAfterburnerPledgeID])
	if err != nil {
		return uuid.Nil, uuid.Nil, "", "", false
	}
	return poolUUID, pledgeUUID, sess.SetupIntent.ID, sess.SetupIntent.PaymentMethod.ID, true
}

func (s *Service) applyAfterburnerSetupTx(
	ctx context.Context,
	tx *sql.Tx,
	poolUUID, pledgeUUID uuid.UUID,
	sessionID, setupIntentID, pmID string,
) (serverID uuid.UUID, newPoolState string, notify bool, err error) {
	var targetNet int64
	var poolState string
	var dissolveAtEnd bool
	err = tx.QueryRowContext(ctx, `
		SELECT server_id, target_net_cents, state, dissolve_at_cycle_end
		FROM afterburner_pools WHERE id = $1 FOR UPDATE
	`, poolUUID).Scan(&serverID, &targetNet, &poolState, &dissolveAtEnd)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, "", false, fmt.Errorf("%w: afterburner pool missing", ErrUnactionable)
	}
	if err != nil {
		return uuid.Nil, "", false, err
	}

	var curPledgeState string
	var storedSessID sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT state, stripe_checkout_session_id FROM afterburner_pledges WHERE id = $1 AND pool_id = $2 FOR UPDATE
	`, pledgeUUID, poolUUID).Scan(&curPledgeState, &storedSessID)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, "", false, fmt.Errorf("%w: afterburner pledge missing", ErrUnactionable)
	}
	if err != nil {
		return uuid.Nil, "", false, err
	}
	if storedSessID.Valid && storedSessID.String != sessionID {
		return uuid.Nil, "", false, fmt.Errorf("%w: afterburner checkout session mismatch", ErrUnactionable)
	}
	if curPledgeState != afterburnerPledgeSetupPending {
		return serverID, poolState, false, nil
	}

	nextPledgeState := nextAfterburnerPledgeState(poolState, dissolveAtEnd)
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET state = $2, stripe_setup_intent_id = $3, stripe_payment_method_id = $4, updated_at = NOW()
		WHERE id = $1
	`, pledgeUUID, nextPledgeState, setupIntentID, pmID); err != nil {
		return uuid.Nil, "", false, err
	}

	if nextPledgeState == afterburnerPledgeQueuedNextCycle {
		idemKey := "ab:create_sub:" + poolUUID.String() + ":" + pledgeUUID.String()
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
			VALUES ($1, $2, 'create_sub', $3)
			ON CONFLICT (idempotency_key) DO NOTHING
		`, poolUUID, pledgeUUID, idemKey); err != nil {
			return uuid.Nil, "", false, err
		}
		return serverID, poolState, true, nil
	}
	if nextPledgeState != afterburnerPledgePledged {
		return serverID, poolState, true, nil
	}

	var totalNet int64
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(pledge_net_cents), 0)
		FROM afterburner_pledges
		WHERE pool_id = $1 AND state = 'pledged'
	`, poolUUID).Scan(&totalNet); err != nil {
		return uuid.Nil, "", false, err
	}
	if totalNet < targetNet {
		return serverID, poolState, true, nil
	}

	if err := activateAfterburnerPoolTx(ctx, tx, poolUUID); err != nil {
		return uuid.Nil, "", false, err
	}
	return serverID, afterburnerStateActivating, true, nil
}

func nextAfterburnerPledgeState(poolState string, dissolveAtEnd bool) string {
	switch {
	case poolState == afterburnerStatePledging:
		return afterburnerPledgePledged
	case poolState == afterburnerStateActive && !dissolveAtEnd:
		return afterburnerPledgeQueuedNextCycle
	default:
		return afterburnerPledgeCanceled
	}
}

func activateAfterburnerPoolTx(ctx context.Context, tx *sql.Tx, poolUUID uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pools
		SET state = 'activating',
		    billing_cycle_anchor = COALESCE(billing_cycle_anchor, NOW()),
		    updated_at = NOW()
		WHERE id = $1 AND state = 'pledging'
	`, poolUUID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		SELECT pool_id, id, 'create_sub', 'ab:create_sub:' || pool_id::text || ':' || id::text
		FROM afterburner_pledges
		WHERE pool_id = $1 AND state = 'pledged'
		ON CONFLICT (idempotency_key) DO NOTHING
	`, poolUUID); err != nil {
		return err
	}
	return nil
}

func (s *Service) reconcileAfterburnerSetupExpired(ctx context.Context, sessionID, eventID, eventType string) error {
	var poolUUID, pledgeUUID uuid.UUID
	err := s.DB.QueryRowContext(ctx, `
		SELECT pool_id, id FROM afterburner_pledges WHERE stripe_checkout_session_id = $1
	`, sessionID).Scan(&poolUUID, &pledgeUUID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: afterburner checkout session not tracked", ErrUnactionable)
	}
	if err != nil {
		return err
	}

	conn, err := s.lockAfterburnerPool(ctx, poolUUID)
	if err != nil {
		return err
	}
	defer unlockAfterburnerPool(conn, poolUUID)

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges SET state = 'expired', updated_at = NOW()
		WHERE id = $1 AND state = 'setup_pending'
	`, pledgeUUID); err != nil {
		return err
	}
	if eventID != "" {
		if err := insertDedupe(ctx, tx, eventID, eventType); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Service) writeAfterburnerSubscription(ctx context.Context, conn *sql.Conn, sub *stripe.Subscription, eventID, eventType string) (reconcileOutcome, error) {
	if sub == nil || sub.Metadata[metadataKeyEnv] != s.Environment {
		return reconcileOutcome{}, fmt.Errorf("%w: afterburner subscription environment mismatch", ErrUnactionable)
	}
	poolUUID, err := uuid.Parse(sub.Metadata[metadataKeyAfterburnerPoolID])
	if err != nil {
		return reconcileOutcome{}, fmt.Errorf("%w: invalid afterburner pool id", ErrUnactionable)
	}
	pledgeUUID, err := uuid.Parse(sub.Metadata[metadataKeyAfterburnerPledgeID])
	if err != nil {
		return reconcileOutcome{}, fmt.Errorf("%w: invalid afterburner pledge id", ErrUnactionable)
	}

	var tx *sql.Tx
	if conn != nil {
		tx, err = conn.BeginTx(ctx, nil)
	} else {
		tx, err = s.DB.BeginTx(ctx, nil)
	}
	if err != nil {
		return reconcileOutcome{}, err
	}
	defer func() { _ = tx.Rollback() }()

	newState := afterburnerPledgeStateFromStripe(sub)
	var latestInv sql.NullString
	if sub.LatestInvoice != nil && sub.LatestInvoice.ID != "" {
		latestInv = sql.NullString{String: sub.LatestInvoice.ID, Valid: true}
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET state = CASE
				WHEN state = 'canceling' AND $2 <> 'canceled' THEN 'canceling'
				ELSE $2
			END,
		    stripe_subscription_id = $3,
		    cancel_at_period_end = CASE
				WHEN state = 'canceling' AND $2 <> 'canceled' THEN TRUE
				ELSE $4
			END,
		    stripe_latest_invoice_id = COALESCE($5, stripe_latest_invoice_id),
		    updated_at = NOW()
		WHERE (stripe_subscription_id = $3 OR (id = $1 AND pool_id = $6))
	`, pledgeUUID, newState, sub.ID, sub.CancelAtPeriodEnd, latestInv, poolUUID)
	if err != nil {
		return reconcileOutcome{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return reconcileOutcome{}, err
	}
	if affected == 0 {
		return reconcileOutcome{}, fmt.Errorf("%w: afterburner pledge not found for subscription", ErrUnactionable)
	}
	if eventID != "" {
		if err := insertDedupe(ctx, tx, eventID, eventType); err != nil {
			return reconcileOutcome{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return reconcileOutcome{}, err
	}
	return reconcileOutcome{changed: true}, nil
}

func afterburnerPledgeStateFromStripe(sub *stripe.Subscription) string {
	switch sub.Status {
	case stripe.SubscriptionStatusActive, stripe.SubscriptionStatusTrialing:
		if sub.CancelAtPeriodEnd {
			return afterburnerPledgeCanceling
		}
		return afterburnerPledgeActive
	case stripe.SubscriptionStatusPastDue, stripe.SubscriptionStatusUnpaid, stripe.SubscriptionStatusIncomplete:
		return afterburnerPledgePaymentFailed
	case stripe.SubscriptionStatusCanceled, stripe.SubscriptionStatusIncompleteExpired:
		return afterburnerPledgeCanceled
	default:
		return afterburnerPledgeActive
	}
}
