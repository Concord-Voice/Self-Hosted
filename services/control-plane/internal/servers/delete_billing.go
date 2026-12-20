package servers

import (
	"context"
	"database/sql"
	"fmt"
)

func clearDeletedServerSubscriptionsTx(ctx context.Context, tx *sql.Tx, serverID string) (retErr error) {
	if err := dissolveDeletedServerAfterburnerTx(ctx, tx, serverID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE bundle_boost_slots
		SET assigned_server_id = NULL,
		    requested_by_user_id = NULL,
		    updated_at = NOW()
		WHERE assigned_server_id = $1
	`, serverID); err != nil {
		return fmt.Errorf("clear deleted server boost slots: %w", err)
	}

	rows, err := tx.QueryContext(ctx, `
		UPDATE server_subscriptions
		SET server_id = NULL,
		    status = CASE WHEN source IN ('bundle_slot', 'afterburner') THEN 'canceled' ELSE status END,
		    updated_at = NOW()
		WHERE server_id = $1
		RETURNING source, status, stripe_subscription_id
	`, serverID)
	if err != nil {
		return fmt.Errorf("clear deleted server subscriptions: %w", err)
	}
	rowsClosed := false
	defer func() {
		if !rowsClosed {
			if closeErr := rows.Close(); closeErr != nil && retErr == nil {
				retErr = fmt.Errorf("close cleared server subscriptions: %w", closeErr)
			}
		}
	}()

	var toCancel []string
	for rows.Next() {
		var source, status string
		var stripeSubID sql.NullString
		if scanErr := rows.Scan(&source, &status, &stripeSubID); scanErr != nil {
			return fmt.Errorf("scan cleared server subscription: %w", scanErr)
		}
		if source == "stripe" && stripeSubID.Valid && stripeSubID.String != "" &&
			(status == "active" || status == "trialing" || status == "past_due") {
			toCancel = append(toCancel, stripeSubID.String)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate cleared server subscriptions: %w", err)
	}
	rowsClosed = true
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close cleared server subscriptions: %w", err)
	}

	for _, subID := range toCancel {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO server_billing_cancel_outbox (stripe_subscription_id)
			VALUES ($1)
			ON CONFLICT (stripe_subscription_id) DO NOTHING
		`, subID); err != nil {
			return fmt.Errorf("enqueue deleted server subscription cancel: %w", err)
		}
	}
	return nil
}

func dissolveDeletedServerAfterburnerTx(ctx context.Context, tx *sql.Tx, serverID string) error {
	// Lock afterburner_pools before afterburner_pledges to match the canonical pool->pledge lock order.
	if _, err := tx.ExecContext(ctx, `
		SELECT id FROM afterburner_pools
		WHERE server_id = $1 AND state IN ('pledging', 'activating', 'active', 'dissolving')
		ORDER BY id
		FOR UPDATE
	`, serverID); err != nil {
		return fmt.Errorf("lock deleted server afterburner pools: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		SELECT pl.pool_id, pl.id, 'cancel_sub_now', 'ab:srv_del:' || pl.pool_id::text || ':' || pl.id::text
		FROM afterburner_pledges pl
		JOIN afterburner_pools p ON p.id = pl.pool_id
		WHERE p.server_id = $1
		  AND p.state IN ('pledging', 'activating', 'active', 'dissolving')
		  AND pl.state IN ('active', 'canceling', 'payment_failed')
		  AND pl.stripe_subscription_id IS NOT NULL
		ON CONFLICT (idempotency_key) DO NOTHING
	`, serverID); err != nil {
		return fmt.Errorf("enqueue deleted server afterburner cancel: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pledges
		SET state = 'canceled', updated_at = NOW()
		WHERE id IN (
			SELECT pl.id FROM afterburner_pledges pl
			JOIN afterburner_pools p ON p.id = pl.pool_id
			WHERE p.server_id = $1
			  AND p.state IN ('pledging', 'activating', 'active', 'dissolving')
			  AND pl.state IN ('setup_pending', 'pledged', 'queued_next_cycle', 'active', 'canceling', 'payment_failed')
			ORDER BY pl.id
			FOR UPDATE OF pl
		)
	`, serverID); err != nil {
		return fmt.Errorf("cancel deleted server afterburner pledges: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE afterburner_pools
		SET state = CASE WHEN state = 'pledging' THEN 'canceled' ELSE 'dissolved' END,
		    dissolve_at_cycle_end = CASE WHEN state IN ('activating', 'active', 'dissolving') THEN TRUE ELSE dissolve_at_cycle_end END,
		    dissolve_reason = 'server_deleted',
		    updated_at = NOW()
		WHERE server_id = $1 AND state IN ('pledging', 'activating', 'active', 'dissolving')
	`, serverID); err != nil {
		return fmt.Errorf("dissolve deleted server afterburner pools: %w", err)
	}
	return nil
}
