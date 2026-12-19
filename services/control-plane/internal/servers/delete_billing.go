package servers

import (
	"context"
	"database/sql"
	"fmt"
)

func clearDeletedServerSubscriptionsTx(ctx context.Context, tx *sql.Tx, serverID string) (retErr error) {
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
		    status = CASE WHEN source = 'bundle_slot' THEN 'canceled' ELSE status END,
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
