package billing

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/stripe/stripe-go/v87"
)

const (
	claimServerCancelOutboxSQL = `UPDATE server_billing_cancel_outbox
		SET next_attempt_at = NOW() + make_interval(secs => $1)
		WHERE id IN (
			SELECT id FROM server_billing_cancel_outbox
			WHERE next_attempt_at <= NOW()
			ORDER BY next_attempt_at
			LIMIT $2
			FOR UPDATE SKIP LOCKED)
		RETURNING id, stripe_subscription_id, attempts`

	failServerCancelOutboxSQL = `UPDATE server_billing_cancel_outbox
		SET attempts = attempts + 1,
			next_attempt_at = NOW() + make_interval(secs => $2),
			last_error_class = $3
		WHERE id = $1`

	deleteServerCancelOutboxSQL = `DELETE FROM server_billing_cancel_outbox WHERE id = $1`
)

type serverCancelOutboxRow struct {
	id       string
	subID    string
	attempts int
}

// ProcessServerCancelOutbox claims due server_billing_cancel_outbox rows and
// sets cancel_at_period_end=true on each Stripe subscription whose server was
// deleted.
func (s *Service) ProcessServerCancelOutbox(ctx context.Context) (processed int, err error) {
	rows, err := s.claimServerCancelOutbox(ctx)
	if err != nil {
		return 0, err
	}
	for _, r := range rows {
		if ctx.Err() != nil {
			return processed, ctx.Err()
		}
		if s.processServerCancelRow(ctx, r) {
			processed++
		}
	}
	return processed, nil
}

func (s *Service) claimServerCancelOutbox(ctx context.Context) ([]serverCancelOutboxRow, error) {
	rows, err := s.DB.QueryContext(ctx, claimServerCancelOutboxSQL, int(outboxLease/time.Second), outboxBatch)
	if err != nil {
		return nil, withStage("claim_server_cancel_outbox", fmt.Errorf("billing: claim server cancel outbox: %w", err))
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			s.Log.Warn("billing: close server cancel outbox rows failed", logKeyErrorClass, errorClass(closeErr))
		}
	}()

	var out []serverCancelOutboxRow
	for rows.Next() {
		var r serverCancelOutboxRow
		if scanErr := rows.Scan(&r.id, &r.subID, &r.attempts); scanErr != nil {
			return nil, withStage("claim_server_cancel_outbox", fmt.Errorf("billing: scan server cancel outbox: %w", scanErr))
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, withStage("claim_server_cancel_outbox", fmt.Errorf("billing: iterate server cancel outbox: %w", err))
	}
	return out, nil
}

func (s *Service) processServerCancelRow(ctx context.Context, r serverCancelOutboxRow) bool {
	params := &stripe.SubscriptionUpdateParams{
		CancelAtPeriodEnd: stripe.Bool(true),
	}
	_, err := s.Stripe.V1Subscriptions.Update(ctx, r.subID, params)
	if err != nil && !isResourceMissing(err) {
		var se *stripe.Error
		if errors.As(err, &se) && se.Type == stripe.ErrorTypeInvalidRequest {
			sub, retErr := s.Stripe.V1Subscriptions.Retrieve(ctx, r.subID, nil)
			if isResourceMissing(retErr) || (retErr == nil && sub != nil && (sub.Status == stripe.SubscriptionStatusCanceled || sub.CancelAtPeriodEnd)) {
				err = nil
			}
		}
	}
	if err != nil && !isResourceMissing(err) {
		cls := boundString(errorClass(err), 32)
		delay := int(outboxBackoff(r.attempts) / time.Second)
		if _, dbErr := s.DB.ExecContext(ctx, failServerCancelOutboxSQL, r.id, delay, cls); dbErr != nil {
			s.Log.Error("billing: failed to record server cancel outbox retry",
				logKeySubID, r.subID, logKeyErrorClass, errorClass(dbErr))
		}
		return false
	}

	if _, dbErr := s.DB.ExecContext(ctx, deleteServerCancelOutboxSQL, r.id); dbErr != nil {
		s.Log.Error("billing: failed to delete completed server cancel outbox row",
			logKeySubID, r.subID, logKeyErrorClass, errorClass(dbErr))
		return false
	}
	return true
}
