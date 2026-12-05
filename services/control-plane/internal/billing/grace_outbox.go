package billing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/stripe/stripe-go/v87"
)

// Grace settlement outbox (spec docs/superpowers/specs/
// 2026-12-04-grace-invoices-design.md §5.3-§5.5). Each row is decided once,
// the decision is recorded before any Stripe write, and every later pass
// follows the recorded decision. No transaction is open across a Stripe call.

const (
	claimGraceSQL = `UPDATE billing_grace_settlements
		SET next_attempt_at = NOW() + make_interval(secs => $1)
		WHERE id IN (
			SELECT id FROM billing_grace_settlements
			WHERE completed_at IS NULL AND next_attempt_at <= NOW()
			ORDER BY next_attempt_at
			LIMIT $2
			FOR UPDATE SKIP LOCKED)
		RETURNING ` + graceRowColumns

	// claimGraceBySubSQL leases one subscription's row for an inline run. A
	// row the worker holds has next_attempt_at in the future and is skipped.
	claimGraceBySubSQL = `UPDATE billing_grace_settlements
		SET next_attempt_at = NOW() + make_interval(secs => $1)
		WHERE stripe_subscription_id = $2 AND completed_at IS NULL AND next_attempt_at <= NOW()
		RETURNING ` + graceRowColumns

	graceRowColumns = `id, stripe_subscription_id, stripe_customer_id, origin, attempts, decision, grace_invoice_id`

	recordDecisionSQL = `UPDATE billing_grace_settlements
		SET decision = $2, grace_invoice_id = $3, first_failed_at = $4,
			cancel_requested_at = $5, decided_at = NOW()
		WHERE id = $1 AND decision IS NULL`

	readDecisionSQL = `SELECT decision, grace_invoice_id FROM billing_grace_settlements WHERE id = $1`

	completeGraceSQL = `UPDATE billing_grace_settlements
		SET completed_at = NOW(), last_error_class = $2 WHERE id = $1`

	failGraceSQL = `UPDATE billing_grace_settlements
		SET attempts = attempts + 1,
			next_attempt_at = NOW() + make_interval(secs => $2),
			last_error_class = $3
		WHERE id = $1`

	// deferGraceSQL waits for Stripe to finalize a draft; not a failure.
	deferGraceSQL = `UPDATE billing_grace_settlements
		SET next_attempt_at = NOW() + INTERVAL '1 hour' WHERE id = $1`

	deleteUndecidedGraceSQL = `DELETE FROM billing_grace_settlements WHERE id = $1 AND decision IS NULL`

	deleteCustomerGraceSQL = `DELETE FROM billing_grace_settlements WHERE stripe_customer_id = $1`

	// Stored and logged classes of the outcomes no retry fixes.
	classPostGracePaid       = "post_grace_paid"
	classVoidBlocked         = "void_blocked"
	classSubscriptionMissing = "subscription_missing"
	classProrateOverpaid     = "prorate_overpaid"

	graceVoidKeyPrefix    = "grace-void:"
	graceCancelKeyPrefix  = "grace-exit-cancel:"
	graceProrateKeyPrefix = "grace-prorate:"

	// settleNowBudget bounds an inline run for a waiting user.
	settleNowBudget = 10 * time.Second

	logKeyInvoiceID = "invoice_id"
	logKeyDecision  = "decision"

	stageGraceClaim    = "grace_claim"
	stageGraceDB       = "grace_db"
	stageGraceListInv  = "grace_list_invoices"
	stageGraceRetrieve = "grace_retrieve_subscription"
	stageGraceCancel   = "grace_cancel"
	stageGraceProrate  = "grace_prorate"
	stageGraceVoid     = "grace_void"
)

// Outcome states for an inline run's caller.
const (
	graceWaived  = "waived"
	graceOwed    = "owed"
	gracePending = "pending"
	graceNone    = "none"
)

type graceOutcome struct {
	state  string
	anchor *stripe.Invoice // set for graceOwed
}

type graceSettlementRow struct {
	id, subID, cusID, origin string
	attempts                 int
	decision, graceInvoiceID sql.NullString
}

// graceStep is how one pass over a row ended.
type graceStep int

const (
	graceStepDone graceStep = iota
	graceStepDeferred
	graceStepDeleted
)

// ProcessGraceOutbox settles up to outboxBatch due rows and returns how many
// completed. A row that fails is kept with a backoff; an error means the claim
// failed or ctx ended.
func (s *Service) ProcessGraceOutbox(ctx context.Context) (completed int, err error) {
	rows, err := s.claimGrace(ctx, claimGraceSQL, outboxLease.Seconds(), outboxBatch)
	if err != nil {
		return 0, err
	}
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return completed, err
		}
		step, _, err := s.settleRow(ctx, row)
		if err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return completed, cerr // the lease expires and the row is retried
			}
			s.recordGraceFailure(ctx, row, err)
			continue
		}
		if step == graceStepDone {
			completed++
		}
	}
	return completed, nil
}

// settleSubscriptionNow runs one subscription's settlement for a waiting user,
// detached from the request and bounded to settleNowBudget. Anything not
// finished is gracePending; the worker finishes it.
func (s *Service) settleSubscriptionNow(ctx context.Context, subID, cusID string) graceOutcome {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleNowBudget)
	defer cancel()
	if _, err := s.DB.ExecContext(ctx, enqueueSettlementSQL, subID, cusID); err != nil {
		s.Log.Warn("billing: queueing a grace settlement failed",
			logKeySubID, subID, logKeyErrorClass, errorClass(err), logKeyStage, stageGraceDB)
		return graceOutcome{state: gracePending}
	}
	rows, err := s.claimGrace(ctx, claimGraceBySubSQL, outboxLease.Seconds(), subID)
	if err != nil || len(rows) == 0 {
		return graceOutcome{state: gracePending}
	}
	step, out, err := s.settleRow(ctx, rows[0])
	if err != nil {
		s.recordGraceFailure(ctx, rows[0], err)
		return graceOutcome{state: gracePending}
	}
	if step == graceStepDeferred {
		return graceOutcome{state: gracePending}
	}
	return out
}

// claimGrace leases rows and reads them completely before any Stripe call.
func (s *Service) claimGrace(ctx context.Context, query string, args ...any) ([]graceSettlementRow, error) {
	rs, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, withStage(stageGraceClaim, fmt.Errorf("billing: grace outbox: claim: %w", err))
	}
	defer func() { _ = rs.Close() }()
	var rows []graceSettlementRow
	for rs.Next() {
		var r graceSettlementRow
		if err := rs.Scan(&r.id, &r.subID, &r.cusID, &r.origin, &r.attempts, &r.decision, &r.graceInvoiceID); err != nil {
			return nil, withStage(stageGraceClaim, fmt.Errorf("billing: grace outbox: scan: %w", err))
		}
		rows = append(rows, r)
	}
	if err := rs.Err(); err != nil {
		return nil, withStage(stageGraceClaim, fmt.Errorf("billing: grace outbox: claim: %w", err))
	}
	return rows, nil
}

// settleRow decides (once) and executes one claimed row.
func (s *Service) settleRow(ctx context.Context, row graceSettlementRow) (graceStep, graceOutcome, error) {
	var mapped bool
	if err := s.DB.QueryRowContext(ctx, customerMappedSQL, row.cusID).Scan(&mapped); err != nil {
		return 0, graceOutcome{}, withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: mapping: %w", err))
	}
	if !mapped {
		// Account erased or Customer deleted: nothing is collectable through Concord.
		return s.completeAs(ctx, row, decisionNone, "")
	}
	sub, err := s.Stripe.V1Subscriptions.Retrieve(ctx, row.subID, nil)
	if err != nil {
		if isResourceMissing(err) {
			s.Log.Error("billing: grace settlement subscription is missing in Stripe; row completed. Check that the Stripe key belongs to the account holding it",
				logKeySubID, row.subID, logKeyErrorClass, classSubscriptionMissing)
			return s.completeAs(ctx, row, decisionNone, classSubscriptionMissing)
		}
		return 0, graceOutcome{}, withStage(stageGraceRetrieve, fmt.Errorf("billing: grace outbox: retrieve subscription: %w", err))
	}
	invoices, err := s.listSubscriptionInvoices(ctx, row.subID)
	if err != nil {
		return 0, graceOutcome{}, err
	}
	if !row.decision.Valid {
		plan := decideSettlement(sub, invoices, row.origin)
		if plan.undecided {
			return s.dropUndecided(ctx, row, invoices)
		}
		if err := s.recordDecision(ctx, &row, plan); err != nil {
			return 0, graceOutcome{}, err
		}
	}
	return s.execute(ctx, row, sub, invoices)
}

// dropUndecided deletes a row the rule cannot decide yet (spec §5.3 case 4)
// and reports what is owed now.
func (s *Service) dropUndecided(ctx context.Context, row graceSettlementRow, invoices []*stripe.Invoice) (graceStep, graceOutcome, error) {
	if _, err := s.DB.ExecContext(ctx, deleteUndecidedGraceSQL, row.id); err != nil {
		return 0, graceOutcome{}, withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: delete undecided: %w", err))
	}
	out := graceOutcome{state: graceNone}
	if a := anchorAt(invoices, math.MaxInt64); a != nil {
		out = graceOutcome{state: graceOwed, anchor: a}
	}
	return graceStepDeleted, out, nil
}

// recordDecision writes plan unless another run decided first, then loads
// the decision that stands.
func (s *Service) recordDecision(ctx context.Context, row *graceSettlementRow, plan settlementPlan) error {
	if _, err := s.DB.ExecContext(ctx, recordDecisionSQL, row.id, string(plan.decision),
		nullString(plan.graceInvoiceID), nullTime(plan.firstFailedAt), nullTime(plan.cancelRequestedAt)); err != nil {
		return withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: record decision: %w", err))
	}
	if err := s.DB.QueryRowContext(ctx, readDecisionSQL, row.id).Scan(&row.decision, &row.graceInvoiceID); err != nil {
		return withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: read decision: %w", err))
	}
	return nil
}

// execute carries out the recorded decision (spec §5.4). It never re-derives.
func (s *Service) execute(ctx context.Context, row graceSettlementRow, sub *stripe.Subscription, invoices []*stripe.Invoice) (graceStep, graceOutcome, error) {
	decision := settlementDecision(row.decision.String)
	out := graceOutcome{state: graceNone}
	if decision == decisionExit {
		out.state = graceWaived
		if err := s.cancelForExit(ctx, row.subID, sub); err != nil {
			return 0, graceOutcome{}, err
		}
	}
	work, class, err := s.applyDecision(ctx, row, decision, sub, invoices)
	if err != nil {
		return 0, graceOutcome{}, err
	}
	// A draft is voided once Stripe finalizes it; wait for that first.
	if work.drafts > 0 {
		if _, err := s.DB.ExecContext(ctx, deferGraceSQL, row.id); err != nil {
			return 0, graceOutcome{}, withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: defer: %w", err))
		}
		return graceStepDeferred, out, nil
	}
	if class != "" {
		s.Log.Error("billing: a grace settlement needs an operator; row completed",
			logKeySubID, row.subID, logKeyDecision, string(decision), logKeyErrorClass, class)
	}
	if decision == decisionExit {
		s.reconcileAfterExit(ctx, row.subID)
	}
	step, _, err := s.complete(ctx, row, class)
	return step, out, err
}

// cancelForExit ends the subscription now; an already canceled one is left.
func (s *Service) cancelForExit(ctx context.Context, subID string, sub *stripe.Subscription) error {
	if sub.Status == stripe.SubscriptionStatusCanceled {
		return nil
	}
	params := &stripe.SubscriptionCancelParams{InvoiceNow: stripe.Bool(false), Prorate: stripe.Bool(false)}
	params.SetIdempotencyKey(graceCancelKeyPrefix + subID)
	if _, err := s.Stripe.V1Subscriptions.Cancel(ctx, subID, params); err != nil {
		return withStage(stageGraceCancel, fmt.Errorf("billing: grace outbox: cancel: %w", err))
	}
	return nil
}

// applyDecision issues the annual credit and the voids, and returns the void
// work and any operator class.
func (s *Service) applyDecision(ctx context.Context, row graceSettlementRow, decision settlementDecision, sub *stripe.Subscription, invoices []*stripe.Invoice) (voidWork, string, error) {
	class := ""
	if decision == decisionProrateAnnual {
		c, err := s.prorateGraceInvoice(ctx, row.graceInvoiceID.String, invoices, sub.EndedAt)
		if err != nil {
			return voidWork{}, "", err
		}
		class = c
	}
	work := voidWorkFor(decision, invoices, row.graceInvoiceID.String)
	for _, id := range work.targets {
		c, err := s.voidGraceInvoice(ctx, id)
		if err != nil {
			return voidWork{}, "", err
		}
		if c != "" {
			class = c
		}
	}
	if len(work.paid) > 0 && class == "" {
		class = classPostGracePaid
	}
	return work, class, nil
}

// reconcileAfterExit is best effort: the row and tier move now instead of on
// the webhook.
func (s *Service) reconcileAfterExit(ctx context.Context, subID string) {
	if _, err := s.Reconcile(ctx, subID, "", ""); err != nil {
		s.Log.Warn("billing: reconcile after a grace exit failed; the webhook will finish it",
			logKeySubID, subID, logKeyErrorClass, errorClass(err), logKeyStage, errorStage(err))
	}
}

// prorateGraceInvoice lowers the annual grace invoice to the days used with a
// credit note. The credit is measured from the invoice total less earlier
// pre-payment credit notes, so a re-run credits nothing twice and a customer
// balance applied to the invoice still counts toward what was owed. Stripe
// caps a credit at what remains; when the customer already paid or had
// applied more than the days used owe, the remainder is credited and the row
// is flagged for an operator refund. A paid or voided invoice is skipped.
func (s *Service) prorateGraceInvoice(ctx context.Context, id string, invoices []*stripe.Invoice, endedAt int64) (string, error) {
	for _, inv := range invoices {
		if inv.ID != id || !invoiceUnpaid(inv) {
			continue
		}
		credit := inv.Total - inv.PrePaymentCreditNotesAmount - proratedOwed(inv, endedAt)
		if credit <= 0 {
			return "", nil
		}
		class := ""
		if credit > inv.AmountRemaining {
			credit, class = inv.AmountRemaining, classProrateOverpaid
			s.Log.Error("billing: an annual grace invoice was paid past the days used; refund the difference by hand",
				logKeyInvoiceID, id, logKeyErrorClass, classProrateOverpaid)
		}
		if credit <= 0 {
			return class, nil
		}
		params := &stripe.CreditNoteCreateParams{
			Invoice: stripe.String(id), Amount: stripe.Int64(credit),
			Reason: stripe.String(string(stripe.CreditNoteReasonOrderChange)),
		}
		params.SetIdempotencyKey(graceProrateKeyPrefix + id)
		if _, err := s.Stripe.V1CreditNotes.Create(ctx, params); err != nil {
			return "", withStage(stageGraceProrate, fmt.Errorf("billing: grace outbox: credit note: %w", err))
		}
		return class, nil
	}
	return "", nil
}

// voidGraceInvoice voids id. On a refusal it re-reads the invoice and returns
// the operator class its state calls for, or the error to retry.
func (s *Service) voidGraceInvoice(ctx context.Context, id string) (string, error) {
	params := &stripe.InvoiceVoidInvoiceParams{}
	params.SetIdempotencyKey(graceVoidKeyPrefix + id)
	_, verr := s.Stripe.V1Invoices.VoidInvoice(ctx, id, params)
	if verr == nil {
		return "", nil
	}
	inv, err := s.Stripe.V1Invoices.Retrieve(ctx, id, nil)
	if err != nil {
		return "", withStage(stageGraceVoid, fmt.Errorf("billing: grace outbox: void: %w", errors.Join(verr, err)))
	}
	switch {
	case inv.Status == stripe.InvoiceStatusVoid:
		return "", nil
	case inv.Status == stripe.InvoiceStatusPaid:
		return classPostGracePaid, nil
	case invoiceUnpaid(inv) && inv.AmountPaid > 0:
		s.Log.Error("billing: Stripe refused to void a partly paid invoice; issue a credit note by hand",
			logKeyInvoiceID, id, logKeyErrorClass, classVoidBlocked)
		return classVoidBlocked, nil
	}
	return "", withStage(stageGraceVoid, fmt.Errorf("billing: grace outbox: void: %w", verr))
}

// listSubscriptionInvoices lists every invoice of subID, all statuses and pages.
func (s *Service) listSubscriptionInvoices(ctx context.Context, subID string) ([]*stripe.Invoice, error) {
	var out []*stripe.Invoice
	for inv, err := range s.Stripe.V1Invoices.List(ctx, &stripe.InvoiceListParams{Subscription: stripe.String(subID)}).All(ctx) {
		if err != nil {
			return nil, withStage(stageGraceListInv, fmt.Errorf("billing: grace outbox: list invoices: %w", err))
		}
		out = append(out, inv)
	}
	return out, nil
}

// completeAs records decision when none stands, then completes the row.
func (s *Service) completeAs(ctx context.Context, row graceSettlementRow, decision settlementDecision, class string) (graceStep, graceOutcome, error) {
	if !row.decision.Valid {
		if err := s.recordDecision(ctx, &row, settlementPlan{decision: decision}); err != nil {
			return 0, graceOutcome{}, err
		}
	}
	return s.complete(ctx, row, class)
}

func (s *Service) complete(ctx context.Context, row graceSettlementRow, class string) (graceStep, graceOutcome, error) {
	if _, err := s.DB.ExecContext(ctx, completeGraceSQL, row.id, nullString(class)); err != nil {
		return 0, graceOutcome{}, withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: complete: %w", err))
	}
	out := graceOutcome{state: graceNone}
	if row.decision.String == string(decisionExit) {
		out.state = graceWaived
	}
	return graceStepDone, out, nil
}

// recordGraceFailure keeps the row with a backoff. The class, never the
// message, is stored and logged.
func (s *Service) recordGraceFailure(ctx context.Context, row graceSettlementRow, cause error) {
	class := errorClass(cause)
	next := outboxBackoff(row.attempts + 1)
	if _, err := s.DB.ExecContext(ctx, failGraceSQL, row.id, next.Seconds(), class); err != nil {
		s.Log.Error("billing: recording a grace settlement failure failed",
			logKeySubID, row.subID, logKeyErrorClass, errorClass(err), logKeyStage, stageGraceDB)
	}
	s.Log.Warn("billing: settling a grace invoice failed; will retry",
		logKeySubID, row.subID, logKeyAttempts, row.attempts+1, logKeyErrorClass, class, logKeyStage, errorStage(cause))
}

func nullString(v string) sql.NullString { return sql.NullString{String: v, Valid: v != ""} }

func nullTime(t time.Time) sql.NullTime { return sql.NullTime{Time: t, Valid: !t.IsZero()} }
