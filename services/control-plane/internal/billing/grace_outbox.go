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

	graceRowColumns = `id, stripe_subscription_id, stripe_customer_id, origin, attempts, decision, grace_invoice_id, enqueues, decided_at`

	recordDecisionSQL = `UPDATE billing_grace_settlements
		SET decision = $2, grace_invoice_id = $3, first_failed_at = $4,
			cancel_requested_at = $5, decided_at = NOW()
		WHERE id = $1 AND decision IS NULL`

	readDecisionSQL = `SELECT decision, grace_invoice_id, decided_at FROM billing_grace_settlements WHERE id = $1`

	// reopenStaleExitSQL returns an exit that no longer holds to undecided,
	// so the row is decided again from current Stripe state. It is fenced on
	// the decided_at this run read: a run whose lease ran out cannot clear an
	// exit another run recorded since.
	reopenStaleExitSQL = `UPDATE billing_grace_settlements
		SET decision = NULL, decided_at = NULL, grace_invoice_id = NULL,
			first_failed_at = NULL, cancel_requested_at = NULL, last_error_class = $2
		WHERE id = $1 AND decision = 'exit' AND completed_at IS NULL AND decided_at = $3`

	// completeGraceSQL, failGraceSQL and releaseGraceSQL skip a completed row:
	// a run whose lease ran out must not overwrite another run's outcome.
	completeGraceSQL = `UPDATE billing_grace_settlements
		SET completed_at = NOW(), last_error_class = $2 WHERE id = $1 AND completed_at IS NULL`

	failGraceSQL = `UPDATE billing_grace_settlements
		SET attempts = attempts + 1,
			next_attempt_at = NOW() + make_interval(secs => $2),
			last_error_class = $3
		WHERE id = $1 AND completed_at IS NULL`

	// deleteUndecidedGraceSQL deletes only when no reconcile queued the row
	// again after it was claimed ($2 is the claimed enqueues).
	deleteUndecidedGraceSQL = `DELETE FROM billing_grace_settlements
		WHERE id = $1 AND decision IS NULL AND enqueues = $2`

	// releaseGraceSQL makes a re-queued row due again at once; not a failure.
	releaseGraceSQL = `UPDATE billing_grace_settlements SET next_attempt_at = NOW()
		WHERE id = $1 AND completed_at IS NULL`

	// settledGraceSQL reads a row an inline run could not claim.
	settledGraceSQL = `SELECT decision, completed_at IS NOT NULL, last_error_class
		FROM billing_grace_settlements WHERE stripe_subscription_id = $1`

	deleteCustomerGraceSQL = `DELETE FROM billing_grace_settlements WHERE stripe_customer_id = $1`

	// Stored and logged classes of the outcomes no retry fixes.
	classPostGracePaid       = "post_grace_paid"
	classVoidBlocked         = "void_blocked"
	classSubscriptionMissing = "subscription_missing"
	classProrateOverpaid     = "prorate_overpaid"
	// classExitStale: the customer paid the grace invoice or reversed the
	// cancel before the exit ran, so nothing is cancelled or waived.
	classExitStale = "exit_stale"

	// graceAlertAttempts is the failure count at which a row that keeps
	// failing is logged as an error: it blocks the customer's checkout.
	graceAlertAttempts = 6

	// graceBookkeepingBudget bounds the row writes that must land even when
	// the run's own context has ended.
	graceBookkeepingBudget = 5 * time.Second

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
	stageGraceDraft    = "grace_finalize_draft"
	stageGraceLines    = "grace_list_lines"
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
	attempts, enqueues       int
	decision, graceInvoiceID sql.NullString
	decidedAt                sql.NullTime
	reopened                 bool // a stale exit was returned to undecided in this pass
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
	if err != nil {
		s.Log.Warn("billing: claiming a grace settlement failed",
			logKeySubID, subID, logKeyErrorClass, errorClass(err), logKeyStage, errorStage(err))
		return graceOutcome{state: gracePending}
	}
	if len(rows) == 0 {
		return s.settledOutcome(ctx, subID)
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

// settledOutcome answers for a row the inline run could not claim: one the
// worker holds is pending; one already settled reports what it left owed.
func (s *Service) settledOutcome(ctx context.Context, subID string) graceOutcome {
	var decision, class sql.NullString
	var completed bool
	err := s.DB.QueryRowContext(ctx, settledGraceSQL, subID).Scan(&decision, &completed, &class)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// The worker found nothing to decide and deleted the row.
	case err != nil:
		s.Log.Warn("billing: reading a grace settlement failed",
			logKeySubID, subID, logKeyErrorClass, errorClass(err), logKeyStage, stageGraceDB)
		return graceOutcome{state: gracePending}
	case !completed:
		return graceOutcome{state: gracePending}
	case decision.String == string(decisionExit) && !class.Valid:
		// Any class on an exit means something stayed owed or was paid.
		return graceOutcome{state: graceWaived}
	}
	return s.owedNow(ctx, subID)
}

// owedNow lists subID's invoices again and reports the oldest one still owed.
func (s *Service) owedNow(ctx context.Context, subID string) graceOutcome {
	invoices, err := s.listSubscriptionInvoices(ctx, subID)
	if err != nil {
		s.Log.Warn("billing: listing invoices for a grace answer failed",
			logKeySubID, subID, logKeyErrorClass, errorClass(err), logKeyStage, errorStage(err))
		return graceOutcome{state: gracePending}
	}
	return owedFrom(invoices)
}

// owedFrom reports the grace anchor still owed, else the oldest open invoice:
// checkout refuses on any open invoice, so the cancel answer names it too.
func owedFrom(invoices []*stripe.Invoice) graceOutcome {
	if a := anchorAt(invoices, math.MaxInt64); a != nil {
		return graceOutcome{state: graceOwed, anchor: a}
	}
	var oldest *stripe.Invoice
	for _, inv := range invoices {
		if inv == nil || inv.Status != stripe.InvoiceStatusOpen {
			continue
		}
		if oldest == nil || invoiceFinalizedAt(inv) < invoiceFinalizedAt(oldest) ||
			(invoiceFinalizedAt(inv) == invoiceFinalizedAt(oldest) && inv.ID < oldest.ID) {
			oldest = inv
		}
	}
	if oldest != nil {
		return graceOutcome{state: graceOwed, anchor: oldest}
	}
	return graceOutcome{state: graceNone}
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
		if err := rs.Scan(&r.id, &r.subID, &r.cusID, &r.origin, &r.attempts, &r.decision, &r.graceInvoiceID, &r.enqueues, &r.decidedAt); err != nil {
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
		s.Log.Warn("billing: grace settlement Customer has no account; row completed with nothing to settle",
			logKeySubID, row.subID, logKeyCustomerID, row.cusID)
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
		return s.decideAndExecute(ctx, row, sub, invoices)
	}
	return s.execute(ctx, row, sub, invoices)
}

func (s *Service) decideAndExecute(ctx context.Context, row graceSettlementRow, sub *stripe.Subscription, invoices []*stripe.Invoice) (graceStep, graceOutcome, error) {
	plan := decideSettlement(sub, invoices, row.origin)
	if plan.undecided {
		return s.dropUndecided(ctx, row, invoices)
	}
	if err := s.recordDecision(ctx, &row, plan); err != nil {
		return 0, graceOutcome{}, err
	}
	return s.execute(ctx, row, sub, invoices)
}

// dropUndecided deletes a row the rule cannot decide yet (spec §5.3 case 4)
// and reports what is owed now. A row a reconcile queued again since the
// claim is kept and made due at once: the subscription changed after it was
// read, so the next pass decides it.
func (s *Service) dropUndecided(ctx context.Context, row graceSettlementRow, invoices []*stripe.Invoice) (graceStep, graceOutcome, error) {
	res, err := s.DB.ExecContext(ctx, deleteUndecidedGraceSQL, row.id, row.enqueues)
	if err != nil {
		return 0, graceOutcome{}, withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: delete undecided: %w", err))
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		if _, err := s.DB.ExecContext(ctx, releaseGraceSQL, row.id); err != nil {
			return 0, graceOutcome{}, withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: release: %w", err))
		}
		return graceStepDeferred, graceOutcome{state: gracePending}, nil
	}
	return graceStepDeleted, owedFrom(invoices), nil
}

// recordDecision writes plan unless another run decided first, then loads
// the decision that stands.
func (s *Service) recordDecision(ctx context.Context, row *graceSettlementRow, plan settlementPlan) error {
	if _, err := s.DB.ExecContext(ctx, recordDecisionSQL, row.id, string(plan.decision),
		nullString(plan.graceInvoiceID), nullTime(plan.firstFailedAt), nullTime(plan.cancelRequestedAt)); err != nil {
		return withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: record decision: %w", err))
	}
	if err := s.DB.QueryRowContext(ctx, readDecisionSQL, row.id).Scan(&row.decision, &row.graceInvoiceID, &row.decidedAt); err != nil {
		return withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: read decision: %w", err))
	}
	return nil
}

// execute carries out the recorded decision (spec §5.4). It never re-derives.
func (s *Service) execute(ctx context.Context, row graceSettlementRow, sub *stripe.Subscription, invoices []*stripe.Invoice) (graceStep, graceOutcome, error) {
	decision := settlementDecision(row.decision.String)
	if decision == decisionExit {
		return s.executeExit(ctx, row, sub, invoices)
	}
	return s.applyAndComplete(ctx, row, decision, sub, invoices)
}

// executeExit cancels, then voids. An exit that no longer holds is not
// completed: the row goes back to undecided and is decided again, so a later
// cancel or failed renewal still gets its settlement.
func (s *Service) executeExit(ctx context.Context, row graceSettlementRow, sub *stripe.Subscription, invoices []*stripe.Invoice) (graceStep, graceOutcome, error) {
	if exitStale(row, sub, invoices) {
		s.Log.Info("billing: grace exit skipped: the invoice was paid or the cancel reversed",
			logKeySubID, row.subID, logKeyErrorClass, classExitStale)
		if row.reopened {
			// ponytail: a re-decided exit that is stale at once cannot happen
			// today; completing stops a loop if decideSettlement ever drifts.
			return s.completeAnswer(ctx, row, classExitStale)
		}
		if err := s.reopenStaleExit(ctx, &row); err != nil {
			return 0, graceOutcome{}, err
		}
		return s.decideAndExecute(ctx, row, sub, invoices)
	}
	if err := s.cancelForExit(ctx, row.subID, sub); err != nil {
		return 0, graceOutcome{}, err
	}
	// Access ends with the cancel, before any invoice work can fail.
	s.reconcileAfterExit(ctx, row.subID)
	return s.applyAndComplete(ctx, row, decisionExit, sub, invoices)
}

func (s *Service) reopenStaleExit(ctx context.Context, row *graceSettlementRow) error {
	res, err := s.DB.ExecContext(ctx, reopenStaleExitSQL, row.id, classExitStale, row.decidedAt)
	if err != nil {
		return withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: reopen stale exit: %w", err))
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return withStage(stageGraceDB, errors.New("billing: grace outbox: reopen stale exit: row changed"))
	}
	row.decision, row.graceInvoiceID, row.decidedAt, row.reopened = sql.NullString{}, sql.NullString{}, sql.NullTime{}, true
	return nil
}

func (s *Service) applyAndComplete(ctx context.Context, row graceSettlementRow, decision settlementDecision, sub *stripe.Subscription, invoices []*stripe.Invoice) (graceStep, graceOutcome, error) {
	class, err := s.applyDecision(ctx, row, decision, sub, invoices)
	if err != nil {
		return 0, graceOutcome{}, err
	}
	if class != "" {
		s.Log.Error("billing: a grace settlement needs an operator; row completed",
			logKeySubID, row.subID, logKeyDecision, string(decision), logKeyErrorClass, class)
	}
	return s.completeAnswer(ctx, row, class)
}

// completeAnswer completes the row and answers the caller: an exit that
// waived everything is waived; anything else reports what is still owed.
func (s *Service) completeAnswer(ctx context.Context, row graceSettlementRow, class string) (graceStep, graceOutcome, error) {
	step, err := s.complete(ctx, row, class)
	if err != nil {
		return 0, graceOutcome{}, err
	}
	if row.decision.String == string(decisionExit) && class == "" {
		return step, graceOutcome{state: graceWaived}, nil
	}
	return step, s.owedNow(ctx, row.subID), nil
}

// exitStale: before an exit cancels a live subscription, the grace invoice
// must still be unpaid and the cancel still requested. The decision was
// recorded earlier; a retry can run after either changed.
func exitStale(row graceSettlementRow, sub *stripe.Subscription, invoices []*stripe.Invoice) bool {
	if sub.Status == stripe.SubscriptionStatusCanceled {
		return false
	}
	if !cancelStillRequested(sub) {
		return true
	}
	for _, inv := range invoices {
		if inv != nil && inv.ID == row.graceInvoiceID.String {
			return !invoiceUnpaid(inv)
		}
	}
	return true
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

// applyDecision issues the annual credit, finalizes draft targets, voids every
// target, and returns any operator class.
func (s *Service) applyDecision(ctx context.Context, row graceSettlementRow, decision settlementDecision, sub *stripe.Subscription, invoices []*stripe.Invoice) (string, error) {
	class := ""
	if decision == decisionProrateAnnual {
		c, err := s.prorateGraceInvoice(ctx, row.graceInvoiceID.String, invoices, sub.EndedAt)
		if err != nil {
			return "", err
		}
		class = c
	}
	work := voidWorkFor(decision, invoices, row.graceInvoiceID.String, row.decidedAt.Time.Unix())
	if err := s.finalizeDrafts(ctx, &work); err != nil {
		s.reportBeforeRetry(row, withPaid(class, work))
		return "", err
	}
	for _, id := range work.targets {
		c, err := s.voidGraceInvoice(ctx, id)
		if err != nil {
			s.reportBeforeRetry(row, withPaid(class, work))
			return "", err
		}
		class = mergeClass(class, c)
	}
	return withPaid(class, work), nil
}

// withPaid adds the paid-target class when no other class is set.
func withPaid(class string, work voidWork) string {
	if len(work.paid) > 0 && class == "" {
		return classPostGracePaid
	}
	return class
}

// reportBeforeRetry logs an operator class found before a step failed. A
// retry may not see it again (an exit skips paid invoices, and a draft paid
// from credit is no longer a draft), so it is reported now.
func (s *Service) reportBeforeRetry(row graceSettlementRow, class string) {
	if class != "" {
		s.Log.Error("billing: a grace settlement needs an operator; the rest is retried",
			logKeySubID, row.subID, logKeyErrorClass, class)
	}
}

// finalizeDrafts finalizes each draft target and files it as a void target,
// or as paid when finalization spent the customer's credit on it.
func (s *Service) finalizeDrafts(ctx context.Context, work *voidWork) error {
	for _, id := range work.drafts {
		inv, err := s.finalizeGraceDraft(ctx, id)
		if err != nil {
			return err
		}
		switch {
		case inv == nil:
		case inv.Status == stripe.InvoiceStatusOpen:
			work.targets = append(work.targets, id)
		case inv.AmountPaid > 0 || inv.StartingBalance != inv.EndingBalance:
			// Paid at finalization from the customer's credit balance: a void
			// cannot return it, so an operator credits it back by hand.
			work.paid = append(work.paid, id)
		}
	}
	return nil
}

// mergeClass combines operator classes: void_blocked wins, because that
// invoice stays collectible and the answer must say owed.
func mergeClass(cur, c string) string {
	if c == "" || cur == classVoidBlocked {
		return cur
	}
	return c
}

// finalizeGraceDraft finalizes a draft target with auto_advance off, so it can
// be voided: Stripe refuses to delete a subscription's draft, and never
// finalizes a canceled subscription's drafts by itself. It returns the
// finalized invoice, or nil when it is already gone. One finalized meanwhile
// fails here, and the retry lists it as open and voids it.
func (s *Service) finalizeGraceDraft(ctx context.Context, id string) (*stripe.Invoice, error) {
	inv, err := s.Stripe.V1Invoices.FinalizeInvoice(ctx, id,
		&stripe.InvoiceFinalizeInvoiceParams{AutoAdvance: stripe.Bool(false)})
	if err != nil {
		if isResourceMissing(err) {
			return nil, nil
		}
		return nil, withStage(stageGraceDraft, fmt.Errorf("billing: grace outbox: finalize draft: %w", err))
	}
	return inv, nil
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

// listSubscriptionInvoices lists every invoice of subID, all statuses and
// pages, each with all its lines: a list embeds only an invoice's first lines.
func (s *Service) listSubscriptionInvoices(ctx context.Context, subID string) ([]*stripe.Invoice, error) {
	var out []*stripe.Invoice
	for inv, err := range s.Stripe.V1Invoices.List(ctx, &stripe.InvoiceListParams{Subscription: stripe.String(subID)}).All(ctx) {
		if err != nil {
			return nil, withStage(stageGraceListInv, fmt.Errorf("billing: grace outbox: list invoices: %w", err))
		}
		if inv.Lines != nil && inv.Lines.HasMore {
			lines, err := s.allInvoiceLines(ctx, inv.ID)
			if err != nil {
				return nil, err
			}
			inv.Lines.Data, inv.Lines.HasMore = lines, false
		}
		out = append(out, inv)
	}
	return out, nil
}

func (s *Service) allInvoiceLines(ctx context.Context, invoiceID string) ([]*stripe.InvoiceLineItem, error) {
	var lines []*stripe.InvoiceLineItem
	for line, err := range s.Stripe.V1Invoices.ListLines(ctx, &stripe.InvoiceListLinesParams{Invoice: stripe.String(invoiceID)}).All(ctx) {
		if err != nil {
			return nil, withStage(stageGraceLines, fmt.Errorf("billing: grace outbox: list invoice lines: %w", err))
		}
		lines = append(lines, line)
	}
	return lines, nil
}

// completeAs records decision when none stands, then completes the row.
func (s *Service) completeAs(ctx context.Context, row graceSettlementRow, decision settlementDecision, class string) (graceStep, graceOutcome, error) {
	if !row.decision.Valid {
		if err := s.recordDecision(ctx, &row, settlementPlan{decision: decision}); err != nil {
			return 0, graceOutcome{}, err
		}
	}
	step, err := s.complete(ctx, row, class)
	return step, graceOutcome{state: graceNone}, err
}

// complete marks the row done. It writes on its own short context, so a run
// whose budget ran out after the Stripe work still records it.
func (s *Service) complete(ctx context.Context, row graceSettlementRow, class string) (graceStep, error) {
	ctx, cancel := bookkeepingContext(ctx)
	defer cancel()
	res, err := s.DB.ExecContext(ctx, completeGraceSQL, row.id, nullString(class))
	if err != nil {
		return 0, withStage(stageGraceDB, fmt.Errorf("billing: grace outbox: complete: %w", err))
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		s.Log.Warn("billing: a grace settlement was already completed or removed",
			logKeySubID, row.subID, logKeyStage, stageGraceDB)
	}
	return graceStepDone, nil
}

func bookkeepingContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), graceBookkeepingBudget)
}

// recordGraceFailure keeps the row with a backoff. The class, never the
// message, is stored and logged.
func (s *Service) recordGraceFailure(ctx context.Context, row graceSettlementRow, cause error) {
	ctx, cancel := bookkeepingContext(ctx)
	defer cancel()
	class := errorClass(cause)
	next := outboxBackoff(row.attempts + 1)
	res, err := s.DB.ExecContext(ctx, failGraceSQL, row.id, next.Seconds(), class)
	switch {
	case err != nil:
		s.Log.Error("billing: recording a grace settlement failure failed",
			logKeySubID, row.subID, logKeyErrorClass, errorClass(err), logKeyStage, stageGraceDB)
	default:
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			// Another run completed the row; its outcome stands.
			s.Log.Warn("billing: a grace settlement failure was not recorded: the row is completed or removed",
				logKeySubID, row.subID, logKeyErrorClass, class, logKeyStage, errorStage(cause))
			return
		}
	}
	attempts := row.attempts + 1
	if attempts >= graceAlertAttempts {
		s.Log.Error("billing: a grace settlement keeps failing; the customer cannot check out until it settles",
			logKeySubID, row.subID, logKeyAttempts, attempts, logKeyErrorClass, class, logKeyStage, errorStage(cause))
		return
	}
	s.Log.Warn("billing: settling a grace invoice failed; will retry",
		logKeySubID, row.subID, logKeyAttempts, attempts, logKeyErrorClass, class, logKeyStage, errorStage(cause))
}

func nullString(v string) sql.NullString { return sql.NullString{String: v, Valid: v != ""} }

func nullTime(t time.Time) sql.NullTime { return sql.NullTime{Time: t, Valid: !t.IsZero()} }
