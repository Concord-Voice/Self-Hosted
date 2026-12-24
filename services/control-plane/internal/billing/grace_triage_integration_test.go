package billing

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stripe/stripe-go/v87"
)

// Phase 8 review fixes on the grace settlement worker: stale exits, owed
// answers, completed-row fences, bookkeeping writes and their logs.

func setInvoice(f *fakeStripe, id string, edit func(*fakeInvoice)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, inv := range f.invoices {
		if inv.ID == id {
			edit(inv)
		}
	}
}

func expireLease(t *testing.T, env *testEnv, subID string) {
	t.Helper()
	_, err := env.DB.Exec(`UPDATE billing_grace_settlements SET next_attempt_at = NOW() WHERE stripe_subscription_id = $1`, subID)
	require.NoError(t, err)
}

func TestGraceOutbox_StaleRunCannotOverwriteCompletedRow(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_vb", "cus_vb")
	setInvoice(fake, "in_feb_sub_vb", func(inv *fakeInvoice) { inv.AmountPaid = 100 })
	fake.requestCancelAt("sub_vb", graceFailAt+graceDay)
	enqueueGrace(t, env.DB, "sub_vb", "cus_vb")
	ctx := graceCtx(t)
	rows, err := env.Svc.claimGrace(ctx, claimGraceSQL, outboxLease.Seconds(), outboxBatch)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	expireLease(t, env, "sub_vb") // the worker's lease ran out

	require.Equal(t, graceOwed, env.Svc.settleSubscriptionNow(ctx, "sub_vb", "cus_vb").state)
	require.Equal(t, classVoidBlocked, mustGraceState(t, env.DB, "sub_vb").ErrorClass.String)

	// The stale worker run fails afterwards and records it.
	fake.failOn(http.MethodGet, subPath+"sub_vb", http.StatusInternalServerError, serverErrorBody)
	_, _, err = env.Svc.settleRow(ctx, rows[0])
	require.Error(t, err)
	env.Svc.recordGraceFailure(ctx, rows[0], err)
	clearFailure(fake, http.MethodGet, subPath+"sub_vb")

	st := mustGraceState(t, env.DB, "sub_vb")
	assert.Equal(t, classVoidBlocked, st.ErrorClass.String, "a stale run keeps off a completed row")
	assert.Zero(t, st.Attempts)
	assert.Equal(t, graceOwed, env.Svc.settledOutcome(ctx, "sub_vb").state)
}

func TestGraceOutbox_ExitStaleWhenGraceInvoicePaid(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_sp", "cus_sp")
	fake.requestCancelAt("sub_sp", graceFailAt+graceDay)
	enqueueGrace(t, env.DB, "sub_sp", "cus_sp")
	// The first pass records the exit, then the cancel fails.
	fake.failOn(http.MethodDelete, subPath+"sub_sp", http.StatusInternalServerError, serverErrorBody)
	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	require.Equal(t, string(decisionExit), mustGraceState(t, env.DB, "sub_sp").Decision.String)
	clearFailure(fake, http.MethodDelete, subPath+"sub_sp")

	// The customer pays before the retry.
	setInvoice(fake, "in_feb_sub_sp", func(inv *fakeInvoice) { inv.Status = "paid"; inv.AmountPaid = 899 })
	expireLease(t, env, "sub_sp")
	out := env.Svc.settleSubscriptionNow(graceCtx(t), "sub_sp", "cus_sp")

	assert.Len(t, fake.requestsTo(http.MethodDelete, subPath+"sub_sp"), 1, "only the failed cancel: the retry cancels nothing")
	assert.Equal(t, graceNone, out.state, "nothing was waived and nothing is owed")
	_, ok := loadGraceState(t, env.DB, "sub_sp")
	assert.False(t, ok, "the stale exit is decided again and dropped, not completed")
}

func TestGraceOutbox_ExitStaleWhenCancelReversed(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_sr", "cus_sr")
	fake.requestCancelAt("sub_sr", graceFailAt+graceDay)
	enqueueGrace(t, env.DB, "sub_sr", "cus_sr")
	fake.failOn(http.MethodDelete, subPath+"sub_sr", http.StatusInternalServerError, serverErrorBody)
	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	clearFailure(fake, http.MethodDelete, subPath+"sub_sr")

	// The customer keeps the plan in the Portal before the retry.
	fake.mu.Lock()
	fake.findSubscription("sub_sr").CancelAtPeriodEnd = false
	fake.mu.Unlock()
	expireLease(t, env, "sub_sr")
	out := env.Svc.settleSubscriptionNow(graceCtx(t), "sub_sr", "cus_sr")

	assert.Len(t, fake.requestsTo(http.MethodDelete, subPath+"sub_sr"), 1, "the kept subscription is not cancelled")
	assert.Equal(t, "open", fake.invoiceStatus("in_feb_sub_sr"), "and nothing is waived")
	assert.Equal(t, graceOwed, out.state)
	_, ok := loadGraceState(t, env.DB, "sub_sr")
	assert.False(t, ok, "no completed row is left to block a later settlement")

	// The customer cancels again: a new settlement is enqueued and carried out.
	fake.requestCancelAt("sub_sr", graceFailAt+2*graceDay)
	enqueueGrace(t, env.DB, "sub_sr", "cus_sr")
	expireLease(t, env, "sub_sr")
	again := env.Svc.settleSubscriptionNow(graceCtx(t), "sub_sr", "cus_sr")

	assert.Equal(t, graceWaived, again.state, "the second cancel gets the exit")
	assert.Equal(t, "void", fake.invoiceStatus("in_feb_sub_sr"))
}

func TestGraceOutbox_EnqueueDuringStaleExitKeepsRow(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_eq", "cus_eq")
	fake.requestCancelAt("sub_eq", graceFailAt+graceDay)
	enqueueGrace(t, env.DB, "sub_eq", "cus_eq")
	fake.failOn(http.MethodDelete, subPath+"sub_eq", http.StatusInternalServerError, serverErrorBody)
	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	clearFailure(fake, http.MethodDelete, subPath+"sub_eq")
	fake.mu.Lock()
	fake.findSubscription("sub_eq").CancelAtPeriodEnd = false
	fake.mu.Unlock()
	expireLease(t, env, "sub_eq")
	rows, err := env.Svc.claimGrace(graceCtx(t), claimGraceSQL, outboxLease.Seconds(), outboxBatch)
	require.NoError(t, err)
	require.Len(t, rows, 1)

	// An event lands after the claim, while the row still records the exit.
	enqueueGrace(t, env.DB, "sub_eq", "cus_eq")
	_, _, err = env.Svc.settleRow(graceCtx(t), rows[0])
	require.NoError(t, err)

	st, ok := loadGraceState(t, env.DB, "sub_eq")
	require.True(t, ok, "the queued event keeps the row for another decision")
	assert.False(t, st.Completed)
}

func TestGraceOutbox_CancelReversedBeforeDecisionIsNoExit(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_rb", "cus_rb")
	fake.requestCancelAt("sub_rb", graceFailAt+graceDay)
	fake.mu.Lock()
	fake.findSubscription("sub_rb").CancelAtPeriodEnd = false
	fake.mu.Unlock()
	enqueueGrace(t, env.DB, "sub_rb", "cus_rb")

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	assert.Empty(t, fake.requestsTo(http.MethodDelete, subPath+"sub_rb"), "a kept subscription is never cancelled")
	_, ok := loadGraceState(t, env.DB, "sub_rb")
	assert.False(t, ok, "an active subscription with no cancel pending is undecided")
}

func TestGraceOutbox_VoidRefusedButAlreadyVoidCompletes(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	seedEvidence(t, env, "sub_av", "cus_av")
	fake.failOn(http.MethodPost, "/v1/invoices/in_mar_sub_av/void", http.StatusBadRequest,
		`{"error":{"type":"invalid_request_error","message":"You can only void open invoices (void)."}}`)
	fake.failOn(http.MethodGet, "/v1/invoices/in_mar_sub_av", http.StatusOK,
		`{"id":"in_mar_sub_av","object":"invoice","status":"void"}`)

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	st := mustGraceState(t, env.DB, "sub_av")
	assert.True(t, st.Completed, "an invoice voided meanwhile counts as voided")
	assert.False(t, st.ErrorClass.Valid, "and needs no operator")
}

func TestOwedFrom_FallsBackToOldestOpenInvoice(t *testing.T) {
	never := &stripe.Invoice{ID: "in_b", Status: stripe.InvoiceStatusOpen, StatusTransitions: &stripe.InvoiceStatusTransitions{FinalizedAt: 20}}
	older := &stripe.Invoice{ID: "in_c", Status: stripe.InvoiceStatusOpen, StatusTransitions: &stripe.InvoiceStatusTransitions{FinalizedAt: 10}}
	uncollectible := &stripe.Invoice{ID: "in_a", Status: stripe.InvoiceStatusUncollectible, StatusTransitions: &stripe.InvoiceStatusTransitions{FinalizedAt: 1}}

	out := owedFrom([]*stripe.Invoice{never, older, uncollectible})

	assert.Equal(t, graceOwed, out.state, "an open invoice never attempted is still owed: checkout refuses on it")
	require.NotNil(t, out.anchor)
	assert.Equal(t, "in_c", out.anchor.ID, "the oldest open one, as checkout picks")
	assert.Equal(t, graceNone, owedFrom([]*stripe.Invoice{uncollectible}).state, "uncollectible does not block checkout")
}

func TestGraceResponse_NothingOwedOmitsGrace(t *testing.T) {
	_, ok := graceResponse(graceOutcome{state: graceNone})
	assert.False(t, ok)
}

func TestRecordGraceFailure_WritesOnEndedContextAndAlerts(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	seedEvidence(t, env, "sub_bk", "cus_bk")
	rows, err := env.Svc.claimGrace(graceCtx(t), claimGraceSQL, outboxLease.Seconds(), outboxBatch)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	ended, cancel := context.WithCancel(graceCtx(t))
	cancel()

	row := rows[0]
	row.attempts = graceAlertAttempts - 1
	env.Svc.recordGraceFailure(ended, row, withStage(stageGraceVoid, assert.AnError))

	assert.Equal(t, 1, mustGraceState(t, env.DB, "sub_bk").Attempts, "the failure is stored though the run's context ended")
	assert.Contains(t, env.Logs.String(), "keeps failing", "a row that keeps failing is logged as an error")
}

func TestComplete_WritesOnEndedContext(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	seedEvidence(t, env, "sub_ce", "cus_ce")
	rows, err := env.Svc.claimGrace(graceCtx(t), claimGraceSQL, outboxLease.Seconds(), outboxBatch)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	_, err = env.DB.Exec(`UPDATE billing_grace_settlements SET decision = 'none', decided_at = NOW() WHERE stripe_subscription_id = 'sub_ce'`)
	require.NoError(t, err)
	ended, cancel := context.WithCancel(graceCtx(t))
	cancel()

	_, err = env.Svc.complete(ended, rows[0], "")
	require.NoError(t, err)
	assert.True(t, mustGraceState(t, env.DB, "sub_ce").Completed)
}

func TestGraceOutbox_UnmappedCustomerIsLogged(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	enqueueGrace(t, env.DB, "sub_um", "cus_um") // no account maps cus_um

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	assert.True(t, mustGraceState(t, env.DB, "sub_um").Completed)
	assert.Contains(t, env.Logs.String(), "has no account")
}

func TestOldestOpenInvoice_EqualFinalizedAtPicksLowerID(t *testing.T) {
	env, _ := invoiceDueEnv(t, "cus_tb")
	for _, id := range []string{"in_tb_b", "in_tb_a", "in_tb_c"} {
		env.Fake.seedInvoice(fakeInvoice{ID: id, Status: "open", Customer: "cus_tb", Subscription: "sub_tb",
			AttemptCount: 1, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar, AmountDue: 899})
	}

	inv, err := env.Svc.oldestOpenInvoice(context.Background(), "cus_tb")
	require.NoError(t, err)
	require.NotNil(t, inv)
	assert.Equal(t, "in_tb_a", inv.ID, "a tie goes to the lower ID, as the grace answer picks")
}

func TestCheckout_PendingSettlementReadFailsAnswers503(t *testing.T) {
	env, user := invoiceDueEnv(t, "cus_rf")
	_, err := ownerPool(t).Exec(`ALTER TABLE billing_grace_settlements RENAME TO billing_grace_settlements_hidden`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := ownerPool(t).Exec(`ALTER TABLE billing_grace_settlements_hidden RENAME TO billing_grace_settlements`)
		require.NoError(t, err)
	})

	w := postCheckout(env.Svc, user, bodyWingYearly)

	assert.Equal(t, http.StatusServiceUnavailable, w.Code, "body: %s", w.Body.String())
	assert.Empty(t, env.Fake.requestsTo(http.MethodGet, sessionsListPath), "nothing past the refusal runs")
	assert.Empty(t, env.Fake.requestsTo(http.MethodPost, "/v1/checkout/sessions"))
}

func TestErasureOutbox_GraceDeleteFailureKeepsErasureRow(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	fake.seedCustomer("cus_ed")
	enqueueOutbox(t, env.DB, "cus_ed")
	enqueueGrace(t, env.DB, "sub_ed", "cus_ed")
	_, err := ownerPool(t).Exec(`
		CREATE FUNCTION test_refuse_grace_delete() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE TRIGGER test_refuse_grace_delete BEFORE DELETE ON billing_grace_settlements
		FOR EACH ROW EXECUTE FUNCTION test_refuse_grace_delete();`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := ownerPool(t).Exec(`DROP TRIGGER test_refuse_grace_delete ON billing_grace_settlements;
			DROP FUNCTION test_refuse_grace_delete();`)
		require.NoError(t, err)
	})

	_, err = env.Svc.ProcessOutbox(outboxCtx(t))
	require.NoError(t, err)

	var n int
	require.NoError(t, env.DB.QueryRow(`SELECT count(*) FROM billing_erasure_outbox WHERE stripe_customer_id = 'cus_ed'`).Scan(&n))
	assert.Equal(t, 1, n, "the erasure row stays until the settlement rows are gone")
	_, ok := loadGraceState(t, env.DB, "sub_ed")
	assert.True(t, ok)
	assert.Contains(t, env.Logs.String(), "removing an erased customer's grace settlements failed")
}

func TestGraceOutbox_StaleRunCannotReopenRedecidedExit(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_rd", "cus_rd")
	fake.requestCancelAt("sub_rd", graceFailAt+graceDay)
	enqueueGrace(t, env.DB, "sub_rd", "cus_rd")
	fake.failOn(http.MethodDelete, subPath+"sub_rd", http.StatusInternalServerError, serverErrorBody)
	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	clearFailure(fake, http.MethodDelete, subPath+"sub_rd")
	fake.mu.Lock()
	fake.findSubscription("sub_rd").CancelAtPeriodEnd = false
	fake.mu.Unlock()
	expireLease(t, env, "sub_rd")
	rows, err := env.Svc.claimGrace(graceCtx(t), claimGraceSQL, outboxLease.Seconds(), outboxBatch)
	require.NoError(t, err)
	require.Len(t, rows, 1)

	// Another run re-decides the exit after this run read the row.
	_, err = env.DB.ExecContext(graceCtx(t),
		`UPDATE billing_grace_settlements SET decided_at = decided_at + INTERVAL '1 second' WHERE stripe_subscription_id = 'sub_rd'`)
	require.NoError(t, err)
	_, _, err = env.Svc.settleRow(graceCtx(t), rows[0])
	require.Error(t, err, "the stale run must not reopen the newer exit")

	st := mustGraceState(t, env.DB, "sub_rd")
	assert.Equal(t, "exit", st.Decision.String, "the newer exit is kept")
}

func TestGraceOutbox_CreditPaidDraftLoggedBeforeFinalizeRetry(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_cv")
	seedCanceledFakeSub(t, fake, "sub_cv", "cus_cv", "payment_failed")
	fake.seedInvoice(fakeInvoice{ID: "in_feb_cv", Status: "open", Customer: "cus_cv", Subscription: "sub_cv",
		AttemptCount: 5, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar})
	fake.seedInvoice(fakeInvoice{ID: "in_mar_cv", Status: "draft", Customer: "cus_cv", Subscription: "sub_cv",
		LineStart: graceMar, LineEnd: graceApr, CreditApplied: 899})
	// A later draft cannot be finalized, after the first was paid from credit.
	fake.seedInvoice(fakeInvoice{ID: "in_apr_cv", Status: "draft", Customer: "cus_cv", Subscription: "sub_cv",
		LineStart: graceApr, LineEnd: graceApr + 30*graceDay})
	fake.failOn(http.MethodPost, "/v1/invoices/in_apr_cv/finalize", http.StatusInternalServerError, serverErrorBody)
	fake.failOn(http.MethodGet, "/v1/invoices/in_apr_cv", http.StatusInternalServerError, serverErrorBody)
	enqueueGrace(t, env.DB, "sub_cv", "cus_cv")

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	require.False(t, mustGraceState(t, env.DB, "sub_cv").Completed, "the failed finalize is retried")
	requireLogLine(t, env, "ERROR", "billing: a grace settlement needs an operator; the rest is retried",
		"error_class="+classPostGracePaid)
}

func TestGraceOutbox_ExitGraceInvoicePaidBeforeVoidRetryNeedsOperator(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_pv", "cus_pv")
	fake.requestCancelAt("sub_pv", graceFailAt+graceDay)
	enqueueGrace(t, env.DB, "sub_pv", "cus_pv")
	fake.failOn(http.MethodPost, "/v1/invoices/in_feb_sub_pv/void", http.StatusInternalServerError, serverErrorBody)
	fake.failOn(http.MethodGet, "/v1/invoices/in_feb_sub_pv", http.StatusInternalServerError, serverErrorBody)
	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	require.Len(t, fake.requestsTo(http.MethodDelete, subPath+"sub_pv"), 1, "the exit cancelled before the void failed")

	// The customer pays the still-open grace invoice before the retry.
	clearFailure(fake, http.MethodPost, "/v1/invoices/in_feb_sub_pv/void")
	clearFailure(fake, http.MethodGet, "/v1/invoices/in_feb_sub_pv")
	setInvoice(fake, "in_feb_sub_pv", func(inv *fakeInvoice) { inv.Status = "paid"; inv.AmountPaid = 899 })
	expireLease(t, env, "sub_pv")
	out := env.Svc.settleSubscriptionNow(graceCtx(t), "sub_pv", "cus_pv")

	st := mustGraceState(t, env.DB, "sub_pv")
	assert.True(t, st.Completed)
	assert.Equal(t, classPostGracePaid, st.ErrorClass.String, "a payment after the cancel is refunded by an operator")
	assert.NotEqual(t, graceWaived, out.state)
}

func TestGraceOutbox_ExitOtherInvoicePaidBeforeVoidRetryNeedsOperator(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_po", "cus_po")
	fake.seedInvoice(fakeInvoice{ID: "in_mar_po", Status: "open", Customer: "cus_po", Subscription: "sub_po",
		AttemptCount: 1, FinalizedAt: graceMarFinal, LineStart: graceMar, LineEnd: graceApr, AmountDue: 899})
	fake.requestCancelAt("sub_po", graceFailAt+graceDay)
	enqueueGrace(t, env.DB, "sub_po", "cus_po")
	fake.failOn(http.MethodPost, "/v1/invoices/in_mar_po/void", http.StatusInternalServerError, serverErrorBody)
	fake.failOn(http.MethodGet, "/v1/invoices/in_mar_po", http.StatusInternalServerError, serverErrorBody)
	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	require.False(t, mustGraceState(t, env.DB, "sub_po").Completed, "the failed void is retried")

	// The customer pays the second invoice, not the grace invoice, before the retry.
	clearFailure(fake, http.MethodPost, "/v1/invoices/in_mar_po/void")
	clearFailure(fake, http.MethodGet, "/v1/invoices/in_mar_po")
	setInvoice(fake, "in_mar_po", func(inv *fakeInvoice) {
		inv.Status, inv.AmountPaid, inv.PaidAt = "paid", 899, time.Now().Unix()+60
	})
	expireLease(t, env, "sub_po")
	out := env.Svc.settleSubscriptionNow(graceCtx(t), "sub_po", "cus_po")

	st := mustGraceState(t, env.DB, "sub_po")
	assert.True(t, st.Completed)
	assert.Equal(t, classPostGracePaid, st.ErrorClass.String, "a payment after the decision is refunded by an operator")
	assert.NotEqual(t, graceWaived, out.state)
}
