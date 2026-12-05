package billing

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Review fixes on the grace settlement worker: drafts, the undecided-row
// race, the exit's reconcile order and outcome, settled rows an inline run
// cannot claim, and invoice lines past the embedded page.

func TestGraceOutbox_DraftTargetFinalizedAndVoided(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_dr")
	seedCanceledFakeSub(t, fake, "sub_dr", "cus_dr", "payment_failed")
	fake.seedInvoice(fakeInvoice{ID: "in_feb_dr", Status: "open", Customer: "cus_dr", Subscription: "sub_dr",
		AttemptCount: 5, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar})
	fake.seedInvoice(fakeInvoice{ID: "in_mar_dr", Status: "draft", Customer: "cus_dr", Subscription: "sub_dr",
		LineStart: graceMar, LineEnd: graceApr, AmountDue: 899})
	enqueueGrace(t, env.DB, "sub_dr", "cus_dr")

	n, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	fin := fake.requestsTo(http.MethodPost, "/v1/invoices/in_mar_dr/finalize")
	require.Len(t, fin, 1, "Stripe refuses to delete a subscription's draft, so it is finalized")
	assert.Equal(t, "false", fin[0].Form.Get("auto_advance"), "so Stripe never attempts the payment")
	assert.Empty(t, fake.requestsTo(http.MethodDelete, "/v1/invoices/in_mar_dr"))
	assert.Equal(t, "void", fake.invoiceStatus("in_mar_dr"), "and then voided")
	assert.Equal(t, "open", fake.invoiceStatus("in_feb_dr"), "the grace invoice stays owed")
	assert.True(t, mustGraceState(t, env.DB, "sub_dr").Completed)
}

func TestGraceOutbox_DraftTargetGoneOrPaidAtFinalize(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_dg")
	seedCanceledFakeSub(t, fake, "sub_dg", "cus_dg", "payment_failed")
	fake.seedInvoice(fakeInvoice{ID: "in_feb_dg", Status: "open", Customer: "cus_dg", Subscription: "sub_dg",
		AttemptCount: 5, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar})
	fake.seedInvoice(fakeInvoice{ID: "in_mar_dg", Status: "draft", Customer: "cus_dg", Subscription: "sub_dg",
		LineStart: graceMar, LineEnd: graceApr, AmountDue: 899})
	fake.seedInvoice(fakeInvoice{ID: "in_apr_dg", Status: "draft", Customer: "cus_dg", Subscription: "sub_dg",
		LineStart: graceApr, LineEnd: graceApr + 30*graceDay})
	fake.failOn(http.MethodPost, "/v1/invoices/in_mar_dg/finalize", http.StatusNotFound, resourceMissingBody)
	enqueueGrace(t, env.DB, "sub_dg", "cus_dg")

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	st := mustGraceState(t, env.DB, "sub_dg")
	assert.True(t, st.Completed, "a draft already gone needs no void")
	assert.False(t, st.ErrorClass.Valid, "a draft paid at finalize (nothing due) is not an operator case")
	assert.Equal(t, "paid", fake.invoiceStatus("in_apr_dg"))
	assert.Empty(t, fake.requestsTo(http.MethodPost, "/v1/invoices/in_apr_dg/void"))
}

func TestGraceOutbox_DraftPaidFromCreditNeedsOperator(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_dc")
	seedCanceledFakeSub(t, fake, "sub_dc", "cus_dc", "payment_failed")
	fake.seedInvoice(fakeInvoice{ID: "in_feb_dc", Status: "open", Customer: "cus_dc", Subscription: "sub_dc",
		AttemptCount: 5, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar})
	// The customer's credit covers the whole draft, so Stripe pays it at finalization.
	fake.seedInvoice(fakeInvoice{ID: "in_mar_dc", Status: "draft", Customer: "cus_dc", Subscription: "sub_dc",
		LineStart: graceMar, LineEnd: graceApr, CreditApplied: 899})
	enqueueGrace(t, env.DB, "sub_dc", "cus_dc")

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	st := mustGraceState(t, env.DB, "sub_dc")
	assert.True(t, st.Completed)
	assert.Equal(t, classPostGracePaid, st.ErrorClass.String,
		"credit spent on a period after grace is returned by an operator")
}

func TestGraceOutbox_UndecidedRowRequeuedDuringRunIsKept(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_rq", "cus_rq")
	fake.requestCancelAt("sub_rq", graceFailAt+8*graceDay)
	enqueueGrace(t, env.DB, "sub_rq", "cus_rq")
	rows, err := env.Svc.claimGrace(graceCtx(t), claimGraceSQL, outboxLease.Seconds(), outboxBatch)
	require.NoError(t, err)
	require.Len(t, rows, 1)

	// Smart Retries cancel the subscription while the worker holds the row.
	enqueueGrace(t, env.DB, "sub_rq", "cus_rq")
	step, out, err := env.Svc.settleRow(graceCtx(t), rows[0])

	require.NoError(t, err)
	assert.Equal(t, graceStepDeferred, step)
	assert.Equal(t, gracePending, out.state)
	st, ok := loadGraceState(t, env.DB, "sub_rq")
	require.True(t, ok, "a row queued again during the run is kept")
	assert.False(t, st.Decision.Valid)
	assert.LessOrEqual(t, st.NextIn.Seconds(), 1.0, "and due at once")
	assert.Zero(t, st.Attempts, "keeping it is not a failure")
}

func TestGraceOutbox_ExitReconcilesBeforeAVoidFails(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_xr", "cus_xr")
	fake.requestCancelAt("sub_xr", graceFailAt+3*graceDay)
	enqueueGrace(t, env.DB, "sub_xr", "cus_xr")
	fake.failOn(http.MethodPost, "/v1/invoices/in_feb_sub_xr/void", http.StatusInternalServerError, serverErrorBody)
	fake.failOn(http.MethodGet, "/v1/invoices/in_feb_sub_xr", http.StatusInternalServerError, serverErrorBody)

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	assert.False(t, mustGraceState(t, env.DB, "sub_xr").Completed, "the void is retried")
	var status string
	require.NoError(t, env.DB.QueryRow(
		`SELECT status FROM subscriptions WHERE stripe_subscription_id = 'sub_xr'`).Scan(&status))
	assert.Equal(t, "canceled", status, "access ends with the cancel, not with the voids")
}

func TestSettleNow_ExitWithBlockedVoidReportsOwed(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_xb", "cus_xb")
	fake.mu.Lock()
	for _, inv := range fake.invoices {
		if inv.ID == "in_feb_sub_xb" {
			inv.AmountPaid = 100
		}
	}
	fake.mu.Unlock()
	fake.requestCancelAt("sub_xb", graceFailAt+graceDay)

	out := env.Svc.settleSubscriptionNow(graceCtx(t), "sub_xb", "cus_xb")

	assert.Equal(t, graceOwed, out.state, "a partly paid invoice Stripe will not void is still owed")
	require.NotNil(t, out.anchor)
	assert.Equal(t, "in_feb_sub_xb", out.anchor.ID)
	assert.Equal(t, classVoidBlocked, mustGraceState(t, env.DB, "sub_xb").ErrorClass.String)
	h, ok := graceResponse(out)
	require.True(t, ok)
	assert.Equal(t, out.anchor.AmountRemaining, h["amount_remaining"], "the cancel answer names what is still owed")
	assert.Less(t, h["amount_remaining"], out.anchor.AmountDue)

	again := env.Svc.settleSubscriptionNow(graceCtx(t), "sub_xb", "cus_xb")
	assert.Equal(t, graceOwed, again.state, "the completed row is not reported as waived either")
}

func TestSettleNow_ExitBlockedVoidWinsOverLaterPaid(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_xp", "cus_xp")
	fake.mu.Lock()
	for _, inv := range fake.invoices {
		if inv.ID == "in_feb_sub_xp" {
			inv.AmountPaid = 100
		}
	}
	fake.mu.Unlock()
	// Listed open, then paid before its void.
	fake.seedInvoice(fakeInvoice{ID: "in_mar_xp", Status: "open", Customer: "cus_xp", Subscription: "sub_xp",
		AttemptCount: 1, FinalizedAt: graceMarFinal, LineStart: graceMar, LineEnd: graceApr, AmountDue: 899})
	fake.failOn(http.MethodPost, "/v1/invoices/in_mar_xp/void", http.StatusBadRequest,
		`{"error":{"type":"invalid_request_error","message":"You can only void open invoices (paid)."}}`)
	fake.failOn(http.MethodGet, "/v1/invoices/in_mar_xp", http.StatusOK,
		`{"id":"in_mar_xp","object":"invoice","status":"paid","amount_paid":899}`)
	fake.requestCancelAt("sub_xp", graceFailAt+graceDay)

	out := env.Svc.settleSubscriptionNow(graceCtx(t), "sub_xp", "cus_xp")

	assert.Equal(t, graceOwed, out.state, "the partly paid invoice is still owed, whatever voids after it")
	assert.Equal(t, classVoidBlocked, mustGraceState(t, env.DB, "sub_xp").ErrorClass.String)
}

func TestGraceOutbox_OperatorClassLoggedBeforeRetry(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_xl", "cus_xl")
	fake.mu.Lock()
	for _, inv := range fake.invoices {
		if inv.ID == "in_feb_sub_xl" {
			inv.AmountPaid = 100
		}
	}
	fake.mu.Unlock()
	fake.seedInvoice(fakeInvoice{ID: "in_mar_xl", Status: "open", Customer: "cus_xl", Subscription: "sub_xl",
		AttemptCount: 1, FinalizedAt: graceMarFinal, LineStart: graceMar, LineEnd: graceApr, AmountDue: 899})
	fake.failOn(http.MethodPost, "/v1/invoices/in_mar_xl/void", http.StatusInternalServerError, serverErrorBody)
	fake.failOn(http.MethodGet, "/v1/invoices/in_mar_xl", http.StatusInternalServerError, serverErrorBody)
	fake.requestCancelAt("sub_xl", graceFailAt+graceDay)
	enqueueGrace(t, env.DB, "sub_xl", "cus_xl")

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	require.False(t, mustGraceState(t, env.DB, "sub_xl").Completed, "the failed void is retried")
	assert.Contains(t, env.Logs.String(), "needs an operator; the rest is retried", "the operator class is reported before the retry")
}

func TestSettleNow_SettledRowReportsItsOutcome(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	seedEvidence(t, env, "sub_sd", "cus_sd")
	exitFixture(t, env, "sub_sx", "cus_sx")
	fake.requestCancelAt("sub_sx", graceFailAt+graceDay)
	enqueueGrace(t, env.DB, "sub_sx", "cus_sx")
	n, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	require.Equal(t, 2, n, "the worker settles both before the inline runs")

	out := env.Svc.settleSubscriptionNow(graceCtx(t), "sub_sd", "cus_sd")
	assert.Equal(t, graceOwed, out.state, "a settled row is not pending")
	require.NotNil(t, out.anchor)
	assert.Equal(t, "in_feb_sub_sd", out.anchor.ID)

	assert.Equal(t, graceWaived, env.Svc.settleSubscriptionNow(graceCtx(t), "sub_sx", "cus_sx").state)
}

func TestGraceOutbox_SubscriptionLineOnLaterPage(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_lp")
	seedCanceledFakeSub(t, fake, "sub_lp", "cus_lp", "payment_failed")
	fake.seedInvoice(fakeInvoice{ID: "in_feb_lp", Status: "open", Customer: "cus_lp", Subscription: "sub_lp",
		AttemptCount: 5, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar, AmountDue: 899})
	fake.seedInvoice(fakeInvoice{ID: "in_mar_lp", Status: "open", Customer: "cus_lp", Subscription: "sub_lp",
		AttemptCount: 2, FinalizedAt: graceMarFinal, LineStart: graceMar, LineEnd: graceApr, AmountDue: 899,
		LinesPaged: true})
	enqueueGrace(t, env.DB, "sub_lp", "cus_lp")

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	assert.NotEmpty(t, fake.requestsTo(http.MethodGet, "/v1/invoices/in_mar_lp/lines"))
	assert.Equal(t, "void", fake.invoiceStatus("in_mar_lp"), "the period comes from every line, not the embedded page")
	assert.Equal(t, "open", fake.invoiceStatus("in_feb_lp"))
}
