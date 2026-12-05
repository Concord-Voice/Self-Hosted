package billing

import (
	"context"
	"database/sql"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Grace settlement worker (spec §5.3-§5.5): the real test database and the
// Stripe fake. Stripe requests, the row and the log are the contract.

const (
	subPath = "/v1/subscriptions/"
)

type graceState struct {
	Decision, GraceInvoice, ErrorClass sql.NullString
	Attempts                           int
	Completed                          bool
	NextIn                             time.Duration
}

func loadGraceState(t *testing.T, db *sql.DB, subID string) (graceState, bool) {
	t.Helper()
	var s graceState
	var next time.Time
	var now time.Time
	err := db.QueryRow(`SELECT decision, grace_invoice_id, last_error_class, attempts,
		completed_at IS NOT NULL, next_attempt_at, NOW()
		FROM billing_grace_settlements WHERE stripe_subscription_id = $1`, subID).Scan(
		&s.Decision, &s.GraceInvoice, &s.ErrorClass, &s.Attempts, &s.Completed, &next, &now)
	if err == sql.ErrNoRows {
		return graceState{}, false
	}
	require.NoError(t, err)
	s.NextIn = next.Sub(now)
	return s, true
}

func mustGraceState(t *testing.T, db *sql.DB, subID string) graceState {
	t.Helper()
	s, ok := loadGraceState(t, db, subID)
	require.True(t, ok, "no settlement row for %s", subID)
	return s
}

func enqueueGrace(t *testing.T, db *sql.DB, subID, cusID string) {
	t.Helper()
	_, err := db.Exec(enqueueSettlementSQL, subID, cusID)
	require.NoError(t, err)
}

func graceCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// seedEvidence is the spec §2 timeline: February failed, March was finalized
// before Smart Retries cancelled the subscription.
func seedEvidence(t *testing.T, env *testEnv, subID, cusID string) {
	t.Helper()
	newPayer(t, env, cusID)
	seedCanceledFakeSub(t, env.Fake, subID, cusID, "payment_failed")
	env.Fake.seedInvoice(fakeInvoice{ID: "in_feb_" + subID, Status: "open", Customer: cusID, Subscription: subID,
		AttemptCount: 5, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar, AmountDue: 899})
	env.Fake.seedInvoice(fakeInvoice{ID: "in_mar_" + subID, Status: "open", Customer: cusID, Subscription: subID,
		AttemptCount: 2, FinalizedAt: graceMarFinal, LineStart: graceMar, LineEnd: graceApr, AmountDue: 899})
	enqueueGrace(t, env.DB, subID, cusID)
}

func voidRequests(f *fakeStripe, invoiceID string) []fakeRequest {
	return f.requestsTo(http.MethodPost, "/v1/invoices/"+invoiceID+"/void")
}

func TestGraceOutbox_EvidenceReplay(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	seedEvidence(t, env, "sub_ev", "cus_ev")

	n, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	voids := voidRequests(fake, "in_mar_sub_ev")
	require.Len(t, voids, 1)
	assert.Equal(t, "grace-void:in_mar_sub_ev", voids[0].IdempotencyKey)
	assert.Empty(t, voidRequests(fake, "in_feb_sub_ev"), "the grace invoice stays owed")
	assert.Equal(t, "open", fake.invoiceStatus("in_feb_sub_ev"))
	st := mustGraceState(t, env.DB, "sub_ev")
	assert.Equal(t, string(decisionVoidPostGrace), st.Decision.String)
	assert.Equal(t, "in_feb_sub_ev", st.GraceInvoice.String)
	assert.True(t, st.Completed)

	before := len(fake.writes())
	_, err = env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	assert.Len(t, fake.writes(), before, "a completed row makes no Stripe write")
}

func TestGraceOutbox_StripeErrorRetries(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	seedEvidence(t, env, "sub_re", "cus_re")
	fake.failOn(http.MethodPost, "/v1/invoices/in_mar_sub_re/void", http.StatusInternalServerError, serverErrorBody)
	fake.failOn(http.MethodGet, "/v1/invoices/in_mar_sub_re", http.StatusInternalServerError, serverErrorBody)

	n, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	assert.Zero(t, n)
	st := mustGraceState(t, env.DB, "sub_re")
	assert.False(t, st.Completed)
	assert.Equal(t, 1, st.Attempts)
	assert.True(t, st.ErrorClass.Valid)
	assert.Equal(t, string(decisionVoidPostGrace), st.Decision.String, "the decision is recorded before the write")

	clearFailure(fake, http.MethodPost, "/v1/invoices/in_mar_sub_re/void")
	clearFailure(fake, http.MethodGet, "/v1/invoices/in_mar_sub_re")
	_, err = env.DB.Exec(`UPDATE billing_grace_settlements SET next_attempt_at = NOW() WHERE stripe_subscription_id = 'sub_re'`)
	require.NoError(t, err)
	n, err = env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, "void", fake.invoiceStatus("in_mar_sub_re"))
}

// exitFixture: past_due, February open since failAt.
func exitFixture(t *testing.T, env *testEnv, subID, cusID string) {
	t.Helper()
	newPayer(t, env, cusID)
	sub := env.Fake.seedSubscription(subID, cusID, PlanWing, "year", testPeriodEnd)
	sub.Status = "past_due"
	env.Fake.seedInvoice(fakeInvoice{ID: "in_feb_" + subID, Status: "open", Customer: cusID, Subscription: subID,
		AttemptCount: 2, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar, AmountDue: 899})
}

func TestGraceOutbox_ExitCancelsThenVoids(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_ex", "cus_ex")
	fake.requestCancelAt("sub_ex", graceFailAt+3*graceDay)
	enqueueGrace(t, env.DB, "sub_ex", "cus_ex")

	n, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	cancels := fake.requestsTo(http.MethodDelete, subPath+"sub_ex")
	require.Len(t, cancels, 1)
	assert.Equal(t, "grace-exit-cancel:sub_ex", cancels[0].IdempotencyKey)
	assert.Equal(t, "false", cancels[0].Form.Get("invoice_now"))
	assert.Equal(t, "false", cancels[0].Form.Get("prorate"))
	assert.Equal(t, "void", fake.invoiceStatus("in_feb_sub_ex"), "an exit waives the grace invoice")
	st := mustGraceState(t, env.DB, "sub_ex")
	assert.Equal(t, string(decisionExit), st.Decision.String)
	assert.True(t, st.Completed)
}

func TestGraceOutbox_CrashAfterExitCancelFollowsRecordedDecision(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_cr", "cus_cr")
	// Concord's own cancel already ran and rewrote canceled_at past the window.
	fake.cancelSubscriptionAt("sub_cr", graceFailAt+20*graceDay, graceFailAt+20*graceDay, "cancellation_requested")
	_, err := env.DB.Exec(`INSERT INTO billing_grace_settlements
		(stripe_subscription_id, stripe_customer_id, decision, decided_at, grace_invoice_id, first_failed_at, cancel_requested_at)
		VALUES ('sub_cr', 'cus_cr', 'exit', NOW(), 'in_feb_sub_cr', $1, $2)`,
		time.Unix(graceFailAt, 0).UTC(), time.Unix(graceFailAt+3*graceDay, 0).UTC())
	require.NoError(t, err)

	_, err = env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	assert.Equal(t, "void", fake.invoiceStatus("in_feb_sub_cr"), "the recorded exit stands")
	assert.Empty(t, fake.requestsTo(http.MethodDelete, subPath+"sub_cr"), "no second cancel")
	assert.True(t, mustGraceState(t, env.DB, "sub_cr").Completed)
}

func TestGraceOutbox_PaidTargetCompletesWithOperatorClass(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_pd")
	seedCanceledFakeSub(t, fake, "sub_pd", "cus_pd", "payment_failed")
	fake.seedInvoice(fakeInvoice{ID: "in_feb_pd", Status: "open", Customer: "cus_pd", Subscription: "sub_pd",
		AttemptCount: 5, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar})
	fake.seedInvoice(fakeInvoice{ID: "in_mar_pd", Status: "paid", Customer: "cus_pd", Subscription: "sub_pd",
		AttemptCount: 1, FinalizedAt: graceMarFinal, PaidAt: graceMarFinal, LineStart: graceMar, LineEnd: graceApr})
	enqueueGrace(t, env.DB, "sub_pd", "cus_pd")

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	st := mustGraceState(t, env.DB, "sub_pd")
	assert.True(t, st.Completed)
	assert.Equal(t, classPostGracePaid, st.ErrorClass.String)
	requireLogLine(t, env, "ERROR", "billing: a grace settlement needs an operator; row completed",
		"error_class="+classPostGracePaid)
	assert.Empty(t, voidRequests(fake, "in_mar_pd"))
}

func TestGraceOutbox_PartialPaymentVoidBlocked(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	seedEvidence(t, env, "sub_pp", "cus_pp")
	fake.mu.Lock()
	for _, inv := range fake.invoices {
		if inv.ID == "in_mar_sub_pp" {
			inv.AmountPaid = 100
		}
	}
	fake.mu.Unlock()

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	st := mustGraceState(t, env.DB, "sub_pp")
	assert.True(t, st.Completed)
	assert.Equal(t, classVoidBlocked, st.ErrorClass.String)
	requireLogLine(t, env, "ERROR", "billing: Stripe refused to void a partly paid invoice; issue a credit note by hand",
		"invoice_id=in_mar_sub_pp")
}

func TestGraceOutbox_DraftTargetDefers(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_dr")
	seedCanceledFakeSub(t, fake, "sub_dr", "cus_dr", "payment_failed")
	fake.seedInvoice(fakeInvoice{ID: "in_feb_dr", Status: "open", Customer: "cus_dr", Subscription: "sub_dr",
		AttemptCount: 5, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar})
	fake.seedInvoice(fakeInvoice{ID: "in_mar_dr", Status: "draft", Customer: "cus_dr", Subscription: "sub_dr",
		LineStart: graceMar, LineEnd: graceApr})
	enqueueGrace(t, env.DB, "sub_dr", "cus_dr")

	n, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	assert.Zero(t, n)

	st := mustGraceState(t, env.DB, "sub_dr")
	assert.False(t, st.Completed)
	assert.Zero(t, st.Attempts, "waiting for a draft is not a failure")
	assert.InDelta(t, time.Hour.Seconds(), st.NextIn.Seconds(), 60)
}

func TestGraceOutbox_UnmappedCustomerCompletesNone(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	seedCanceledFakeSub(t, fake, "sub_um", "cus_um", "payment_failed")
	enqueueGrace(t, env.DB, "sub_um", "cus_um")

	n, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	st := mustGraceState(t, env.DB, "sub_um")
	assert.Equal(t, string(decisionNone), st.Decision.String)
	assert.True(t, st.Completed)
	assert.Empty(t, fake.requestsTo(http.MethodGet, subscriptionGetPath+"sub_um"), "no Stripe read for an erased customer")
}

func TestGraceOutbox_SubscriptionMissing(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_sm")
	enqueueGrace(t, env.DB, "sub_sm", "cus_sm")

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	st := mustGraceState(t, env.DB, "sub_sm")
	assert.True(t, st.Completed)
	assert.Equal(t, classSubscriptionMissing, st.ErrorClass.String)
	requireLogLine(t, env, "ERROR",
		"billing: grace settlement subscription is missing in Stripe; row completed. Check that the Stripe key belongs to the account holding it",
		"stripe_subscription_id=sub_sm")
}

func TestGraceOutbox_UndecidedNonTerminalDeletesRow(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_ud", "cus_ud")
	fake.requestCancelAt("sub_ud", graceFailAt+8*graceDay)
	enqueueGrace(t, env.DB, "sub_ud", "cus_ud")

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	_, ok := loadGraceState(t, env.DB, "sub_ud")
	assert.False(t, ok, "an undecided row is deleted")
	assert.Empty(t, fake.writes())
}

func TestSettleNow_ConcurrentWithWorkerOneClaims(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	seedEvidence(t, env, "sub_cc", "cus_cc")
	rows, err := env.Svc.claimGrace(graceCtx(t), claimGraceSQL, outboxLease.Seconds(), outboxBatch)
	require.NoError(t, err)
	require.Len(t, rows, 1, "the worker holds the row")

	out := env.Svc.settleSubscriptionNow(graceCtx(t), "sub_cc", "cus_cc")

	assert.Equal(t, gracePending, out.state)
	assert.Empty(t, fake.writes())

	// Control: with the lease released the inline run settles it.
	_, err = env.DB.Exec(`UPDATE billing_grace_settlements SET next_attempt_at = NOW() WHERE stripe_subscription_id = 'sub_cc'`)
	require.NoError(t, err)
	out = env.Svc.settleSubscriptionNow(graceCtx(t), "sub_cc", "cus_cc")
	assert.Equal(t, graceNone, out.state)
	assert.Equal(t, "void", fake.invoiceStatus("in_mar_sub_cc"))
}

func TestSettleNow_ExitIsWaivedAndUndecidedIsOwed(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	exitFixture(t, env, "sub_w", "cus_w")
	fake.requestCancelAt("sub_w", graceFailAt+graceDay)
	assert.Equal(t, graceWaived, env.Svc.settleSubscriptionNow(graceCtx(t), "sub_w", "cus_w").state)

	exitFixture(t, env, "sub_o", "cus_o")
	fake.requestCancelAt("sub_o", graceFailAt+9*graceDay)
	out := env.Svc.settleSubscriptionNow(graceCtx(t), "sub_o", "cus_o")
	assert.Equal(t, graceOwed, out.state)
	require.NotNil(t, out.anchor)
	assert.Equal(t, "in_feb_sub_o", out.anchor.ID)
}

func TestErasureOutbox_DeletesSettlementRows(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	fake.seedCustomer("cus_er")
	fake.seedCustomer("cus_er2")
	enqueueOutbox(t, env.DB, "cus_er")
	enqueueGrace(t, env.DB, "sub_er", "cus_er")
	enqueueGrace(t, env.DB, "sub_er2", "cus_er2")
	fake.failOn(http.MethodDelete, "/v1/customers/cus_er2", http.StatusInternalServerError, serverErrorBody)
	enqueueOutbox(t, env.DB, "cus_er2")

	_, err := env.Svc.ProcessOutbox(outboxCtx(t))
	require.NoError(t, err)

	_, ok := loadGraceState(t, env.DB, "sub_er")
	assert.False(t, ok, "an erased customer's settlement rows are deleted")
	_, ok = loadGraceState(t, env.DB, "sub_er2")
	assert.True(t, ok, "a failed erasure keeps them")
}

func TestGraceOutbox_AnnualProratesWithCreditNote(t *testing.T) {
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_yr")
	fake.seedSubscription("sub_yr", "cus_yr", PlanWing, "year", annualEnd)
	fake.cancelSubscriptionAt("sub_yr", graceFeb+30*graceDay, graceFeb+30*graceDay, "payment_failed")
	fake.seedInvoice(fakeInvoice{ID: "in_yr", Status: "open", Customer: "cus_yr", Subscription: "sub_yr",
		AttemptCount: 4, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: annualEnd, AmountDue: 9999})
	enqueueGrace(t, env.DB, "sub_yr", "cus_yr")

	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)

	notes := fake.requestsTo(http.MethodPost, "/v1/credit_notes")
	require.Len(t, notes, 1)
	assert.Equal(t, "grace-prorate:in_yr", notes[0].IdempotencyKey)
	assert.Equal(t, "in_yr", notes[0].Form.Get("invoice"))
	assert.Equal(t, "9178", notes[0].Form.Get("amount"))
	assert.Equal(t, "order_change", notes[0].Form.Get("reason"))
	assert.Equal(t, "open", fake.invoiceStatus("in_yr"), "the used days stay owed")
	assert.Equal(t, int64(821), fake.invoiceAmountDue("in_yr"))
	st := mustGraceState(t, env.DB, "sub_yr")
	assert.Equal(t, string(decisionProrateAnnual), st.Decision.String)
	assert.True(t, st.Completed)

	// A re-run (crash after the credit, before completion) credits nothing twice.
	_, err = env.DB.Exec(`UPDATE billing_grace_settlements SET completed_at = NULL, next_attempt_at = NOW() WHERE stripe_subscription_id = 'sub_yr'`)
	require.NoError(t, err)
	_, err = env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	assert.Len(t, fake.requestsTo(http.MethodPost, "/v1/credit_notes"), 1)
	assert.Equal(t, int64(821), fake.invoiceAmountDue("in_yr"))
}

func annualFixture(t *testing.T, inv fakeInvoice) (*fakeStripe, *testEnv) {
	t.Helper()
	fake := newFakeStripe(t)
	env := newTestService(t, fake)
	newPayer(t, env, "cus_yr")
	fake.seedSubscription("sub_yr", "cus_yr", PlanWing, "year", annualEnd)
	fake.cancelSubscriptionAt("sub_yr", graceFeb+30*graceDay, graceFeb+30*graceDay, "payment_failed")
	inv.ID, inv.Status, inv.Customer, inv.Subscription = "in_yr", "open", "cus_yr", "sub_yr"
	inv.AttemptCount, inv.FinalizedAt, inv.LineStart, inv.LineEnd = 4, graceFailAt, graceFeb, annualEnd
	fake.seedInvoice(inv)
	enqueueGrace(t, env.DB, "sub_yr", "cus_yr")
	return fake, env
}

func TestGraceOutbox_AnnualProrateCountsAppliedBalance(t *testing.T) {
	// 500 of customer balance was applied: Stripe shows 9499 due on a 9999 total.
	fake, env := annualFixture(t, fakeInvoice{Total: 9999, AmountDue: 9499})
	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	notes := fake.requestsTo(http.MethodPost, "/v1/credit_notes")
	require.Len(t, notes, 1)
	assert.Equal(t, "9178", notes[0].Form.Get("amount"))
	assert.Equal(t, int64(321), fake.invoiceAmountDue("in_yr"), "821 owed less the 500 balance already applied")
	assert.False(t, mustGraceState(t, env.DB, "sub_yr").ErrorClass.Valid)
}

func TestGraceOutbox_AnnualProratePaidPastOwedFlagsOperator(t *testing.T) {
	// 900 already paid, more than the 821 the days used owe.
	fake, env := annualFixture(t, fakeInvoice{AmountDue: 9999, AmountPaid: 900})
	_, err := env.Svc.ProcessGraceOutbox(graceCtx(t))
	require.NoError(t, err)
	notes := fake.requestsTo(http.MethodPost, "/v1/credit_notes")
	require.Len(t, notes, 1)
	assert.Equal(t, "9099", notes[0].Form.Get("amount"), "capped at what remains")
	st := mustGraceState(t, env.DB, "sub_yr")
	assert.True(t, st.Completed)
	assert.Equal(t, classProrateOverpaid, st.ErrorClass.String)
	assert.Contains(t, env.Logs.String(), classProrateOverpaid)
}
