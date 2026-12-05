package billing

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// In-app cancel for a past_due subscription (spec §6.1).

// pastDueCancelEnv: the plan-change fixture, past_due, February open since
// failAt, with the fake's clock at now (the cancel request time).
func pastDueCancelEnv(t *testing.T, now int64) (*testEnv, uuid.UUID) {
	t.Helper()
	env, user := planChangeEnv(t, PlanWing, "month")
	env.Fake.subscriptions[0].Status = "past_due"
	_, err := env.Svc.Reconcile(t.Context(), "sub_change", "", "")
	require.NoError(t, err)
	env.Fake.seedInvoice(fakeInvoice{ID: "in_feb_change", Status: "open", Customer: "cus_change", Subscription: "sub_change",
		AttemptCount: 2, FinalizedAt: graceFailAt, LineStart: graceFeb, LineEnd: graceMar, AmountDue: 999})
	env.Fake.setNow(now)
	return env, user
}

func cancelBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Equal(t, true, got["canceling"])
	return got
}

func TestCancelSubscription_PastDueWithin7Days_Waives(t *testing.T) {
	env, user := pastDueCancelEnv(t, graceFailAt+2*graceDay)

	got := cancelBody(t, postPlanAction(user, "/billing/subscription-cancel", env.Svc.CancelSubscription))

	assert.Equal(t, map[string]any{"outcome": "waived"}, got["grace"])
	writes := env.Fake.writes()
	order := make([]string, 0, len(writes))
	for _, r := range writes {
		order = append(order, r.Method+" "+r.Path)
	}
	assert.Equal(t, []string{
		"POST /v1/subscriptions/sub_change",
		"DELETE /v1/subscriptions/sub_change",
		"POST /v1/invoices/in_feb_change/void",
	}, order)
}

func TestCancelSubscription_PastDueAfter7Days_Owed(t *testing.T) {
	env, user := pastDueCancelEnv(t, graceFailAt+9*graceDay)

	got := cancelBody(t, postPlanAction(user, "/billing/subscription-cancel", env.Svc.CancelSubscription))

	assert.Equal(t, map[string]any{
		"outcome": "owed", "invoice_url": "https://invoice.stripe.com/i/test_in_feb_change",
		"amount_remaining": float64(999), "currency": "usd",
	}, got["grace"])
	assert.Empty(t, env.Fake.requestsTo(http.MethodDelete, subPath+"sub_change"))
	assert.Empty(t, voidRequests(env.Fake, "in_feb_change"))
}

func TestCancelSubscription_PastDuePending(t *testing.T) {
	env, user := pastDueCancelEnv(t, graceFailAt+2*graceDay)
	env.Fake.failOn(http.MethodPost, "/v1/invoices/in_feb_change/void", http.StatusInternalServerError, serverErrorBody)
	env.Fake.failOn(http.MethodGet, "/v1/invoices/in_feb_change", http.StatusInternalServerError, serverErrorBody)

	got := cancelBody(t, postPlanAction(user, "/billing/subscription-cancel", env.Svc.CancelSubscription))

	assert.Equal(t, map[string]any{"outcome": "pending"}, got["grace"])
	st := mustGraceState(t, env.DB, "sub_change")
	assert.False(t, st.Completed, "the worker finishes it")
	assert.Equal(t, string(decisionExit), st.Decision.String, "the exit is recorded before the failed void")
}

func TestCancelSubscription_ActiveUnchanged(t *testing.T) {
	env, user := planChangeEnv(t, PlanWing, "month")
	w := postPlanAction(user, "/billing/subscription-cancel", env.Svc.CancelSubscription)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.JSONEq(t, `{"canceling":true}`, w.Body.String())
}

func TestCancelSubscription_TrialingStillRefused(t *testing.T) {
	env, user := planChangeEnv(t, PlanWing, "month")
	env.Fake.subscriptions[0].Status = "trialing"
	w := postPlanAction(user, "/billing/subscription-cancel", env.Svc.CancelSubscription)
	requireError(t, w, http.StatusConflict, "plan_change_conflict")
}
