package billing

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stripe/stripe-go/v87"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func seedAfterburnerProducts(f *fakeStripe) {
	f.seedProduct("prod_ab_m2", ProductAfterburnerMach2)
	f.seedProduct("prod_ab_m3", ProductAfterburnerMach3)
}

func setupActivatingPoolWithTwoPledges(t *testing.T, env *testEnv, ownerID, m1, m2 uuid.UUID, srvID uuid.UUID) (poolIDStr, p1ID, p2ID string) {
	t.Helper()
	seedAfterburnerProducts(env.Fake)
	_, err := env.DB.Exec(`UPDATE servers SET allow_afterburner = TRUE WHERE id = $1`, srvID)
	require.NoError(t, err)
	for _, uid := range []uuid.UUID{m1, m2} {
		_, err = env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvID, uid)
		require.NoError(t, err)
	}

	wCreate := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{
		"target_tier": "mach2",
	}, env.Svc.CreateAfterburnerPool)
	require.Equal(t, http.StatusCreated, wCreate.Code)
	var createResp map[string]any
	require.NoError(t, json.Unmarshal(wCreate.Body.Bytes(), &createResp))
	poolIDStr = requireStringField(t, createResp, "pool_id")

	pids := make([]string, 2)
	for i, uid := range []uuid.UUID{m1, m2} {
		wP := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", uid, srvID.String(), poolIDStr, map[string]any{
			"pledge_net_cents": 500,
		}, env.Svc.CreateAfterburnerPledge)
		require.Equal(t, http.StatusCreated, wP.Code)
		var pResp map[string]any
		require.NoError(t, json.Unmarshal(wP.Body.Bytes(), &pResp))
		pids[i] = requireStringField(t, pResp, "pledge_id")
		var csID string
		require.NoError(t, env.DB.QueryRow(`SELECT stripe_checkout_session_id FROM afterburner_pledges WHERE id = $1`, pids[i]).Scan(&csID))
		require.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, fmt.Sprintf("evt_ab3b_%s_%d", poolIDStr[:8], i), "checkout.session.completed", map[string]any{
			"id": csID, "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
		}).Code)
	}
	return poolIDStr, pids[0], pids[1]
}

func TestAfterburnerWorker_FullCohortActivationAndMidCycleTrialEnd(t *testing.T) {
	env, srvChanger := newServerBillingEnv(t)
	notifier := &recordingAfterburnerNotifier{}
	env.Svc.Afterburner = notifier

	ownerID := dbtest.CreateUser(t, env.DB)
	m1 := dbtest.CreateUser(t, env.DB)
	m2 := dbtest.CreateUser(t, env.DB)
	m3 := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)
	_, err := env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvID, m3)
	require.NoError(t, err)

	poolIDStr, p1ID, p2ID := setupActivatingPoolWithTwoPledges(t, env, ownerID, m1, m2, srvID)

	processed, err := env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, processed)

	var poolState string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pools WHERE id = $1`, poolIDStr).Scan(&poolState))
	assert.Equal(t, afterburnerStateActive, poolState)

	var subTier, subSource, subStatus string
	require.NoError(t, env.DB.QueryRow(`
		SELECT tier, source, status FROM server_subscriptions WHERE afterburner_pool_id = $1
	`, poolIDStr).Scan(&subTier, &subSource, &subStatus))
	assert.Equal(t, "mach2", subTier)
	assert.Equal(t, "afterburner", subSource)
	assert.Equal(t, "active", subStatus)

	for _, pid := range []string{p1ID, p2ID} {
		var st, subID, invID string
		require.NoError(t, env.DB.QueryRow(`
			SELECT state, stripe_subscription_id, stripe_latest_invoice_id FROM afterburner_pledges WHERE id = $1
		`, pid).Scan(&st, &subID, &invID))
		assert.Equal(t, afterburnerPledgeActive, st)
		assert.NotEmpty(t, subID)
		assert.NotEmpty(t, invID)
	}

	require.NotEmpty(t, srvChanger.Calls())
	lastEvt := srvChanger.Calls()[len(srvChanger.Calls())-1]
	assert.Equal(t, entitlements.TierGroundspeed, lastEvt.Old)
	assert.Equal(t, entitlements.TierMach2, lastEvt.New)

	// Mid-cycle join on active pool queues create_sub with trial_end = current_cycle_end.
	wP3 := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", m3, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 300,
	}, env.Svc.CreateAfterburnerPledge)
	require.Equal(t, http.StatusCreated, wP3.Code)
	var p3Resp map[string]any
	require.NoError(t, json.Unmarshal(wP3.Body.Bytes(), &p3Resp))
	p3ID := requireStringField(t, p3Resp, "pledge_id")
	var cs3 string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_checkout_session_id FROM afterburner_pledges WHERE id = $1`, p3ID).Scan(&cs3))
	require.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab3b_qnc", "checkout.session.completed", map[string]any{
		"id": cs3, "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
	}).Code)

	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, processed)

	subReqs := env.Fake.requestsTo(http.MethodPost, "/v1/subscriptions")
	require.Len(t, subReqs, 3)
	assert.Equal(t, "546", subReqs[0].Form.Get("items[0][price_data][unit_amount]"))
	assert.Equal(t, "error_if_incomplete", subReqs[0].Form.Get("payment_behavior"))
	assert.Equal(t, "default_incomplete", subReqs[2].Form.Get("payment_behavior"))
	assert.NotEmpty(t, subReqs[2].Form.Get("trial_end"))
}

func TestAfterburnerWorker_PartialCohortFailureRefundAndRevert(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	notifier := &recordingAfterburnerNotifier{}
	env.Svc.Afterburner = notifier

	ownerID := dbtest.CreateUser(t, env.DB)
	m1 := dbtest.CreateUser(t, env.DB)
	m2 := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)

	poolIDStr, p1ID, p2ID := setupActivatingPoolWithTwoPledges(t, env, ownerID, m1, m2, srvID)

	var cus2 string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_customer_id FROM afterburner_pledges WHERE id = $1`, p2ID).Scan(&cus2))
	env.Fake.failSubCreateFor(cus2, http.StatusPaymentRequired, `{"error":{"type":"card_error","code":"card_declined","message":"Your card was declined."}}`)

	// Defer p2 slightly so m1 activates first, then m2's decline triggers refund_and_cancel for m1.
	_, err := env.DB.Exec(`UPDATE afterburner_stripe_outbox SET next_attempt_at = NOW() + INTERVAL '10 seconds' WHERE pledge_id = $1`, p2ID)
	require.NoError(t, err)

	processed, err := env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, processed)

	_, err = env.DB.Exec(`UPDATE afterburner_stripe_outbox SET next_attempt_at = NOW() - INTERVAL '1 second' WHERE pledge_id = $1`, p2ID)
	require.NoError(t, err)
	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, processed)

	var poolState, dissolveReason string
	require.NoError(t, env.DB.QueryRow(`SELECT state, dissolve_reason FROM afterburner_pools WHERE id = $1`, poolIDStr).Scan(&poolState, &dissolveReason))
	assert.Equal(t, afterburnerStatePledging, poolState)
	assert.Equal(t, "activation_failed", dissolveReason)

	var p1State, p2State string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p1ID).Scan(&p1State))
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p2ID).Scan(&p2State))
	assert.Equal(t, afterburnerPledgeCanceled, p1State)
	assert.Equal(t, afterburnerPledgePaymentFailed, p2State)

	var srvSubCnt int
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM server_subscriptions WHERE afterburner_pool_id = $1`, poolIDStr).Scan(&srvSubCnt))
	assert.Zero(t, srvSubCnt)

	// Pass 2: refund_and_cancel issues refund + cancels m1's subscription.
	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, processed)

	env.Fake.mu.Lock()
	refundCnt := len(env.Fake.refunds)
	env.Fake.mu.Unlock()
	assert.Equal(t, 1, refundCnt)

	var p1SubID string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_subscription_id FROM afterburner_pledges WHERE id = $1`, p1ID).Scan(&p1SubID))
	assert.Equal(t, "canceled", env.Fake.findSubscription(p1SubID).Status)
}

func TestAfterburnerWorker_CancelOutboxRetryAndCycleRollover(t *testing.T) {
	env, srvChanger := newServerBillingEnv(t)
	notifier := &recordingAfterburnerNotifier{}
	env.Svc.Afterburner = notifier

	ownerID := dbtest.CreateUser(t, env.DB)
	m1 := dbtest.CreateUser(t, env.DB)
	m2 := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)

	poolIDStr, p1ID, p2ID := setupActivatingPoolWithTwoPledges(t, env, ownerID, m1, m2, srvID)
	processed, err := env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, processed)

	// m1 withdraws while active -> queued cancel_sub_at_period_end; transient 500 records backoff, then succeeds.
	assert.Equal(t, http.StatusNoContent, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges/me", m1, srvID.String(), poolIDStr, nil, env.Svc.WithdrawAfterburnerPledge).Code)
	var sub1 string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_subscription_id FROM afterburner_pledges WHERE id = $1`, p1ID).Scan(&sub1))

	env.Fake.failOn("POST", "/v1/subscriptions/"+sub1, http.StatusInternalServerError, `{"error":{"type":"api_error","message":"boom"}}`)
	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, processed)

	env.Fake.mu.Lock()
	delete(env.Fake.failures, "POST /v1/subscriptions/"+sub1)
	env.Fake.mu.Unlock()
	_, err = env.DB.Exec(`UPDATE afterburner_stripe_outbox SET next_attempt_at = NOW() - INTERVAL '1 second' WHERE completed_at IS NULL`)
	require.NoError(t, err)
	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, processed)
	assert.True(t, env.Fake.findSubscription(sub1).CancelAtPeriodEnd)

	// Seed a funded renewal on pool2 (m1 cancels? No, test funded advance first, then underfunded dissolution).
	// On poolIDStr, m1 has cancel_at_period_end=TRUE so renewingNet=500 < 749 -> dissolves at cycle end.
	_, err = env.DB.Exec(`UPDATE afterburner_pools SET current_cycle_end = NOW() - INTERVAL '7 hours' WHERE id = $1`, poolIDStr)
	require.NoError(t, err)
	updated, err := env.Svc.EvaluateAfterburnerCycles(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, updated)

	var poolState, dissolveReason string
	require.NoError(t, env.DB.QueryRow(`SELECT state, dissolve_reason FROM afterburner_pools WHERE id = $1`, poolIDStr).Scan(&poolState, &dissolveReason))
	assert.Equal(t, afterburnerStateDissolved, poolState)
	assert.Equal(t, "underfunded_at_rollover", dissolveReason)

	// cancel_sub_now queued for p1 (canceling) and p2 (active) -> ProcessAfterburnerOutbox cancels both in Stripe.
	var sub2 string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_subscription_id FROM afterburner_pledges WHERE id = $1`, p2ID).Scan(&sub2))
	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, processed)
	assert.Equal(t, "canceled", env.Fake.findSubscription(sub1).Status)
	assert.Equal(t, "canceled", env.Fake.findSubscription(sub2).Status)
	assert.Equal(t, entitlements.TierGroundspeed, srvChanger.Calls()[len(srvChanger.Calls())-1].New)

	// Funded renewal advances current_cycle_end by +1 month and marks canceling pledge canceled.
	pool2ID := uuid.New()
	p2a := uuid.New()
	p2b := uuid.New()
	oldEnd := time.Now().UTC().Add(-7 * time.Hour).Truncate(time.Second)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state, current_cycle_start, current_cycle_end)
		VALUES ($1, $2, 'mach2', 749, 250, 'active', $3, $4)
	`, pool2ID, srvID, oldEnd.AddDate(0, -1, 0), oldEnd)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, cancel_at_period_end)
		VALUES
			($1, $3, $4, 800, 855, 'active', FALSE),
			($2, $3, $5, 250, 288, 'canceling', TRUE)
	`, p2a, p2b, pool2ID, m1, m2)
	require.NoError(t, err)

	updated, err = env.Svc.EvaluateAfterburnerCycles(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, updated)
	var newEnd time.Time
	require.NoError(t, env.DB.QueryRow(`SELECT current_cycle_end FROM afterburner_pools WHERE id = $1`, pool2ID).Scan(&newEnd))
	assert.Equal(t, oldEnd.AddDate(0, 1, 0).Unix(), newEnd.UTC().Unix())
	var p2bState string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p2b).Scan(&p2bState))
	assert.Equal(t, afterburnerPledgeCanceled, p2bState)

	// RunAfterburnerWorker exits cleanly on context cancellation.
	wCtx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		env.Svc.RunAfterburnerWorker(wCtx)
		close(done)
	}()
	cancel()
	<-done

	// Verify idempotent cancel on already-canceled subscription and missing invoice target.
	require.NoError(t, env.Svc.cancelStripeSubNow(t.Context(), sub2, "ab:cancel_twice"))
	require.NoError(t, env.Svc.refundInvoicePayment(t.Context(), "in_missing_3b", "ab:ref_miss"))
	assert.False(t, isAfterburnerPaymentFailure(&stripe.Error{Type: stripe.ErrorTypeAPI}))
}

func TestAfterburnerWorker_EdgeBranchesAndIdempotency(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	seedAfterburnerProducts(env.Fake)
	ownerID := dbtest.CreateUser(t, env.DB)
	m1 := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)

	// 1. resolveAfterburnerProductID covers mach3 and unknown-tier error, plus product cache hit.
	mach3Prod, err := env.Svc.resolveAfterburnerProductID(t.Context(), afterburnerTierMach3)
	require.NoError(t, err)
	assert.NotEmpty(t, mach3Prod)
	cachedMach3, err := env.Svc.resolveAfterburnerProductID(t.Context(), afterburnerTierMach3)
	require.NoError(t, err)
	assert.Equal(t, mach3Prod, cachedMach3)
	_, err = env.Svc.resolveAfterburnerProductID(t.Context(), "invalid_tier")
	require.Error(t, err)

	// 2. Skip branches: create_sub on dissolved pool, cancel_sub_now/cancel_sub_at_period_end with NULL subID, refund_and_cancel with NULL invoice/sub.
	poolID := uuid.New()
	pDissolved := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state, dissolve_reason)
		VALUES ($1, $2, 'mach2', 749, 250, 'dissolved', 'admin_canceled')
	`, poolID, srvID)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_customer_id, stripe_payment_method_id)
		VALUES ($1, $2, $3, 500, 546, 'canceled', 'cus_skip_ab', 'pm_skip_ab')
	`, pDissolved, poolID, m1)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		VALUES
			($1, $2, 'create_sub', 'ab:edge:skip_create'),
			($1, $2, 'cancel_sub_now', 'ab:edge:skip_cancel_now'),
			($1, $2, 'cancel_sub_at_period_end', 'ab:edge:skip_cancel_end'),
			($1, $2, 'refund_and_cancel', 'ab:edge:skip_refund')
	`, poolID, pDissolved)
	require.NoError(t, err)

	processed, err := env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 4, processed)

	// 3. Future billing_cycle_anchor + transient 500 retry on create_sub + 404/missing sub on cancel_sub_now & cancel_sub_at_period_end.
	srv2 := createServerAndMember(t, env, ownerID, false)
	pool2 := uuid.New()
	pFuture := uuid.New()
	futureAnchor := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state, billing_cycle_anchor)
		VALUES ($1, $2, 'mach2', 749, 250, 'activating', $3)
	`, pool2, srv2, futureAnchor)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_customer_id, stripe_payment_method_id)
		VALUES ($1, $2, $3, 800, 855, 'pledged', 'cus_edge_anchor', 'pm_edge_anchor')
	`, pFuture, pool2, m1)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, 'create_sub', 'ab:edge:future_anchor')
	`, pool2, pFuture)
	require.NoError(t, err)

	// Transient 500 triggers retry backoff (not cohort failure).
	env.Fake.failSubCreateFor("cus_edge_anchor", http.StatusInternalServerError, `{"error":{"type":"api_error","message":"temporary"}}`)
	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, processed)

	env.Fake.mu.Lock()
	delete(env.Fake.failOnSubCreate, "cus_edge_anchor")
	env.Fake.mu.Unlock()
	_, err = env.DB.Exec(`UPDATE afterburner_stripe_outbox SET next_attempt_at = NOW() - INTERVAL '1 second' WHERE idempotency_key = 'ab:edge:future_anchor'`)
	require.NoError(t, err)

	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, processed)

	subReqs := env.Fake.requestsTo(http.MethodPost, "/v1/subscriptions")
	require.NotEmpty(t, subReqs)
	lastSubReq := subReqs[len(subReqs)-1]
	assert.NotEmpty(t, lastSubReq.Form.Get("billing_cycle_anchor"))

	// Missing Stripe subscription IDs on cancel_sub_now & cancel_sub_at_period_end are treated as idempotently completed (404).
	pMissing := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_customer_id, stripe_subscription_id)
		VALUES ($1, $2, $3, 500, 546, 'canceled', 'cus_missing_sub', 'sub_does_not_exist')
	`, pMissing, poolID, ownerID)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		VALUES
			($1, $2, 'cancel_sub_now', 'ab:edge:missing_cancel_now'),
			($1, $2, 'cancel_sub_at_period_end', 'ab:edge:missing_cancel_end')
	`, poolID, pMissing)
	require.NoError(t, err)
	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, processed)

	// Already-refunded invoice is treated as idempotent success in refundInvoicePayment.
	var createdSubID, createdInvID string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_subscription_id, stripe_latest_invoice_id FROM afterburner_pledges WHERE id = $1`, pFuture).Scan(&createdSubID, &createdInvID))
	require.NoError(t, env.Svc.refundInvoicePayment(t.Context(), createdInvID, "ab:edge:refund1"))
	require.NoError(t, env.Svc.refundInvoicePayment(t.Context(), createdInvID, "ab:edge:refund2"))
	assert.True(t, isSubscriptionAlreadyEndedOrMissing(t.Context(), env.Svc.Stripe, "sub_does_not_exist", &stripe.Error{Type: stripe.ErrorTypeInvalidRequest, HTTPStatusCode: http.StatusNotFound, Code: stripe.ErrorCodeResourceMissing}))
	require.NoError(t, env.Svc.cancelStripeSubNow(t.Context(), createdSubID, "ab:edge:cancel_real"))

	// Invalid-request on already-canceled subscription triggers Retrieve check and returns true.
	assert.True(t, isSubscriptionAlreadyEndedOrMissing(t.Context(), env.Svc.Stripe, createdSubID, &stripe.Error{Type: stripe.ErrorTypeInvalidRequest}))
	assert.False(t, isSubscriptionAlreadyEndedOrMissing(t.Context(), env.Svc.Stripe, createdSubID, &stripe.Error{Type: stripe.ErrorTypeAPI}))

	// extractInvoicePaymentTarget charge-only and empty branches.
	pi, ch := extractInvoicePaymentTarget(nil)
	assert.Empty(t, pi)
	assert.Empty(t, ch)
	pi, ch = extractInvoicePaymentTarget(&stripe.Invoice{
		Payments: &stripe.InvoicePaymentList{Data: []*stripe.InvoicePayment{
			nil,
			{Status: "paid", Payment: &stripe.InvoicePaymentPayment{Charge: &stripe.Charge{ID: "ch_only_1"}}},
		}},
	})
	assert.Empty(t, pi)
	assert.Equal(t, "ch_only_1", ch)

	// Unknown outbox action completes and returns true in processAfterburnerOutboxRow.
	assert.True(t, env.Svc.processAfterburnerOutboxRow(t.Context(), afterburnerOutboxRow{id: uuid.New(), action: "unknown_action"}))

	// Scheduled dissolve_at_cycle_end = TRUE dissolves as soon as current_cycle_end <= NOW() (no 6h grace).
	srv3 := createServerAndMember(t, env, ownerID, false)
	pool3 := uuid.New()
	p3 := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state, dissolve_at_cycle_end, dissolve_reason, current_cycle_start, current_cycle_end)
		VALUES ($1, $2, 'mach2', 749, 250, 'active', TRUE, 'admin_canceled', NOW() - INTERVAL '30 days', NOW() - INTERVAL '1 minute')
	`, pool3, srv3)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state)
		VALUES ($1, $2, $3, 800, 855, 'active')
	`, p3, pool3, ownerID)
	require.NoError(t, err)
	updated, err := env.Svc.EvaluateAfterburnerCycles(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, updated)

	// Funded rollover with a queued_next_cycle pledge (no sub yet) enqueues create_sub.
	srv4 := createServerAndMember(t, env, ownerID, false)
	pool4 := uuid.New()
	p4a := uuid.New()
	p4q := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state, current_cycle_start, current_cycle_end)
		VALUES ($1, $2, 'mach2', 749, 250, 'active', NOW() - INTERVAL '31 days', NOW() - INTERVAL '7 hours')
	`, pool4, srv4)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_customer_id, stripe_payment_method_id)
		VALUES
			($1, $3, $4, 800, 855, 'active', NULL, NULL),
			($2, $3, $5, 300, 340, 'queued_next_cycle', 'cus_p4q', 'pm_p4q')
	`, p4a, p4q, pool4, ownerID, m1)
	require.NoError(t, err)
	updated, err = env.Svc.EvaluateAfterburnerCycles(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, updated)
	var queuedOutbox int
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM afterburner_stripe_outbox WHERE pool_id = $1 AND pledge_id = $2 AND action = 'create_sub' AND idempotency_key LIKE 'ab:rollover_sub:%'`, pool4, p4q).Scan(&queuedOutbox))
	assert.Equal(t, 1, queuedOutbox)

	// ab:rollover_sub: charges the cycle it funds at creation. A future billing_cycle_anchor
	// (with proration_behavior=none) or a trial_end would make that cycle free.
	beforeRolloverSubs := len(env.Fake.requestsTo(http.MethodPost, "/v1/subscriptions"))
	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, processed)
	allSubsAfterRollover := env.Fake.requestsTo(http.MethodPost, "/v1/subscriptions")
	require.Len(t, allSubsAfterRollover, beforeRolloverSubs+1)
	rolloverReq := allSubsAfterRollover[len(allSubsAfterRollover)-1]
	assert.Equal(t, "error_if_incomplete", rolloverReq.Form.Get("payment_behavior"))
	assert.Equal(t, "340", rolloverReq.Form.Get("items[0][price_data][unit_amount]"))
	assert.Empty(t, rolloverReq.Form.Get("billing_cycle_anchor"))
	assert.Empty(t, rolloverReq.Form.Get("trial_end"))

	// Transient 500 on refundInvoicePayment and cancelStripeSubNow returns staged errors.
	env.Fake.failOn("POST", "/v1/refunds", http.StatusInternalServerError, `{"error":{"type":"api_error","message":"refund boom"}}`)
	assert.Error(t, env.Svc.refundInvoicePayment(t.Context(), createdInvID, "ab:edge:refund_err"))
	env.Fake.failOn("DELETE", "/v1/subscriptions/"+createdSubID, http.StatusInternalServerError, `{"error":{"type":"api_error","message":"cancel boom"}}`)
	assert.Error(t, env.Svc.cancelStripeSubNow(t.Context(), createdSubID, "ab:edge:cancel_err"))

	// Canceled context exits ProcessAfterburnerOutbox and EvaluateAfterburnerCycles cleanly.
	canceledCtx, cancelFn := context.WithCancel(t.Context())
	cancelFn()
	_, err = env.Svc.ProcessAfterburnerOutbox(canceledCtx)
	require.Error(t, err)
	_, err = env.Svc.EvaluateAfterburnerCycles(canceledCtx)
	require.Error(t, err)

	// handleAfterburnerCohortFailure leaves pool in activating when remainingNet >= targetNet.
	srv5 := createServerAndMember(t, env, ownerID, false)
	pool5 := uuid.New()
	p5a := uuid.New()
	p5b := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 749, 250, 'activating')
	`, pool5, srv5)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_customer_id, stripe_payment_method_id)
		VALUES
			($1, $3, $4, 800, 855, 'pledged', 'cus_p5a', 'pm_p5a'),
			($2, $3, $5, 300, 340, 'pledged', 'cus_p5b_fail', 'pm_p5b')
	`, p5a, p5b, pool5, ownerID, m1)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, 'create_sub', 'ab:edge:p5b_fail')
	`, pool5, p5b)
	require.NoError(t, err)
	env.Fake.failSubCreateFor("cus_p5b_fail", http.StatusPaymentRequired, `{"error":{"type":"card_error","code":"card_declined","message":"declined"}}`)
	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, processed)
	var pool5State string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pools WHERE id = $1`, pool5).Scan(&pool5State))
	assert.Equal(t, afterburnerStateActivating, pool5State)

	// notifyAfterburnerTierAndPool logs warning without failing when ServerChanger errors.
	env.Svc.ServerChanger = failingServerChanger{}
	env.Svc.notifyAfterburnerTierAndPool(t.Context(), srv5, pool5, entitlements.TierGroundspeed, entitlements.TierMach2, afterburnerStateActive)

	// processAfterburnerRefundAndCancel returns error when refund or cancel fails transiently, and processAfterburnerCancelSubNow retries on 500.
	assert.Error(t, env.Svc.processAfterburnerRefundAndCancel(t.Context(), afterburnerOutboxRow{id: uuid.New(), poolID: pool2, pledgeID: pFuture, idempotencyKey: "ab:edge:rc_err"}))
	env.Fake.failOn("DELETE", "/v1/subscriptions/"+createdSubID, http.StatusInternalServerError, `{"error":{"type":"api_error","message":"cancel boom"}}`)
	assert.Error(t, env.Svc.processAfterburnerCancelSubNow(t.Context(), afterburnerOutboxRow{id: uuid.New(), poolID: pool2, pledgeID: pFuture, idempotencyKey: "ab:edge:csn_err"}))

	// 429 rate_limit is not classified as a cohort payment failure.
	assert.False(t, isAfterburnerPaymentFailure(&stripe.Error{Type: stripe.ErrorTypeInvalidRequest, HTTPStatusCode: http.StatusTooManyRequests, Code: stripe.ErrorCodeRateLimit}))

	// Double-calling EvaluateAfterburnerCycles does not double-advance current_cycle_end.
	updated2, err := env.Svc.EvaluateAfterburnerCycles(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, updated2)

	// Re-activating a reverted pool with a surviving 'pledged' pledge inserts a fresh create_sub outbox row.
	srv6 := createServerAndMember(t, env, ownerID, false)
	pool6 := uuid.New()
	p6Surv := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 749, 250, 'activating')
	`, pool6, srv6)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_customer_id, stripe_payment_method_id)
		VALUES ($1, $2, $3, 800, 855, 'pledged', 'cus_p6_surv', 'pm_p6_surv')
	`, p6Surv, pool6, ownerID)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, 'create_sub', $3)
	`, pool6, p6Surv, "ab:create_sub:"+pool6.String()+":"+p6Surv.String())
	require.NoError(t, err)
	txRev, err := env.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, revertActivatingCohortTx(t.Context(), txRev, pool6))
	require.NoError(t, txRev.Commit())
	txAct, err := env.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, activateAfterburnerPoolTx(t.Context(), txAct, pool6))
	require.NoError(t, txAct.Commit())
	var pendingReactivate int
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM afterburner_stripe_outbox WHERE pool_id = $1 AND pledge_id = $2 AND action = 'create_sub' AND completed_at IS NULL`, pool6, p6Surv).Scan(&pendingReactivate))
	assert.Equal(t, 1, pendingReactivate)

	// In-flight create_sub completing after pool reverted/dissolved enqueues reversal instead of flipping pledge to active.
	p6Inflight := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state)
		VALUES ($1, $2, $3, 500, 546, 'canceled')
	`, p6Inflight, pool6, m1)
	require.NoError(t, err)
	out6 := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (id, pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, $3, 'create_sub', 'ab:edge:inflight')
	`, out6, pool6, p6Inflight)
	require.NoError(t, err)
	require.NoError(t, env.Svc.completeAfterburnerCreateSub(t.Context(), afterburnerOutboxRow{id: out6, poolID: pool6, pledgeID: p6Inflight}, afterburnerOutboxCtx{serverID: srv6}, &stripe.Subscription{ID: "sub_inflight_rev", Status: stripe.SubscriptionStatusActive}))
	var inflightState string
	var revCnt int
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p6Inflight).Scan(&inflightState))
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM afterburner_stripe_outbox WHERE pledge_id = $1 AND action = 'refund_and_cancel'`, p6Inflight).Scan(&revCnt))
	assert.Equal(t, afterburnerPledgeCanceled, inflightState)
	assert.Equal(t, 1, revCnt)

	// Incomplete subscription on activating pool marks payment_failed, queues cancel_sub_now, reverts pool to pledging, and does not deadlock.
	srv7 := createServerAndMember(t, env, ownerID, false)
	pool7 := uuid.New()
	p7 := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 749, 250, 'activating')
	`, pool7, srv7)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state)
		VALUES ($1, $2, $3, 800, 855, 'pledged')
	`, p7, pool7, ownerID)
	require.NoError(t, err)
	out7 := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (id, pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, $3, 'create_sub', 'ab:edge:incomplete7')
	`, out7, pool7, p7)
	require.NoError(t, err)
	require.NoError(t, env.Svc.completeAfterburnerCreateSub(
		t.Context(),
		afterburnerOutboxRow{id: out7, poolID: pool7, pledgeID: p7},
		afterburnerOutboxCtx{serverID: srv7, targetNetCents: 749},
		&stripe.Subscription{ID: "sub_inc_7", Status: stripe.SubscriptionStatusIncomplete},
	))
	var p7State, pool7State string
	var csn7 int
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p7).Scan(&p7State))
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pools WHERE id = $1`, pool7).Scan(&pool7State))
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM afterburner_stripe_outbox WHERE pledge_id = $1 AND action = 'cancel_sub_now'`, p7).Scan(&csn7))
	assert.Equal(t, afterburnerPledgePaymentFailed, p7State)
	assert.Equal(t, afterburnerStatePledging, pool7State)
	assert.Equal(t, 1, csn7)

	// Skipping a canceled 'pledged' pledge during 'activating' triggers reconcileActivatingCohortAfterSkip and reverts underfunded pool.
	srv8 := createServerAndMember(t, env, ownerID, false)
	pool8 := uuid.New()
	p8 := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 749, 250, 'activating')
	`, pool8, srv8)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state)
		VALUES ($1, $2, $3, 800, 855, 'canceled')
	`, p8, pool8, ownerID)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, 'create_sub', 'ab:edge:skip_activating8')
	`, pool8, p8)
	require.NoError(t, err)
	processed, err = env.Svc.ProcessAfterburnerOutbox(t.Context())
	require.NoError(t, err)
	assert.GreaterOrEqual(t, processed, 1)
	var pool8State string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pools WHERE id = $1`, pool8).Scan(&pool8State))
	assert.Equal(t, afterburnerStatePledging, pool8State)

	// In-flight paid create_sub after pledge withdrawal while pool is 'activating' reverts underfunded cohort.
	srv9 := createServerAndMember(t, env, ownerID, false)
	pool9 := uuid.New()
	p9a := uuid.New()
	p9b := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 749, 250, 'activating')
	`, pool9, srv9)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_subscription_id)
		VALUES
			($1, $3, $4, 500, 546, 'active', 'sub_p9a'),
			($2, $3, $5, 500, 546, 'canceled', NULL)
	`, p9a, p9b, pool9, ownerID, m1)
	require.NoError(t, err)
	out9 := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (id, pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, $3, 'create_sub', 'ab:edge:inflight_paid9')
	`, out9, pool9, p9b)
	require.NoError(t, err)
	require.NoError(t, env.Svc.completeAfterburnerCreateSub(
		t.Context(),
		afterburnerOutboxRow{id: out9, poolID: pool9, pledgeID: p9b},
		afterburnerOutboxCtx{serverID: srv9, targetNetCents: 749},
		&stripe.Subscription{ID: "sub_p9b_inflight", Status: stripe.SubscriptionStatusActive},
	))
	var pool9State string
	var rev9Cnt int
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pools WHERE id = $1`, pool9).Scan(&pool9State))
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM afterburner_stripe_outbox WHERE pool_id = $1 AND action = 'refund_and_cancel'`, pool9).Scan(&rev9Cnt))
	assert.Equal(t, afterburnerStatePledging, pool9State)
	assert.Equal(t, 2, rev9Cnt)
}

func TestAfterburnerWorker_RemainingBranches(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	seedAfterburnerProducts(env.Fake)
	notifier := &recordingAfterburnerNotifier{}
	env.Svc.Afterburner = notifier
	ownerID := dbtest.CreateUser(t, env.DB)
	m1 := dbtest.CreateUser(t, env.DB)

	// 1. Trialing subscription passes isAfterburnerSubPaidOrTrialing.
	assert.True(t, isAfterburnerSubPaidOrTrialing(&stripe.Subscription{Status: stripe.SubscriptionStatusTrialing}))
	assert.False(t, isAfterburnerSubPaidOrTrialing(nil))

	// 2. reconcileActivatingCohortAfterSkip promotes when remainingNet >= targetNet and no pending pledged remain;
	// and is a no-op commit when pool is no longer activating.
	srv1 := createServerAndMember(t, env, ownerID, false)
	pool1 := uuid.New()
	p1a := uuid.New()
	p1b := uuid.New()
	_, err := env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 749, 250, 'activating')
	`, pool1, srv1)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state)
		VALUES
			($1, $3, $4, 800, 855, 'active'),
			($2, $3, $5, 250, 288, 'canceled')
	`, p1a, p1b, pool1, ownerID, m1)
	require.NoError(t, err)
	out1 := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (id, pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, $3, 'create_sub', 'ab:rem:promote')
	`, out1, pool1, p1b)
	require.NoError(t, err)
	require.NoError(t, env.Svc.reconcileActivatingCohortAfterSkip(t.Context(), out1, pool1, srv1))
	var pool1State string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pools WHERE id = $1`, pool1).Scan(&pool1State))
	assert.Equal(t, afterburnerStateActive, pool1State)

	// Calling reconcileActivatingCohortAfterSkip when pool is already active commits cleanly.
	out1b := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (id, pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, $3, 'create_sub', 'ab:rem:noop')
	`, out1b, pool1, p1b)
	require.NoError(t, err)
	require.NoError(t, env.Svc.reconcileActivatingCohortAfterSkip(t.Context(), out1b, pool1, srv1))

	// 3. handleAfterburnerCohortFailure on active pool marks pledge payment_failed without reverting;
	// on dissolved pool it does not overwrite canceled pledge.
	require.NoError(t, env.Svc.handleAfterburnerCohortFailure(t.Context(), afterburnerOutboxRow{id: out1b, poolID: pool1, pledgeID: p1a}, afterburnerOutboxCtx{serverID: srv1}))
	var p1aState string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p1a).Scan(&p1aState))
	assert.Equal(t, afterburnerPledgePaymentFailed, p1aState)

	poolDiss := uuid.New()
	pDiss := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state, dissolve_reason)
		VALUES ($1, $2, 'mach2', 749, 250, 'dissolved', 'admin_canceled')
	`, poolDiss, srv1)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state)
		VALUES ($1, $2, $3, 500, 546, 'canceled')
	`, pDiss, poolDiss, m1)
	require.NoError(t, err)
	require.NoError(t, env.Svc.handleAfterburnerCohortFailure(t.Context(), afterburnerOutboxRow{id: out1b, poolID: poolDiss, pledgeID: pDiss}, afterburnerOutboxCtx{serverID: srv1}))
	var pDissState string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, pDiss).Scan(&pDissState))
	assert.Equal(t, afterburnerPledgeCanceled, pDissState)

	// 4. processAfterburnerCancelSubAtEnd returns staged error on transient 500.
	subActive := "sub_rem_cancel_end"
	env.Fake.mu.Lock()
	env.Fake.subscriptions = append(env.Fake.subscriptions, &fakeSubscription{
		ID:       subActive,
		Customer: "cus_rem_1",
		Status:   "active",
	})
	env.Fake.mu.Unlock()
	pCancelEnd := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_customer_id, stripe_subscription_id)
		VALUES ($1, $2, $3, 500, 546, 'canceling', 'cus_rem_1', $4)
	`, pCancelEnd, pool1, m1, subActive)
	require.NoError(t, err)
	env.Fake.failOn("POST", "/v1/subscriptions/"+subActive, http.StatusInternalServerError, `{"error":{"type":"api_error","message":"boom"}}`)
	assert.Error(t, env.Svc.processAfterburnerCancelSubAtEnd(t.Context(), afterburnerOutboxRow{id: uuid.New(), poolID: pool1, pledgeID: pCancelEnd, idempotencyKey: "ab:rem:ce_err"}))

	// isSubscriptionAlreadyEndedOrMissing returns false when subscription is still active.
	assert.False(t, isSubscriptionAlreadyEndedOrMissing(t.Context(), env.Svc.Stripe, subActive, &stripe.Error{Type: stripe.ErrorTypeInvalidRequest}))

	// 5. RunAfterburnerWorker executes an immediate cycle evaluation tick (updating a due pool) before cancel.
	_, err = env.DB.Exec(`
		UPDATE afterburner_pools
		SET dissolve_at_cycle_end = TRUE, dissolve_reason = 'admin_canceled', current_cycle_end = NOW() - INTERVAL '1 minute'
		WHERE id = $1
	`, pool1)
	require.NoError(t, err)
	wCtx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		env.Svc.RunAfterburnerWorker(wCtx)
		close(done)
	}()
	require.Eventually(t, func() bool {
		var st string
		_ = env.DB.QueryRow(`SELECT state FROM afterburner_pools WHERE id = $1`, pool1).Scan(&st)
		return st == afterburnerStateDissolved
	}, 3*time.Second, 25*time.Millisecond)
	cancel()
	<-done

	// 6. RunOutboxWorker Afterburner pass (outbox.go:137-144).
	out6 := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (id, pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, $3, 'cancel_sub_now', 'ab:rem:outbox_worker')
	`, out6, pool1, p1b)
	require.NoError(t, err)
	obCtx, obCancel := context.WithCancel(t.Context())
	obDone := make(chan struct{})
	go func() {
		env.Svc.RunOutboxWorker(obCtx)
		close(obDone)
	}()
	require.Eventually(t, func() bool {
		var completed bool
		_ = env.DB.QueryRow(`SELECT completed_at IS NOT NULL FROM afterburner_stripe_outbox WHERE id = $1`, out6).Scan(&completed)
		return completed
	}, 3*time.Second, 25*time.Millisecond)
	obCancel()
	<-obDone

	// 7. Non-DB edge branches in afterburner_worker.go.
	_, found, err := env.Svc.loadAfterburnerOutboxContext(t.Context(), uuid.New(), uuid.New())
	require.NoError(t, err)
	assert.False(t, found)
	require.NoError(t, env.Svc.processAfterburnerRefundAndCancel(t.Context(), afterburnerOutboxRow{id: out6, poolID: uuid.New(), pledgeID: uuid.New()}))
	assert.True(t, shouldSkipAfterburnerCreateSub(afterburnerOutboxCtx{subID: sql.NullString{String: "sub_x", Valid: true}}))
	assert.False(t, isAfterburnerPaymentFailure(errors.New("plain")))

	freshSvc := &Service{Stripe: env.Svc.Stripe}
	env.Fake.failOn("GET", "/v1/products", http.StatusInternalServerError, `{"error":{"type":"api_error","message":"products boom"}}`)
	_, err = freshSvc.resolveAfterburnerProductID(t.Context(), afterburnerTierMach2)
	require.Error(t, err)

	// Stale paid in-flight create_sub on activating pool where remainingNet >= targetNet promotes pool.
	srv2 := createServerAndMember(t, env, ownerID, false)
	pool2 := uuid.New()
	p2a := uuid.New()
	p2b := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 749, 250, 'activating')
	`, pool2, srv2)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_subscription_id)
		VALUES
			($1, $3, $4, 800, 855, 'active', 'sub_rem_p2a'),
			($2, $3, $5, 300, 340, 'canceled', NULL)
	`, p2a, p2b, pool2, ownerID, m1)
	require.NoError(t, err)
	out2 := uuid.New()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_stripe_outbox (id, pool_id, pledge_id, action, idempotency_key)
		VALUES ($1, $2, $3, 'create_sub', 'ab:rem:stale_promote')
	`, out2, pool2, p2b)
	require.NoError(t, err)
	require.NoError(t, env.Svc.completeAfterburnerCreateSub(
		t.Context(),
		afterburnerOutboxRow{id: out2, poolID: pool2, pledgeID: p2b},
		afterburnerOutboxCtx{serverID: srv2, targetNetCents: 749},
		&stripe.Subscription{ID: "sub_rem_p2b", Status: stripe.SubscriptionStatusActive},
	))
	var pool2State string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pools WHERE id = $1`, pool2).Scan(&pool2State))
	assert.Equal(t, afterburnerStateActive, pool2State)

	// extractInvoicePaymentTarget empty payments slice & charge-only refundInvoicePayment.
	pi, ch := extractInvoicePaymentTarget(&stripe.Invoice{Payments: &stripe.InvoicePaymentList{}})
	assert.Empty(t, pi)
	assert.Empty(t, ch)

	// 8. Closed *sql.DB exercises DB error-handling branches cleanly in <1ms.
	closedDB, err := sql.Open("postgres", "")
	require.NoError(t, err)
	require.NoError(t, closedDB.Close())
	closedSvc := &Service{
		DB:     closedDB,
		Log:    env.Svc.Log,
		Stripe: env.Svc.Stripe,
		now:    time.Now,
	}
	assert.Error(t, closedSvc.completeAfterburnerOutboxRow(t.Context(), uuid.New()))
	closedSvc.recordAfterburnerOutboxFailure(t.Context(), afterburnerOutboxRow{id: uuid.New()}, errors.New("err"))
	_, _, err = closedSvc.loadAfterburnerOutboxContext(t.Context(), uuid.New(), uuid.New())
	assert.Error(t, err)
	assert.Error(t, closedSvc.processAfterburnerCreateSub(t.Context(), afterburnerOutboxRow{id: uuid.New()}))
	assert.Error(t, closedSvc.processAfterburnerCancelSubNow(t.Context(), afterburnerOutboxRow{id: uuid.New()}))
	assert.Error(t, closedSvc.processAfterburnerCancelSubAtEnd(t.Context(), afterburnerOutboxRow{id: uuid.New()}))
	assert.Error(t, closedSvc.processAfterburnerRefundAndCancel(t.Context(), afterburnerOutboxRow{id: uuid.New()}))
	assert.Error(t, closedSvc.reconcileActivatingCohortAfterSkip(t.Context(), uuid.New(), uuid.New(), uuid.New()))
	assert.Error(t, closedSvc.completeAfterburnerCreateSub(t.Context(), afterburnerOutboxRow{id: uuid.New()}, afterburnerOutboxCtx{}, &stripe.Subscription{ID: "sub_closed"}))
	assert.Error(t, closedSvc.handleAfterburnerCohortFailure(t.Context(), afterburnerOutboxRow{id: uuid.New()}, afterburnerOutboxCtx{}))
	_, err = closedSvc.evaluateSingleAfterburnerCycle(t.Context(), uuid.New())
	assert.Error(t, err)
	_, err = closedSvc.EvaluateAfterburnerCycles(t.Context())
	assert.Error(t, err)
	_, err = closedSvc.ProcessAfterburnerOutbox(t.Context())
	assert.Error(t, err)

	errCtx, errCancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer errCancel()
	errDone1 := make(chan struct{})
	errDone2 := make(chan struct{})
	go func() {
		closedSvc.RunAfterburnerWorker(errCtx)
		close(errDone1)
	}()
	go func() {
		closedSvc.RunOutboxWorker(errCtx)
		close(errDone2)
	}()
	<-errDone1
	<-errDone2
}

func TestEvaluateAfterburnerCycles_PoolReadErrorIsReturned(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)
	_, err := env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state, current_cycle_start, current_cycle_end)
		VALUES ($1, $2, 'mach2', 749, 250, 'active', NOW() - INTERVAL '31 days', NOW() - INTERVAL '7 hours')
	`, uuid.New(), srvID)
	require.NoError(t, err)

	errRead := errors.New("pool read failed")
	env.Svc.DB = dbtest.OpenFaulty(t, func(query string) error {
		if strings.Contains(query, "dissolve_at_cycle_end, current_cycle_end") {
			return errRead
		}
		return nil
	})
	updated, err := env.Svc.EvaluateAfterburnerCycles(t.Context())
	require.ErrorIs(t, err, errRead)
	assert.Zero(t, updated)
}

func TestEvaluateSingleAfterburnerCycle_SkipsMissingOrInactivePool(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)
	poolID := uuid.New()
	_, err := env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state, current_cycle_start, current_cycle_end)
		VALUES ($1, $2, 'mach2', 749, 250, 'dissolved', NOW() - INTERVAL '31 days', NOW() - INTERVAL '7 hours')
	`, poolID, srvID)
	require.NoError(t, err)

	for name, id := range map[string]uuid.UUID{"missing": uuid.New(), "inactive": poolID} {
		t.Run(name, func(t *testing.T) {
			updated, err := env.Svc.evaluateSingleAfterburnerCycle(t.Context(), id)
			require.NoError(t, err)
			assert.False(t, updated)
		})
	}
}

type failingServerChanger struct{}

func (failingServerChanger) OnServerTierChange(context.Context, uuid.UUID, string, string) error {
	return fmt.Errorf("notify failed")
}
