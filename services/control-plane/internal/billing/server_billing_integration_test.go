package billing

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stripe/stripe-go/v87"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

type serverTierCall struct {
	ServerID uuid.UUID
	Old      string
	New      string
}

type recordingServerChanger struct {
	mu    sync.Mutex
	calls []serverTierCall
}

func (r *recordingServerChanger) OnServerTierChange(_ context.Context, serverID uuid.UUID, oldTier, newTier string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, serverTierCall{ServerID: serverID, Old: oldTier, New: newTier})
	return nil
}

func (r *recordingServerChanger) Calls() []serverTierCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]serverTierCall(nil), r.calls...)
}

func seedServerCatalog(fake *fakeStripe) {
	for _, o := range serverCatalogPrices {
		fake.seedPrice("price_"+o.lookupKey, o.lookupKey, o.plan, "prod_"+o.plan, o.unitAmount, string(o.interval))
	}
	fake.seedCoupon()
	fake.seedPortal("bpc_srv_test", map[string]string{PortalMetadataKey: PortalMetadataVersion})
}

func newServerBillingEnv(t *testing.T) (*testEnv, *recordingServerChanger) {
	t.Helper()
	fake := newFakeStripe(t)
	seedServerCatalog(fake)
	env := newTestService(t, fake)
	srvChanger := &recordingServerChanger{}
	env.Svc.ServerChanger = srvChanger
	env.Svc.Billing.PurchaseMode = config.BillingPurchaseModeOn
	env.Svc.Billing.FoundersPricingEndsAt = time.Now().Add(30 * 24 * time.Hour)
	rdb := redistest.Client(t)
	t.Cleanup(func() { _ = rdb.Close() })
	env.Svc.RBAC = rbac.NewResolver(env.DB, rbac.NewPermissionCache(rdb), env.Svc.Log)
	return env, srvChanger
}

func createServerAndMember(t *testing.T, env *testEnv, ownerID uuid.UUID, allowRoleMgmt bool) uuid.UUID {
	t.Helper()
	srvID := uuid.New()
	_, err := env.DB.Exec(`
		INSERT INTO servers (id, name, owner_id, allow_role_subscription_management)
		VALUES ($1, 'Server Billing Test', $2, $3)
	`, srvID, ownerID, allowRoleMgmt)
	require.NoError(t, err)
	_, err = env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'owner')`, srvID, ownerID)
	require.NoError(t, err)
	return srvID
}

func addMemberWithManageSub(t *testing.T, env *testEnv, srvID, userID uuid.UUID, grantPerm bool) {
	t.Helper()
	_, err := env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvID, userID)
	require.NoError(t, err)
	if grantPerm {
		roleID := uuid.New()
		_, err := env.DB.Exec(`INSERT INTO roles (id, server_id, name, position, permissions) VALUES ($1, $2, 'SubMgr', 5, $3)`,
			roleID, srvID, int64(rbac.PermManageSubscription))
		require.NoError(t, err)
		_, err = env.DB.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, srvID, userID, roleID)
		require.NoError(t, err)
	}
}

func (e *testEnv) call(t *testing.T, method, path string, userID uuid.UUID, serverID string, body any, h gin.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(method, path, &buf)
	if body != nil {
		c.Request.Header.Set("Content-Type", "application/json")
	}
	if userID != uuid.Nil {
		c.Set("user_id", userID.String())
		c.Request = c.Request.WithContext(dbtest.ActorContext(c.Request.Context(), t, e.DB, userID.String()))
	}
	var epoch string
	_ = e.DB.QueryRow(`SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1`, userID).Scan(&epoch)
	c.Set(middleware.JWTClaimsContextKey, jwt.MapClaims{"cred_epoch": epoch})
	if serverID != "" {
		c.Params = gin.Params{{Key: "id", Value: serverID}}
	}
	h(c)
	return w
}

func decodeJSONMap(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &m))
	return m
}

func TestServerPlans_FoundersAllMachAndTrialOnlyOnMach1(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	userID := dbtest.CreateUser(t, env.DB)

	w := env.call(t, http.MethodGet, "/api/v1/billing/server-plans", userID, "", nil, env.Svc.ServerPlans)
	require.Equal(t, http.StatusOK, w.Code)
	body := decodeJSONMap(t, w)
	plansRaw, ok := body["plans"].([]any)
	require.True(t, ok)
	require.Len(t, plansRaw, 6)

	expectedFounders := map[string]int64{
		"mach1:month": 249,
		"mach1:year":  2744,
		"mach2:month": 749,
		"mach2:year":  8244,
		"mach3:month": 1749,
		"mach3:year":  19244,
	}

	for _, item := range plansRaw {
		p, ok := item.(map[string]any)
		require.True(t, ok)
		planName, ok := p["plan"].(string)
		require.True(t, ok)
		intervalName, ok := p["interval"].(string)
		require.True(t, ok)
		assert.Equal(t, float64(expectedFounders[planName+":"+intervalName]), p["founders_unit_amount"])
		if planName == PlanMach1 {
			assert.Equal(t, float64(30), p["trial_days"])
		} else {
			assert.Equal(t, float64(0), p["trial_days"])
		}
	}
}

func TestServerCheckoutSession_RBACFoundersTrialAndConflict(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := newPayer(t, env, "cus_srv_owner")
	managerID := newPayer(t, env, "cus_srv_mgr")
	plainMemberID := dbtest.CreateUser(t, env.DB)

	// Toggle disabled: delegated manager gets 403.
	srvID := createServerAndMember(t, env, ownerID, false)
	addMemberWithManageSub(t, env, srvID, managerID, true)
	addMemberWithManageSub(t, env, srvID, plainMemberID, false)

	w := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		managerID, srvID.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusForbidden, w.Code)

	// Enable toggle: plain member still gets 403, manager succeeds.
	_, err := env.DB.Exec(`UPDATE servers SET allow_role_subscription_management = TRUE WHERE id = $1`, srvID)
	require.NoError(t, err)

	w = env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		plainMemberID, srvID.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusForbidden, w.Code)

	w = env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		managerID, srvID.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusCreated, w.Code)
	res := decodeJSONMap(t, w)
	_, hasURL := res["url"].(string)
	require.True(t, hasURL)

	// Verify Mach 1 Checkout session got Founders-50 coupon + 30-day trial + concord_server_id metadata.
	reqs := env.Fake.requestsTo(http.MethodPost, "/v1/checkout/sessions")
	require.Len(t, reqs, 1)
	assert.Equal(t, srvID.String(), reqs[0].Form.Get("subscription_data[metadata][concord_server_id]"))
	assert.Equal(t, CouponFoundersID, reqs[0].Form.Get("discounts[0][coupon]"))
	assert.Equal(t, "30", reqs[0].Form.Get("subscription_data[trial_period_days]"))

	// Mach 2 Checkout session on another server gets Founders-50 and NO trial.
	srv2ID := createServerAndMember(t, env, ownerID, false)
	w2 := env.call(t, http.MethodPost, "/api/v1/servers/"+srv2ID.String()+"/billing/checkout-session",
		ownerID, srv2ID.String(), map[string]any{"plan": PlanMach2, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusCreated, w2.Code)
	reqs = env.Fake.requestsTo(http.MethodPost, "/v1/checkout/sessions")
	require.Len(t, reqs, 2)
	assert.Equal(t, srv2ID.String(), reqs[1].Form.Get("subscription_data[metadata][concord_server_id]"))
	assert.Equal(t, CouponFoundersID, reqs[1].Form.Get("discounts[0][coupon]"))
	assert.Empty(t, reqs[1].Form.Get("subscription_data[trial_period_days]"))

	// Active subscription -> 409 active_subscription_exists.
	_, err = env.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, stripe_subscription_id, stripe_customer_id, current_period_end)
		VALUES ($1, $2, 'mach1', 'active', 'stripe', 'sub_live_conflict', 'cus_srv_mgr', NOW() + INTERVAL '30 days')
	`, srvID, managerID)
	require.NoError(t, err)
	wConflict := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		ownerID, srvID.String(), map[string]any{"plan": PlanMach2, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusConflict, wConflict.Code)
	errBody := decodeJSONMap(t, wConflict)
	assert.Equal(t, serverBillingErrActiveSub, errBody["code"])
}

func TestServerBillingStatusPortalAndCancel(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := dbtest.CreateUser(t, env.DB)
	payerID := newPayer(t, env, "cus_payer_only")
	managerID := dbtest.CreateUser(t, env.DB)

	srvID := createServerAndMember(t, env, ownerID, true)
	addMemberWithManageSub(t, env, srvID, payerID, false)
	addMemberWithManageSub(t, env, srvID, managerID, true)

	sub := env.Fake.seedSubscription("sub_srv_portal", "cus_payer_only", PlanMach2, "month", testPeriodEnd)
	_, err := env.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, stripe_subscription_id, stripe_customer_id, current_period_end)
		VALUES ($1, $2, 'mach2', 'active', 'stripe', 'sub_srv_portal', 'cus_payer_only', NOW() + INTERVAL '30 days')
	`, srvID, payerID)
	require.NoError(t, err)

	// Status for non-payer owner: allowed, non-PII, can_open_portal=false, can_cancel_at_period_end=true.
	wOwner := env.call(t, http.MethodGet, "/api/v1/servers/"+srvID.String()+"/billing/status",
		ownerID, srvID.String(), nil, env.Svc.ServerBillingStatus)
	require.Equal(t, http.StatusOK, wOwner.Code)
	ownerStatus := decodeJSONMap(t, wOwner)
	subMap, ok := ownerStatus["subscription"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, false, subMap["is_payer"])
	assert.Equal(t, false, subMap["can_open_portal"])
	assert.Equal(t, true, subMap["can_cancel_at_period_end"])
	assert.NotContains(t, subMap, "payer_user_id")
	assert.NotContains(t, subMap, "stripe_customer_id")
	assert.NotContains(t, subMap, "stripe_subscription_id")

	// Portal: non-payer owner -> 403 payer_only; payer -> 200.
	wOwnerPortal := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/portal-session",
		ownerID, srvID.String(), nil, env.Svc.ServerPortalSession)
	require.Equal(t, http.StatusForbidden, wOwnerPortal.Code)
	assert.Equal(t, serverBillingErrPayerOnly, decodeJSONMap(t, wOwnerPortal)["code"])

	wPayerPortal := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/portal-session",
		payerID, srvID.String(), nil, env.Svc.ServerPortalSession)
	require.Equal(t, http.StatusOK, wPayerPortal.Code)
	_, hasPortalURL := decodeJSONMap(t, wPayerPortal)["url"].(string)
	require.True(t, hasPortalURL)

	// Cancel: non-owner non-payer manager -> 403; non-payer owner -> 200 & cancel_at_period_end=true.
	wMgrCancel := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/cancel",
		managerID, srvID.String(), nil, env.Svc.ServerCancelSubscription)
	require.Equal(t, http.StatusForbidden, wMgrCancel.Code)

	wOwnerCancel := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/cancel",
		ownerID, srvID.String(), nil, env.Svc.ServerCancelSubscription)
	require.Equal(t, http.StatusOK, wOwnerCancel.Code)
	assert.True(t, sub.CancelAtPeriodEnd)

	var dbCancel bool
	require.NoError(t, env.DB.QueryRow(`SELECT cancel_at_period_end FROM server_subscriptions WHERE stripe_subscription_id = 'sub_srv_portal'`).Scan(&dbCancel))
	assert.True(t, dbCancel)
}

func TestReconcile_ServerSubscriptionAndDeletedServerOutbox(t *testing.T) {
	env, srvChanger := newServerBillingEnv(t)
	ctx := context.Background()
	ownerID := newPayer(t, env, "cus_srv_rec")
	srvID := createServerAndMember(t, env, ownerID, false)

	subRec := env.Fake.seedSubscription("sub_srv_rec", "cus_srv_rec", PlanMach3, "month", testPeriodEnd)
	subRec.Metadata = map[string]string{
		metadataKeyServerID: srvID.String(),
		metadataKeyUserID:   ownerID.String(),
		metadataKeyEnv:      testEnvironment,
		PlanMetadataKey:     PlanMach3,
	}

	changed, err := env.Svc.Reconcile(ctx, "sub_srv_rec", "evt_srv_1", "customer.subscription.created")
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, entitlements.TierMach3, entitlements.ResolveServerTier(ctx, env.DB, srvID.String()))
	calls := srvChanger.Calls()
	require.Len(t, calls, 1)
	assert.Equal(t, entitlements.TierGroundspeed, calls[0].Old)
	assert.Equal(t, entitlements.TierMach3, calls[0].New)

	// Late webhook for a server that was already deleted -> server_id NULL + cancel outbox row.
	missingSrvID := uuid.New()
	subGone := env.Fake.seedSubscription("sub_srv_gone", "cus_srv_rec", PlanMach1, "month", testPeriodEnd)
	subGone.Metadata = map[string]string{
		metadataKeyServerID: missingSrvID.String(),
		metadataKeyUserID:   ownerID.String(),
		metadataKeyEnv:      testEnvironment,
		PlanMetadataKey:     PlanMach1,
	}
	changed, err = env.Svc.Reconcile(ctx, "sub_srv_gone", "evt_srv_2", "customer.subscription.created")
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, 1, countTable(t, env.DB, "server_billing_cancel_outbox"))

	processed, err := env.Svc.ProcessServerCancelOutbox(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, processed)
	assert.True(t, subGone.CancelAtPeriodEnd)
	assert.Equal(t, 0, countTable(t, env.DB, "server_billing_cancel_outbox"))
}

func TestOfferScopeIsolation(t *testing.T) {
	t.Parallel()
	_, ok := findOffer(PlanMach1, "month")
	assert.False(t, ok, "personal checkout must reject Mach plans")
	_, ok = findServerOffer(PlanMach1, "month")
	assert.True(t, ok, "server checkout must accept Mach plans")
}

func TestPersonalCheckoutAllowedWithActiveServerBoost(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	payerID := newPayer(t, env, "cus_cross_axis")
	srvID := createServerAndMember(t, env, payerID, false)

	sub := env.Fake.seedSubscription("sub_cross_srv", "cus_cross_axis", PlanMach1, "month", testPeriodEnd)
	sub.Metadata = map[string]string{
		metadataKeyServerID: srvID.String(),
		metadataKeyUserID:   payerID.String(),
		metadataKeyEnv:      testEnvironment,
		PlanMetadataKey:     PlanMach1,
	}
	live, err := env.Svc.customerHasLiveSubscription(t.Context(), "cus_cross_axis")
	require.NoError(t, err)
	assert.False(t, live, "server subscription on same Stripe customer must not block personal checkout")
}

func TestServerCheckoutRejectsStripeSideLiveSubAndCustomerMismatch(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := newPayer(t, env, "cus_stripe_dup")
	srvID := createServerAndMember(t, env, ownerID, false)

	// Stripe already holds a live server subscription whose webhook has not landed in DB yet.
	sub := env.Fake.seedSubscription("sub_unreconciled", "cus_stripe_dup", PlanMach1, "month", testPeriodEnd)
	sub.Metadata = map[string]string{
		metadataKeyServerID: srvID.String(),
		metadataKeyUserID:   ownerID.String(),
		metadataKeyEnv:      testEnvironment,
		PlanMetadataKey:     PlanMach1,
	}
	w := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		ownerID, srvID.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusConflict, w.Code)
	assert.Equal(t, serverBillingErrActiveSub, decodeJSONMap(t, w)["code"])
}

func TestDepartedPayerAccessAndUniformNonMember403(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := dbtest.CreateUser(t, env.DB)
	payerID := newPayer(t, env, "cus_departed_payer")
	strangerID := dbtest.CreateUser(t, env.DB)

	srvID := createServerAndMember(t, env, ownerID, false)
	// Do NOT add payerID to server_members (departed/kicked payer).
	env.Fake.seedSubscription("sub_departed", "cus_departed_payer", PlanMach1, "month", testPeriodEnd)
	_, err := env.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, stripe_subscription_id, stripe_customer_id, current_period_end)
		VALUES ($1, $2, 'mach1', 'active', 'stripe', 'sub_departed', 'cus_departed_payer', NOW() + INTERVAL '30 days')
	`, srvID, payerID)
	require.NoError(t, err)

	// Departed payer can still read status, open portal (customer matches), and cancel.
	wStatus := env.call(t, http.MethodGet, "/api/v1/servers/"+srvID.String()+"/billing/status",
		payerID, srvID.String(), nil, env.Svc.ServerBillingStatus)
	require.Equal(t, http.StatusOK, wStatus.Code)

	wPortal := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/portal-session",
		payerID, srvID.String(), nil, env.Svc.ServerPortalSession)
	require.Equal(t, http.StatusOK, wPortal.Code)

	// Portal fails closed if stripe_customers mapping was dropped or points elsewhere.
	_, err = env.DB.Exec(`DELETE FROM stripe_customers WHERE user_id = $1`, payerID)
	require.NoError(t, err)
	wPortalMismatch := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/portal-session",
		payerID, srvID.String(), nil, env.Svc.ServerPortalSession)
	require.Equal(t, http.StatusNotFound, wPortalMismatch.Code)
	assert.Equal(t, portalErrNoAccount, decodeJSONMap(t, wPortalMismatch)["error"])

	// Non-member probing both existing and nonexistent server UUIDs receives uniform 403 (no 404 oracle).
	missingSrvID := uuid.New()
	for _, target := range []string{srvID.String(), missingSrvID.String()} {
		wS := env.call(t, http.MethodGet, "/api/v1/servers/"+target+"/billing/status",
			strangerID, target, nil, env.Svc.ServerBillingStatus)
		assert.Equal(t, http.StatusForbidden, wS.Code)

		wC := env.call(t, http.MethodPost, "/api/v1/servers/"+target+"/billing/checkout-session",
			strangerID, target, map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
		assert.Equal(t, http.StatusForbidden, wC.Code)

		wP := env.call(t, http.MethodPost, "/api/v1/servers/"+target+"/billing/portal-session",
			strangerID, target, nil, env.Svc.ServerPortalSession)
		assert.Equal(t, http.StatusForbidden, wP.Code)

		wX := env.call(t, http.MethodPost, "/api/v1/servers/"+target+"/billing/cancel",
			strangerID, target, nil, env.Svc.ServerCancelSubscription)
		assert.Equal(t, http.StatusForbidden, wX.Code)
	}
}

func TestCustomerDeletedAndDriftReconcileServerSubscriptions(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ctx := t.Context()
	ownerID := newPayer(t, env, "cus_srv_lifecycle")
	srvID := createServerAndMember(t, env, ownerID, false)

	sub := env.Fake.seedSubscription("sub_srv_drift", "cus_srv_lifecycle", PlanMach2, "month", testPeriodEnd)
	sub.Metadata = map[string]string{
		metadataKeyServerID: srvID.String(),
		metadataKeyUserID:   ownerID.String(),
		metadataKeyEnv:      testEnvironment,
		PlanMetadataKey:     PlanMach2,
	}
	_, err := env.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, stripe_subscription_id, stripe_customer_id, current_period_end, updated_at)
		VALUES ($1, $2, 'mach1', 'active', 'stripe', 'sub_srv_drift', 'cus_srv_lifecycle', NOW() + INTERVAL '30 days', NOW() - INTERVAL '48 hours')
	`, srvID, ownerID)
	require.NoError(t, err)

	// Drift heals stale mach1 -> mach2.
	report, err := env.Svc.RunDrift(ctx)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, report.Corrections, 1)
	assert.Equal(t, entitlements.TierMach2, entitlements.ResolveServerTier(ctx, env.DB, srvID.String()))

	// customer.deleted reconciles server_subscriptions -> canceled.
	sub.Status = "canceled"
	require.NoError(t, env.Svc.reconcileCustomerDeleted(ctx, "cus_srv_lifecycle", "evt_cus_del_srv", "customer.deleted"))
	assert.Equal(t, entitlements.TierGroundspeed, entitlements.ResolveServerTier(ctx, env.DB, srvID.String()))
}

func TestProcessServerCancelOutbox_DropsAlreadyCanceledAndMissing(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ctx := t.Context()

	// 1. Missing subscription at Stripe (never seeded -> resource_missing) drops the outbox row.
	_, err := env.DB.Exec(`
		INSERT INTO server_billing_cancel_outbox (stripe_subscription_id)
		VALUES ('sub_outbox_missing')
	`)
	require.NoError(t, err)

	// 2. Already-canceled subscription whose update returns invalid_request_error -> retrieves canceled sub and drops row.
	canceledSub := env.Fake.seedSubscription("sub_outbox_canceled", "cus_outbox_canceled", PlanMach1, "month", testPeriodEnd)
	canceledSub.Status = "canceled"
	env.Fake.failOn(http.MethodPost, "/v1/subscriptions/sub_outbox_canceled", http.StatusBadRequest,
		`{"error":{"type":"invalid_request_error","message":"Cannot update a canceled subscription"}}`)
	_, err = env.DB.Exec(`
		INSERT INTO server_billing_cancel_outbox (stripe_subscription_id)
		VALUES ('sub_outbox_canceled')
	`)
	require.NoError(t, err)

	processed, err := env.Svc.ProcessServerCancelOutbox(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, processed)
	assert.Equal(t, 0, countTable(t, env.DB, "server_billing_cancel_outbox"))
}

func TestServerBillingMFA_EnforcedFailsClosedWithoutCode(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := newPayer(t, env, "cus_mfa_enforced")
	srvID := createServerAndMember(t, env, ownerID, false)

	// Enable enforce_mfa_dangerous_actions on the server; MFAVerifier is nil and actor has no MFA enrolled.
	_, err := env.DB.Exec(`UPDATE servers SET enforce_mfa_dangerous_actions = TRUE WHERE id = $1`, srvID)
	require.NoError(t, err)

	w := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		ownerID, srvID.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusForbidden, w.Code)
	assert.Empty(t, env.Fake.requestsTo(http.MethodPost, "/v1/checkout/sessions"))
}

func TestServerBilling_HandlersErrorAndEdgePaths(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := newPayer(t, env, "cus_edge_owner")
	srvID := createServerAndMember(t, env, ownerID, false)

	// 1. Bad UUID -> 400 across all 4 server handlers; bad user_id -> 401 across all 5 handlers.
	for _, tc := range []struct {
		method string
		path   string
		h      gin.HandlerFunc
	}{
		{http.MethodGet, "/api/v1/servers/not-a-uuid/billing/status", env.Svc.ServerBillingStatus},
		{http.MethodPost, "/api/v1/servers/not-a-uuid/billing/checkout-session", env.Svc.ServerCheckoutSession},
		{http.MethodPost, "/api/v1/servers/not-a-uuid/billing/portal-session", env.Svc.ServerPortalSession},
		{http.MethodPost, "/api/v1/servers/not-a-uuid/billing/cancel", env.Svc.ServerCancelSubscription},
	} {
		wBadID := env.call(t, tc.method, tc.path, ownerID, "not-a-uuid", nil, tc.h)
		assert.Equal(t, http.StatusBadRequest, wBadID.Code)

		wNoUser := env.call(t, tc.method, tc.path, uuid.Nil, srvID.String(), nil, tc.h)
		assert.Equal(t, http.StatusUnauthorized, wNoUser.Code)
	}
	wPlansUnauth := env.call(t, http.MethodGet, "/api/v1/billing/server-plans", uuid.Nil, "", nil, env.Svc.ServerPlans)
	assert.Equal(t, http.StatusUnauthorized, wPlansUnauth.Code)

	// 2. ServerBillingStatus with no subscription -> groundspeed, can_setup_subscription=true, subscription=nil.
	wEmptyStatus := env.call(t, http.MethodGet, "/api/v1/servers/"+srvID.String()+"/billing/status",
		ownerID, srvID.String(), nil, env.Svc.ServerBillingStatus)
	require.Equal(t, http.StatusOK, wEmptyStatus.Code)
	emptyBody := decodeJSONMap(t, wEmptyStatus)
	assert.Equal(t, entitlements.TierGroundspeed, emptyBody["tier"])
	assert.Equal(t, true, emptyBody["can_setup_subscription"])
	assert.Nil(t, emptyBody["subscription"])

	// 3. Portal and Cancel when authorized owner has no live subscription -> 404 no_server_subscription.
	wNoSubPortal := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/portal-session",
		ownerID, srvID.String(), nil, env.Svc.ServerPortalSession)
	assert.Equal(t, http.StatusNotFound, wNoSubPortal.Code)
	wNoSubCancel := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/cancel",
		ownerID, srvID.String(), nil, env.Svc.ServerCancelSubscription)
	assert.Equal(t, http.StatusNotFound, wNoSubCancel.Code)

	// 4. Checkout validation / purchase off / catalog failure / AutomaticTax + open session expiry.
	wBadPlan := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		ownerID, srvID.String(), map[string]any{"plan": "wing", "interval": "month"}, env.Svc.ServerCheckoutSession)
	assert.Equal(t, http.StatusBadRequest, wBadPlan.Code)

	env.Svc.Billing.PurchaseMode = config.BillingPurchaseModeOff
	wPurchaseOff := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		ownerID, srvID.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
	assert.Equal(t, http.StatusServiceUnavailable, wPurchaseOff.Code)
	env.Svc.Billing.PurchaseMode = config.BillingPurchaseModeOn

	// AutomaticTax + expiring prior open server session while preserving other server's session.
	env.Svc.Billing.AutomaticTax = true
	otherSrvID := createServerAndMember(t, env, ownerID, false)
	wOther := env.call(t, http.MethodPost, "/api/v1/servers/"+otherSrvID.String()+"/billing/checkout-session",
		ownerID, otherSrvID.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusCreated, wOther.Code)
	wFirst := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		ownerID, srvID.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusCreated, wFirst.Code)
	wSecond := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		ownerID, srvID.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusCreated, wSecond.Code)
	expireCount := 0
	for _, wr := range env.Fake.writes() {
		if strings.HasSuffix(wr.Path, "/expire") {
			expireCount++
		}
	}
	assert.Equal(t, 1, expireCount, "only the prior open session for the same server should be expired")

	// 5. Idempotent second cancel when already cancel_at_period_end=true -> 200 with zero Stripe POSTs.
	env.Fake.seedSubscription("sub_idempotent_cancel", "cus_edge_owner", PlanMach1, "month", testPeriodEnd)
	_, err := env.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, stripe_subscription_id, stripe_customer_id, current_period_end, cancel_at_period_end)
		VALUES ($1, $2, 'mach1', 'active', 'stripe', 'sub_idempotent_cancel', 'cus_edge_owner', NOW() + INTERVAL '30 days', TRUE)
	`, srvID, ownerID)
	require.NoError(t, err)
	beforeReqs := len(env.Fake.requestsTo(http.MethodPost, "/v1/subscriptions/sub_idempotent_cancel"))
	wIdempCancel := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/cancel",
		ownerID, srvID.String(), nil, env.Svc.ServerCancelSubscription)
	require.Equal(t, http.StatusOK, wIdempCancel.Code)
	assert.Len(t, env.Fake.requestsTo(http.MethodPost, "/v1/subscriptions/sub_idempotent_cancel"), beforeReqs)

	// 6. Stripe portal error -> 503.
	env.Fake.failOn(http.MethodPost, "/v1/billing_portal/sessions", http.StatusInternalServerError, `{"error":{"type":"api_error"}}`)
	wPortalErr := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/portal-session",
		ownerID, srvID.String(), nil, env.Svc.ServerPortalSession)
	assert.Equal(t, http.StatusServiceUnavailable, wPortalErr.Code)

	// 7. Stripe cancel error -> 503.
	_, err = env.DB.Exec(`UPDATE server_subscriptions SET cancel_at_period_end = FALSE WHERE stripe_subscription_id = 'sub_idempotent_cancel'`)
	require.NoError(t, err)
	env.Fake.failOn(http.MethodPost, "/v1/subscriptions/sub_idempotent_cancel", http.StatusInternalServerError, `{"error":{"type":"api_error"}}`)
	wCancelErr := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/cancel",
		ownerID, srvID.String(), nil, env.Svc.ServerCancelSubscription)
	assert.Equal(t, http.StatusServiceUnavailable, wCancelErr.Code)
}

func TestServerCheckout_StaleCustomerRecoversDuringLiveSubCheck(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := newPayer(t, env, "cus_stale_srv")
	srvID := createServerAndMember(t, env, ownerID, false)

	env.Fake.seedDeletedCustomer("cus_stale_srv")
	env.Fake.refuseSubListWith("cus_stale_srv", customerMissingParamBody)

	w := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		ownerID, srvID.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusCreated, w.Code)
	assert.Len(t, env.Fake.requestsTo(http.MethodPost, "/v1/customers"), 1)
}

func TestServerCatalog_CacheInactiveFoundersAndErrors(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	userID := dbtest.CreateUser(t, env.DB)

	// Founders inactive -> no founders_unit_amount even on Mach 1; second call hits cache.
	env.Svc.Billing.FoundersPricingEndsAt = time.Now().Add(-1 * time.Hour)
	w1 := env.call(t, http.MethodGet, "/api/v1/billing/server-plans", userID, "", nil, env.Svc.ServerPlans)
	require.Equal(t, http.StatusOK, w1.Code)
	w2 := env.call(t, http.MethodGet, "/api/v1/billing/server-plans", userID, "", nil, env.Svc.ServerPlans)
	require.Equal(t, http.StatusOK, w2.Code)
	assert.Len(t, env.Fake.requestsTo(http.MethodGet, "/v1/prices"), 1)

	body := decodeJSONMap(t, w2)
	plansRaw, ok := body["plans"].([]any)
	require.True(t, ok)
	for _, item := range plansRaw {
		p, ok := item.(map[string]any)
		require.True(t, ok)
		assert.NotContains(t, p, "founders_unit_amount")
	}

	// Unknown server plan in resolveServerPrice -> errUnknownPlan.
	_, err := env.Svc.resolveServerPrice(t.Context(), "wing", "month")
	require.Error(t, err)

	// Catalog unavailable -> 503.
	env2, _ := newServerBillingEnv(t)
	env2.Fake.failOn(http.MethodGet, "/v1/prices", http.StatusInternalServerError, `{"error":{"type":"api_error"}}`)
	wErr := env2.call(t, http.MethodGet, "/api/v1/billing/server-plans", userID, "", nil, env2.Svc.ServerPlans)
	assert.Equal(t, http.StatusServiceUnavailable, wErr.Code)
}

func TestServerReconcile_DuplicateSlot23505AndFieldValidation(t *testing.T) {
	assert.Empty(t, subPlanFromStripe(nil))
	assert.False(t, isServerSubscription(nil))

	// parseServerSubFields validation branches.
	for name, sub := range map[string]*stripe.Subscription{
		"env mismatch": {Metadata: map[string]string{metadataKeyEnv: "other"}},
		"nil customer": {Metadata: map[string]string{metadataKeyEnv: testEnvironment}},
		"bad items":    {Metadata: map[string]string{metadataKeyEnv: testEnvironment}, Customer: &stripe.Customer{ID: "cus_1"}},
		"bad quantity": {
			Metadata: map[string]string{metadataKeyEnv: testEnvironment},
			Customer: &stripe.Customer{ID: "cus_1"},
			Items:    &stripe.SubscriptionItemList{Data: []*stripe.SubscriptionItem{{Quantity: 2, CurrentPeriodEnd: 100, Price: &stripe.Price{Metadata: map[string]string{PlanMetadataKey: PlanMach1}}}}},
		},
		"unknown plan": {
			Metadata: map[string]string{metadataKeyEnv: testEnvironment},
			Customer: &stripe.Customer{ID: "cus_1"},
			Items:    &stripe.SubscriptionItemList{Data: []*stripe.SubscriptionItem{{Quantity: 1, CurrentPeriodEnd: 100, Price: &stripe.Price{Metadata: map[string]string{PlanMetadataKey: "wing"}}}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, _, _, err := parseServerSubFields(sub, testEnvironment)
			assert.ErrorIs(t, err, ErrUnactionable)
		})
	}

	// Duplicate active slot (23505) -> second subscription detached (server_id NULL) and queued for cancel.
	env, _ := newServerBillingEnv(t)
	ctx := t.Context()
	ownerID := newPayer(t, env, "cus_dup_slot_1")
	payer2ID := newPayer(t, env, "cus_dup_slot_2")
	srvID := createServerAndMember(t, env, ownerID, false)

	sub1 := env.Fake.seedSubscription("sub_slot_1", "cus_dup_slot_1", PlanMach1, "month", testPeriodEnd)
	sub1.Metadata = map[string]string{
		metadataKeyServerID: srvID.String(),
		metadataKeyUserID:   ownerID.String(),
		metadataKeyEnv:      testEnvironment,
		PlanMetadataKey:     PlanMach1,
	}
	_, err := env.Svc.Reconcile(ctx, "sub_slot_1", "evt_slot_1", "customer.subscription.created")
	require.NoError(t, err)

	sub2 := env.Fake.seedSubscription("sub_slot_2", "cus_dup_slot_2", PlanMach2, "month", testPeriodEnd)
	sub2.Metadata = map[string]string{
		metadataKeyServerID: srvID.String(),
		metadataKeyUserID:   payer2ID.String(),
		metadataKeyEnv:      testEnvironment,
		PlanMetadataKey:     PlanMach2,
	}
	_, err = env.Svc.Reconcile(ctx, "sub_slot_2", "evt_slot_2", "customer.subscription.created")
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierMach1, entitlements.ResolveServerTier(ctx, env.DB, srvID.String()))
	assert.Equal(t, 1, countTable(t, env.DB, "server_billing_cancel_outbox"))

	// Update existing subscription (mach1 -> mach3) and exercise drift touchUnactionable on server_subscriptions.
	sub1.Items.Data[0].Price.Metadata[PlanMetadataKey] = PlanMach3
	changed, err := env.Svc.Reconcile(ctx, "sub_slot_1", "evt_slot_1_up", "customer.subscription.updated")
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, entitlements.TierMach3, entitlements.ResolveServerTier(ctx, env.DB, srvID.String()))

	// Seed an unactionable stale server subscription and run drift to cover touchUnactionable -> driftTouchServerSQL.
	subBadEnv := env.Fake.seedSubscription("sub_drift_unactionable", "cus_dup_slot_1", PlanMach1, "month", testPeriodEnd)
	subBadEnv.Metadata = map[string]string{
		metadataKeyServerID: srvID.String(),
		metadataKeyEnv:      "wrong-env",
	}
	_, err = env.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, stripe_subscription_id, stripe_customer_id, current_period_end, updated_at)
		VALUES (NULL, $1, 'mach1', 'active', 'stripe', 'sub_drift_unactionable', 'cus_dup_slot_1', NOW() + INTERVAL '30 days', NOW() - INTERVAL '48 hours')
	`, ownerID)
	require.NoError(t, err)
	_, err = env.Svc.RunDrift(ctx)
	require.NoError(t, err)
}

func TestProcessServerCancelOutbox_TransientRetryAndAlreadyCancelAtEnd(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ctx := t.Context()

	// 1. Transient Stripe 500 keeps row in outbox and increments attempts.
	env.Fake.seedSubscription("sub_outbox_500", "cus_ob_500", PlanMach1, "month", testPeriodEnd)
	env.Fake.failOn(http.MethodPost, "/v1/subscriptions/sub_outbox_500", http.StatusInternalServerError, `{"error":{"type":"api_error"}}`)
	_, err := env.DB.Exec(`INSERT INTO server_billing_cancel_outbox (stripe_subscription_id) VALUES ('sub_outbox_500')`)
	require.NoError(t, err)

	processed, err := env.Svc.ProcessServerCancelOutbox(ctx)
	require.NoError(t, err)
	assert.Equal(t, 0, processed)
	var attempts int
	require.NoError(t, env.DB.QueryRow(`SELECT attempts FROM server_billing_cancel_outbox WHERE stripe_subscription_id = 'sub_outbox_500'`).Scan(&attempts))
	assert.Equal(t, 1, attempts)

	// 2. CancelAtPeriodEnd=true on invalid_request_error drops the outbox row.
	_, err = env.DB.Exec(`DELETE FROM server_billing_cancel_outbox`)
	require.NoError(t, err)
	endSub := env.Fake.seedSubscription("sub_outbox_cpe", "cus_ob_cpe", PlanMach1, "month", testPeriodEnd)
	endSub.CancelAtPeriodEnd = true
	env.Fake.failOn(http.MethodPost, "/v1/subscriptions/sub_outbox_cpe", http.StatusBadRequest,
		`{"error":{"type":"invalid_request_error","message":"Cannot update"}}`)
	_, err = env.DB.Exec(`INSERT INTO server_billing_cancel_outbox (stripe_subscription_id) VALUES ('sub_outbox_cpe')`)
	require.NoError(t, err)

	processed, err = env.Svc.ProcessServerCancelOutbox(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, processed)
	assert.Equal(t, 0, countTable(t, env.DB, "server_billing_cancel_outbox"))
}

type recordingServerTierNotify struct {
	calls []serverTierCall
}

func (r *recordingServerTierNotify) BroadcastServerTierChangedContext(_ context.Context, serverID uuid.UUID, oldTier, newTier string) bool {
	r.calls = append(r.calls, serverTierCall{ServerID: serverID, Old: oldTier, New: newTier})
	return true
}

func TestNewServerTierChanger_InvalidatesCacheAndNotifies(t *testing.T) {
	rdb := redistest.Client(t)
	t.Cleanup(func() { _ = rdb.Close() })
	cache := entitlements.NewServerCache(rdb, nil)
	notify := &recordingServerTierNotify{}
	changer := NewServerTierChanger(cache, notify)

	srvID := uuid.New()
	require.NoError(t, changer.OnServerTierChange(t.Context(), srvID, entitlements.TierGroundspeed, entitlements.TierMach2))
	require.Len(t, notify.calls, 1)
	assert.Equal(t, srvID, notify.calls[0].ServerID)
	assert.Equal(t, entitlements.TierMach2, notify.calls[0].New)
}

func TestServerCancel_PayerAndErrorPaths(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := dbtest.CreateUser(t, env.DB)
	payerID := newPayer(t, env, "cus_payer_cancel")
	srvID := createServerAndMember(t, env, ownerID, false)

	sub := env.Fake.seedSubscription("sub_payer_cancel", "cus_payer_cancel", PlanMach1, "month", testPeriodEnd)
	_, err := env.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, stripe_subscription_id, stripe_customer_id, current_period_end)
		VALUES ($1, $2, 'mach1', 'active', 'stripe', 'sub_payer_cancel', 'cus_payer_cancel', NOW() + INTERVAL '30 days')
	`, srvID, payerID)
	require.NoError(t, err)

	// Invalid step-up JSON payload -> 400.
	wBadStepUp := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/cancel",
		payerID, srvID.String(), map[string]any{"mfa_code": 12345}, env.Svc.ServerCancelSubscription)
	assert.Equal(t, http.StatusBadRequest, wBadStepUp.Code)

	// Non-owner payer cancels -> 200 OK (covers canCancelServerBillingTx payer SQL path).
	wPayerCancel := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/cancel",
		payerID, srvID.String(), nil, env.Svc.ServerCancelSubscription)
	require.Equal(t, http.StatusOK, wPayerCancel.Code)
	assert.True(t, sub.CancelAtPeriodEnd)

	// Portal config error -> 503.
	env.Fake.failOn(http.MethodGet, "/v1/billing_portal/configurations", http.StatusInternalServerError, `{"error":{"type":"api_error"}}`)
	wPortalCfgErr := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/portal-session",
		payerID, srvID.String(), nil, env.Svc.ServerPortalSession)
	assert.Equal(t, http.StatusServiceUnavailable, wPortalCfgErr.Code)
}

func TestServerCheckout_OpenSessionStaleCustomerAndStripeErrors(t *testing.T) {
	// 1. Stale deleted customer caught inside openServerSession -> replaceStaleCustomer -> 201 Created.
	env, _ := newServerBillingEnv(t)
	ownerID := newPayer(t, env, "cus_open_stale")
	srvID := createServerAndMember(t, env, ownerID, false)
	env.Fake.seedDeletedCustomer("cus_open_stale")
	env.Fake.refuseSessionWith("cus_open_stale", customerMissingParamBody)

	wStale := env.call(t, http.MethodPost, "/api/v1/servers/"+srvID.String()+"/billing/checkout-session",
		ownerID, srvID.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusCreated, wStale.Code)
	assert.Len(t, env.Fake.requestsTo(http.MethodPost, "/v1/customers"), 1)

	// 2. mappingHeld returns false inside createServerSession -> expires session and returns 503.
	env2, _ := newServerBillingEnv(t)
	owner2 := newPayer(t, env2, "cus_unheld_srv")
	srv2 := createServerAndMember(t, env2, owner2, false)
	env2.Fake.setOnSessionCreate(func() {
		_, delErr := env2.DB.Exec(`DELETE FROM stripe_customers WHERE user_id = $1`, owner2)
		assert.NoError(t, delErr)
	})
	wUnheld := env2.call(t, http.MethodPost, "/api/v1/servers/"+srv2.String()+"/billing/checkout-session",
		owner2, srv2.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, env2.Svc.ServerCheckoutSession)
	assert.Equal(t, http.StatusServiceUnavailable, wUnheld.Code)
	expireFound := false
	for _, wr := range env2.Fake.writes() {
		if strings.HasSuffix(wr.Path, "/expire") {
			expireFound = true
			break
		}
	}
	assert.True(t, expireFound, "unheld checkout session should be expired")

	// 3. resolveCheckoutPriceAndCoupon error branches: /v1/prices 500 and /v1/coupons 500.
	envPrices, _ := newServerBillingEnv(t)
	uPrices := newPayer(t, envPrices, "cus_err_prices")
	sPrices := createServerAndMember(t, envPrices, uPrices, false)
	envPrices.Fake.failOn(http.MethodGet, "/v1/prices", http.StatusInternalServerError, `{"error":{"type":"api_error"}}`)
	wPrices := envPrices.call(t, http.MethodPost, "/api/v1/servers/"+sPrices.String()+"/billing/checkout-session",
		uPrices, sPrices.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, envPrices.Svc.ServerCheckoutSession)
	assert.Equal(t, http.StatusServiceUnavailable, wPrices.Code)

	envCoupon, _ := newServerBillingEnv(t)
	uCoupon := newPayer(t, envCoupon, "cus_err_coupon")
	sCoupon := createServerAndMember(t, envCoupon, uCoupon, false)
	envCoupon.Fake.failOn(http.MethodGet, "/v1/coupons/"+CouponFoundersID, http.StatusInternalServerError, `{"error":{"type":"api_error"}}`)
	wCoupon := envCoupon.call(t, http.MethodPost, "/api/v1/servers/"+sCoupon.String()+"/billing/checkout-session",
		uCoupon, sCoupon.String(), map[string]any{"plan": PlanMach1, "interval": "month"}, envCoupon.Svc.ServerCheckoutSession)
	assert.Equal(t, http.StatusServiceUnavailable, wCoupon.Code)

	// 4. runLockedServerCheckout error branches: /v1/subscriptions 500, /v1/checkout/sessions 500, POST /v1/checkout/sessions 500.
	for _, failCfg := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/subscriptions"},
		{http.MethodGet, "/v1/checkout/sessions"},
		{http.MethodPost, "/v1/checkout/sessions"},
	} {
		envErr, _ := newServerBillingEnv(t)
		uErr := newPayer(t, envErr, "cus_err_locked_"+failCfg.method+"_"+failCfg.path)
		sErr := createServerAndMember(t, envErr, uErr, false)
		envErr.Fake.failOn(failCfg.method, failCfg.path, http.StatusInternalServerError, `{"error":{"type":"api_error"}}`)
		wErr := envErr.call(t, http.MethodPost, "/api/v1/servers/"+sErr.String()+"/billing/checkout-session",
			uErr, sErr.String(), map[string]any{"plan": PlanMach2, "interval": "month"}, envErr.Svc.ServerCheckoutSession)
		assert.Equal(t, http.StatusServiceUnavailable, wErr.Code)
	}
}

func TestServerReconcile_PayerFallbackDetachedRowAndDowngrade(t *testing.T) {
	assert.True(t, isLiveServerSubStatus("active"))
	assert.True(t, isLiveServerSubStatus("trialing"))
	assert.True(t, isLiveServerSubStatus("past_due"))
	assert.False(t, isLiveServerSubStatus("canceled"))

	env, srvChanger := newServerBillingEnv(t)
	ctx := t.Context()
	ownerID := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)

	// 1. Missing metadata[concord_server_id] -> ErrUnactionable.
	badSub := env.Fake.seedSubscription("sub_missing_srv_md", "cus_no_map", PlanMach1, "month", testPeriodEnd)
	badSub.Metadata = map[string]string{
		metadataKeyEnv:  testEnvironment,
		PlanMetadataKey: PlanMach1,
	}
	_, err := env.Svc.Reconcile(ctx, "sub_missing_srv_md", "evt_bad_srv", "customer.subscription.created")
	assert.ErrorIs(t, err, ErrUnactionable)

	// 2. Missing stripe_customers row -> falls back to metadata[concord_user_id].
	subFallback := env.Fake.seedSubscription("sub_payer_fb", "cus_unmapped_payer", PlanMach2, "month", testPeriodEnd)
	subFallback.Metadata = map[string]string{
		metadataKeyServerID: srvID.String(),
		metadataKeyUserID:   ownerID.String(),
		metadataKeyEnv:      testEnvironment,
		PlanMetadataKey:     PlanMach2,
	}
	changed, err := env.Svc.Reconcile(ctx, "sub_payer_fb", "evt_fb_1", "customer.subscription.created")
	require.NoError(t, err)
	assert.True(t, changed)
	var storedPayer string
	require.NoError(t, env.DB.QueryRow(`SELECT payer_user_id FROM server_subscriptions WHERE stripe_subscription_id = 'sub_payer_fb'`).Scan(&storedPayer))
	assert.Equal(t, ownerID.String(), storedPayer)

	// 3. Downgrade to canceled -> updates row and notifies mach2 -> groundspeed.
	subFallback.Status = "canceled"
	changed, err = env.Svc.Reconcile(ctx, "sub_payer_fb", "evt_fb_cancel", "customer.subscription.deleted")
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, entitlements.TierGroundspeed, entitlements.ResolveServerTier(ctx, env.DB, srvID.String()))
	calls := srvChanger.Calls()
	require.GreaterOrEqual(t, len(calls), 2)
	assert.Equal(t, entitlements.TierMach2, calls[len(calls)-1].Old)
	assert.Equal(t, entitlements.TierGroundspeed, calls[len(calls)-1].New)

	// 4. Nonexistent payer user in metadata + already-detached stored row (server_id IS NULL).
	ghostUserID := uuid.New()
	subDetached := env.Fake.seedSubscription("sub_already_detached", "cus_ghost_payer", PlanMach1, "month", testPeriodEnd)
	subDetached.Metadata = map[string]string{
		metadataKeyServerID: srvID.String(),
		metadataKeyUserID:   ghostUserID.String(),
		metadataKeyEnv:      testEnvironment,
		PlanMetadataKey:     PlanMach1,
	}
	_, err = env.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, stripe_subscription_id, stripe_customer_id, current_period_end)
		VALUES (NULL, NULL, 'mach1', 'active', 'stripe', 'sub_already_detached', 'cus_ghost_payer', NOW() + INTERVAL '30 days')
	`)
	require.NoError(t, err)
	_, err = env.Svc.Reconcile(ctx, "sub_already_detached", "evt_det_1", "customer.subscription.updated")
	require.NoError(t, err)
	assert.GreaterOrEqual(t, countTable(t, env.DB, "server_billing_cancel_outbox"), 1)
}

func TestSyncVanityInviteGraceTx_RequiresEntitlementTransition(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()

	owner := dbtest.CreateUser(t, db)
	srvID := uuid.New()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'Grace Transition Guild', $2)`, srvID, owner)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_vanity_invites (server_id, slug, created_by) VALUES ($1, 'grace-tx-guild', $2)`, srvID, owner)
	require.NoError(t, err)

	readGrace := func() *time.Time {
		t.Helper()
		var g *time.Time
		require.NoError(t, db.QueryRow(`SELECT grace_expires_at FROM server_vanity_invites WHERE server_id = $1`, srvID).Scan(&g))
		return g
	}

	runSync := func(before, after string) {
		t.Helper()
		tx, txErr := db.BeginTx(ctx, nil)
		require.NoError(t, txErr)
		defer func() { _ = tx.Rollback() }()
		require.NoError(t, syncVanityInviteGraceTx(ctx, tx, srvID, before, after))
		require.NoError(t, tx.Commit())
	}

	// 1. Disallowed -> disallowed must not start a grace window.
	runSync(entitlements.TierMach1, entitlements.TierGroundspeed)
	assert.Nil(t, readGrace())

	// 2. Allowed -> disallowed starts a ~30-day grace window.
	runSync(entitlements.TierMach2, entitlements.TierMach1)
	g := readGrace()
	require.NotNil(t, g)
	assert.WithinDuration(t, time.Now().UTC().Add(30*24*time.Hour), *g, 2*time.Minute)

	// 3. Allowed -> allowed must not clear a running grace window on replayed reconcile.
	runSync(entitlements.TierMach2, entitlements.TierMach2)
	assert.NotNil(t, readGrace())

	// 4. Disallowed -> allowed clears the running grace window.
	runSync(entitlements.TierMach1, entitlements.TierMach2)
	assert.Nil(t, readGrace())
}
