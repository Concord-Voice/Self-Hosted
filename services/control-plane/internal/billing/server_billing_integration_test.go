package billing

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
	c.Set("user_id", userID.String())
	if userID != uuid.Nil {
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

func TestServerPlans_FoundersAndTrialOnlyOnMach1(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	userID := dbtest.CreateUser(t, env.DB)

	w := env.call(t, http.MethodGet, "/api/v1/billing/server-plans", userID, "", nil, env.Svc.ServerPlans)
	require.Equal(t, http.StatusOK, w.Code)
	body := decodeJSONMap(t, w)
	plansRaw, ok := body["plans"].([]any)
	require.True(t, ok)
	require.Len(t, plansRaw, 6)

	for _, item := range plansRaw {
		p, ok := item.(map[string]any)
		require.True(t, ok)
		planName, ok := p["plan"].(string)
		require.True(t, ok)
		if planName == PlanMach1 {
			assert.Contains(t, p, "founders_unit_amount")
			assert.Equal(t, float64(30), p["trial_days"])
		} else {
			assert.NotContains(t, p, "founders_unit_amount")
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

	// Mach 2 Checkout session on another server gets NO Founders-50 and NO trial.
	srv2ID := createServerAndMember(t, env, ownerID, false)
	w2 := env.call(t, http.MethodPost, "/api/v1/servers/"+srv2ID.String()+"/billing/checkout-session",
		ownerID, srv2ID.String(), map[string]any{"plan": PlanMach2, "interval": "month"}, env.Svc.ServerCheckoutSession)
	require.Equal(t, http.StatusCreated, w2.Code)
	reqs = env.Fake.requestsTo(http.MethodPost, "/v1/checkout/sessions")
	require.Len(t, reqs, 2)
	assert.Equal(t, srv2ID.String(), reqs[1].Form.Get("subscription_data[metadata][concord_server_id]"))
	assert.Empty(t, reqs[1].Form.Get("discounts[0][coupon]"))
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
