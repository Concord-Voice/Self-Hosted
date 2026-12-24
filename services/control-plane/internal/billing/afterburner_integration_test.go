package billing

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stripe/stripe-go/v87"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

type recordingAfterburnerNotifier struct {
	mu     sync.Mutex
	events []afterburnerEventCall
}

type afterburnerEventCall struct {
	ServerID uuid.UUID
	PoolID   uuid.UUID
	State    string
}

func (r *recordingAfterburnerNotifier) NotifyAfterburnerPoolUpdated(_ context.Context, serverID, poolID uuid.UUID, state string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, afterburnerEventCall{ServerID: serverID, PoolID: poolID, State: state})
	return true
}

func (r *recordingAfterburnerNotifier) Events() []afterburnerEventCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]afterburnerEventCall(nil), r.events...)
}

func requireStringField(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	v, ok := m[key].(string)
	require.True(t, ok, "expected string field %q", key)
	return v
}

func (e *testEnv) callAfterburner(t *testing.T, method, path string, userID uuid.UUID, serverID, poolID string, body any, h gin.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	w := e.call(t, method, path, userID, serverID, body, func(c *gin.Context) {
		if poolID != "" {
			c.Params = append(c.Params, gin.Param{Key: "pool_id", Value: poolID})
		}
		h(c)
	})
	return w
}

func deliverAfterburnerWebhook(t *testing.T, env *testEnv, eventID, eventType string, obj map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body := eventBody(t, eventID, eventType, false, stripe.APIVersion, obj)
	hdr := signHeader(body, env.Svc.Billing.WebhookSecret, time.Now())
	return deliver(env.Svc, body, hdr)
}

func TestAfterburner_GrossChargeCentsInvariant(t *testing.T) {
	assert.Equal(t, int64(0), GrossChargeCents(0))
	assert.Equal(t, int64(0), GrossChargeCents(-100))
	assert.Equal(t, int64(288), GrossChargeCents(250))
	assert.Equal(t, int64(546), GrossChargeCents(500))
	assert.Equal(t, int64(1575), GrossChargeCents(1499))

	for net := int64(1); net <= 10000; net++ {
		g := GrossChargeCents(net)
		fee := (g*29+500)/1000 + 30
		assert.GreaterOrEqual(t, g-fee, net, "net=%d gross=%d fee=%d", net, g, fee)
		prevFee := ((g-1)*29+500)/1000 + 30
		assert.Less(t, (g-1)-prevFee, net, "gross=%d is not minimal for net=%d", g, net)
	}
}

func TestAfterburner_StripeIsolation(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	userID := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, userID, false)
	cusID := "cus_ab_iso_" + uuid.NewString()[:8]
	env.Fake.seedCustomer(cusID)
	_, err := env.DB.Exec(`INSERT INTO stripe_customers (user_id, stripe_customer_id) VALUES ($1, $2)`, userID, cusID)
	require.NoError(t, err)

	poolID := uuid.New()
	pledgeID := uuid.New()
	subID := "sub_ab_iso_" + uuid.NewString()[:8]
	sub := env.Fake.seedSubscription(subID, cusID, PlanMach2, "month", testPeriodEnd)
	sub.Metadata = map[string]string{
		metadataKeyKind:                kindAfterburner,
		metadataKeyAfterburnerPoolID:   poolID.String(),
		metadataKeyAfterburnerPledgeID: pledgeID.String(),
		metadataKeyServerID:            srvID.String(),
		metadataKeyUserID:              userID.String(),
		metadataKeyEnv:                 testEnvironment,
	}

	// isAfterburnerSubscription must exclude Afterburner subs from server & personal checks.
	stripeSub := &stripe.Subscription{Metadata: sub.Metadata}
	assert.True(t, isAfterburnerSubscription(stripeSub))
	assert.False(t, isServerSubscription(stripeSub))

	livePersonal, err := env.Svc.customerHasLiveSubscription(t.Context(), cusID)
	require.NoError(t, err)
	assert.False(t, livePersonal)

	liveServer, err := env.Svc.customerHasLiveServerSubscription(t.Context(), cusID, srvID.String())
	require.NoError(t, err)
	assert.False(t, liveServer)

	// Afterburner setup sessions are not expired by expireOpenPersonalSessions,
	// while expireOpenSessions (erasure) expires everything.
	env.Fake.sessions = append(env.Fake.sessions, &fakeSession{
		ID: "cs_ab_open_1", Object: "checkout.session", Customer: cusID, Mode: "setup", Status: "open",
		Metadata: map[string]string{metadataKeyKind: kindAfterburner, metadataKeyServerID: srvID.String()},
	})
	require.NoError(t, env.Svc.expireOpenPersonalSessions(t.Context(), cusID))
	assert.Equal(t, "open", env.Fake.sessions[0].Status)
	require.NoError(t, env.Svc.expireOpenSessions(t.Context(), cusID))
	assert.Equal(t, "expired", env.Fake.sessions[0].Status)

	// Reconcile / discoverCustomer routes Afterburner sub to writeAfterburnerSubscription,
	// never creating personal subscriptions or server_subscriptions rows.
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state)
		VALUES ($1, $2, 'mach2', 1499, 500, 'activating')
	`, poolID, srvID)
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_customer_id)
		VALUES ($1, $2, $3, 750, 804, 'pledged', $4)
	`, pledgeID, poolID, userID, cusID)
	require.NoError(t, err)

	changed, err := env.Svc.discoverCustomer(t.Context(), cusID)
	require.NoError(t, err)
	assert.Equal(t, 1, changed)

	var pState, pSubID string
	require.NoError(t, env.DB.QueryRow(`SELECT state, stripe_subscription_id FROM afterburner_pledges WHERE id = $1`, pledgeID).Scan(&pState, &pSubID))
	assert.Equal(t, afterburnerPledgeActive, pState)
	assert.Equal(t, subID, pSubID)

	var personalCnt, serverCnt int
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM subscriptions WHERE stripe_subscription_id = $1`, subID).Scan(&personalCnt))
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM server_subscriptions WHERE stripe_subscription_id = $1`, subID).Scan(&serverCnt))
	assert.Zero(t, personalCnt)
	assert.Zero(t, serverCnt)
}

func TestAfterburner_PoolCRUDRBACAndSetupLifecycle(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	notifier := &recordingAfterburnerNotifier{}
	env.Svc.Afterburner = notifier

	ownerID := dbtest.CreateUser(t, env.DB)
	delegatedID := dbtest.CreateUser(t, env.DB)
	memberID := dbtest.CreateUser(t, env.DB)
	outsiderID := dbtest.CreateUser(t, env.DB)

	srvID := createServerAndMember(t, env, ownerID, false)
	_, err := env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member'), ($1, $3, 'member')`, srvID, delegatedID, memberID)
	require.NoError(t, err)
	abRoleID := uuid.New()
	_, err = env.DB.Exec(`INSERT INTO roles (id, server_id, name, position, permissions) VALUES ($1, $2, 'AfterburnerInit', 5, $3)`,
		abRoleID, srvID, int64(rbac.PermInitiateAfterburnerBoost))
	require.NoError(t, err)
	_, err = env.DB.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, srvID, delegatedID, abRoleID)
	require.NoError(t, err)

	// Outsider is refused 403 on GET /afterburner.
	wOut := env.callAfterburner(t, http.MethodGet, "/servers/"+srvID.String()+"/afterburner", outsiderID, srvID.String(), "", nil, env.Svc.AfterburnerStatus)
	assert.Equal(t, http.StatusForbidden, wOut.Code)

	// With allow_afterburner = false, CreateAfterburnerPool fails with 403 afterburner_disabled.
	wDisabled := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{
		"target_tier": "mach2",
	}, env.Svc.CreateAfterburnerPool)
	assert.Equal(t, http.StatusForbidden, wDisabled.Code)
	assert.Contains(t, wDisabled.Body.String(), afterburnerErrDisabled)

	// Enable allow_afterburner on server.
	_, err = env.DB.Exec(`UPDATE servers SET allow_afterburner = TRUE WHERE id = $1`, srvID)
	require.NoError(t, err)

	// Regular member without PermInitiateAfterburnerBoost is refused 403 insufficient_permissions.
	wMem := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", memberID, srvID.String(), "", map[string]any{
		"target_tier": "mach2",
	}, env.Svc.CreateAfterburnerPool)
	assert.Equal(t, http.StatusForbidden, wMem.Code)
	assert.Contains(t, wMem.Body.String(), afterburnerErrForbidden)

	// Delegated member with PermInitiateAfterburnerBoost creates a Founders Mach 2 pool (749¢ target, 250¢ min).
	wCreate := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", delegatedID, srvID.String(), "", map[string]any{
		"target_tier": "mach2",
	}, env.Svc.CreateAfterburnerPool)
	require.Equal(t, http.StatusCreated, wCreate.Code)
	var createResp map[string]any
	require.NoError(t, json.Unmarshal(wCreate.Body.Bytes(), &createResp))
	poolIDStr, _ := createResp["pool_id"].(string)
	poolUUID := uuid.MustParse(poolIDStr)
	assert.Equal(t, float64(749), createResp["target_net_cents"])
	assert.Equal(t, float64(250), createResp["min_pledge_net_cents"])

	// Duplicate pool returns 409 afterburner_pool_exists.
	wDup := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{
		"target_tier": "mach3",
	}, env.Svc.CreateAfterburnerPool)
	assert.Equal(t, http.StatusConflict, wDup.Code)
	assert.Contains(t, wDup.Body.String(), afterburnerErrPoolExists)

	// Member below min pledge gets 400 invalid_pledge_amount.
	wLow := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", memberID, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 200,
	}, env.Svc.CreateAfterburnerPledge)
	assert.Equal(t, http.StatusBadRequest, wLow.Code)

	// Member pledges 300¢, delegated pledges 449¢ (total 749¢ -> threshold!).
	wP1 := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", memberID, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 300,
	}, env.Svc.CreateAfterburnerPledge)
	require.Equal(t, http.StatusCreated, wP1.Code)
	var p1Resp map[string]any
	require.NoError(t, json.Unmarshal(wP1.Body.Bytes(), &p1Resp))
	p1ID := requireStringField(t, p1Resp, "pledge_id")

	// Duplicate open pledge for same user returns 409 already_pledged.
	wP1Dup := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", memberID, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 300,
	}, env.Svc.CreateAfterburnerPledge)
	assert.Equal(t, http.StatusConflict, wP1Dup.Code)
	assert.Contains(t, wP1Dup.Body.String(), afterburnerErrAlreadyPledged)

	wP2 := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", delegatedID, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 449,
	}, env.Svc.CreateAfterburnerPledge)
	require.Equal(t, http.StatusCreated, wP2.Code)
	var p2Resp map[string]any
	require.NoError(t, json.Unmarshal(wP2.Body.Bytes(), &p2Resp))
	p2ID := requireStringField(t, p2Resp, "pledge_id")

	// GET /afterburner is visible server-wide to owner with my_pledge == nil and zero contributor PII.
	wStatus := env.callAfterburner(t, http.MethodGet, "/servers/"+srvID.String()+"/afterburner", ownerID, srvID.String(), "", nil, env.Svc.AfterburnerStatus)
	require.Equal(t, http.StatusOK, wStatus.Code)
	assert.NotContains(t, wStatus.Body.String(), memberID.String())
	assert.NotContains(t, wStatus.Body.String(), delegatedID.String())

	// Lookup session IDs and fire concurrent checkout.session.completed webhooks.
	var cs1, cs2 string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_checkout_session_id FROM afterburner_pledges WHERE id = $1`, p1ID).Scan(&cs1))
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_checkout_session_id FROM afterburner_pledges WHERE id = $1`, p2ID).Scan(&cs2))

	var wg sync.WaitGroup
	codes := make([]int, 2)
	sessions := []struct{ ev, cs string }{
		{"evt_ab_setup_1", cs1},
		{"evt_ab_setup_2", cs2},
	}
	for i, s := range sessions {
		wg.Add(1)
		go func(idx int, evID, sessID string) {
			defer wg.Done()
			w := deliverAfterburnerWebhook(t, env, evID, "checkout.session.completed", map[string]any{
				"id":       sessID,
				"mode":     "setup",
				"metadata": map[string]any{metadataKeyKind: kindAfterburner},
			})
			codes[idx] = w.Code
		}(i, s.ev, s.cs)
	}
	wg.Wait()
	assert.Equal(t, []int{http.StatusOK, http.StatusOK}, codes)

	// Pool flipped to activating and queued 2 create_sub outbox rows.
	var poolState string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pools WHERE id = $1`, poolUUID).Scan(&poolState))
	assert.Equal(t, afterburnerStateActivating, poolState)

	var outboxCnt int
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM afterburner_stripe_outbox WHERE pool_id = $1 AND action = 'create_sub'`, poolUUID).Scan(&outboxCnt))
	assert.Equal(t, 2, outboxCnt)
	assert.GreaterOrEqual(t, len(notifier.Events()), 2)

	// Simulate pool active + mid-cycle join -> queued_next_cycle + invoice.payment_failed dispatch.
	_, err = env.DB.Exec(`UPDATE afterburner_pools SET state = 'active' WHERE id = $1`, poolUUID)
	require.NoError(t, err)
	_, err = env.DB.Exec(`UPDATE afterburner_pledges SET state = 'active', stripe_subscription_id = 'sub_ab_p1' WHERE id = $1`, p1ID)
	require.NoError(t, err)

	wP3 := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", ownerID, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 250,
	}, env.Svc.CreateAfterburnerPledge)
	require.Equal(t, http.StatusCreated, wP3.Code)
	var p3Resp map[string]any
	require.NoError(t, json.Unmarshal(wP3.Body.Bytes(), &p3Resp))
	p3ID := requireStringField(t, p3Resp, "pledge_id")
	var cs3 string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_checkout_session_id FROM afterburner_pledges WHERE id = $1`, p3ID).Scan(&cs3))

	wHook3 := deliverAfterburnerWebhook(t, env, "evt_ab_setup_3", "checkout.session.completed", map[string]any{
		"id":       cs3,
		"mode":     "setup",
		"metadata": map[string]any{metadataKeyKind: kindAfterburner},
	})
	require.Equal(t, http.StatusOK, wHook3.Code)
	var p3State string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p3ID).Scan(&p3State))
	assert.Equal(t, afterburnerPledgeQueuedNextCycle, p3State)

	// Withdraw queued_next_cycle pledge -> canceled; withdraw active pledge -> canceling + outbox row.
	wW3 := env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges/me", ownerID, srvID.String(), poolIDStr, nil, env.Svc.WithdrawAfterburnerPledge)
	assert.Equal(t, http.StatusNoContent, wW3.Code)
	wW1 := env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges/me", memberID, srvID.String(), poolIDStr, nil, env.Svc.WithdrawAfterburnerPledge)
	assert.Equal(t, http.StatusNoContent, wW1.Code)

	var p1State string
	var cancelCnt int
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p1ID).Scan(&p1State))
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM afterburner_stripe_outbox WHERE pledge_id = $1 AND action = 'cancel_sub_at_period_end'`, p1ID).Scan(&cancelCnt))
	assert.Equal(t, afterburnerPledgeCanceling, p1State)
	assert.Equal(t, 1, cancelCnt)

	// invoice.payment_failed webhook target extraction (parent.subscription_details.subscription).
	kind, targetSub := webhookTarget(&stripe.Event{
		Type: stripe.EventType("invoice.payment_failed"),
		Data: &stripe.EventData{Object: map[string]any{
			"parent": map[string]any{
				"subscription_details": map[string]any{"subscription": "sub_ab_p1"},
			},
		}},
	})
	assert.Equal(t, webhookSubscription, kind)
	assert.Equal(t, "sub_ab_p1", targetSub)

	// checkout.session.expired expires a setup_pending pledge.
	member2 := dbtest.CreateUser(t, env.DB)
	_, err = env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvID, member2)
	require.NoError(t, err)
	wP4 := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", member2, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 250,
	}, env.Svc.CreateAfterburnerPledge)
	require.Equal(t, http.StatusCreated, wP4.Code)
	var p4Resp map[string]any
	require.NoError(t, json.Unmarshal(wP4.Body.Bytes(), &p4Resp))
	p4ID := requireStringField(t, p4Resp, "pledge_id")
	var cs4 string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_checkout_session_id FROM afterburner_pledges WHERE id = $1`, p4ID).Scan(&cs4))

	wExp := deliverAfterburnerWebhook(t, env, "evt_ab_exp_4", "checkout.session.expired", map[string]any{
		"id":       cs4,
		"mode":     "setup",
		"metadata": map[string]any{metadataKeyKind: kindAfterburner},
	})
	require.Equal(t, http.StatusOK, wExp.Code)
	var p4State string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p4ID).Scan(&p4State))
	assert.Equal(t, afterburnerPledgeExpired, p4State)

	// Owner can cancel an active pool even if allow_afterburner was already toggled off.
	_, err = env.DB.Exec(`UPDATE servers SET allow_afterburner = FALSE WHERE id = $1`, srvID)
	require.NoError(t, err)
	wCancel := env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr, ownerID, srvID.String(), poolIDStr, nil, env.Svc.CancelAfterburnerPool)
	assert.Equal(t, http.StatusNoContent, wCancel.Code)
	var dissolveAtEnd bool
	require.NoError(t, env.DB.QueryRow(`SELECT dissolve_at_cycle_end FROM afterburner_pools WHERE id = $1`, poolUUID).Scan(&dissolveAtEnd))
	assert.True(t, dissolveAtEnd)
}

func TestAfterburner_EdgeCoverageAndErrorPaths(t *testing.T) {
	// 1. Target net & min pledge helpers (regular + founders + unknown).
	v, ok := afterburnerTargetNetCents(afterburnerTierMach2, false)
	assert.True(t, ok)
	assert.Equal(t, afterburnerTargetMach2Cents, v)
	v, ok = afterburnerTargetNetCents(afterburnerTierMach3, false)
	assert.True(t, ok)
	assert.Equal(t, afterburnerTargetMach3Cents, v)
	v, ok = afterburnerTargetNetCents(afterburnerTierMach3, true)
	assert.True(t, ok)
	assert.Equal(t, afterburnerTargetMach3FoundersCents, v)
	_, ok = afterburnerTargetNetCents(PlanMach1, false)
	assert.False(t, ok)
	assert.Equal(t, afterburnerMinPledgeRegularCents, afterburnerMinPledgeCents(false))
	assert.Equal(t, afterburnerMinPledgeFoundersCents, afterburnerMinPledgeCents(true))

	// 2. afterburnerPledgeStateFromStripe state transitions.
	assert.Equal(t, afterburnerPledgeCanceling, afterburnerPledgeStateFromStripe(&stripe.Subscription{
		Status: stripe.SubscriptionStatusActive, CancelAtPeriodEnd: true,
	}))
	assert.Equal(t, afterburnerPledgePaymentFailed, afterburnerPledgeStateFromStripe(&stripe.Subscription{
		Status: stripe.SubscriptionStatusPastDue,
	}))
	assert.Equal(t, afterburnerPledgeCanceled, afterburnerPledgeStateFromStripe(&stripe.Subscription{
		Status: stripe.SubscriptionStatusCanceled,
	}))
	assert.Equal(t, afterburnerPledgeActive, afterburnerPledgeStateFromStripe(&stripe.Subscription{
		Status: stripe.SubscriptionStatusTrialing,
	}))

	// 3. Unauthorized / invalid server_id / invalid pool_id / not-found guards.
	env, _ := newServerBillingEnv(t)
	ownerID := dbtest.CreateUser(t, env.DB)
	memberID := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)
	_, err := env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvID, memberID)
	require.NoError(t, err)
	_, err = env.DB.Exec(`UPDATE servers SET allow_afterburner = TRUE WHERE id = $1`, srvID)
	require.NoError(t, err)

	{
		gin.SetMode(gin.TestMode)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/servers/"+srvID.String()+"/afterburner", nil)
		c.Params = gin.Params{{Key: "id", Value: srvID.String()}}
		env.Svc.AfterburnerStatus(c)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	}
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodGet, "/servers/bad/afterburner", ownerID, "bad", "", nil, env.Svc.AfterburnerStatus).Code)
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/bad", ownerID, srvID.String(), "bad", nil, env.Svc.CancelAfterburnerPool).Code)
	assert.Equal(t, http.StatusNotFound, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+uuid.NewString(), ownerID, srvID.String(), uuid.NewString(), map[string]any{}, env.Svc.CancelAfterburnerPool).Code)
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/bad/pledges", memberID, srvID.String(), "bad", map[string]any{"pledge_net_cents": 500}, env.Svc.CreateAfterburnerPledge).Code)
	assert.Equal(t, http.StatusNotFound, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+uuid.NewString()+"/pledges", memberID, srvID.String(), uuid.NewString(), map[string]any{"pledge_net_cents": 500}, env.Svc.CreateAfterburnerPledge).Code)
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/bad/pledges/me", memberID, srvID.String(), "bad", nil, env.Svc.WithdrawAfterburnerPledge).Code)
	assert.Equal(t, http.StatusNotFound, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+uuid.NewString()+"/pledges/me", memberID, srvID.String(), uuid.NewString(), nil, env.Svc.WithdrawAfterburnerPledge).Code)

	// 4. Create pledging pool, test setup_pending withdrawal (expires session), pledged withdrawal,
	// Stripe create session failure (expirePendingPledge), customer-missing recovery, and pledging pool cancel.
	wCreate := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{
		"target_tier": "mach3",
	}, env.Svc.CreateAfterburnerPool)
	require.Equal(t, http.StatusCreated, wCreate.Code)
	var createResp map[string]any
	require.NoError(t, json.Unmarshal(wCreate.Body.Bytes(), &createResp))
	poolIDStr := requireStringField(t, createResp, "pool_id")

	// Member pledges -> setup_pending -> withdraws -> session expired.
	wP1 := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", memberID, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 300,
	}, env.Svc.CreateAfterburnerPledge)
	require.Equal(t, http.StatusCreated, wP1.Code)
	assert.Equal(t, http.StatusNoContent, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges/me", memberID, srvID.String(), poolIDStr, nil, env.Svc.WithdrawAfterburnerPledge).Code)

	// Force Stripe Checkout Session create failure -> 503 and pledge marked expired.
	env.Fake.failOn("POST", "/v1/checkout/sessions", http.StatusInternalServerError, `{"error":{"type":"api_error","message":"boom"}}`)
	wFail := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", memberID, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 300,
	}, env.Svc.CreateAfterburnerPledge)
	assert.Equal(t, http.StatusServiceUnavailable, wFail.Code)
	env.Fake.mu.Lock()
	delete(env.Fake.failures, "POST /v1/checkout/sessions")
	env.Fake.mu.Unlock()

	// Stale customer recovery on CreateAfterburnerPledge.
	var cus string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_customer_id FROM stripe_customers WHERE user_id = $1`, memberID).Scan(&cus))
	env.Fake.seedDeletedCustomer(cus)
	env.Fake.refuseSessionFor(cus)
	wRec := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", memberID, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 300,
	}, env.Svc.CreateAfterburnerPledge)
	require.Equal(t, http.StatusCreated, wRec.Code)
	var recResp map[string]any
	require.NoError(t, json.Unmarshal(wRec.Body.Bytes(), &recResp))
	var csRec, recCus string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_checkout_session_id, stripe_customer_id FROM afterburner_pledges WHERE id = $1`, recResp["pledge_id"]).Scan(&csRec, &recCus))
	assert.NotEqual(t, cus, recCus, "stale customer id must be replaced with the fresh Stripe customer")
	assert.Equal(t, mappedCustomer(t, env.DB, memberID), recCus)
	require.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_rec", "checkout.session.completed", map[string]any{
		"id": csRec, "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
	}).Code)
	// Withdraw pledged pledge -> canceled immediately.
	assert.Equal(t, http.StatusNoContent, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges/me", memberID, srvID.String(), poolIDStr, nil, env.Svc.WithdrawAfterburnerPledge).Code)

	// Cancel pledging pool -> canceled; subsequent pledge returns 409 pool_not_pledgeable.
	assert.Equal(t, http.StatusNoContent, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr, ownerID, srvID.String(), poolIDStr, nil, env.Svc.CancelAfterburnerPool).Code)
	assert.Equal(t, http.StatusConflict, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", memberID, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 300,
	}, env.Svc.CreateAfterburnerPledge).Code)

	// 5. Webhook ErrUnactionable paths (missing session, unknown expired session, unknown sub pledge).
	assert.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_miss", "checkout.session.completed", map[string]any{
		"id": "cs_missing", "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
	}).Code)
	assert.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_exp_miss", "checkout.session.expired", map[string]any{
		"id": "cs_missing", "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
	}).Code)
	_, err = env.Svc.writeAfterburnerSubscription(t.Context(), nil, &stripe.Subscription{
		ID: "sub_unknown", Metadata: map[string]string{metadataKeyEnv: "other"},
	}, "evt_ab_env_miss", "customer.subscription.updated")
	require.ErrorIs(t, err, ErrUnactionable)

	// 6. Active server_subscription blocks CreateAfterburnerPool with 409 active_subscription_exists.
	_, err = env.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, tier, status, source, current_period_end)
		VALUES ($1, 'mach2', 'active', 'code', $2)
	`, srvID, time.Now().Add(30*24*time.Hour))
	require.NoError(t, err)
	wConflict := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{
		"target_tier": "mach2",
	}, env.Svc.CreateAfterburnerPool)
	assert.Equal(t, http.StatusConflict, wConflict.Code)
	assert.Contains(t, wConflict.Body.String(), afterburnerErrActiveSub)

	// 7. Handler validation, RBAC, not-found, and disabled-gate edge cases.
	outsiderID := dbtest.CreateUser(t, env.DB)
	missingPool := uuid.New().String()
	// AfterburnerStatus non-member -> 403.
	assert.Equal(t, http.StatusForbidden, env.callAfterburner(t, http.MethodGet, "/servers/"+srvID.String()+"/afterburner", outsiderID, srvID.String(), "", nil, env.Svc.AfterburnerStatus).Code)
	// CreateAfterburnerPool non-member -> 403, invalid tier -> 400.
	assert.Equal(t, http.StatusForbidden, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", outsiderID, srvID.String(), "", map[string]any{"target_tier": "mach2"}, env.Svc.CreateAfterburnerPool).Code)
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{"target_tier": "bogus"}, env.Svc.CreateAfterburnerPool).Code)
	// CancelAfterburnerPool invalid pool UUID -> 400, non-member -> 403, member without perm -> 403, missing pool -> 404.
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/not-a-uuid", ownerID, srvID.String(), "not-a-uuid", nil, env.Svc.CancelAfterburnerPool).Code)
	assert.Equal(t, http.StatusForbidden, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+missingPool, outsiderID, srvID.String(), missingPool, nil, env.Svc.CancelAfterburnerPool).Code)
	assert.Equal(t, http.StatusForbidden, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+missingPool, memberID, srvID.String(), missingPool, nil, env.Svc.CancelAfterburnerPool).Code)
	assert.Equal(t, http.StatusNotFound, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+missingPool, ownerID, srvID.String(), missingPool, nil, env.Svc.CancelAfterburnerPool).Code)
	// CreateAfterburnerPledge invalid pool UUID -> 400, non-member -> 403, missing pool -> 404.
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/not-a-uuid/pledges", memberID, srvID.String(), "not-a-uuid", map[string]any{"pledge_net_cents": 300}, env.Svc.CreateAfterburnerPledge).Code)
	assert.Equal(t, http.StatusForbidden, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+missingPool+"/pledges", outsiderID, srvID.String(), missingPool, map[string]any{"pledge_net_cents": 300}, env.Svc.CreateAfterburnerPledge).Code)
	assert.Equal(t, http.StatusNotFound, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+missingPool+"/pledges", memberID, srvID.String(), missingPool, map[string]any{"pledge_net_cents": 300}, env.Svc.CreateAfterburnerPledge).Code)
	// WithdrawAfterburnerPledge invalid pool UUID -> 400, non-member -> 403, missing pledge -> 404.
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/not-a-uuid/pledges/me", memberID, srvID.String(), "not-a-uuid", nil, env.Svc.WithdrawAfterburnerPledge).Code)
	assert.Equal(t, http.StatusForbidden, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+missingPool+"/pledges/me", outsiderID, srvID.String(), missingPool, nil, env.Svc.WithdrawAfterburnerPledge).Code)
	assert.Equal(t, http.StatusNotFound, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+missingPool+"/pledges/me", memberID, srvID.String(), missingPool, nil, env.Svc.WithdrawAfterburnerPledge).Code)
	// Disabled server blocks pool create with 403 and reports allow_afterburner=false on status.
	_, err = env.DB.Exec(`UPDATE servers SET allow_afterburner = FALSE WHERE id = $1`, srvID)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, env.callAfterburner(t, http.MethodGet, "/servers/"+srvID.String()+"/afterburner", memberID, srvID.String(), "", nil, env.Svc.AfterburnerStatus).Code)
	assert.Equal(t, http.StatusForbidden, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{"target_tier": "mach2"}, env.Svc.CreateAfterburnerPool).Code)
}

func TestAfterburner_PoolActivationCancelAndActivePledgeFlow(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	notifier := &recordingAfterburnerNotifier{}
	env.Svc.Afterburner = notifier

	ownerID := dbtest.CreateUser(t, env.DB)
	m1 := dbtest.CreateUser(t, env.DB)
	m2 := dbtest.CreateUser(t, env.DB)
	m3 := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)
	_, err := env.DB.Exec(`UPDATE servers SET allow_afterburner = TRUE WHERE id = $1`, srvID)
	require.NoError(t, err)
	for _, uid := range []uuid.UUID{m1, m2, m3} {
		_, err := env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvID, uid)
		require.NoError(t, err)
	}
	roleID := uuid.New()
	_, err = env.DB.Exec(`INSERT INTO roles (id, server_id, name, position, permissions) VALUES ($1, $2, 'Booster', 5, $3)`, roleID, srvID, int64(rbac.PermInitiateAfterburnerBoost))
	require.NoError(t, err)
	_, err = env.DB.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, srvID, m1, roleID)
	require.NoError(t, err)

	// Create mach2 pool (founders target_net_cents = 749).
	wCreate := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{
		"target_tier": "mach2",
	}, env.Svc.CreateAfterburnerPool)
	require.Equal(t, http.StatusCreated, wCreate.Code)
	var createResp map[string]any
	require.NoError(t, json.Unmarshal(wCreate.Body.Bytes(), &createResp))
	poolIDStr := requireStringField(t, createResp, "pool_id")

	// Two members pledge 500 net each -> completing both transitions pool to activating + queues outbox.
	for i, uid := range []uuid.UUID{m1, m2} {
		wP := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", uid, srvID.String(), poolIDStr, map[string]any{
			"pledge_net_cents": 500,
		}, env.Svc.CreateAfterburnerPledge)
		require.Equal(t, http.StatusCreated, wP.Code)
		var pResp map[string]any
		require.NoError(t, json.Unmarshal(wP.Body.Bytes(), &pResp))
		var csID string
		require.NoError(t, env.DB.QueryRow(`SELECT stripe_checkout_session_id FROM afterburner_pledges WHERE id = $1`, pResp["pledge_id"]).Scan(&csID))
		require.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, fmt.Sprintf("evt_ab_act_%d", i), "checkout.session.completed", map[string]any{
			"id": csID, "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
		}).Code)
	}

	var poolState string
	var outboxCnt int
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pools WHERE id = $1`, poolIDStr).Scan(&poolState))
	assert.Equal(t, afterburnerStateActivating, poolState)
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM afterburner_stripe_outbox WHERE pool_id = $1 AND action = 'create_sub'`, poolIDStr).Scan(&outboxCnt))
	assert.Equal(t, 2, outboxCnt)

	// Status while activating includes my_pledge and contributor_count.
	wStatus := env.callAfterburner(t, http.MethodGet, "/servers/"+srvID.String()+"/afterburner", m1, srvID.String(), "", nil, env.Svc.AfterburnerStatus)
	require.Equal(t, http.StatusOK, wStatus.Code)
	assert.Contains(t, wStatus.Body.String(), `"my_pledge"`)
	assert.Contains(t, wStatus.Body.String(), `"contributor_count":2`)

	// Simulate active pool, then m3 pledges (queued_next_cycle) and withdraws (canceled).
	_, err = env.DB.Exec(`UPDATE afterburner_pools SET state = 'active' WHERE id = $1`, poolIDStr)
	require.NoError(t, err)
	wP3 := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", m3, srvID.String(), poolIDStr, map[string]any{
		"pledge_net_cents": 300,
	}, env.Svc.CreateAfterburnerPledge)
	require.Equal(t, http.StatusCreated, wP3.Code)
	var p3Resp map[string]any
	require.NoError(t, json.Unmarshal(wP3.Body.Bytes(), &p3Resp))
	var cs3 string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_checkout_session_id FROM afterburner_pledges WHERE id = $1`, p3Resp["pledge_id"]).Scan(&cs3))
	require.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_qnc", "checkout.session.completed", map[string]any{
		"id": cs3, "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
	}).Code)
	var p3State string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p3Resp["pledge_id"]).Scan(&p3State))
	assert.Equal(t, afterburnerPledgeQueuedNextCycle, p3State)
	assert.Equal(t, http.StatusNoContent, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges/me", m3, srvID.String(), poolIDStr, nil, env.Svc.WithdrawAfterburnerPledge).Code)

	// Cancel active pool -> sets dissolve_at_cycle_end = TRUE.
	assert.Equal(t, http.StatusNoContent, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr, ownerID, srvID.String(), poolIDStr, nil, env.Svc.CancelAfterburnerPool).Code)
	var dissolve bool
	require.NoError(t, env.DB.QueryRow(`SELECT dissolve_at_cycle_end FROM afterburner_pools WHERE id = $1`, poolIDStr).Scan(&dissolve))
	assert.True(t, dissolve)

	// Delegated member with PermInitiateAfterburnerBoost can call CancelAfterburnerPool, and active pledge withdrawal sets cancel_at_period_end.
	_, err = env.DB.Exec(`UPDATE afterburner_pledges SET state = 'active', stripe_subscription_id = 'sub_ab_active_w' WHERE pool_id = $1 AND user_id = $2`, poolIDStr, m1)
	require.NoError(t, err)
	assert.Equal(t, http.StatusNoContent, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges/me", m1, srvID.String(), poolIDStr, nil, env.Svc.WithdrawAfterburnerPledge).Code)
	var capEnd bool
	require.NoError(t, env.DB.QueryRow(`SELECT cancel_at_period_end FROM afterburner_pledges WHERE pool_id = $1 AND user_id = $2`, poolIDStr, m1).Scan(&capEnd))
	assert.True(t, capEnd)

	// Cancel by delegated member succeeds, and webhook validateAfterburnerSetupSession rejects malformed pool_id gracefully.
	assert.Equal(t, http.StatusNoContent, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr, m1, srvID.String(), poolIDStr, nil, env.Svc.CancelAfterburnerPool).Code)
	assert.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_bad_md", "checkout.session.completed", map[string]any{
		"id": "cs_bad_md", "mode": "setup",
		"setup_intent": map[string]any{"id": "seti_1", "status": "succeeded", "payment_method": "pm_1"},
		"metadata":     map[string]any{metadataKeyKind: kindAfterburner, metadataKeyEnv: env.Svc.Environment, metadataKeyAfterburnerPoolID: "not-a-uuid"},
	}).Code)

	// Duplicate pledge & below-min pledge on a new pledging pool.
	_, err = env.DB.Exec(`UPDATE afterburner_pools SET state = 'canceled' WHERE id = $1`, poolIDStr)
	require.NoError(t, err)
	wCreate2 := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{"target_tier": "mach2"}, env.Svc.CreateAfterburnerPool)
	require.Equal(t, http.StatusCreated, wCreate2.Code)
	var createResp2 map[string]any
	require.NoError(t, json.Unmarshal(wCreate2.Body.Bytes(), &createResp2))
	pool2Str := requireStringField(t, createResp2, "pool_id")
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+pool2Str+"/pledges", m2, srvID.String(), pool2Str, map[string]any{"pledge_net_cents": 50}, env.Svc.CreateAfterburnerPledge).Code)
	require.Equal(t, http.StatusCreated, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+pool2Str+"/pledges", m2, srvID.String(), pool2Str, map[string]any{"pledge_net_cents": 300}, env.Svc.CreateAfterburnerPledge).Code)
	assert.Equal(t, http.StatusConflict, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+pool2Str+"/pledges", m2, srvID.String(), pool2Str, map[string]any{"pledge_net_cents": 300}, env.Svc.CreateAfterburnerPledge).Code)
}

func TestAfterburner_WebhookIdempotencyAndStatusTransitions(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := dbtest.CreateUser(t, env.DB)
	m1 := dbtest.CreateUser(t, env.DB)
	m2 := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)
	_, err := env.DB.Exec(`UPDATE servers SET allow_afterburner = TRUE WHERE id = $1`, srvID)
	require.NoError(t, err)
	for _, uid := range []uuid.UUID{m1, m2} {
		_, err = env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvID, uid)
		require.NoError(t, err)
	}

	wCreate := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{"target_tier": "mach2"}, env.Svc.CreateAfterburnerPool)
	require.Equal(t, http.StatusCreated, wCreate.Code)
	var createResp map[string]any
	require.NoError(t, json.Unmarshal(wCreate.Body.Bytes(), &createResp))
	poolIDStr := requireStringField(t, createResp, "pool_id")

	// m1 completes setup; second checkout.session.completed is idempotent.
	wP1 := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", m1, srvID.String(), poolIDStr, map[string]any{"pledge_net_cents": 300}, env.Svc.CreateAfterburnerPledge)
	require.Equal(t, http.StatusCreated, wP1.Code)
	var p1Resp map[string]any
	require.NoError(t, json.Unmarshal(wP1.Body.Bytes(), &p1Resp))
	var cs1 string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_checkout_session_id FROM afterburner_pledges WHERE id = $1`, p1Resp["pledge_id"]).Scan(&cs1))
	require.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_idem_1", "checkout.session.completed", map[string]any{
		"id": cs1, "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
	}).Code)
	require.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_idem_2", "checkout.session.completed", map[string]any{
		"id": cs1, "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
	}).Code)

	// m2's setup session expires -> pledge transitions to expired.
	wP2 := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", m2, srvID.String(), poolIDStr, map[string]any{"pledge_net_cents": 300}, env.Svc.CreateAfterburnerPledge)
	require.Equal(t, http.StatusCreated, wP2.Code)
	var p2Resp map[string]any
	require.NoError(t, json.Unmarshal(wP2.Body.Bytes(), &p2Resp))
	var cs2 string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_checkout_session_id FROM afterburner_pledges WHERE id = $1`, p2Resp["pledge_id"]).Scan(&cs2))
	require.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_exp_real", "checkout.session.expired", map[string]any{
		"id": cs2, "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
	}).Code)
	var p2State string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p2Resp["pledge_id"]).Scan(&p2State))
	assert.Equal(t, afterburnerPledgeExpired, p2State)

	// Subscription past_due and canceled transitions via writeAfterburnerSubscription.
	subObj := &stripe.Subscription{
		ID:                "sub_ab_trans",
		Status:            stripe.SubscriptionStatusPastDue,
		CancelAtPeriodEnd: true,
		Metadata: map[string]string{
			metadataKeyKind:                kindAfterburner,
			metadataKeyEnv:                 env.Svc.Environment,
			metadataKeyAfterburnerPoolID:   poolIDStr,
			metadataKeyAfterburnerPledgeID: requireStringField(t, p1Resp, "pledge_id"),
		},
	}
	_, err = env.Svc.writeAfterburnerSubscription(t.Context(), nil, subObj, "evt_ab_past_due", "customer.subscription.updated")
	require.NoError(t, err)
	var p1State string
	var capEnd bool
	require.NoError(t, env.DB.QueryRow(`SELECT state, cancel_at_period_end FROM afterburner_pledges WHERE id = $1`, p1Resp["pledge_id"]).Scan(&p1State, &capEnd))
	assert.Equal(t, afterburnerPledgePaymentFailed, p1State)
	assert.True(t, capEnd)

	subObj.Status = stripe.SubscriptionStatusCanceled
	_, err = env.Svc.writeAfterburnerSubscription(t.Context(), nil, subObj, "evt_ab_sub_del", "customer.subscription.deleted")
	require.NoError(t, err)
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, p1Resp["pledge_id"]).Scan(&p1State))
	assert.Equal(t, afterburnerPledgeCanceled, p1State)

	// Malformed setup_intent (nil) in checkout.session.completed -> ErrUnactionable (200 OK).
	require.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_no_si", "checkout.session.completed", map[string]any{
		"id": "cs_no_si", "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner, metadataKeyEnv: env.Svc.Environment},
	}).Code)
}

type failingAfterburnerNotifier struct{}

func (failingAfterburnerNotifier) NotifyAfterburnerPoolUpdated(context.Context, uuid.UUID, uuid.UUID, string) bool {
	return false
}

func TestAfterburner_UnitHelpersAndStateTransitions(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	poolID := uuid.New()
	pledgeID := uuid.New()

	// unlockAfterburnerPool(nil) and notifyAfterburnerPoolUpdated nil / false branches.
	unlockAfterburnerPool(nil, uuid.Nil)
	env.Svc.Afterburner = nil
	env.Svc.notifyAfterburnerPoolUpdated(t.Context(), uuid.New(), poolID, afterburnerStatePledging)
	env.Svc.Afterburner = failingAfterburnerNotifier{}
	env.Svc.notifyAfterburnerPoolUpdated(t.Context(), uuid.New(), poolID, afterburnerStatePledging)

	// validateAfterburnerSetupSession table test.
	validMD := map[string]string{
		metadataKeyKind:                kindAfterburner,
		metadataKeyEnv:                 env.Svc.Environment,
		metadataKeyAfterburnerPoolID:   poolID.String(),
		metadataKeyAfterburnerPledgeID: pledgeID.String(),
	}
	cases := []struct {
		name string
		sess *stripe.CheckoutSession
		want bool
	}{
		{"nil", nil, false},
		{"wrong_kind", &stripe.CheckoutSession{Metadata: map[string]string{metadataKeyKind: "personal"}}, false},
		{"nil_si", &stripe.CheckoutSession{Metadata: validMD}, false},
		{"si_not_succeeded", &stripe.CheckoutSession{Metadata: validMD, SetupIntent: &stripe.SetupIntent{Status: stripe.SetupIntentStatusRequiresPaymentMethod}}, false},
		{"bad_pool", &stripe.CheckoutSession{
			Metadata:    map[string]string{metadataKeyKind: kindAfterburner, metadataKeyEnv: env.Svc.Environment, metadataKeyAfterburnerPoolID: "bad"},
			SetupIntent: &stripe.SetupIntent{ID: "seti_1", Status: stripe.SetupIntentStatusSucceeded, PaymentMethod: &stripe.PaymentMethod{ID: "pm_1"}},
		}, false},
		{"bad_pledge", &stripe.CheckoutSession{
			Metadata:    map[string]string{metadataKeyKind: kindAfterburner, metadataKeyEnv: env.Svc.Environment, metadataKeyAfterburnerPoolID: poolID.String(), metadataKeyAfterburnerPledgeID: "bad"},
			SetupIntent: &stripe.SetupIntent{ID: "seti_1", Status: stripe.SetupIntentStatusSucceeded, PaymentMethod: &stripe.PaymentMethod{ID: "pm_1"}},
		}, false},
		{"valid", &stripe.CheckoutSession{
			Metadata:    validMD,
			SetupIntent: &stripe.SetupIntent{ID: "seti_1", Status: stripe.SetupIntentStatusSucceeded, PaymentMethod: &stripe.PaymentMethod{ID: "pm_1"}},
		}, true},
	}
	for _, tc := range cases {
		_, _, _, _, ok := env.Svc.validateAfterburnerSetupSession(tc.sess)
		assert.Equal(t, tc.want, ok, tc.name)
	}

	// afterburnerPledgeStateFromStripe table test.
	stateCases := []struct {
		status stripe.SubscriptionStatus
		capEnd bool
		want   string
	}{
		{stripe.SubscriptionStatusActive, false, afterburnerPledgeActive},
		{stripe.SubscriptionStatusTrialing, true, afterburnerPledgeCanceling},
		{stripe.SubscriptionStatusPastDue, false, afterburnerPledgePaymentFailed},
		{stripe.SubscriptionStatusUnpaid, false, afterburnerPledgePaymentFailed},
		{stripe.SubscriptionStatusIncomplete, false, afterburnerPledgePaymentFailed},
		{stripe.SubscriptionStatusCanceled, false, afterburnerPledgeCanceled},
		{stripe.SubscriptionStatusIncompleteExpired, false, afterburnerPledgeCanceled},
		{stripe.SubscriptionStatusPaused, false, afterburnerPledgeActive},
	}
	for _, sc := range stateCases {
		assert.Equal(t, sc.want, afterburnerPledgeStateFromStripe(&stripe.Subscription{Status: sc.status, CancelAtPeriodEnd: sc.capEnd}))
	}

	// applyAfterburnerSetupTx error/unactionable paths + canceled pool transition.
	ownerID := dbtest.CreateUser(t, env.DB)
	m1 := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)
	_, err := env.DB.Exec(`UPDATE servers SET allow_afterburner = TRUE WHERE id = $1`, srvID)
	require.NoError(t, err)
	_, err = env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvID, m1)
	require.NoError(t, err)

	tx, err := env.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, _, _, err = env.Svc.applyAfterburnerSetupTx(t.Context(), tx, uuid.New(), uuid.New(), "cs_1", "seti_1", "pm_1")
	require.ErrorIs(t, err, ErrUnactionable)
	_ = tx.Rollback()

	_, err = env.DB.Exec(`INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state) VALUES ($1, $2, 'mach2', 1499, 500, 'canceled')`, poolID, srvID)
	require.NoError(t, err)
	tx, err = env.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, _, _, err = env.Svc.applyAfterburnerSetupTx(t.Context(), tx, poolID, uuid.New(), "cs_1", "seti_1", "pm_1")
	require.ErrorIs(t, err, ErrUnactionable)
	_ = tx.Rollback()

	_, err = env.DB.Exec(`INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_checkout_session_id) VALUES ($1, $2, $3, 500, 546, 'setup_pending', 'cs_real')`, pledgeID, poolID, m1)
	require.NoError(t, err)
	tx, err = env.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, _, _, err = env.Svc.applyAfterburnerSetupTx(t.Context(), tx, poolID, pledgeID, "cs_other", "seti_1", "pm_1")
	require.ErrorIs(t, err, ErrUnactionable)
	_ = tx.Rollback()

	tx, err = env.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, _, _, err = env.Svc.applyAfterburnerSetupTx(t.Context(), tx, poolID, pledgeID, "cs_real", "seti_1", "pm_1")
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	var st string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, pledgeID).Scan(&st))
	assert.Equal(t, afterburnerPledgeCanceled, st)

	// writeAfterburnerSubscription preserves local canceling state, then invoice.paid / invoice.payment_failed webhooks route cleanly.
	cus := env.Fake.nextID("cus")
	env.Fake.seedCustomer(cus)
	sub := env.Fake.seedSubscription("sub_ab_wh_1", cus, "mach2", "month", time.Now().Add(30*24*time.Hour).Unix())
	sub.Metadata = map[string]string{
		metadataKeyKind:                kindAfterburner,
		metadataKeyEnv:                 env.Svc.Environment,
		metadataKeyAfterburnerPoolID:   poolID.String(),
		metadataKeyAfterburnerPledgeID: pledgeID.String(),
	}
	_, err = env.DB.Exec(`UPDATE afterburner_pledges SET state = 'canceling', cancel_at_period_end = TRUE, stripe_subscription_id = $2 WHERE id = $1`, pledgeID, sub.ID)
	require.NoError(t, err)
	_, err = env.Svc.writeAfterburnerSubscription(t.Context(), nil, &stripe.Subscription{
		ID: sub.ID, Status: stripe.SubscriptionStatusActive, CancelAtPeriodEnd: false, Metadata: sub.Metadata,
	}, "evt_ab_keep_canceling", "customer.subscription.updated")
	require.NoError(t, err)
	var capEnd bool
	require.NoError(t, env.DB.QueryRow(`SELECT state, cancel_at_period_end FROM afterburner_pledges WHERE id = $1`, pledgeID).Scan(&st, &capEnd))
	assert.Equal(t, afterburnerPledgeCanceling, st)
	assert.True(t, capEnd)

	// Deliver invoice.paid and invoice.payment_failed through the real webhook endpoint.
	_, err = env.DB.Exec(`UPDATE afterburner_pledges SET state = 'active', cancel_at_period_end = FALSE WHERE id = $1`, pledgeID)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_inv_paid", "invoice.paid", map[string]any{
		"id": "in_ab_1",
		"parent": map[string]any{
			"type": "subscription_details",
			"subscription_details": map[string]any{
				"subscription": sub.ID,
				"metadata":     sub.Metadata,
			},
		},
	}).Code)
	sub.Status = string(stripe.SubscriptionStatusPastDue)
	require.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_inv_fail", "invoice.payment_failed", map[string]any{
		"id": "in_ab_2",
		"parent": map[string]any{
			"type": "subscription_details",
			"subscription_details": map[string]any{
				"subscription": sub.ID,
				"metadata":     sub.Metadata,
			},
		},
	}).Code)
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM afterburner_pledges WHERE id = $1`, pledgeID).Scan(&st))
	assert.Equal(t, afterburnerPledgePaymentFailed, st)
}

func TestAfterburner_HandlerErrorAndPurchaseOffPaths(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := dbtest.CreateUser(t, env.DB)
	memberID := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)
	_, err := env.DB.Exec(`UPDATE servers SET allow_afterburner = TRUE WHERE id = $1`, srvID)
	require.NoError(t, err)
	_, err = env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvID, memberID)
	require.NoError(t, err)

	// Invalid server UUID on all 5 handlers.
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodGet, "/servers/not-a-uuid/afterburner", ownerID, "not-a-uuid", "", nil, env.Svc.AfterburnerStatus).Code)
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodPost, "/servers/not-a-uuid/afterburner/pools", ownerID, "not-a-uuid", "", map[string]any{"target_tier": "mach2"}, env.Svc.CreateAfterburnerPool).Code)
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodDelete, "/servers/not-a-uuid/afterburner/pools/"+uuid.NewString(), ownerID, "not-a-uuid", uuid.NewString(), nil, env.Svc.CancelAfterburnerPool).Code)
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodPost, "/servers/not-a-uuid/afterburner/pools/"+uuid.NewString()+"/pledges", memberID, "not-a-uuid", uuid.NewString(), map[string]any{"pledge_net_cents": 500}, env.Svc.CreateAfterburnerPledge).Code)
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodDelete, "/servers/not-a-uuid/afterburner/pools/"+uuid.NewString()+"/pledges/me", memberID, "not-a-uuid", uuid.NewString(), nil, env.Svc.WithdrawAfterburnerPledge).Code)

	// MFACode > 256 -> 400.
	longMFA := strings.Repeat("a", 257)
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{"target_tier": "mach2", "mfa_code": longMFA}, env.Svc.CreateAfterburnerPool).Code)
	assert.Equal(t, http.StatusBadRequest, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+uuid.NewString(), ownerID, srvID.String(), uuid.NewString(), map[string]any{"mfa_code": longMFA}, env.Svc.CancelAfterburnerPool).Code)

	// PurchaseModeOff -> 503 purchase_unavailable.
	env.Svc.Billing.PurchaseMode = config.BillingPurchaseModeOff
	wOffPool := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{"target_tier": "mach2"}, env.Svc.CreateAfterburnerPool)
	assert.Equal(t, http.StatusServiceUnavailable, wOffPool.Code)
	assert.Contains(t, wOffPool.Body.String(), checkoutErrPurchase)
	wOffPledge := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+uuid.NewString()+"/pledges", memberID, srvID.String(), uuid.NewString(), map[string]any{"pledge_net_cents": 500}, env.Svc.CreateAfterburnerPledge)
	assert.Equal(t, http.StatusServiceUnavailable, wOffPledge.Code)
	assert.Contains(t, wOffPledge.Body.String(), checkoutErrPurchase)
	env.Svc.Billing.PurchaseMode = config.BillingPurchaseModeOn

	// Create pool, then test ensureCustomer failure (503 + expirePendingPledge) and live-customer refuseSessionFor (503).
	wPool := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{"target_tier": "mach2"}, env.Svc.CreateAfterburnerPool)
	require.Equal(t, http.StatusCreated, wPool.Code)
	var poolResp map[string]any
	require.NoError(t, json.Unmarshal(wPool.Body.Bytes(), &poolResp))
	poolIDStr := requireStringField(t, poolResp, "pool_id")

	env.Fake.failOn("POST", "/v1/customers", http.StatusInternalServerError, `{"error":{"type":"api_error","message":"cus_boom"}}`)
	assert.Equal(t, http.StatusServiceUnavailable, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", memberID, srvID.String(), poolIDStr, map[string]any{"pledge_net_cents": 500}, env.Svc.CreateAfterburnerPledge).Code)
	env.Fake.mu.Lock()
	delete(env.Fake.failures, "POST /v1/customers")
	env.Fake.mu.Unlock()

	cus := env.Fake.nextID("cus")
	env.Fake.seedCustomer(cus)
	_, err = env.DB.Exec(`INSERT INTO stripe_customers (user_id, stripe_customer_id) VALUES ($1, $2)`, memberID, cus)
	require.NoError(t, err)
	env.Fake.refuseSessionFor(cus)
	assert.Equal(t, http.StatusServiceUnavailable, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", memberID, srvID.String(), poolIDStr, map[string]any{"pledge_net_cents": 500}, env.Svc.CreateAfterburnerPledge).Code)

	// Active pool with dissolve_at_cycle_end = TRUE refuses new pledges (409 pool_not_pledgeable).
	_, err = env.DB.Exec(`UPDATE afterburner_pools SET state = 'active', dissolve_at_cycle_end = TRUE WHERE id = $1`, poolIDStr)
	require.NoError(t, err)
	assert.Equal(t, http.StatusConflict, env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges", memberID, srvID.String(), poolIDStr, map[string]any{"pledge_net_cents": 500}, env.Svc.CreateAfterburnerPledge).Code)

	// Canceled pool -> CancelAfterburnerPool returns 404; canceled pledge -> WithdrawAfterburnerPledge returns 404.
	_, err = env.DB.Exec(`UPDATE afterburner_pools SET state = 'canceled' WHERE id = $1`, poolIDStr)
	require.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr, ownerID, srvID.String(), poolIDStr, nil, env.Svc.CancelAfterburnerPool).Code)
	assert.Equal(t, http.StatusNotFound, env.callAfterburner(t, http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolIDStr+"/pledges/me", memberID, srvID.String(), poolIDStr, nil, env.Svc.WithdrawAfterburnerPledge).Code)
}

func TestAfterburner_SonarCoverageBranches(t *testing.T) {
	env, _ := newServerBillingEnv(t)
	ownerID := dbtest.CreateUser(t, env.DB)
	memberID := dbtest.CreateUser(t, env.DB)
	outsiderID := dbtest.CreateUser(t, env.DB)
	srvID := createServerAndMember(t, env, ownerID, false)
	_, err := env.DB.Exec(`UPDATE servers SET allow_afterburner = TRUE WHERE id = $1`, srvID)
	require.NoError(t, err)
	_, err = env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvID, memberID)
	require.NoError(t, err)

	// 1. webhook.go ignored branches.
	assert.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_sub_mode", "checkout.session.completed", map[string]any{
		"id": "cs_sub_mode", "mode": "subscription", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
	}).Code)
	assert.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_personal_setup", "checkout.session.completed", map[string]any{
		"id": "cs_pers", "mode": "setup", "metadata": map[string]any{metadataKeyKind: "personal"},
	}).Code)
	assert.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_inv_noparent", "invoice.paid", map[string]any{"id": "in_np"}).Code)
	assert.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_inv_quote", "invoice.paid", map[string]any{
		"id": "in_qt", "parent": map[string]any{"type": "quote_details"},
	}).Code)

	// 2. reconcileAfterburnerSetupCompleted retrieve 500 + invalid metadata.
	env.Fake.failOn("GET", "/v1/checkout/sessions/cs_500", http.StatusInternalServerError, `{"error":{"type":"api_error","message":"boom"}}`)
	assert.Equal(t, http.StatusInternalServerError, deliverAfterburnerWebhook(t, env, "evt_ab_cs500", "checkout.session.completed", map[string]any{
		"id": "cs_500", "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
	}).Code)
	env.Fake.mu.Lock()
	delete(env.Fake.failures, "GET /v1/checkout/sessions/cs_500")
	env.Fake.mu.Unlock()

	env.Fake.mu.Lock()
	env.Fake.sessions = append(env.Fake.sessions, &fakeSession{
		ID: "cs_wrong_env", Object: "checkout.session", Mode: "setup", Status: "open",
		Metadata: map[string]string{metadataKeyKind: kindAfterburner, metadataKeyEnv: "wrong_env"},
	})
	env.Fake.mu.Unlock()
	assert.Equal(t, http.StatusOK, deliverAfterburnerWebhook(t, env, "evt_ab_wrong_env", "checkout.session.completed", map[string]any{
		"id": "cs_wrong_env", "mode": "setup", "metadata": map[string]any{metadataKeyKind: kindAfterburner},
	}).Code)

	// 3. writeAfterburnerSubscription invalid metadata, missing row, and LatestInvoice.
	_, err = env.Svc.writeAfterburnerSubscription(t.Context(), nil, &stripe.Subscription{
		ID: "sub_bad_pool", Metadata: map[string]string{metadataKeyEnv: env.Svc.Environment, metadataKeyAfterburnerPoolID: "bad"},
	}, "evt_bad_p", "customer.subscription.updated")
	require.ErrorIs(t, err, ErrUnactionable)
	_, err = env.Svc.writeAfterburnerSubscription(t.Context(), nil, &stripe.Subscription{
		ID: "sub_bad_pledge", Metadata: map[string]string{metadataKeyEnv: env.Svc.Environment, metadataKeyAfterburnerPoolID: uuid.NewString(), metadataKeyAfterburnerPledgeID: "bad"},
	}, "evt_bad_pl", "customer.subscription.updated")
	require.ErrorIs(t, err, ErrUnactionable)
	_, err = env.Svc.writeAfterburnerSubscription(t.Context(), nil, &stripe.Subscription{
		ID: "sub_not_found", Metadata: map[string]string{metadataKeyEnv: env.Svc.Environment, metadataKeyAfterburnerPoolID: uuid.NewString(), metadataKeyAfterburnerPledgeID: uuid.NewString()},
	}, "evt_nf", "customer.subscription.updated")
	require.ErrorIs(t, err, ErrUnactionable)

	poolID := uuid.New()
	pledgeID := uuid.New()
	now := time.Now().UTC()
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pools (id, server_id, target_tier, target_net_cents, min_pledge_net_cents, state, current_cycle_start, current_cycle_end, dissolve_reason)
		VALUES ($1, $2, 'mach2', 1499, 500, 'active', $3, $4, 'admin_canceled')
	`, poolID, srvID, now, now.Add(30*24*time.Hour))
	require.NoError(t, err)
	_, err = env.DB.Exec(`
		INSERT INTO afterburner_pledges (id, pool_id, user_id, pledge_net_cents, charge_gross_cents, state, stripe_subscription_id)
		VALUES ($1, $2, $3, 500, 546, 'active', 'sub_inv_cov')
	`, pledgeID, poolID, memberID)
	require.NoError(t, err)

	_, err = env.Svc.writeAfterburnerSubscription(t.Context(), nil, &stripe.Subscription{
		ID: "sub_inv_cov", Status: stripe.SubscriptionStatusActive,
		LatestInvoice: &stripe.Invoice{ID: "in_latest_cov"},
		Metadata: map[string]string{
			metadataKeyEnv:                 env.Svc.Environment,
			metadataKeyAfterburnerPoolID:   poolID.String(),
			metadataKeyAfterburnerPledgeID: pledgeID.String(),
		},
	}, "evt_inv_cov", "customer.subscription.updated")
	require.NoError(t, err)
	var latestInv string
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_latest_invoice_id FROM afterburner_pledges WHERE id = $1`, pledgeID).Scan(&latestInv))
	assert.Equal(t, "in_latest_cov", latestInv)

	// 4. AfterburnerStatus includes current_cycle_start, current_cycle_end, and dissolve_reason.
	wStat := env.callAfterburner(t, http.MethodGet, "/servers/"+srvID.String()+"/afterburner", ownerID, srvID.String(), "", nil, env.Svc.AfterburnerStatus)
	require.Equal(t, http.StatusOK, wStat.Code)
	assert.Contains(t, wStat.Body.String(), `"current_cycle_start"`)
	assert.Contains(t, wStat.Body.String(), `"current_cycle_end"`)
	assert.Contains(t, wStat.Body.String(), `"dissolve_reason":"admin_canceled"`)

	// 5. Direct tx auth/insert guards: canInitiateAfterburnerTx, canCancelAfterburnerTx, insertAfterburnerPoolTx.
	tx, err := env.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.ErrorIs(t, env.Svc.canInitiateAfterburnerTx(t.Context(), tx, srvID, outsiderID, ownerID.String()), errServerBillingForbidden)
	require.ErrorIs(t, env.Svc.canInitiateAfterburnerTx(t.Context(), tx, srvID, memberID, ownerID.String()), errServerBillingForbidden)
	require.ErrorIs(t, env.Svc.canCancelAfterburnerTx(t.Context(), tx, srvID, outsiderID, ownerID.String()), errServerBillingForbidden)
	require.ErrorIs(t, env.Svc.canCancelAfterburnerTx(t.Context(), tx, srvID, memberID, ownerID.String()), errServerBillingForbidden)
	origRBAC := env.Svc.RBAC
	env.Svc.RBAC = nil
	require.ErrorIs(t, env.Svc.canInitiateAfterburnerTx(t.Context(), tx, srvID, memberID, ownerID.String()), errServerBillingForbidden)
	require.ErrorIs(t, env.Svc.canCancelAfterburnerTx(t.Context(), tx, srvID, memberID, ownerID.String()), errServerBillingForbidden)
	env.Svc.RBAC = origRBAC

	_, err = tx.Exec(`UPDATE servers SET allow_afterburner = FALSE WHERE id = $1`, srvID)
	require.NoError(t, err)
	require.ErrorIs(t, env.Svc.canInitiateAfterburnerTx(t.Context(), tx, srvID, ownerID, ownerID.String()), errAfterburnerDisabled)
	require.ErrorIs(t, env.Svc.canCancelAfterburnerTx(t.Context(), tx, srvID, memberID, ownerID.String()), errServerBillingForbidden)

	_ = tx.Rollback()

	_, stCode, _, err := env.Svc.insertAfterburnerPoolTx(t.Context(), createPoolParams{serverUUID: uuid.New(), userUUID: ownerID, tier: "mach2"})
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, stCode)
	_, err = env.DB.Exec(`UPDATE servers SET allow_afterburner = FALSE WHERE id = $1`, srvID)
	require.NoError(t, err)
	_, stCode, errCode, err := env.Svc.insertAfterburnerPoolTx(t.Context(), createPoolParams{serverUUID: srvID, userUUID: ownerID, tier: "mach2"})
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, stCode)
	assert.Equal(t, afterburnerErrDisabled, errCode)
	_, err = env.DB.Exec(`UPDATE servers SET allow_afterburner = TRUE WHERE id = $1`, srvID)
	require.NoError(t, err)

	// 6. CancelAfterburnerPool malformed JSON body -> 400.
	wBad := httptest.NewRecorder()
	cBad, _ := gin.CreateTestContext(wBad)
	reqBad := httptest.NewRequest(http.MethodDelete, "/servers/"+srvID.String()+"/afterburner/pools/"+poolID.String(), strings.NewReader("{bad"))
	reqBad.Header.Set("Content-Type", "application/json")
	cBad.Request = reqBad
	cBad.Set("user_id", ownerID.String())
	cBad.Params = gin.Params{{Key: "id", Value: srvID.String()}, {Key: "pool_id", Value: poolID.String()}}
	env.Svc.CancelAfterburnerPool(cBad)
	assert.Equal(t, http.StatusBadRequest, wBad.Code)

	// 7. Mid-request user erasure in createAfterburnerSetupSession -> expireUnheldSession + 503.
	_, err = env.DB.Exec(`UPDATE afterburner_pools SET state = 'canceled' WHERE id = $1`, poolID)
	require.NoError(t, err)
	wP := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools", ownerID, srvID.String(), "", map[string]any{"target_tier": "mach2"}, env.Svc.CreateAfterburnerPool)
	require.Equal(t, http.StatusCreated, wP.Code)
	var pResp map[string]any
	require.NoError(t, json.Unmarshal(wP.Body.Bytes(), &pResp))
	pledgingPoolID := requireStringField(t, pResp, "pool_id")

	erasedMember := dbtest.CreateUser(t, env.DB)
	_, err = env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvID, erasedMember)
	require.NoError(t, err)
	env.Fake.setOnSessionCreate(func() {
		_, _ = env.DB.Exec(`DELETE FROM users WHERE id = $1`, erasedMember)
	})
	wErased := env.callAfterburner(t, http.MethodPost, "/servers/"+srvID.String()+"/afterburner/pools/"+pledgingPoolID+"/pledges", erasedMember, srvID.String(), pledgingPoolID, map[string]any{"pledge_net_cents": 500}, env.Svc.CreateAfterburnerPledge)
	env.Fake.setOnSessionCreate(nil)
	assert.Equal(t, http.StatusServiceUnavailable, wErased.Code)
}
