package billing

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
)

func putBoostSlot(svc *Service, userID, serverID uuid.UUID) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	body, _ := json.Marshal(map[string]string{"server_id": serverID.String()})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPut, "/billing/boost-slot/server", bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("user_id", userID.String())
	svc.AssignBoostSlotServer(c)
	return w
}

func deleteBoostSlot(svc *Service, userID uuid.UUID) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.DELETE("/billing/boost-slot/server", func(c *gin.Context) {
		c.Set("user_id", userID.String())
		svc.RevokeBoostSlotServer(c)
	})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/billing/boost-slot/server", nil)
	r.ServeHTTP(w, req)
	return w
}

type boostSlotResp struct {
	Slot boostSlotDTO `json:"slot"`
}

func seedBundleUser(t *testing.T, fake *fakeStripe, env *testEnv, subID, cusID, plan string) (uuid.UUID, *fakeSubscription) {
	t.Helper()
	sub := fake.seedSubscription(subID, cusID, plan, "month", planChangePeriodEnd)
	user := newPayer(t, env, cusID)
	sub.Metadata[metadataKeyEnv] = env.Svc.Environment
	sub.Metadata[metadataKeyUserID] = user.String()
	_, err := env.Svc.Reconcile(t.Context(), subID, "", "")
	require.NoError(t, err)
	return user, sub
}

func TestBoostSlot_AssignIdempotentMoveCooldownAndRevoke(t *testing.T) {
	fake := newFakeStripe(t)
	fake.seedCatalog()
	env := newTestService(t, fake)
	now := time.Unix(1800000000, 0).UTC()
	env.Svc.now = func() time.Time { return now }

	user, _ := seedBundleUser(t, fake, env, "sub_hm2", "cus_hm2", PlanHypersonicMach2)
	srvA := createServerAndMember(t, env, user, false)
	srvB := createServerAndMember(t, env, user, false)
	srvC := createServerAndMember(t, env, user, false)

	// Add a vanity slug on srvA to verify downgrade grace when moving away from mach2.
	_, err := env.DB.Exec(`
		INSERT INTO server_vanity_invites (server_id, slug, created_by)
		VALUES ($1, 'boost-slot-a', $2)
	`, srvA, user)
	require.NoError(t, err)

	// Unassigned DELETE returns 409 slot_unassigned.
	w := deleteBoostSlot(env.Svc, user)
	require.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), boostSlotErrUnassigned)

	// Initial placement is exempt from 72h cooldown.
	w = putBoostSlot(env.Svc, user, srvA)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp boostSlotResp
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, entitlements.TierMach2, resp.Slot.Tier)
	require.NotNil(t, resp.Slot.AssignedServerID)
	assert.Equal(t, srvA.String(), *resp.Slot.AssignedServerID)
	assert.Nil(t, resp.Slot.CooldownUntil)

	tier, err := entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srvA.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierMach2, tier)

	// Re-confirming the same server is idempotent and does not arm cooldown.
	w = putBoostSlot(env.Svc, user, srvA)
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Nil(t, resp.Slot.CooldownUntil)

	// Move A -> B: arms 72h cooldown, detaches A, arms vanity grace on A, boosts B.
	w = putBoostSlot(env.Svc, user, srvB)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.NotNil(t, resp.Slot.AssignedServerID)
	assert.Equal(t, srvB.String(), *resp.Slot.AssignedServerID)
	require.NotNil(t, resp.Slot.CooldownUntil)

	tierA, err := entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srvA.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierGroundspeed, tierA)

	tierB, err := entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srvB.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierMach2, tierB)

	var grace sql.NullTime
	require.NoError(t, env.DB.QueryRow(`SELECT grace_expires_at FROM server_vanity_invites WHERE server_id = $1`, srvA).Scan(&grace))
	assert.True(t, grace.Valid, "moving mach2 off srvA must arm vanity invite grace")

	// Immediate second move is blocked with 409 boost_cooldown.
	w = putBoostSlot(env.Svc, user, srvC)
	require.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), boostSlotErrCooldown)
	assert.Contains(t, w.Body.String(), "available_at")

	// Advance past 72h cooldown -> revoke via DELETE -> immediate PUT must STILL be blocked by cooldown (Bug 1 regression).
	now = now.Add(73 * time.Hour)
	w = deleteBoostSlot(env.Svc, user)
	require.Equal(t, http.StatusNoContent, w.Code)

	tierB, err = entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srvB.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierGroundspeed, tierB)

	w = putBoostSlot(env.Svc, user, srvC)
	require.Equal(t, http.StatusConflict, w.Code, "revoke then immediate assign must not bypass 72h cooldown")
	assert.Contains(t, w.Body.String(), boostSlotErrCooldown)

	// Advance past revoke cooldown -> assign C succeeds.
	now = now.Add(73 * time.Hour)
	w = putBoostSlot(env.Svc, user, srvC)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	tierC, err := entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srvC.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierMach2, tierC)
}

func TestBoostSlot_MembershipAndAlreadyBoostedGuards(t *testing.T) {
	fake := newFakeStripe(t)
	fake.seedCatalog()
	env := newTestService(t, fake)

	user1, _ := seedBundleUser(t, fake, env, "sub_u1", "cus_u1", PlanHypersonicMach1)
	user2, _ := seedBundleUser(t, fake, env, "sub_u2", "cus_u2", PlanHypersonicMach2)

	srv1 := createServerAndMember(t, env, user1, false)
	srv2 := createServerAndMember(t, env, user2, false)
	// Make user1 a member of srv2 so membership passes, then test already boosted.
	_, err := env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srv2, user1)
	require.NoError(t, err)

	// Non-member cannot assign to srv1.
	w := putBoostSlot(env.Svc, user2, srv1)
	require.Equal(t, http.StatusForbidden, w.Code)
	assert.Contains(t, w.Body.String(), boostSlotErrNotMember)

	// user2 boosts srv2 via bundle slot -> user1 trying to boost srv2 gets 409 server_already_boosted.
	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, user2, srv2).Code)
	w = putBoostSlot(env.Svc, user1, srv2)
	require.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), boostSlotErrAlreadyBoosted)

	// Solo Mach boost on srv1 also blocks user1's bundle slot with 409 server_already_boosted.
	_, err = env.DB.Exec(`
		INSERT INTO server_subscriptions
			(server_id, payer_user_id, stripe_customer_id, stripe_subscription_id, tier, status, source, current_period_start, current_period_end)
		VALUES ($1, $2, 'cus_u1', 'sub_solo_m1', 'mach1', 'active', 'stripe', NOW(), NOW() + INTERVAL '30 days')
	`, srv1, user1)
	require.NoError(t, err)
	w = putBoostSlot(env.Svc, user1, srv1)
	require.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), boostSlotErrAlreadyBoosted)
}

func TestBoostSlot_ReconcileUpgradeDowngradeAndWingSeatPreservation(t *testing.T) {
	fake := newFakeStripe(t)
	fake.seedCatalog()
	env := newTestService(t, fake)

	// Start on Wing with an active +1 seat holder.
	user, sub := seedBundleUser(t, fake, env, "sub_wing_up", "cus_wing_up", PlanWing)
	holder := newPayer(t, env, "cus_holder")
	_, err := env.DB.Exec(`
		INSERT INTO subscription_seats (subscription_id, payer_user_id, holder_user_id, state, invite_expires_at, activated_at)
		SELECT id, user_id, $1, 'active', NOW() + INTERVAL '7 days', NOW() FROM subscriptions WHERE stripe_subscription_id = 'sub_wing_up'
	`, holder)
	require.NoError(t, err)

	// Upgrade Wing -> Wing+Mach 1 via Reconcile: seat stays active and slot provisions.
	sub.Items.Data[0].Price.Metadata[PlanMetadataKey] = PlanWingMach1
	sub.Items.Data[0].Price.LookupKey = LookupKeyWingMach1Monthly
	_, err = env.Svc.Reconcile(t.Context(), "sub_wing_up", "", "")
	require.NoError(t, err)

	var seatState string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM subscription_seats WHERE holder_user_id = $1`, holder).Scan(&seatState))
	assert.Equal(t, "active", seatState, "upgrading wing -> wing_mach1 must preserve active +1 seat")

	srv := createServerAndMember(t, env, user, false)
	_, err = env.DB.Exec(`INSERT INTO server_vanity_invites (server_id, slug, created_by) VALUES ($1, 'wing-up', $2)`, srv, user)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, user, srv).Code)

	// Upgrade Wing+Mach 1 -> Wing+Mach 2: linked server_subscriptions.tier updates in place.
	sub.Items.Data[0].Price.Metadata[PlanMetadataKey] = PlanWingMach2
	sub.Items.Data[0].Price.LookupKey = LookupKeyWingMach2Monthly
	_, err = env.Svc.Reconcile(t.Context(), "sub_wing_up", "", "")
	require.NoError(t, err)

	tier, err := entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srv.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierMach2, tier)

	// Downgrade to Supersonic: detaches slot, cancels server_subscriptions, arms vanity grace.
	sub.Items.Data[0].Price.Metadata[PlanMetadataKey] = PlanSupersonic
	sub.Items.Data[0].Price.LookupKey = LookupKeySupersonicMonthly
	_, err = env.Svc.Reconcile(t.Context(), "sub_wing_up", "", "")
	require.NoError(t, err)

	tier, err = entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srv.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierGroundspeed, tier)

	var grace sql.NullTime
	require.NoError(t, env.DB.QueryRow(`SELECT grace_expires_at FROM server_vanity_invites WHERE server_id = $1`, srv).Scan(&grace))
	assert.True(t, grace.Valid)
}

func TestBoostSlot_ConcurrentAB_BA_Moves_NoDeadlock(t *testing.T) {
	fake := newFakeStripe(t)
	fake.seedCatalog()
	env := newTestService(t, fake)

	user1, _ := seedBundleUser(t, fake, env, "sub_c1", "cus_c1", PlanHypersonicMach1)
	user2, _ := seedBundleUser(t, fake, env, "sub_c2", "cus_c2", PlanHypersonicMach1)

	srv1 := createServerAndMember(t, env, user1, false)
	srv2 := createServerAndMember(t, env, user2, false)
	srv3 := createServerAndMember(t, env, user1, false)
	srv4 := createServerAndMember(t, env, user2, false)

	// Swap membership so both users can target each other's free servers.
	_, err := env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member'), ($3, $4, 'member')`,
		srv4, user1, srv3, user2)
	require.NoError(t, err)

	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, user1, srv1).Code)
	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, user2, srv2).Code)

	// Concurrently move user1: srv1 -> srv4 and user2: srv2 -> srv3 (cross-order if not sorted).
	var wg sync.WaitGroup
	wg.Add(2)
	var c1, c2 int
	go func() {
		defer wg.Done()
		c1 = putBoostSlot(env.Svc, user1, srv4).Code
	}()
	go func() {
		defer wg.Done()
		c2 = putBoostSlot(env.Svc, user2, srv3).Code
	}()
	wg.Wait()

	assert.Equal(t, http.StatusOK, c1)
	assert.Equal(t, http.StatusOK, c2)
}

func TestBoostSlot_ConcurrentAssignAndDeleteServer_NoDeadlock(t *testing.T) {
	fake := newFakeStripe(t)
	fake.seedCatalog()
	env := newTestService(t, fake)

	user, _ := seedBundleUser(t, fake, env, "sub_del_race", "cus_del_race", PlanHypersonicMach1)
	srv := createServerAndMember(t, env, user, false)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = putBoostSlot(env.Svc, user, srv)
	}()
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		tx, err := env.DB.BeginTx(ctx, nil)
		if err != nil {
			return
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, `SELECT id FROM servers WHERE id = $1 FOR UPDATE`, srv); err != nil {
			return
		}
		_, _ = tx.ExecContext(ctx, `UPDATE bundle_boost_slots SET assigned_server_id = NULL WHERE assigned_server_id = $1`, srv)
		_, _ = tx.ExecContext(ctx, `UPDATE server_subscriptions SET server_id = NULL, status = 'canceled' WHERE server_id = $1`, srv)
		_, _ = tx.ExecContext(ctx, `DELETE FROM servers WHERE id = $1`, srv)
		_ = tx.Commit()
	}()
	wg.Wait()

	// Either srv was deleted cleanly (slot detached) or srv remains with valid slot; never half-linked.
	var count int
	require.NoError(t, env.DB.QueryRow(`
		SELECT COUNT(*) FROM server_subscriptions ss
		WHERE ss.server_id = $1 AND ss.status IN ('active','trialing','past_due')
		  AND NOT EXISTS (SELECT 1 FROM servers s WHERE s.id = ss.server_id)
	`, srv).Scan(&count))
	assert.Equal(t, 0, count, "never leave an active server_subscription pointing at a deleted server")
}

type recordingBoostNotifier struct {
	mu     sync.Mutex
	events []string
}

func (n *recordingBoostNotifier) NotifySeat(_ context.Context, _ uuid.UUID, event string, _ map[string]any) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.events = append(n.events, event)
	return true
}

func TestBoostSlot_ErrorPathsNotificationsAndErasureHook(t *testing.T) {
	fake := newFakeStripe(t)
	fake.seedCatalog()
	env := newTestService(t, fake)
	notifier := &recordingBoostNotifier{}
	env.Svc.Seats = notifier

	// Unauthenticated requests return 401.
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPut, "/billing/boost-slot/server", bytes.NewBufferString(`{}`))
	env.Svc.AssignBoostSlotServer(c)
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodDelete, "/billing/boost-slot/server", nil)
	env.Svc.RevokeBoostSlotServer(c)
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// User without a bundle slot gets 404 no_boost_slot on PUT and DELETE.
	noSlotUser := newPayer(t, env, "cus_noslot")
	w = putBoostSlot(env.Svc, noSlotUser, uuid.New())
	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.Contains(t, w.Body.String(), boostSlotErrNoSlot)

	w = deleteBoostSlot(env.Svc, noSlotUser)
	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.Contains(t, w.Body.String(), boostSlotErrNoSlot)

	// Invalid server_id JSON returns 400.
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPut, "/billing/boost-slot/server", bytes.NewBufferString(`{"server_id":"not-a-uuid"}`))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("user_id", noSlotUser.String())
	env.Svc.AssignBoostSlotServer(c)
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// Bundle user assign + revoke triggers EventBoostSlotUpdated notifications.
	user, sub := seedBundleUser(t, fake, env, "sub_notify", "cus_notify", PlanHypersonicMach2)
	srv := createServerAndMember(t, env, user, false)
	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, user, srv).Code)
	require.Equal(t, http.StatusNoContent, deleteBoostSlot(env.Svc, user).Code)

	// Reconcile tier upgrade while unassigned, then assign and cancel subscription via Reconcile.
	sub.Items.Data[0].Price.Metadata[PlanMetadataKey] = PlanHypersonicMach3
	sub.Items.Data[0].Price.LookupKey = LookupKeyHypersonicMach3Monthly
	_, err := env.Svc.Reconcile(t.Context(), "sub_notify", "", "")
	require.NoError(t, err)

	env.Svc.now = func() time.Time { return time.Now().Add(73 * time.Hour) }
	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, user, srv).Code)

	sub.Status = "canceled"
	_, err = env.Svc.Reconcile(t.Context(), "sub_notify", "", "")
	require.NoError(t, err)

	tier, err := entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srv.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierGroundspeed, tier)

	// OnBoostSlotsErased pushes server tier change for detached servers.
	env.Svc.OnBoostSlotsErased(t.Context(), []ErasedBoostSlot{{ServerID: srv, OldTier: entitlements.TierMach2}})

	notifier.mu.Lock()
	assert.GreaterOrEqual(t, len(notifier.events), 3)
	assert.Equal(t, EventBoostSlotUpdated, notifier.events[0])
	notifier.mu.Unlock()
}

func TestBoostSlot_DBFaultsReturn503(t *testing.T) {
	fake := newFakeStripe(t)
	fake.seedCatalog()
	env := newTestService(t, fake)
	user, _ := seedBundleUser(t, fake, env, "sub_fault", "cus_fault", PlanHypersonicMach2)
	srvA := createServerAndMember(t, env, user, false)
	srvB := createServerAndMember(t, env, user, false)

	// Assign srvA first so move & revoke paths are reachable under fault injection.
	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, user, srvA).Code)

	origDB := env.Svc.DB
	t.Cleanup(func() { env.Svc.DB = origDB })

	for _, tc := range []struct {
		name  string
		match string
		op    func() int
	}{
		{"assign preflight slot lookup", "FROM bundle_boost_slots b", func() int { return putBoostSlot(env.Svc, user, srvB).Code }},
		{"assign preflight membership", "FROM server_members", func() int { return putBoostSlot(env.Svc, user, srvB).Code }},
		{"assign advisory lock", "pg_advisory_xact_lock", func() int { return putBoostSlot(env.Svc, user, srvB).Code }},
		{"assign user lock", "FROM users WHERE id", func() int { return putBoostSlot(env.Svc, user, srvB).Code }},
		{"assign slot assigned lookup", "SELECT assigned_server_id FROM bundle_boost_slots", func() int { return putBoostSlot(env.Svc, user, srvB).Code }},
		{"assign server lock", "FROM servers WHERE id", func() int { return putBoostSlot(env.Svc, user, srvB).Code }},
		{"assign locked slot read", "FOR UPDATE OF b", func() int { return putBoostSlot(env.Svc, user, srvB).Code }},
		{"assign detach old sub", "UPDATE server_subscriptions", func() int { return putBoostSlot(env.Svc, user, srvB).Code }},
		{"assign insert server sub", "INSERT INTO server_subscriptions", func() int { return putBoostSlot(env.Svc, user, srvB).Code }},
		{"assign update slot", "UPDATE bundle_boost_slots", func() int { return putBoostSlot(env.Svc, user, srvB).Code }},
		{"revoke preflight slot lookup", "FROM bundle_boost_slots b", func() int { return deleteBoostSlot(env.Svc, user).Code }},
		{"revoke advisory lock", "pg_advisory_xact_lock", func() int { return deleteBoostSlot(env.Svc, user).Code }},
		{"revoke user lock", "FROM users WHERE id", func() int { return deleteBoostSlot(env.Svc, user).Code }},
		{"revoke slot assigned lookup", "SELECT assigned_server_id FROM bundle_boost_slots", func() int { return deleteBoostSlot(env.Svc, user).Code }},
		{"revoke server lock", "FROM servers WHERE id", func() int { return deleteBoostSlot(env.Svc, user).Code }},
		{"revoke locked slot read", "FOR UPDATE OF b", func() int { return deleteBoostSlot(env.Svc, user).Code }},
		{"revoke update slot", "UPDATE bundle_boost_slots", func() int { return deleteBoostSlot(env.Svc, user).Code }},
		{"revoke cancel server sub", "UPDATE server_subscriptions", func() int { return deleteBoostSlot(env.Svc, user).Code }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook, wrapped := stmthook.Open(t)
			hook.Arm([]string{tc.match}, nil, stmthook.ErrInjected)
			env.Svc.DB = wrapped
			assert.Equal(t, http.StatusServiceUnavailable, tc.op())
		})
	}
}

func TestBoostSlot_ReviewRegressions(t *testing.T) {
	fake := newFakeStripe(t)
	fake.seedCatalog()
	env := newTestService(t, fake)

	// 1. P2: uuid.Nil is rejected with 400.
	user1, sub1 := seedBundleUser(t, fake, env, "sub_reg1", "cus_reg1", PlanHypersonicMach2)
	srvA := createServerAndMember(t, env, user1, false)
	w := putBoostSlot(env.Svc, user1, uuid.Nil)
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// 2. P1: Paused bundle whose server was taken over by user2 detaches cleanly on resume.
	user2, _ := seedBundleUser(t, fake, env, "sub_reg2", "cus_reg2", PlanHypersonicMach1)
	_, err := env.DB.Exec(`INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')`, srvA, user2)
	require.NoError(t, err)

	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, user1, srvA).Code)

	sub1.Status = "paused"
	_, err = env.Svc.Reconcile(t.Context(), "sub_reg1", "", "")
	require.NoError(t, err)

	require.Equal(t, http.StatusOK, putBoostSlot(env.Svc, user2, srvA).Code)

	sub1.Status = "active"
	_, err = env.Svc.Reconcile(t.Context(), "sub_reg1", "", "")
	require.NoError(t, err)

	var assigned sql.NullString
	require.NoError(t, env.DB.QueryRow(`SELECT assigned_server_id FROM bundle_boost_slots WHERE owner_user_id = $1`, user1).Scan(&assigned))
	assert.False(t, assigned.Valid, "colliding paused slot must detach cleanly on resume")
	tierA, err := entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srvA.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierMach1, tierA, "server must keep user2's active boost")

	// 3. P0: Downgraded bundle (hypersonic_mach2 -> supersonic) cannot re-assign retained slot.
	sub1.Items.Data[0].Price.Metadata[PlanMetadataKey] = PlanSupersonic
	sub1.Items.Data[0].Price.LookupKey = LookupKeySupersonicMonthly
	_, err = env.Svc.Reconcile(t.Context(), "sub_reg1", "", "")
	require.NoError(t, err)

	w = putBoostSlot(env.Svc, user1, srvA)
	require.Equal(t, http.StatusNotFound, w.Code)
	assert.Contains(t, w.Body.String(), boostSlotErrNoSlot)

	// 4. P1: loadServerBillingMeta honors the 6h renewal buffer for bundle_slot.
	user3, _ := seedBundleUser(t, fake, env, "sub_reg3", "cus_reg3", PlanHypersonicMach2)
	srvBuf := createServerAndMember(t, env, user3, false)
	var slotID3 uuid.UUID
	require.NoError(t, env.DB.QueryRow(`SELECT id FROM bundle_boost_slots WHERE owner_user_id = $1`, user3).Scan(&slotID3))
	_, err = env.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'mach2', 'active', 'bundle_slot', $3, NOW() - INTERVAL '30 days', NOW() - INTERVAL '2 hours')
	`, srvBuf, user3, slotID3)
	require.NoError(t, err)
	meta, err := env.Svc.loadServerBillingMeta(t.Context(), srvBuf.String(), user3.String())
	require.NoError(t, err)
	assert.True(t, meta.hasLiveSubscription)
	assert.Equal(t, "mach2", meta.subTier)
}

func TestBoostSlot_CodeSourcedAssignMoveRevoke(t *testing.T) {
	fake := newFakeStripe(t)
	fake.seedCatalog()
	env := newTestService(t, fake)
	now := time.Unix(1800000000, 0).UTC()
	env.Svc.now = func() time.Time { return now }

	user := uuid.New()
	_, err := env.DB.Exec(`
		INSERT INTO users (id, email, username, password_hash, email_verified)
		VALUES ($1, $2, $3, 'hash', TRUE)`, user, "code-slot@example.com", "codeslotuser")
	require.NoError(t, err)
	srvA := createServerAndMember(t, env, user, false)
	srvB := createServerAndMember(t, env, user, false)

	periodEnd := time.Now().Add(60 * 24 * time.Hour)
	var subID uuid.UUID
	require.NoError(t, env.DB.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'code', $2)
		RETURNING id`, user, periodEnd).Scan(&subID))
	_, err = env.DB.Exec(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier)
		VALUES ($1, $2, 'mach1')`, subID, user)
	require.NoError(t, err)

	// Assign to srvA (exempt from cooldown).
	w := putBoostSlot(env.Svc, user, srvA)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp boostSlotResp
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, entitlements.TierMach1, resp.Slot.Tier)
	require.NotNil(t, resp.Slot.AssignedServerID)
	assert.Equal(t, srvA.String(), *resp.Slot.AssignedServerID)

	// Move A -> B (arms 72h cooldown).
	w = putBoostSlot(env.Svc, user, srvB)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.NotNil(t, resp.Slot.CooldownUntil)

	// Immediate move back B -> A is rejected by cooldown.
	w = putBoostSlot(env.Svc, user, srvA)
	require.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), boostSlotErrCooldown)

	// Revoke returns 204 and drops srvB back to groundspeed.
	w = deleteBoostSlot(env.Svc, user)
	require.Equal(t, http.StatusNoContent, w.Code)
	tierB, err := entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srvB.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierGroundspeed, tierB)
}

func TestBoostSlot_PermanentCodeSourcedHypersonicMach3AssignMoveRevoke(t *testing.T) {
	fake := newFakeStripe(t)
	fake.seedCatalog()
	env := newTestService(t, fake)
	now := time.Unix(1800000000, 0).UTC()
	env.Svc.now = func() time.Time { return now }

	user := uuid.New()
	_, err := env.DB.Exec(`
		INSERT INTO users (id, email, username, password_hash, email_verified)
		VALUES ($1, $2, $3, 'hash', TRUE)`, user, "perm-code-slot@example.com", "permcodeslotuser")
	require.NoError(t, err)
	srvA := createServerAndMember(t, env, user, false)
	srvB := createServerAndMember(t, env, user, false)

	var subID uuid.UUID
	require.NoError(t, env.DB.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach3', 'active', 'code', NULL)
		RETURNING id
	`, user).Scan(&subID))
	_, err = env.DB.Exec(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier)
		VALUES ($1, $2, 'mach3')
	`, subID, user)
	require.NoError(t, err)

	w := putBoostSlot(env.Svc, user, srvA)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp boostSlotResp
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, entitlements.TierMach3, resp.Slot.Tier)
	require.NotNil(t, resp.Slot.AssignedServerID)
	assert.Equal(t, srvA.String(), *resp.Slot.AssignedServerID)

	var periodEnd sql.NullTime
	require.NoError(t, env.DB.QueryRow(`
		SELECT current_period_end FROM server_subscriptions
		WHERE server_id = $1 AND source = 'bundle_slot' AND status = 'active'
	`, srvA).Scan(&periodEnd))
	assert.False(t, periodEnd.Valid, "permanent bundle boost slot server_subscription must have NULL current_period_end")

	tierA, err := entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srvA.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierMach3, tierA)

	// Move A -> B (arms 72h cooldown).
	w = putBoostSlot(env.Svc, user, srvB)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.NotNil(t, resp.Slot.CooldownUntil)

	// Immediate move back B -> A is rejected by cooldown.
	w = putBoostSlot(env.Svc, user, srvA)
	require.Equal(t, http.StatusConflict, w.Code)
	assert.Contains(t, w.Body.String(), boostSlotErrCooldown)

	// Revoke returns 204 and drops srvB back to groundspeed.
	w = deleteBoostSlot(env.Svc, user)
	require.Equal(t, http.StatusNoContent, w.Code)
	tierB, err := entitlements.ResolveServerTierCheckedTx(t.Context(), env.DB, srvB.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierGroundspeed, tierB)
}
