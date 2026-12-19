package billing

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

func (e *seatEnv) squadronPayer(t *testing.T, plan, lookupKey string) (uuid.UUID, string, *fakeSubscription) {
	t.Helper()
	subID := "sub_sq_" + uuid.NewString()[:8]
	cus := "cus_" + uuid.NewString()[:8]
	payer := newPayer(t, e.testEnv, cus)
	_, err := e.DB.Exec(`INSERT INTO subscriptions
		(user_id, tier, status, source, current_period_end, stripe_customer_id, stripe_subscription_id, plan, billing_interval)
		VALUES ($1, 'premium', 'active', 'stripe', $2, $3, $4, $5, 'month')`,
		payer, time.Unix(testPeriodEnd, 0).UTC(), cus, subID, plan)
	require.NoError(t, err)
	sub := e.Fake.seedSubscription(subID, cus, plan, "month", testPeriodEnd)
	sub.Metadata = map[string]string{metadataKeyUserID: payer.String(), metadataKeyEnv: testEnvironment, PlanMetadataKey: plan}
	sub.Items.Data[0].Price.LookupKey = lookupKey
	return payer, subID, sub
}

func revokeByID(svc *Service, payer uuid.UUID, seatID string) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodDelete, "/billing/seats/"+seatID, nil)
	c.Params = gin.Params{{Key: "seat_id", Value: seatID}}
	c.Set("user_id", payer.String())
	svc.SeatRevokeByID(c)
	return w
}

func TestSquadron_MultiSeatCapacityAndRace(t *testing.T) {
	env := newSeatEnv(t)
	payer, _, _ := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)

	f1, f2, f3, f4, f5 := env.friend(t, payer), env.friend(t, payer), env.friend(t, payer), env.friend(t, payer), env.friend(t, payer)
	s1 := invitedSeat(t, env.Svc, payer, f1)
	require.Equal(t, http.StatusOK, accept(env.Svc, f1, s1).Code)
	s2 := invitedSeat(t, env.Svc, payer, f2)
	require.Equal(t, http.StatusOK, accept(env.Svc, f2, s2).Code)

	// Duplicate invite to already-active holder fails with 409 seat_occupied.
	dup := invite(env.Svc, payer, f1, false)
	assert.Equal(t, http.StatusConflict, dup.Code)
	assert.Contains(t, dup.Body.String(), seatErrOccupied)

	// Race f3 and f4 for the 3rd (last) seat on Squadron-4.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, u := range []uuid.UUID{f3, f4} {
		wg.Add(1)
		go func(idx int, invitee uuid.UUID) {
			defer wg.Done()
			codes[idx] = invite(env.Svc, payer, invitee, false).Code
		}(i, u)
	}
	wg.Wait()
	assert.ElementsMatch(t, []int{http.StatusCreated, http.StatusConflict}, codes)

	// 4th open seat is always refused with 409 seat_capacity_full.
	full := invite(env.Svc, payer, f5, false)
	assert.Equal(t, http.StatusConflict, full.Code)
	assert.Contains(t, full.Body.String(), seatErrCapacityFull)
}

func TestSquadron_RevokeByIDTenureGraceAndLeaving(t *testing.T) {
	env := newSeatEnv(t)
	payer, subID, sub := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)
	now := time.Now().UTC()
	env.Svc.now = func() time.Time { return now }

	shortHolder := env.friend(t, payer)
	longHolder := env.friend(t, payer)
	leavingHolder := env.friend(t, payer)

	sShort := invitedSeat(t, env.Svc, payer, shortHolder)
	require.Equal(t, http.StatusOK, accept(env.Svc, shortHolder, sShort).Code)
	sLong := invitedSeat(t, env.Svc, payer, longHolder)
	require.Equal(t, http.StatusOK, accept(env.Svc, longHolder, sLong).Code)
	sLeave := invitedSeat(t, env.Svc, payer, leavingHolder)
	require.Equal(t, http.StatusOK, accept(env.Svc, leavingHolder, sLeave).Code)

	// Backdate sLong activated_at by 15 days (>= 14d tenure).
	_, err := env.DB.Exec(`UPDATE subscription_seats SET activated_at = $2 WHERE id = $1`, sLong, now.Add(-15*24*time.Hour))
	require.NoError(t, err)

	// Revoke shortHolder (<14d): no grace, tier falls to free.
	require.Equal(t, http.StatusNoContent, revokeByID(env.Svc, payer, sShort).Code)
	tier, err := entitlements.ResolveTierChecked(context.Background(), env.DB, shortHolder.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierFree, tier)
	assert.Empty(t, env.Seats.For(shortHolder, EventGraceStarted))

	// Revoke longHolder (>=14d): 7d grace granted, stays premium, EventGraceStarted sent.
	require.Equal(t, http.StatusNoContent, revokeByID(env.Svc, payer, sLong).Code)
	tier, err = entitlements.ResolveTierChecked(context.Background(), env.DB, longHolder.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierPremium, tier)
	assert.Len(t, env.Seats.For(longHolder, EventGraceStarted), 1)

	// Invalid, unknown, or non-payer SeatRevokeByID returns 404 no_seat.
	assert.Equal(t, http.StatusNotFound, revokeByID(env.Svc, payer, "not-a-uuid").Code)
	assert.Equal(t, http.StatusNotFound, revokeByID(env.Svc, payer, uuid.NewString()).Code)
	assert.Equal(t, http.StatusNotFound, revokeByID(env.Svc, shortHolder, sLeave).Code)

	// Squadron Leave enters 'leaving' state (200) and retains premium through period end.
	leaveW := leave(env.Svc, leavingHolder)
	require.Equal(t, http.StatusOK, leaveW.Code, leaveW.Body.String())
	// Calling SeatLeave again while already 'leaving' returns 404 no_seat.
	assert.Equal(t, http.StatusNotFound, leave(env.Svc, leavingHolder).Code)
	var leaveResp struct{ Seat SeatDTO }
	require.NoError(t, json.Unmarshal(leaveW.Body.Bytes(), &leaveResp))
	assert.Equal(t, SeatStateLeaving, leaveResp.Seat.State)
	require.NotNil(t, leaveResp.Seat.LeavingAt)
	tier, err = entitlements.ResolveTierChecked(context.Background(), env.DB, leavingHolder.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierPremium, tier)

	// Period rollover via Reconcile moves 'leaving' -> 'left' ('holder_left') and drops tier to free.
	newEnd := testPeriodEnd + 30*24*3600
	env.Fake.mu.Lock()
	sub.Items.Data[0].CurrentPeriodEnd = newEnd
	env.Fake.mu.Unlock()
	_, err = env.Svc.Reconcile(context.Background(), subID, "", "")
	require.NoError(t, err)

	var state, endReason string
	require.NoError(t, env.DB.QueryRow(`SELECT state, end_reason FROM subscription_seats WHERE id = $1`, sLeave).Scan(&state, &endReason))
	assert.Equal(t, SeatStateLeft, state)
	assert.Equal(t, seatEndHolderLeft, endReason)
	tier, err = entitlements.ResolveTierChecked(context.Background(), env.DB, leavingHolder.String())
	require.NoError(t, err)
	assert.Equal(t, entitlements.TierFree, tier)
}

func TestSquadron_DriftExpiresLeavingSeats(t *testing.T) {
	env := newSeatEnv(t)
	payer, _, _ := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)
	holder := env.friend(t, payer)
	seatID := invitedSeat(t, env.Svc, payer, holder)
	require.Equal(t, http.StatusOK, accept(env.Svc, holder, seatID).Code)
	require.Equal(t, http.StatusOK, leave(env.Svc, holder).Code)

	// Simulate parent current_period_end already lapsed.
	_, err := env.DB.Exec(`UPDATE subscriptions SET current_period_end = $2 WHERE user_id = $1`, payer, time.Now().Add(-time.Hour))
	require.NoError(t, err)

	var report DriftReport
	require.NoError(t, env.Svc.expireLeavingSeats(context.Background(), &report))
	assert.Equal(t, 1, report.LeavingEnded)

	var state string
	require.NoError(t, env.DB.QueryRow(`SELECT state FROM subscription_seats WHERE id = $1`, seatID).Scan(&state))
	assert.Equal(t, SeatStateLeft, state)
}

func TestSquadron_AntiAbuseRules(t *testing.T) {
	env := newSeatEnv(t)
	payer1, _, _ := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)
	payer2, _, _ := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)
	payer3, _, _ := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)
	payer4, _, _ := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)

	holder := env.friend(t, payer1)
	befriend(t, env.DB, payer2, holder)
	befriend(t, env.DB, payer3, holder)
	befriend(t, env.DB, payer4, holder)

	// Code-sourced subscription does NOT block seat accept ("code first, then seat").
	_, err := env.DB.Exec(`INSERT INTO subscriptions (user_id, tier, status, source) VALUES ($1, 'premium', 'active', 'code')`, holder)
	require.NoError(t, err)

	// Withdrawing a pending invite does NOT trigger the 30d rejoin cooldown.
	sPending := invitedSeat(t, env.Svc, payer1, holder)
	require.Equal(t, http.StatusNoContent, revokeByID(env.Svc, payer1, sPending).Code)

	// Join 1 on payer1, then revoked -> rejoin on payer1 blocked by 30d rejoin cooldown.
	s1 := invitedSeat(t, env.Svc, payer1, holder)
	require.Equal(t, http.StatusOK, accept(env.Svc, holder, s1).Code)
	require.Equal(t, http.StatusNoContent, revokeByID(env.Svc, payer1, s1).Code)

	s1Retry := invitedSeat(t, env.Svc, payer1, holder)
	wRejoin := accept(env.Svc, holder, s1Retry)
	assert.Equal(t, http.StatusConflict, wRejoin.Code)
	assert.Contains(t, wRejoin.Body.String(), seatErrRejoinCooldown)

	// Join 2 on payer2, Join 3 on payer3, then Join 4 on payer4 blocked by 3-joins / 30d limit.
	s2 := invitedSeat(t, env.Svc, payer2, holder)
	require.Equal(t, http.StatusOK, accept(env.Svc, holder, s2).Code)
	require.Equal(t, http.StatusNoContent, revokeByID(env.Svc, payer2, s2).Code)

	s3 := invitedSeat(t, env.Svc, payer3, holder)
	require.Equal(t, http.StatusOK, accept(env.Svc, holder, s3).Code)
	require.Equal(t, http.StatusNoContent, revokeByID(env.Svc, payer3, s3).Code)

	s4 := invitedSeat(t, env.Svc, payer4, holder)
	wLimit := accept(env.Svc, holder, s4)
	assert.Equal(t, http.StatusConflict, wLimit.Code)
	assert.Contains(t, wLimit.Body.String(), seatErrJoinLimit)
}

func TestSquadron_PlanChangeGuardAndReconcileFILOAndPhantomGrace(t *testing.T) {
	env := newSeatEnv(t)
	env.Fake.seedCatalog()
	payer, subID, sub := env.squadronPayer(t, PlanSquadron8Mach1, LookupKeySquadron8Mach1Monthly)

	// Seat 4 friends (exceeds Squadron-4 capacity of 3).
	seatIDs := make([]string, 0, 4)
	now := time.Now().UTC()
	for i := range 4 {
		f := env.friend(t, payer)
		sid := invitedSeat(t, env.Svc, payer, f)
		require.Equal(t, http.StatusOK, accept(env.Svc, f, sid).Code)
		// Stagger activated_at so FILO trim order is deterministic.
		_, err := env.DB.Exec(`UPDATE subscription_seats SET activated_at = $2 WHERE id = $1`, sid, now.Add(-time.Duration(20-i)*24*time.Hour))
		require.NoError(t, err)
		seatIDs = append(seatIDs, sid)
	}

	// Also add a pending invite so trimPendingSeats is exercised before FILO active trim.
	pendingFriend := env.friend(t, payer)
	sPending := invitedSeat(t, env.Svc, payer, pendingFriend)

	// PlanChange downgrade to squadron4_mach1 must fail with 409 seats_exceed_target_capacity.
	w := postPlanChange(env.Svc, payer, `{"plan":"squadron4_mach1","interval":"month"}`)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"seats_exceed_target_capacity"`)
	assert.Contains(t, w.Body.String(), `"active_seats":4`)
	assert.Contains(t, w.Body.String(), `"target_capacity":3`)

	// Reconcile FILO trim when Stripe plan changes to squadron4_mach1: pending invite + newest seat (seatIDs[3]) trimmed with capacity_reduced + 7d grace (tenure 17d >= 14d).
	env.Fake.mu.Lock()
	sub.Items.Data[0].Price.Metadata[PlanMetadataKey] = PlanSquadron4Mach1
	sub.Items.Data[0].Price.LookupKey = LookupKeySquadron4Mach1Monthly
	env.Fake.mu.Unlock()
	_, err := env.Svc.Reconcile(context.Background(), subID, "", "")
	require.NoError(t, err)

	var pendingState, pendingReason string
	require.NoError(t, env.DB.QueryRow(`SELECT state, end_reason FROM subscription_seats WHERE id = $1`, sPending).Scan(&pendingState, &pendingReason))
	assert.Equal(t, SeatStateRevoked, pendingState)
	assert.Equal(t, seatEndCapacityReduced, pendingReason)

	var trimmedState, trimmedReason string
	require.NoError(t, env.DB.QueryRow(`SELECT state, end_reason FROM subscription_seats WHERE id = $1`, seatIDs[3]).Scan(&trimmedState, &trimmedReason))
	assert.Equal(t, SeatStateRevoked, trimmedState)
	assert.Equal(t, seatEndCapacityReduced, trimmedReason)
	for _, keptID := range seatIDs[:3] {
		var s string
		require.NoError(t, env.DB.QueryRow(`SELECT state FROM subscription_seats WHERE id = $1`, keptID).Scan(&s))
		assert.Equal(t, SeatStateActive, s)
	}

	// Terminal cancel grants Phantom Squadron 7d grace to remaining 3 holders.
	env.Fake.mu.Lock()
	sub.Status = "canceled"
	env.Fake.mu.Unlock()
	_, err = env.Svc.Reconcile(context.Background(), subID, "", "")
	require.NoError(t, err)

	var graces int
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM user_conversion_graces`).Scan(&graces))
	assert.Equal(t, 4, graces, "1 from FILO >=14d trim + 3 from terminal Squadron cancel")
}

func TestSquadron_SupersonicGraceCheckoutAndConsume(t *testing.T) {
	env := newSeatEnv(t)
	env.Fake.seedCatalog()
	env.Svc.Billing.PurchaseMode = config.BillingPurchaseModeOn

	user := dbtest.CreateUser(t, env.DB)
	now := time.Now().UTC().Truncate(time.Second)
	env.Svc.now = func() time.Time { return now }

	// Prior canceled Stripe row -> not trial-eligible, but has 5 days of grace left.
	_, err := env.DB.Exec(`INSERT INTO subscriptions
		(user_id, tier, status, source, current_period_end, stripe_customer_id, stripe_subscription_id, plan)
		VALUES ($1, 'premium', 'canceled', 'stripe', $2, $3, $4, 'supersonic')`,
		user, now.Add(-10*24*time.Hour), "cus_old_"+uuid.NewString()[:6], "sub_old_"+uuid.NewString()[:6])
	require.NoError(t, err)
	_, err = env.DB.Exec(`INSERT INTO user_conversion_graces (user_id, source_plan, grace_until) VALUES ($1, 'squadron4_mach1', $2)`,
		user, now.Add(5*24*time.Hour))
	require.NoError(t, err)

	trialDays, err := env.Svc.checkoutTrialDays(context.Background(), user, PlanSupersonic, false)
	require.NoError(t, err)
	assert.Equal(t, int64(5), trialDays)

	trialDaysEligible, err := env.Svc.checkoutTrialDays(context.Background(), user, PlanSupersonic, true)
	require.NoError(t, err)
	assert.Equal(t, int64(30), trialDaysEligible)

	// Reconcile consuming the user's new Supersonic subscription marks grace consumed.
	cus := "cus_new_" + uuid.NewString()[:8]
	_, err = env.DB.Exec(`INSERT INTO stripe_customers (user_id, stripe_customer_id) VALUES ($1, $2)`, user, cus)
	require.NoError(t, err)
	subID := "sub_conv_" + uuid.NewString()[:8]
	convSub := env.Fake.seedSubscription(subID, cus, PlanSupersonic, "month", now.Add(5*24*time.Hour).Unix())
	convSub.Status = "trialing"
	convSub.Metadata = map[string]string{metadataKeyUserID: user.String(), metadataKeyEnv: testEnvironment, PlanMetadataKey: PlanSupersonic}
	_, err = env.Svc.Reconcile(context.Background(), subID, "", "")
	require.NoError(t, err)

	var unconsumed int
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM user_conversion_graces WHERE user_id = $1 AND grace_consumed_at IS NULL`, user).Scan(&unconsumed))
	assert.Equal(t, 0, unconsumed)

	// OnSeatsErased emits EventGraceStarted when SourcePlan & GraceUntil are populated.
	survivor := dbtest.CreateUser(t, env.DB)
	env.Svc.OnSeatsErased(context.Background(), []ErasedSeat{{
		SeatID:     uuid.New(),
		Survivor:   survivor,
		Holder:     true,
		SourcePlan: PlanSquadron4Mach1,
		GraceUntil: now.Add(7 * 24 * time.Hour),
	}})
	assert.Len(t, env.Seats.For(survivor, EventGraceStarted), 1)
}

func TestSquadron_AdditionalLifecycleAndReconcileBranches(t *testing.T) {
	env := newSeatEnv(t)
	env.Fake.seedCatalog()
	now := time.Now().UTC().Truncate(time.Second)
	env.Svc.now = func() time.Time { return now }

	payer, subID, sub := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)
	otherPayer, _, _ := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)

	f1, f2, f3, f4 := env.friend(t, payer), env.friend(t, payer), env.friend(t, payer), env.friend(t, payer)
	befriend(t, env.DB, otherPayer, f1)
	befriend(t, env.DB, otherPayer, f2)

	// f1 accepts on payer, leaving seat, then payer revokes leaving seat with >= 14d tenure -> 7d grace.
	s1 := invitedSeat(t, env.Svc, payer, f1)
	require.Equal(t, http.StatusOK, accept(env.Svc, f1, s1).Code)
	require.Equal(t, http.StatusOK, leave(env.Svc, f1).Code)
	_, err := env.DB.Exec(`UPDATE subscription_seats SET activated_at = $2 WHERE id = $1`, s1, now.Add(-15*24*time.Hour))
	require.NoError(t, err)
	require.Equal(t, http.StatusNoContent, revokeByID(env.Svc, payer, s1).Code)
	assert.Len(t, env.Seats.For(f1, EventGraceStarted), 1)

	// Expired invite returns 410 invite_expired on SeatAccept.
	sExp := invitedSeat(t, env.Svc, payer, f2)
	_, err = env.DB.Exec(`UPDATE subscription_seats SET invite_expires_at = $2 WHERE id = $1`, sExp, now.Add(-time.Hour))
	require.NoError(t, err)
	assert.Equal(t, http.StatusGone, accept(env.Svc, f2, sExp).Code)

	// f2 accepts fresh invite, then f2's invite on otherPayer hits 409 already_seat_member.
	s2 := invitedSeat(t, env.Svc, payer, f2)
	require.Equal(t, http.StatusOK, accept(env.Svc, f2, s2).Code)
	s2Other := invitedSeat(t, env.Svc, otherPayer, f2)
	wAlready := accept(env.Svc, f2, s2Other)
	assert.Equal(t, http.StatusConflict, wAlready.Code)
	assert.Contains(t, wAlready.Body.String(), seatErrAlreadyMember)
	require.Equal(t, http.StatusNoContent, revoke(env.Svc, otherPayer).Code)

	// f3 accepts, then enters leaving; when f3 subscribes to own Stripe sub, Reconcile closes leaving seat (holder_subscribed).
	s3 := invitedSeat(t, env.Svc, payer, f3)
	require.Equal(t, http.StatusOK, accept(env.Svc, f3, s3).Code)
	require.Equal(t, http.StatusOK, leave(env.Svc, f3).Code)
	cus3 := "cus_f3_" + uuid.NewString()[:8]
	_, err = env.DB.Exec(`INSERT INTO stripe_customers (user_id, stripe_customer_id) VALUES ($1, $2)`, f3, cus3)
	require.NoError(t, err)
	sub3ID := "sub_f3_" + uuid.NewString()[:8]
	env.Fake.seedSubscription(sub3ID, cus3, PlanSupersonic, "month", now.Add(30*24*time.Hour).Unix()).Metadata = map[string]string{
		metadataKeyUserID: f3.String(), metadataKeyEnv: testEnvironment, PlanMetadataKey: PlanSupersonic,
	}
	_, err = env.Svc.Reconcile(context.Background(), sub3ID, "", "")
	require.NoError(t, err)
	var f3State, f3Reason string
	require.NoError(t, env.DB.QueryRow(`SELECT state, end_reason FROM subscription_seats WHERE id = $1`, s3).Scan(&f3State, &f3Reason))
	assert.Equal(t, SeatStateLeft, f3State)
	assert.Equal(t, seatEndHolderSubscribed, f3Reason)

	// f4 accepts, then Reconcile changes Squadron to Supersonic (non-seat plan) -> plan_changed + Phantom grace.
	s4 := invitedSeat(t, env.Svc, payer, f4)
	require.Equal(t, http.StatusOK, accept(env.Svc, f4, s4).Code)
	env.Fake.mu.Lock()
	sub.Items.Data[0].Price.Metadata[PlanMetadataKey] = PlanSupersonic
	sub.Items.Data[0].Price.LookupKey = LookupKeySupersonicMonthly
	env.Fake.mu.Unlock()
	_, err = env.Svc.Reconcile(context.Background(), subID, "", "")
	require.NoError(t, err)
	var f4State, f4Reason string
	require.NoError(t, env.DB.QueryRow(`SELECT state, end_reason FROM subscription_seats WHERE id = $1`, s4).Scan(&f4State, &f4Reason))
	assert.Equal(t, SeatStateRevoked, f4State)
	assert.Equal(t, seatEndPlanChanged, f4Reason)

	// verifySeatPartiesLocked fails with errSeatPartiesChanged when party is not in locked map.
	tx, err := env.DB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, _, _ = otherPayer, f1, f2
	otherSubID := ""
	require.NoError(t, env.DB.QueryRow(`SELECT stripe_subscription_id FROM subscriptions WHERE user_id = $1`, otherPayer).Scan(&otherSubID))
	_ = invitedSeat(t, env.Svc, otherPayer, f1)
	assert.ErrorIs(t, verifySeatPartiesLocked(context.Background(), tx, otherSubID, otherPayer, map[uuid.UUID]bool{otherPayer: true}), errSeatPartiesChanged)
	_ = tx.Rollback()

	// checkoutTrialDays: non-Supersonic returns 0; < 1d clamps to 1; > 7d clamps to 7.
	dNon, err := env.Svc.checkoutTrialDays(context.Background(), f1, PlanWing, true)
	require.NoError(t, err)
	assert.Equal(t, int64(0), dNon)

	uShort := dbtest.CreateUser(t, env.DB)
	_, err = env.DB.Exec(`INSERT INTO user_conversion_graces (user_id, source_plan, grace_until) VALUES ($1, 'squadron4_mach1', $2)`, uShort, now.Add(2*time.Hour))
	require.NoError(t, err)
	dShort, err := env.Svc.checkoutTrialDays(context.Background(), uShort, PlanSupersonic, false)
	require.NoError(t, err)
	assert.Equal(t, int64(1), dShort)

	uLong := dbtest.CreateUser(t, env.DB)
	_, err = env.DB.Exec(`INSERT INTO user_conversion_graces (user_id, source_plan, grace_until) VALUES ($1, 'squadron4_mach1', $2)`, uLong, now.Add(10*24*time.Hour))
	require.NoError(t, err)
	dLong, err := env.Svc.checkoutTrialDays(context.Background(), uLong, PlanSupersonic, false)
	require.NoError(t, err)
	assert.Equal(t, int64(7), dLong)
}

func TestSquadron_AcceptGuardsAndShortTenureTrimAndDecline(t *testing.T) {
	env := newSeatEnv(t)
	env.Fake.seedCatalog()
	now := time.Now().UTC().Truncate(time.Second)
	env.Svc.now = func() time.Time { return now }

	// Squadron-8 (7 seats) downgraded to Squadron-4 (3 seats) with <14d tenure -> no grace.
	payer, subID, sub := env.squadronPayer(t, PlanSquadron8Mach1, LookupKeySquadron8Mach1Monthly)
	friends := make([]uuid.UUID, 5)
	for i := range friends {
		friends[i] = env.friend(t, payer)
	}
	for i := range 4 {
		sid := invitedSeat(t, env.Svc, payer, friends[i])
		require.Equal(t, http.StatusOK, accept(env.Svc, friends[i], sid).Code)
	}
	// Invite friends[4], decline it (204), then verify declining again returns 404.
	sDecline := invitedSeat(t, env.Svc, payer, friends[4])
	require.Equal(t, http.StatusNoContent, decline(env.Svc, friends[4], sDecline).Code)
	assert.Equal(t, http.StatusNotFound, decline(env.Svc, friends[4], sDecline).Code)

	// Reconcile downgrade to Squadron-4: newest active seat (<14d tenure) is trimmed with no grace.
	env.Fake.mu.Lock()
	sub.Items.Data[0].Price.Metadata[PlanMetadataKey] = PlanSquadron4Mach1
	sub.Items.Data[0].Price.LookupKey = LookupKeySquadron4Mach1Monthly
	env.Fake.mu.Unlock()
	_, err := env.Svc.Reconcile(context.Background(), subID, "", "")
	require.NoError(t, err)
	var graces int
	require.NoError(t, env.DB.QueryRow(`SELECT COUNT(*) FROM user_conversion_graces`).Scan(&graces))
	assert.Equal(t, 0, graces, "trimmed <14d seat must not receive grace")

	// checkSquadronAcceptRules returns 409 seat_capacity_full when active+leaving == capacity.
	var sq4SubRow uuid.UUID
	require.NoError(t, env.DB.QueryRow(`SELECT id FROM subscriptions WHERE stripe_subscription_id = $1`, subID).Scan(&sq4SubRow))
	tx, err := env.DB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	err = env.Svc.checkSquadronAcceptRules(context.Background(), tx, sq4SubRow, friends[4], PlanSquadron4Mach1)
	var refused *errSeatRefused
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, seatErrCapacityFull, refused.class)
	_ = tx.Rollback()

	// Accept when invitee has own live Stripe sub returns 409 own_subscription_active.
	subOwner, _, _ := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)
	befriend(t, env.DB, subOwner, friends[4])
	sOwn := invitedSeat(t, env.Svc, subOwner, friends[4])
	cusOwn := "cus_own_" + uuid.NewString()[:8]
	_, err = env.DB.Exec(`INSERT INTO subscriptions (user_id, tier, status, source, current_period_end, stripe_customer_id, stripe_subscription_id, plan)
		VALUES ($1, 'premium', 'active', 'stripe', $2, $3, $4, 'supersonic')`,
		friends[4], now.Add(30*24*time.Hour), cusOwn, "sub_own_"+uuid.NewString()[:8])
	require.NoError(t, err)
	wOwn := accept(env.Svc, friends[4], sOwn)
	assert.Equal(t, http.StatusConflict, wOwn.Code)
	assert.Contains(t, wOwn.Body.String(), seatErrOwnSub)

	// Reconcile on an active member who is also a Squadron payer without own sub? No, Reconcile when a user holds an active seat elsewhere and their own sub is NOT live (canceled) leaves the held seat untouched.
	payerNonSub, _, _ := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)
	var heldCheckOut seatOutcome
	tx2, err := env.DB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx2.Rollback() }()
	require.NoError(t, env.Svc.endHeldSeatIfSubscribed(context.Background(), tx2, &heldCheckOut, friends[0]))
	assert.Empty(t, heldCheckOut.changes)
	_ = payerNonSub
	_ = tx2.Rollback()

	// Error paths for SeatRevoke, SeatLeave, SeatInvite (non-payer / ineligible / bad body).
	noSeatUser := dbtest.CreateUser(t, env.DB)
	assert.Equal(t, http.StatusNotFound, revoke(env.Svc, noSeatUser).Code)
	assert.Equal(t, http.StatusNotFound, leave(env.Svc, noSeatUser).Code)
	assert.Equal(t, http.StatusConflict, invite(env.Svc, noSeatUser, friends[4], false).Code)
	assert.Equal(t, http.StatusNotFound, invite(env.Svc, payer, noSeatUser, false).Code)
}

type stubVersionedChanger struct{ err error }

func (s stubVersionedChanger) OnTierChange(context.Context, uuid.UUID, string, string) error {
	return s.err
}

func (s stubVersionedChanger) OnTierChangeVersioned(context.Context, uuid.UUID, string, string, int64) error {
	return s.err
}

type stubDropSeatNotifier struct{}

func (stubDropSeatNotifier) NotifySeat(context.Context, uuid.UUID, string, map[string]any) bool {
	return false
}

func TestSquadron_SeatErrorAndEdgeCoverage(t *testing.T) {
	env := newSeatEnv(t)
	now := time.Now().UTC()
	env.Svc.now = func() time.Time { return now }

	// 1. errSeatRefused.Error()
	assert.Equal(t, "billing: seat refused: "+seatErrOccupied, refuse(http.StatusConflict, seatErrOccupied).Error())

	// 2. Unauthenticated seatCaller guards (401) across all 6 seat handlers.
	callNoAuth := func(method, path string, body string, fn func(*gin.Context), params ...gin.Param) int {
		gin.SetMode(gin.TestMode)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		if body != "" {
			c.Request = httptest.NewRequest(method, path, strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")
		} else {
			c.Request = httptest.NewRequest(method, path, nil)
		}
		c.Params = params
		fn(c)
		return w.Code
	}
	validInviteBody := `{"user_id":"` + uuid.NewString() + `"}`
	assert.Equal(t, http.StatusUnauthorized, callNoAuth(http.MethodPost, "/billing/seat/invite", validInviteBody, env.Svc.SeatInvite))
	assert.Equal(t, http.StatusUnauthorized, callNoAuth(http.MethodDelete, "/billing/seat", "", env.Svc.SeatRevoke))
	assert.Equal(t, http.StatusUnauthorized, callNoAuth(http.MethodDelete, "/billing/seats/"+uuid.NewString(), "", env.Svc.SeatRevokeByID, gin.Param{Key: "seat_id", Value: uuid.NewString()}))
	assert.Equal(t, http.StatusUnauthorized, callNoAuth(http.MethodPost, "/billing/seat/leave", "", env.Svc.SeatLeave))
	assert.Equal(t, http.StatusUnauthorized, callNoAuth(http.MethodPost, "/billing/seat/accept", "", env.Svc.SeatAccept))
	assert.Equal(t, http.StatusUnauthorized, callNoAuth(http.MethodPost, "/billing/seat/decline", "", env.Svc.SeatDecline))

	// 3. SeatInvite invalid JSON (400) & SeatRevokeByID invalid/unknown UUID (404) & SeatDecline missing invite (404).
	payer, subID, _ := env.squadronPayer(t, PlanSquadron4Mach1, LookupKeySquadron4Mach1Monthly)
	f1 := env.friend(t, payer)
	gin.SetMode(gin.TestMode)
	{
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/billing/seat/invite", strings.NewReader("{bad"))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Set("user_id", payer.String())
		env.Svc.SeatInvite(c)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	}
	assert.Equal(t, http.StatusNotFound, revokeByID(env.Svc, payer, "not-a-uuid").Code)
	assert.Equal(t, http.StatusNotFound, revokeByID(env.Svc, payer, uuid.NewString()).Code)
	assert.Equal(t, http.StatusNotFound, decline(env.Svc, f1, uuid.NewString()).Code)
	assert.Equal(t, http.StatusNotFound, invite(env.Svc, payer, payer, false).Code)
	for _, fn := range []func(*gin.Context){env.Svc.SeatAccept, env.Svc.SeatDecline} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/billing/seat/x", strings.NewReader("{bad"))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Set("user_id", f1.String())
		fn(c)
		assert.Equal(t, http.StatusNotFound, w.Code)
	}

	// 4. Revoke pending Squadron invite via SeatRevokeByID (204) and verify revokeEndReason("", SeatStatePending).
	pendingSeatID := invitedSeat(t, env.Svc, payer, f1)
	assert.Equal(t, http.StatusNoContent, revokeByID(env.Svc, payer, pendingSeatID).Code)
	reason, ok := revokeEndReason("ended")
	assert.False(t, ok)
	assert.Empty(t, reason)

	// 5. Direct locked-tx edge guards: parentLive false, inviteLocked not-payer, readSeatParentPlanLocked/revokeSeatLocked/leaveSquadronLocked/endOpenSeatLocked/validateAcceptPreconditions missing rows.
	var sq4SubRow uuid.UUID
	require.NoError(t, env.DB.QueryRow(`SELECT id FROM subscriptions WHERE stripe_subscription_id = $1`, subID).Scan(&sq4SubRow))
	missingID := uuid.New()
	tx, err := env.DB.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	live, _, err := parentLive(context.Background(), tx, missingID, payer)
	require.NoError(t, err)
	assert.False(t, live)

	_, err = env.Svc.inviteLocked(context.Background(), tx, map[uuid.UUID]bool{payer: true, f1: true}, seatInviteOp{
		subRowID: missingID, payer: payer, invitee: f1,
	})
	var ref *errSeatRefused
	require.ErrorAs(t, err, &ref)
	assert.Equal(t, seatErrNotPayer, ref.class)

	_, err = readSeatParentPlanLocked(context.Background(), tx, missingID)
	require.ErrorAs(t, err, &ref)
	assert.Equal(t, seatErrNoSeat, ref.class)

	_, err = env.Svc.revokeSeatLocked(context.Background(), tx, missingID, payer, f1)
	require.ErrorAs(t, err, &ref)
	assert.Equal(t, seatErrNoSeat, ref.class)

	_, err = env.Svc.leaveSquadronLocked(context.Background(), tx, missingID, payer, f1)
	require.ErrorAs(t, err, &ref)
	assert.Equal(t, seatErrNoSeat, ref.class)

	_, err = env.Svc.endOpenSeatLocked(context.Background(), tx, missingID, payer, f1, func(string) (string, string, bool) { return "", "", false })
	require.ErrorAs(t, err, &ref)
	assert.Equal(t, seatErrNoSeat, ref.class)

	_, _, err = env.Svc.validateAcceptPreconditions(context.Background(), tx, map[uuid.UUID]bool{payer: false, f1: true}, missingID, payer, f1)
	require.ErrorAs(t, err, &ref)
	assert.Equal(t, seatErrInviteNotFound, ref.class)

	_, _, err = env.Svc.validateAcceptPreconditions(context.Background(), tx, map[uuid.UUID]bool{payer: true, f1: true}, missingID, payer, f1)
	require.ErrorAs(t, err, &ref)
	assert.Equal(t, seatErrInviteNotFound, ref.class)

	// Wing 30-day cooldown refusal via checkAcceptCooldownAndCap.
	wingPayer := dbtest.CreateUser(t, env.DB)
	wingSubRow := uuid.New()
	_, err = env.DB.Exec(`INSERT INTO subscriptions (id, user_id, tier, status, source, current_period_end, stripe_customer_id, stripe_subscription_id, plan)
		VALUES ($1, $2, 'premium', 'active', 'stripe', $3, $4, $5, $6)`,
		wingSubRow, wingPayer, now.Add(30*24*time.Hour), "cus_w_"+uuid.NewString()[:8], "sub_w_"+uuid.NewString()[:8], PlanWing)
	require.NoError(t, err)
	priorHolder := dbtest.CreateUser(t, env.DB)
	_, err = env.DB.Exec(`INSERT INTO subscription_seats (subscription_id, payer_user_id, holder_user_id, state, invite_expires_at, activated_at, ended_at, end_reason)
		VALUES ($1, $2, $3, 'revoked', $4, $5, $6, $7)`,
		wingSubRow, wingPayer, priorHolder, now.Add(7*24*time.Hour), now.Add(-2*24*time.Hour), now.Add(-24*time.Hour), seatEndPayerRevoked)
	require.NoError(t, err)
	err = env.Svc.checkAcceptCooldownAndCap(context.Background(), tx, wingSubRow, wingPayer, f1, PlanWing)
	require.ErrorAs(t, err, &ref)
	assert.Equal(t, seatErrCooldown, ref.class)

	// reconcileLiveSeats returns nil immediately when Plan is not valid.
	var recOut seatOutcome
	require.NoError(t, env.Svc.reconcileLiveSeats(context.Background(), tx, &recOut, reconcileSeatsParams{}, ""))
	_ = tx.Rollback()
	befriend(t, env.DB, wingPayer, f1)
	assert.Equal(t, http.StatusConflict, invite(env.Svc, wingPayer, f1, true).Code)

	// 6. Canceled context triggers seatFailed 503 non-refusal error branch.
	{
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		c.Request = httptest.NewRequest(http.MethodDelete, "/billing/seat", nil).WithContext(canceledCtx)
		c.Set("user_id", payer.String())
		env.Svc.SeatRevoke(c)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	}

	// 7. afterSeatCommit with VersionedTierChanger (error branch) and SeatNotifier returning false.
	origChanger := env.Svc.Changer
	origSeatNotif := env.Svc.Seats
	env.Svc.Changer = stubVersionedChanger{err: errors.New("push failed")}
	env.Svc.Seats = stubDropSeatNotifier{}
	env.Svc.afterSeatCommit(context.Background(), seatOutcome{
		tiers: []tierMove{{user: f1, before: entitlements.TierFree, after: entitlements.TierPremium, version: 1}},
		changes: []seatChange{{
			seatID: uuid.New(), payer: payer, holder: f1, state: SeatStateRevoked,
		}},
	})
	env.Svc.Changer = origChanger
	env.Svc.Seats = origSeatNotif

	// 8. drift.go expireLeavingSeats skips tier downgrade when holder holds another live premium sub.
	leavingHolder := env.friend(t, payer)
	sLeave := invitedSeat(t, env.Svc, payer, leavingHolder)
	require.Equal(t, http.StatusOK, accept(env.Svc, leavingHolder, sLeave).Code)
	require.Equal(t, http.StatusOK, leave(env.Svc, leavingHolder).Code)
	_, err = env.DB.Exec(`UPDATE subscription_seats SET leaving_at = $1 WHERE id = $2`, now.Add(-48*time.Hour), sLeave)
	require.NoError(t, err)
	_, err = env.DB.Exec(`INSERT INTO subscriptions (user_id, tier, status, source, current_period_end, stripe_customer_id, stripe_subscription_id, plan)
		VALUES ($1, 'premium', 'active', 'stripe', $2, $3, $4, 'supersonic')`,
		leavingHolder, now.Add(30*24*time.Hour), "cus_lh_"+uuid.NewString()[:8], "sub_lh_"+uuid.NewString()[:8])
	require.NoError(t, err)
	require.NoError(t, env.Svc.expireLeavingSeats(context.Background(), &DriftReport{}))

	// 9. Wing replace: true over an active seat past its 30d cooldown covers displaced-holder lock path.
	wingPayer2, _, _ := env.squadronPayer(t, PlanWing, LookupKeyWingMonthly)
	w1, w2 := env.friend(t, wingPayer2), env.friend(t, wingPayer2)
	sW1 := invitedSeat(t, env.Svc, wingPayer2, w1)
	require.Equal(t, http.StatusOK, accept(env.Svc, w1, sW1).Code)
	_, err = env.DB.Exec(`UPDATE subscription_seats SET activated_at = $1 WHERE id = $2`, now.Add(-31*24*time.Hour), sW1)
	require.NoError(t, err)
	assert.Equal(t, http.StatusCreated, invite(env.Svc, wingPayer2, w2, true).Code)

	// 10. revokeSeatLocked on an already-ended seat (state not open -> 404 seatErrNoSeat).
	withTx := func(fn func(tx *sql.Tx)) {
		t.Helper()
		txx, txErr := env.DB.BeginTx(context.Background(), nil)
		require.NoError(t, txErr)
		defer func() { _ = txx.Rollback() }()
		fn(txx)
	}
	withTx(func(txx *sql.Tx) {
		_, rErr := env.Svc.revokeSeatLocked(context.Background(), txx, uuid.MustParse(pendingSeatID), payer, f1)
		var rRef *errSeatRefused
		require.ErrorAs(t, rErr, &rRef)
		assert.Equal(t, seatErrNoSeat, rRef.class)
	})

	// 11. Canceled-context read/write error paths and <1d conversion grace clamp.
	shortGraceUser := dbtest.CreateUser(t, env.DB)
	graceUntil := time.Now().UTC().Add(10 * time.Minute)
	_, err = env.DB.Exec(`INSERT INTO user_conversion_graces (user_id, source_plan, grace_until) VALUES ($1, $2, $3)`,
		shortGraceUser, PlanSquadron4Mach1, graceUntil)
	require.NoError(t, err)
	env.Svc.now = func() time.Time { return graceUntil.Add(time.Minute) }
	clampedDays, err := env.Svc.checkoutTrialDays(context.Background(), shortGraceUser, PlanSupersonic, false)
	env.Svc.now = func() time.Time { return now }
	require.NoError(t, err)
	assert.Equal(t, int64(1), clampedDays)

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	{
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodDelete, "/billing/seats/"+pendingSeatID, nil).WithContext(canceledCtx)
		c.Params = gin.Params{{Key: "seat_id", Value: pendingSeatID}}
		c.Set("user_id", payer.String())
		env.Svc.SeatRevokeByID(c)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	}
	_, err = env.Svc.checkoutTrialDays(canceledCtx, f1, PlanSupersonic, false)
	require.Error(t, err)
	require.Error(t, env.Svc.expireLeavingSeats(canceledCtx, &DriftReport{}))

	withTx(func(txx *sql.Tx) {
		_, qErr := readSeatParentPlanLocked(canceledCtx, txx, missingID)
		require.Error(t, qErr)
	})
	withTx(func(txx *sql.Tx) {
		_, qErr := readOpenSeatsForUpdate(canceledCtx, txx, sq4SubRow)
		require.Error(t, qErr)
	})
	withTx(func(txx *sql.Tx) {
		_, qErr := env.Svc.leaveSquadronLocked(canceledCtx, txx, missingID, payer, f1)
		require.Error(t, qErr)
	})
	withTx(func(txx *sql.Tx) {
		require.Error(t, env.Svc.checkSquadronAcceptRules(canceledCtx, txx, sq4SubRow, f1, PlanSquadron4Mach1))
	})
	withTx(func(txx *sql.Tx) {
		_, _, qErr := parentLive(canceledCtx, txx, sq4SubRow, payer)
		require.Error(t, qErr)
	})
	withTx(func(txx *sql.Tx) {
		require.Error(t, grantConversionGraceTx(canceledCtx, txx, f1, PlanSquadron4Mach1, now.Add(7*24*time.Hour)))
	})
	withTx(func(txx *sql.Tx) {
		_, qErr := seatHoldersBefore(canceledCtx, txx, subID)
		require.Error(t, qErr)
	})
	withTx(func(txx *sql.Tx) {
		_, qErr := readOwnOpenSeats(canceledCtx, txx, subID)
		require.Error(t, qErr)
	})
	withTx(func(txx *sql.Tx) {
		var rOut seatOutcome
		require.Error(t, rolloverLeavingSeats(canceledCtx, txx, &rOut, subID))
	})
	withTx(func(txx *sql.Tx) {
		var rOut seatOutcome
		require.Error(t, env.Svc.endOwnSeats(canceledCtx, txx, &rOut, subID, payer, PlanSquadron4Mach1, seatEndPayerRevoked))
	})
	withTx(func(txx *sql.Tx) {
		_, _, qErr := env.Svc.validateAcceptPreconditions(canceledCtx, txx, map[uuid.UUID]bool{payer: true, f1: true}, missingID, payer, f1)
		require.Error(t, qErr)
	})
}
