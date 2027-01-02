package subscriptions_test

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/subscriptions"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingTierChange is a subscriptions.TierChanger that captures OnTierChange
// calls so a test can assert the downgrade fired with the right (old, new)
// tiers, without a live Redis/WS.
type recordingTierChange struct {
	mu    sync.Mutex
	calls [][3]string // userID, old, new
}

func (r *recordingTierChange) OnTierChange(_ context.Context, userID uuid.UUID, oldTier, newTier string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, [3]string{userID.String(), oldTier, newTier})
	return nil
}

// newTestSweeper builds an ExpirySweeper wired to a recording notifier (no Redis).
func newTestSweeper(db *sql.DB, rec *recordingTierChange) *subscriptions.ExpirySweeper {
	return subscriptions.NewExpirySweeperWith(db, logger.New("test"), rec)
}

// insertSub inserts one premium code-sourced subscription with the given status
// and period end (parameterized — the timestamp is computed Go-side and bound as
// $3, never concatenated into SQL), returning its id.
func insertSub(t *testing.T, db *sql.DB, userID uuid.UUID, status string, periodEnd time.Time) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	require.NoError(t, db.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, status, source, current_period_end)
		VALUES ($1, 'premium', $2, 'code', $3)
		RETURNING id`, userID, status, periodEnd).Scan(&id))
	return id
}

func statusOf(t *testing.T, db *sql.DB, id uuid.UUID) string {
	t.Helper()
	var s string
	require.NoError(t, db.QueryRow(`SELECT status FROM subscriptions WHERE id = $1`, id).Scan(&s))
	return s
}

// TestSweep_ExpiresLapsedPremium: an active premium sub past its period end is
// flipped to 'expired' and fires a premium->free downgrade notification.
func TestSweep_ExpiresLapsedPremium(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	user := testhelpers.CreateUser(t, db)
	subID := insertSub(t, db, user, "active", time.Now().Add(-time.Hour))

	rec := &recordingTierChange{}
	n, err := newTestSweeper(db, rec).SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	assert.Equal(t, "expired", statusOf(t, db, subID), "lapsed sub must be flipped to expired")
	require.Len(t, rec.calls, 1)
	assert.Equal(t, [3]string{user.String(), "premium", "free"}, rec.calls[0],
		"expiry must notify premium->free (a downgrade)")
}

// TestSweep_LeavesValidPremium: a premium sub whose period end is in the future
// is NOT swept (no status change, no notification).
func TestSweep_LeavesValidPremium(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	user := testhelpers.CreateUser(t, db)
	subID := insertSub(t, db, user, "active", time.Now().Add(30*24*time.Hour))

	rec := &recordingTierChange{}
	n, err := newTestSweeper(db, rec).SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 0, n)
	assert.Equal(t, "active", statusOf(t, db, subID), "still-valid sub must stay active")
	assert.Empty(t, rec.calls)
}

// TestSweep_LeavesStripeSourced: a lapsed premium sub whose source is 'stripe'
// is NOT swept. Stripe subscription lifecycle is owned by the Stripe webhook
// path (#1306), whose renewal can lag the locally-stored current_period_end;
// expiring it here would fire a premium->free downgrade/disconnect before Stripe
// declared the subscription terminal. Only code-owned grants are the sweeper's
// responsibility.
func TestSweep_LeavesStripeSourced(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	user := testhelpers.CreateUser(t, db)
	var subID uuid.UUID
	require.NoError(t, db.QueryRow(`
		INSERT INTO subscriptions
		    (user_id, tier, status, source, stripe_customer_id, stripe_subscription_id, current_period_end)
		VALUES ($1, 'premium', 'active', 'stripe', $2, $3, $4)
		RETURNING id`,
		user, "cus_test_"+uuid.NewString(), "sub_test_"+uuid.NewString(), time.Now().Add(-time.Hour)).Scan(&subID))

	rec := &recordingTierChange{}
	n, err := newTestSweeper(db, rec).SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 0, n, "a stripe-sourced row is owned by the Stripe webhook path, not the sweep")
	assert.Equal(t, "active", statusOf(t, db, subID), "stripe row must stay live")
	assert.Empty(t, rec.calls, "no downgrade may be fired for a stripe-sourced row")
}

// TestSweep_CodeExpiryBesideLiveStripeRowIsNotADowngrade: since migration
// 000179 a user can hold a lapsed code row beside a live Stripe row. The sweep
// still expires the code row, but the post-expiry tier resolves through the
// live Stripe row, so the change it reports is premium->premium: not a
// downgrade, so no forced disconnect.
func TestSweep_CodeExpiryBesideLiveStripeRowIsNotADowngrade(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	user := testhelpers.CreateUser(t, db)
	codeID := insertSub(t, db, user, "active", time.Now().Add(-time.Hour))
	var stripeID uuid.UUID
	require.NoError(t, db.QueryRow(`
		INSERT INTO subscriptions
		    (user_id, tier, status, source, stripe_customer_id, stripe_subscription_id, current_period_end)
		VALUES ($1, 'premium', 'active', 'stripe', $2, $3, $4)
		RETURNING id`,
		user, "cus_test_"+uuid.NewString(), "sub_test_"+uuid.NewString(), time.Now().Add(30*24*time.Hour)).Scan(&stripeID))

	rec := &recordingTierChange{}
	n, err := newTestSweeper(db, rec).SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n, "only the lapsed code row is swept")

	assert.Equal(t, "expired", statusOf(t, db, codeID), "the lapsed code row is still expired")
	assert.Equal(t, "active", statusOf(t, db, stripeID), "the Stripe row is untouched")
	assert.Equal(t, entitlements.TierPremium, entitlements.ResolveTier(ctx, db, user.String()),
		"the live Stripe row keeps the user premium")
	require.Len(t, rec.calls, 1)
	assert.Equal(t, [3]string{user.String(), "premium", "premium"}, rec.calls[0],
		"the expiry reports premium->premium, not a downgrade")
	assert.False(t, entitlements.IsDowngrade(rec.calls[0][1], rec.calls[0][2]))
}

// TestSweep_IdempotentAcrossRuns: re-running the sweep (e.g. after a restart)
// does not re-expire or re-notify an already-expired subscription.
func TestSweep_IdempotentAcrossRuns(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	user := testhelpers.CreateUser(t, db)
	insertSub(t, db, user, "active", time.Now().Add(-time.Hour))

	rec := &recordingTierChange{}
	sweeper := newTestSweeper(db, rec)

	first, err := sweeper.SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, first)

	second, err := sweeper.SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 0, second, "second sweep must find nothing new")
	assert.Len(t, rec.calls, 1, "an already-expired sub must not be re-notified")
}

// fakeSessionNotifier is an entitlements.SessionNotifier that records the
// downgrade disconnect + entitlements_changed push, exercising the production
// NewExpirySweeper -> tierChangeAdapter -> entitlements.OnTierChange path against
// a real Redis-backed Cache (no live WS hub needed).
type fakeSessionNotifier struct {
	mu           sync.Mutex
	disconnected []uuid.UUID
	broadcasts   int
}

func (f *fakeSessionNotifier) DisconnectUserContext(_ context.Context, id uuid.UUID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disconnected = append(f.disconnected, id)
	return true
}

func (f *fakeSessionNotifier) BroadcastEntitlementsContext(_ context.Context, _ uuid.UUID, _ entitlements.EntitlementDTO) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broadcasts++
	return true
}

// TestSweep_ProductionPath_RealCacheAndNotifier drives the production
// constructor (NewExpirySweeper + tierChangeAdapter) through a real
// entitlements.OnTierChange over a real Redis Cache, asserting the downgrade
// both pushes and disconnects.
func TestSweep_ProductionPath_RealCacheAndNotifier(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()

	user := ts.CreateTestUser(t, "expiry_prod_path")
	uid := uuid.MustParse(user.ID)
	subID := insertSub(t, ts.DB, uid, "active", time.Now().Add(-time.Hour))

	cache := entitlements.NewCache(ts.Redis, ts.DB)
	notifier := &fakeSessionNotifier{}
	sweeper := subscriptions.NewExpirySweeper(ts.DB, logger.New("test"), cache, notifier)

	n, err := sweeper.SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, "expired", statusOf(t, ts.DB, subID))

	notifier.mu.Lock()
	defer notifier.mu.Unlock()
	assert.Equal(t, 1, notifier.broadcasts, "downgrade must push entitlements_changed")
	assert.Equal(t, []uuid.UUID{uid}, notifier.disconnected, "premium->free must force-disconnect")
}

// TestSweep_SelfHosted_NoSpuriousDowngrade is the SaaS production-path test's
// self-hosted twin: on a self-hosted instance every user is premium, so the
// post-flip tier resolves to premium (premium->premium). The row is still
// honestly expired and entitlements are still pushed, but the change is NOT a
// downgrade, so the user must NOT be force-disconnected (#2158 self-hosted). A
// DB-only resolve would have read free and wrongly kicked a premium user.
func TestSweep_SelfHosted_NoSpuriousDowngrade(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()

	user := ts.CreateTestUser(t, "expiry_selfhosted")
	uid := uuid.MustParse(user.ID)
	subID := insertSub(t, ts.DB, uid, "active", time.Now().Add(-time.Hour))

	cache := entitlements.NewCacheForInstance(ts.Redis, ts.DB, config.InstanceTypeSelfHosted)
	notifier := &fakeSessionNotifier{}
	sweeper := subscriptions.NewExpirySweeper(ts.DB, logger.New("test"), cache, notifier)

	n, err := sweeper.SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, "expired", statusOf(t, ts.DB, subID), "the row is still honestly expired")

	notifier.mu.Lock()
	defer notifier.mu.Unlock()
	assert.Equal(t, 1, notifier.broadcasts, "entitlements are still pushed on the change")
	assert.Empty(t, notifier.disconnected, "self-hosted stays premium: expiry must NOT force-disconnect")
}

// TestExpirySweepWorker_StartupSweepAndStop covers StartExpirySweepWorker: the
// once-at-startup sweep flips a pre-existing lapsed sub, and the worker stops
// cleanly on context cancellation.
func TestExpirySweepWorker_StartupSweepAndStop(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	user := ts.CreateTestUser(t, "expiry_worker")
	subID := insertSub(t, ts.DB, uuid.MustParse(user.ID), "active", time.Now().Add(-time.Hour))

	cache := entitlements.NewCache(ts.Redis, ts.DB)
	notifier := &fakeSessionNotifier{}

	// The first ticker cannot fire within this assertion window, so expiry proves
	// the worker's startup sweep rather than a later periodic sweep.
	subscriptions.StartExpirySweepWorker(ctx, ts.DB, logger.New("test"), cache, notifier, 10*time.Second)

	// The commit can be visible before notification completes.
	require.Eventually(t, func() bool {
		notifier.mu.Lock()
		defer notifier.mu.Unlock()
		return notifier.broadcasts >= 1
	}, 3*time.Second, 25*time.Millisecond, "startup sweep should broadcast the downgrade")
	require.Equal(t, "expired", statusOf(t, ts.DB, subID))

	cancel() // worker returns on ctx.Done
}

type failFirstTierChange struct {
	mu    sync.Mutex
	calls []uuid.UUID
}

func (f *failFirstTierChange) OnTierChange(_ context.Context, userID uuid.UUID, _, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, userID)
	if len(f.calls) == 1 {
		return errors.New("notify first row")
	}
	return nil
}

type postCommitObserver struct {
	db         *sql.DB
	subID      uuid.UUID
	userID     uuid.UUID
	sawStatus  string
	sawVersion int64
	sawChangeV int64
	scanErr    error
}

func (o *postCommitObserver) OnTierChange(_ context.Context, userID uuid.UUID, _, _ string) error {
	if err := o.db.QueryRow(`SELECT status FROM subscriptions WHERE id = $1`, o.subID).Scan(&o.sawStatus); err != nil {
		o.scanErr = err
		return err
	}
	if err := o.db.QueryRow(`SELECT entitlement_version FROM users WHERE id = $1`, userID).Scan(&o.sawVersion); err != nil {
		o.scanErr = err
		return err
	}
	return nil
}

func (o *postCommitObserver) OnTierChangeVersioned(ctx context.Context, userID uuid.UUID, oldTier, newTier string, changeVersion int64) error {
	o.sawChangeV = changeVersion
	return o.OnTierChange(ctx, userID, oldTier, newTier)
}

// TestSweep_NotifiesOnlyAfterCommit: ensures the DB flip and version bump
// are already committed and visible to independent readers before OnTierChangeVersioned
// (and NATS fan-out) fires.
func TestSweep_NotifiesOnlyAfterCommit(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	user := testhelpers.CreateUser(t, db)
	subID := insertSub(t, db, user, "active", time.Now().Add(-time.Hour))

	obs := &postCommitObserver{db: db, subID: subID, userID: user}
	sweeper := subscriptions.NewExpirySweeperWith(db, logger.New("test"), obs)
	n, err := sweeper.SweepExpired(context.Background())
	require.NoError(t, err)
	require.NoError(t, obs.scanErr)
	assert.Equal(t, 1, n)
	assert.Equal(t, "expired", obs.sawStatus)
	assert.GreaterOrEqual(t, obs.sawVersion, int64(1))
	assert.Equal(t, obs.sawVersion, obs.sawChangeV)
}

// TestSweep_PostCommitNotifyErrorLogsAndContinues: when post-commit notify
// errors, the committed expiry stands and the sweep continues without aborting.
func TestSweep_PostCommitNotifyErrorLogsAndContinues(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	firstUser := testhelpers.CreateUser(t, db)
	secondUser := testhelpers.CreateUser(t, db)
	firstSubID := insertSub(t, db, firstUser, "active", time.Now().Add(-time.Hour))
	secondSubID := insertSub(t, db, secondUser, "active", time.Now().Add(-time.Hour))

	notifier := &failFirstTierChange{}
	sweeper := subscriptions.NewExpirySweeperWith(db, logger.New("test"), notifier)
	n, err := sweeper.SweepExpired(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, "expired", statusOf(t, db, firstSubID))
	assert.Equal(t, "expired", statusOf(t, db, secondSubID))

	notifier.mu.Lock()
	defer notifier.mu.Unlock()
	assert.ElementsMatch(t, []uuid.UUID{firstUser, secondUser}, notifier.calls,
		"a notification failure for one committed expiry must not stop the next row")
}

// TestSweep_QueryErrorPropagates: a DB-level failure in the select surfaces as a
// sweep error (not a silent success), exercising the error-return branches.
func TestSweep_QueryErrorPropagates(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	cleanup() // close the pool so the sweep's SELECT fails deterministically

	sweeper := subscriptions.NewExpirySweeperWith(db, logger.New("test"), &recordingTierChange{})
	_, err := sweeper.SweepExpired(context.Background())
	require.Error(t, err, "a select failure must propagate, not be swallowed")
}

type recordingServerTierChange struct {
	mu    sync.Mutex
	calls [][3]string
}

func (r *recordingServerTierChange) OnServerTierChange(_ context.Context, serverID uuid.UUID, oldTier, newTier string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, [3]string{serverID.String(), oldTier, newTier})
	return nil
}

func TestExpirySweeper_DetachesCodeBoostSlotOnExpiry(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	user := testhelpers.CreateUser(t, db)
	var serverID uuid.UUID
	require.NoError(t, db.QueryRow(`
		INSERT INTO servers (name, owner_id)
		VALUES ('Expiry Boost Server', $1)
		RETURNING id`, user).Scan(&serverID))

	expiredAt := time.Now().Add(-time.Hour)
	var subID, slotID uuid.UUID
	require.NoError(t, db.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'code', $2)
		RETURNING id`, user, expiredAt).Scan(&subID))
	require.NoError(t, db.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
		VALUES ($1, $2, 'mach1', $3, NOW())
		RETURNING id`, subID, user, serverID).Scan(&slotID))
	var srvSubID uuid.UUID
	require.NoError(t, db.QueryRow(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'mach1', 'active', 'bundle_slot', $3, NOW() - INTERVAL '60 days', $4)
		RETURNING id`, serverID, user, slotID, expiredAt).Scan(&srvSubID))

	rec := &recordingTierChange{}
	srvRec := &recordingServerTierChange{}
	sweeper := newTestSweeper(db, rec)
	sweeper.SetServerTierChanger(srvRec)

	n, err := sweeper.SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, "expired", statusOf(t, db, subID))

	var assigned sql.NullString
	require.NoError(t, db.QueryRow(`SELECT assigned_server_id FROM bundle_boost_slots WHERE id = $1`, slotID).Scan(&assigned))
	assert.False(t, assigned.Valid)

	var srvSubStatus string
	var srvSubServer sql.NullString
	require.NoError(t, db.QueryRow(`SELECT status, server_id FROM server_subscriptions WHERE id = $1`, srvSubID).Scan(&srvSubStatus, &srvSubServer))
	assert.Equal(t, "canceled", srvSubStatus)
	assert.False(t, srvSubServer.Valid)

	require.Len(t, srvRec.calls, 1)
	assert.Equal(t, [3]string{serverID.String(), "mach1", "groundspeed"}, srvRec.calls[0])

	// Negative control: a live extended code subscription keeps its assigned slot untouched.
	user2 := testhelpers.CreateUser(t, db)
	var serverID2, subID2, slotID2 uuid.UUID
	require.NoError(t, db.QueryRow(`
		INSERT INTO servers (name, owner_id)
		VALUES ('Live Boost Server', $1)
		RETURNING id`, user2).Scan(&serverID2))
	require.NoError(t, db.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'code', $2)
		RETURNING id`, user2, time.Now().Add(30*24*time.Hour)).Scan(&subID2))
	require.NoError(t, db.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
		VALUES ($1, $2, 'mach1', $3, NOW())
		RETURNING id`, subID2, user2, serverID2).Scan(&slotID2))

	n, err = sweeper.SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 0, n)
	var assigned2 sql.NullString
	require.NoError(t, db.QueryRow(`SELECT assigned_server_id FROM bundle_boost_slots WHERE id = $1`, slotID2).Scan(&assigned2))
	assert.True(t, assigned2.Valid)
	assert.Equal(t, serverID2.String(), assigned2.String)
}

func TestExpirySweeper_SelfHostedSuppressesServerTierDowngradeNotification(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()

	user := ts.CreateTestUser(t, "expiry_sh_srv")
	userID := uuid.MustParse(user.ID)
	var serverID uuid.UUID
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO servers (name, owner_id)
		VALUES ('SelfHost Boost Server', $1)
		RETURNING id`, userID).Scan(&serverID))

	expiredAt := time.Now().Add(-time.Hour)
	var subID, slotID uuid.UUID
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'code', $2)
		RETURNING id`, userID, expiredAt).Scan(&subID))
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
		VALUES ($1, $2, 'mach2', $3, NOW())
		RETURNING id`, subID, userID, serverID).Scan(&slotID))
	_, err := ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'mach2', 'active', 'bundle_slot', $3, NOW() - INTERVAL '60 days', $4)`, serverID, userID, slotID, expiredAt)
	require.NoError(t, err)

	cache := entitlements.NewCacheForInstance(ts.Redis, ts.DB, config.InstanceTypeSelfHosted)
	notifier := &fakeSessionNotifier{}
	srvRec := &recordingServerTierChange{}
	sweeper := subscriptions.NewExpirySweeper(ts.DB, logger.New("test"), cache, notifier)
	sweeper.SetServerTierChanger(srvRec)

	n, err := sweeper.SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Equal(t, "expired", statusOf(t, ts.DB, subID))
	assert.Empty(t, srvRec.calls, "self-hosted mode must suppress server-tier downgrade notifications")

	var assigned sql.NullString
	require.NoError(t, ts.DB.QueryRow(`SELECT assigned_server_id FROM bundle_boost_slots WHERE id = $1`, slotID).Scan(&assigned))
	assert.False(t, assigned.Valid)
}

type fakeServerTierNotifier struct {
	mu    sync.Mutex
	calls [][3]string
}

func (f *fakeServerTierNotifier) BroadcastServerTierChangedContext(_ context.Context, serverID uuid.UUID, oldTier, newTier string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, [3]string{serverID.String(), oldTier, newTier})
	return true
}

func TestStartExpirySweepWorkerWithServer_DetachesSlotAndStartsVanityGrace(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	user := ts.CreateTestUser(t, "expiry_srv_worker")
	userID := uuid.MustParse(user.ID)
	var serverID uuid.UUID
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO servers (name, owner_id)
		VALUES ('Worker Boost Server', $1)
		RETURNING id`, userID).Scan(&serverID))

	expiredAt := time.Now().Add(-time.Hour)
	var subID, slotID uuid.UUID
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach1', 'active', 'code', $2)
		RETURNING id`, userID, expiredAt).Scan(&subID))
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
		VALUES ($1, $2, 'mach2', $3, NOW())
		RETURNING id`, subID, userID, serverID).Scan(&slotID))
	_, err := ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'mach2', 'active', 'bundle_slot', $3, NOW() - INTERVAL '60 days', $4)`, serverID, userID, slotID, expiredAt)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`
		INSERT INTO server_vanity_invites (server_id, slug)
		VALUES ($1, 'worker-boost-vanity')`, serverID)
	require.NoError(t, err)

	cache := entitlements.NewCache(ts.Redis, ts.DB)
	srvCache := entitlements.NewServerCache(ts.Redis, ts.DB)
	notifier := &fakeSessionNotifier{}
	srvNotifier := &fakeServerTierNotifier{}

	subscriptions.StartExpirySweepWorkerWithServer(ctx, ts.DB, logger.New("test"), cache, notifier, subscriptions.ServerExpiryDeps{
		Cache:    srvCache,
		Notifier: srvNotifier,
	}, 20*time.Millisecond)

	require.Eventually(t, func() bool {
		return statusOf(t, ts.DB, subID) == "expired"
	}, 2*time.Second, 20*time.Millisecond)

	var graceSet bool
	require.NoError(t, ts.DB.QueryRow(`SELECT grace_expires_at IS NOT NULL FROM server_vanity_invites WHERE server_id = $1`, serverID).Scan(&graceSet))
	assert.True(t, graceSet, "vanity invite grace period must start after boost expiry")

	require.Eventually(t, func() bool {
		srvNotifier.mu.Lock()
		defer srvNotifier.mu.Unlock()
		return len(srvNotifier.calls) == 1 && srvNotifier.calls[0] == [3]string{serverID.String(), "mach2", "groundspeed"}
	}, 2*time.Second, 20*time.Millisecond)
}

func TestExpirySweeper_PermanentCodeBoostSlotIsNeverSwept(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	ctx := context.Background()

	user := ts.CreateTestUser(t, "expiry_perm_mach3")
	userID := uuid.MustParse(user.ID)
	var serverID uuid.UUID
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO servers (name, owner_id)
		VALUES ('Permanent Boost Server', $1)
		RETURNING id`, userID).Scan(&serverID))

	var subID, slotID uuid.UUID
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO subscriptions (user_id, tier, plan, status, source, current_period_end)
		VALUES ($1, 'premium', 'hypersonic_mach3', 'active', 'code', NULL)
		RETURNING id`, userID).Scan(&subID))
	require.NoError(t, ts.DB.QueryRow(`
		INSERT INTO bundle_boost_slots (subscription_id, owner_user_id, tier, assigned_server_id, assigned_at)
		VALUES ($1, $2, 'mach3', $3, NOW())
		RETURNING id`, subID, userID, serverID).Scan(&slotID))
	_, err := ts.DB.Exec(`
		INSERT INTO server_subscriptions (server_id, payer_user_id, tier, status, source, bundle_slot_id, current_period_start, current_period_end)
		VALUES ($1, $2, 'mach3', 'active', 'bundle_slot', $3, NOW(), NULL)`, serverID, userID, slotID)
	require.NoError(t, err)

	changer := &recordingTierChange{}
	sweeper := subscriptions.NewExpirySweeperWith(ts.DB, logger.New("test"), changer)
	swept, err := sweeper.SweepExpired(ctx)
	require.NoError(t, err)
	assert.Equal(t, 0, swept)
	assert.Equal(t, "active", statusOf(t, ts.DB, subID))
	assert.Empty(t, changer.calls)

	var assigned sql.NullString
	require.NoError(t, ts.DB.QueryRow(`SELECT assigned_server_id::text FROM bundle_boost_slots WHERE id = $1`, slotID).Scan(&assigned))
	assert.True(t, assigned.Valid)
	assert.Equal(t, serverID.String(), assigned.String)

	var srvStatus string
	require.NoError(t, ts.DB.QueryRow(`SELECT status FROM server_subscriptions WHERE bundle_slot_id = $1 AND source = 'bundle_slot'`, slotID).Scan(&srvStatus))
	assert.Equal(t, "active", srvStatus)
}
