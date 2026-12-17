package channels

import (
	"context"
	"database/sql"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func budgetTestHandler(t *testing.T) (*Handler, *redis.Client, string) {
	t.Helper()
	client := redistest.Client(t)
	return &Handler{redis: client, log: logger.New("test")}, client, "ratelimit:dm_rotate:" + uuid.NewString()
}

func budgetCount(t *testing.T, client *redis.Client, key string) int {
	t.Helper()
	n, err := client.Get(context.Background(), key).Int()
	if err == redis.Nil {
		return 0
	}
	require.NoError(t, err)
	return n
}

func TestReserveDMRotateBudget_MissingKeyReservesAndArmsWindow(t *testing.T) {
	h, client, key := budgetTestHandler(t)
	r := h.reserveDMRotateBudget(context.Background(), key)
	assert.Equal(t, dmRotationBudgetReserved, r.status)
	assert.NoError(t, r.unfencedRotationErr())
	assert.Equal(t, 1, budgetCount(t, client, key))
	ttl, err := client.TTL(context.Background(), key).Result()
	require.NoError(t, err)
	assert.Greater(t, ttl, dmRotateWindow-time.Minute)
}

func TestReserveDMRotateBudget_TakesTheLastSlot(t *testing.T) {
	h, client, key := budgetTestHandler(t)
	require.NoError(t, client.Set(context.Background(), key, dmRotateLimit-1, dmRotateWindow).Err())
	r := h.reserveDMRotateBudget(context.Background(), key)
	assert.Equal(t, dmRotationBudgetReserved, r.status)
	assert.Equal(t, dmRotateLimit, budgetCount(t, client, key))
}

func TestReserveDMRotateBudget_ExhaustedLeavesCount(t *testing.T) {
	h, client, key := budgetTestHandler(t)
	require.NoError(t, client.Set(context.Background(), key, dmRotateLimit, time.Hour).Err())
	r := h.reserveDMRotateBudget(context.Background(), key)
	assert.Equal(t, dmRotationBudgetExhausted, r.status)
	assert.ErrorIs(t, r.unfencedRotationErr(), errDMRotationBudgetExhausted)
	assert.Greater(t, r.retryAfter, time.Duration(0))
	assert.Equal(t, dmRotateLimit, budgetCount(t, client, key))
}

func TestReserveDMRotateBudget_ExhaustedWithoutTTLRearmsWindow(t *testing.T) {
	h, client, key := budgetTestHandler(t)
	require.NoError(t, client.Set(context.Background(), key, dmRotateLimit, 0).Err())
	r := h.reserveDMRotateBudget(context.Background(), key)
	assert.Equal(t, dmRotationBudgetExhausted, r.status)
	assert.Greater(t, r.retryAfter, time.Duration(0))
	ttl, err := client.TTL(context.Background(), key).Result()
	require.NoError(t, err)
	assert.Greater(t, ttl, time.Duration(0))
	assert.Equal(t, dmRotateLimit, budgetCount(t, client, key))
}

func TestReserveDMRotateBudget_ConcurrentReservationsTakeOneLastSlot(t *testing.T) {
	h, client, key := budgetTestHandler(t)
	require.NoError(t, client.Set(context.Background(), key, dmRotateLimit-1, dmRotateWindow).Err())
	var wg sync.WaitGroup
	var mu sync.Mutex
	reserved := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if h.reserveDMRotateBudget(context.Background(), key).status == dmRotationBudgetReserved {
				mu.Lock()
				reserved++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, 1, reserved)
	assert.Equal(t, dmRotateLimit, budgetCount(t, client, key))
}

func TestReserveDMRotateBudget_ReleaseRestoresAndNeverGoesNegative(t *testing.T) {
	h, client, key := budgetTestHandler(t)
	require.NoError(t, client.Set(context.Background(), key, 4, dmRotateWindow).Err())
	r := h.reserveDMRotateBudget(context.Background(), key)
	require.Equal(t, 5, budgetCount(t, client, key))
	h.releaseDMRotateBudget(r)
	assert.Equal(t, 4, budgetCount(t, client, key))

	require.NoError(t, client.Set(context.Background(), key, 0, dmRotateWindow).Err())
	h.releaseDMRotateBudget(r)
	assert.Equal(t, 0, budgetCount(t, client, key))

	// Releasing anything other than a reservation is a no-op.
	require.NoError(t, client.Set(context.Background(), key, 3, dmRotateWindow).Err())
	h.releaseDMRotateBudget(dmRotationBudgetReservation{status: dmRotationBudgetExhausted, key: key})
	h.releaseDMRotateBudget(dmRotationBudgetReservation{})
	assert.Equal(t, 3, budgetCount(t, client, key))
}

// A reservation taken just before its window ends must not refund the next
// window's counter, or a committed rotation there loses its charge.
func TestReleaseDMRotateBudget_StaleWindowRefundsNothing(t *testing.T) {
	h, client, key := budgetTestHandler(t)
	ctx := context.Background()
	stale := h.reserveDMRotateBudget(ctx, key)
	require.Equal(t, dmRotationBudgetReserved, stale.status)

	// The window ends (the counter key expires) and a new request opens the
	// next window and keeps its slot.
	require.NoError(t, client.Del(ctx, key).Err())
	current := h.reserveDMRotateBudget(ctx, key)
	require.Equal(t, dmRotationBudgetReserved, current.status)
	require.Equal(t, 1, budgetCount(t, client, key))

	h.releaseDMRotateBudget(stale)
	assert.Equal(t, 1, budgetCount(t, client, key), "a stale reservation must not refund the next window")

	// Positive control: the current window's own reservation still refunds.
	h.releaseDMRotateBudget(current)
	assert.Equal(t, 0, budgetCount(t, client, key))
}

func TestReserveDMRotateBudget_UnavailableRedis(t *testing.T) {
	closed := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 50 * time.Millisecond})
	t.Cleanup(func() { assert.NoError(t, closed.Close()) })
	h := &Handler{redis: closed, log: logger.New("test")}
	r := h.reserveDMRotateBudget(context.Background(), "ratelimit:dm_rotate:"+uuid.NewString())
	assert.Equal(t, dmRotationBudgetUnavailable, r.status)
	assert.ErrorIs(t, r.unfencedRotationErr(), errDMRotationBudgetUnavailable)

	nilClient := &Handler{log: logger.New("test")}
	r = nilClient.reserveDMRotateBudget(context.Background(), "ratelimit:dm_rotate:"+uuid.NewString())
	assert.Equal(t, dmRotationBudgetUnavailable, r.status)
}

// budgetFixture is a group DM created by owner with member, both at epoch 1.
type budgetFixture struct {
	h             *Handler
	db            *sql.DB
	conv          string
	owner, member string
}

func newBudgetFixture(t *testing.T) budgetFixture {
	t.Helper()
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, member := dbtest.CreateUser(t, db).String(), dbtest.CreateUser(t, db).String()
	conv := uuid.NewString()
	_, err := db.Exec(`INSERT INTO dm_conversations (id, is_group, created_by) VALUES ($1, true, $2)`, conv, owner)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)`, conv, owner, member)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_channel_keys (conversation_id, user_id, wrapped_key, key_version)
		VALUES ($1, $2, 'w', 1), ($1, $3, 'w', 1)`, conv, owner, member)
	require.NoError(t, err)
	seedPublicKeys(t, db, owner, member)
	return budgetFixture{h: &Handler{db: db, log: logger.New("test")}, db: db, conv: conv, owner: owner, member: member}
}

func (f budgetFixture) wraps(users ...string) map[string]string {
	out := make(map[string]string, len(users))
	for _, u := range users {
		out[u] = "wrapped-" + u
	}
	return out
}

func (f budgetFixture) versions(t *testing.T, user string) []int {
	t.Helper()
	rows, err := f.db.Query(`SELECT key_version FROM dm_channel_keys WHERE conversation_id = $1 AND user_id = $2 ORDER BY key_version`, f.conv, user)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []int
	for rows.Next() {
		var v int
		require.NoError(t, rows.Scan(&v))
		out = append(out, v)
	}
	require.NoError(t, rows.Err())
	return out
}

func TestDistributeDMKeys_ZeroValueReservationFailsClosed(t *testing.T) {
	f := newBudgetFixture(t)
	two := 2
	_, err := f.h.distributeDMKeys(context.Background(), f.owner, "", f.conv,
		f.wraps(f.owner, f.member), versionsAt(1, f.owner, f.member), dmRotationRequest{explicitVersion: &two})
	require.ErrorIs(t, err, errDMRotationBudgetUnavailable)
	assert.Equal(t, []int{1}, f.versions(t, f.owner))
	var ledger int
	require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM dm_key_revocations WHERE conversation_id = $1`, f.conv).Scan(&ledger))
	assert.Zero(t, ledger)
}

// A Redis fault leaves the reservation unavailable. An unfenced claim then
// fails closed, while a fenced claim and a current-epoch rewrap never read
// the budget.
func TestDMRotationBudget_UnfencedFailsClosedOnRedisFault(t *testing.T) {
	f := newBudgetFixture(t)
	unavailable := dmRotationBudgetReservation{status: dmRotationBudgetUnavailable}
	exhausted := dmRotationBudgetReservation{status: dmRotationBudgetExhausted, retryAfter: time.Hour}
	ctx := context.Background()
	two, one := 2, 1

	_, err := f.h.distributeDMKeys(ctx, f.owner, "", f.conv, f.wraps(f.owner, f.member), versionsAt(1, f.owner, f.member), dmRotationRequest{explicitVersion: &two, budget: unavailable})
	require.ErrorIs(t, err, errDMRotationBudgetUnavailable)
	_, err = f.h.distributeDMKeys(ctx, f.owner, "", f.conv, f.wraps(f.owner, f.member), versionsAt(1, f.owner, f.member), dmRotationRequest{explicitVersion: &two, budget: exhausted})
	var exhaustedErr *dmRotationBudgetExhaustedError
	require.ErrorAs(t, err, &exhaustedErr)
	assert.Equal(t, time.Hour, exhaustedErr.retryAfter)
	assert.Equal(t, []int{1}, f.versions(t, f.owner))

	// A current-epoch rewrap for a participant without a wrap.
	late := dbtest.CreateUser(t, f.db).String()
	seedPublicKeys(t, f.db, late)
	_, err = f.db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`, f.conv, late)
	require.NoError(t, err)
	outcome, err := f.h.distributeDMKeys(ctx, f.member, "", f.conv, f.wraps(late), versionsAt(1, late), dmRotationRequest{explicitVersion: &one, budget: unavailable})
	require.NoError(t, err)
	assert.False(t, outcome.unfencedRotation)
	assert.Equal(t, []int{1}, f.versions(t, late))

	// A fenced successor, claimed by a non-admin member.
	_, err = f.db.Exec(`INSERT INTO dm_key_revocations (conversation_id, revoked_epoch, successor_epoch, reason)
		VALUES ($1, 1, 2, 'scheduled_rotation')`, f.conv)
	require.NoError(t, err)
	outcome, err = f.h.distributeDMKeys(ctx, f.member, "", f.conv, f.wraps(f.owner, f.member, late), versionsAt(1, f.owner, f.member, late), dmRotationRequest{explicitVersion: &two, budget: unavailable})
	require.NoError(t, err)
	assert.False(t, outcome.unfencedRotation)
	assert.Equal(t, []int{1, 2}, f.versions(t, f.member))
}

func TestDMRotationErrorsMapToStatus(t *testing.T) {
	status, _, known := keyDistributionErrorResponse(errDMRotationNotAuthorized)
	assert.True(t, known)
	assert.Equal(t, http.StatusForbidden, status)
	status, body, known := keyDistributionErrorResponse(errDMRotationBudgetUnavailable)
	assert.True(t, known)
	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Equal(t, gin.H{"error": errMsgRotationTemporarilyUnavailable}, body)
}

func TestReserveDMRotateBudget_ZeroValueFailsClosed(t *testing.T) {
	var r dmRotationBudgetReservation
	assert.Equal(t, dmRotationBudgetNotReserved, r.status)
	assert.ErrorIs(t, r.unfencedRotationErr(), errDMRotationBudgetUnavailable)
}
