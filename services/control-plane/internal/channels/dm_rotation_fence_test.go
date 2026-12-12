package channels

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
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
	assert.True(t, r.allowsUnfencedRotation())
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
	assert.False(t, r.allowsUnfencedRotation())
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

func TestReserveDMRotateBudget_UnavailableRedis(t *testing.T) {
	closed := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 50 * time.Millisecond})
	t.Cleanup(func() { assert.NoError(t, closed.Close()) })
	h := &Handler{redis: closed, log: logger.New("test")}
	r := h.reserveDMRotateBudget(context.Background(), "ratelimit:dm_rotate:"+uuid.NewString())
	assert.Equal(t, dmRotationBudgetUnavailable, r.status)
	assert.False(t, r.allowsUnfencedRotation())

	nilClient := &Handler{log: logger.New("test")}
	r = nilClient.reserveDMRotateBudget(context.Background(), "ratelimit:dm_rotate:"+uuid.NewString())
	assert.Equal(t, dmRotationBudgetUnavailable, r.status)
}

func TestReserveDMRotateBudget_ZeroValueFailsClosed(t *testing.T) {
	var r dmRotationBudgetReservation
	assert.Equal(t, dmRotationBudgetNotReserved, r.status)
	assert.False(t, r.allowsUnfencedRotation())
	assert.ErrorIs(t, r.unfencedRotationErr(), errDMRotationBudgetUnavailable)
}
