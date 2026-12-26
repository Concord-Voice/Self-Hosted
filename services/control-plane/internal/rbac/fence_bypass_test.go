package rbac

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestCacheBypass_ExpiryAndOverflow(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	b := newCacheBypass()
	b.now = func() time.Time { return now }

	b.markServer("srv-1", now.Add(5*time.Minute+30*time.Second))
	assert.True(t, b.active("srv-1", "u-1", now))
	assert.False(t, b.active("srv-2", "u-1", now))
	assert.False(t, b.active("srv-1", "u-1", now.Add(5*time.Minute+31*time.Second)))

	b.markUser("u-1", now.Add(time.Minute))
	assert.True(t, b.active("srv-99", "u-1", now))
	assert.False(t, b.active("srv-99", "u-1", now.Add(2*time.Minute)))

	// Overflow past cacheBypassMaxScopes engages global bypass.
	for i := 0; i < cacheBypassMaxScopes+1; i++ {
		b.markUser(fmt.Sprintf("user-%d", i), now.Add(10*time.Minute))
	}
	assert.True(t, b.active("any-srv", "any-user", now.Add(5*time.Minute)))
	assert.False(t, b.active("any-srv", "any-user", now.Add(11*time.Minute)))
}

func TestPublishPermissionInputChange_TotalBumpFailureEngagesBypassAndLogs(t *testing.T) {
	// Closed port forces bump, retry, and fallback to all fail immediately.
	rdb := redis.NewClient(&redis.Options{
		Addr:        "127.0.0.1:1",
		DialTimeout: 50 * time.Millisecond,
		ReadTimeout: 50 * time.Millisecond,
		MaxRetries:  0,
	})
	t.Cleanup(func() { _ = rdb.Close() })

	var buf bytes.Buffer
	log := logger.NewWithWriter(&buf)
	r := NewResolver(nil, NewPermissionCache(rdb), log)

	err := r.PublishPermissionInputChange(context.Background(), ServerPermissionChange("11111111-1111-1111-1111-111111111111"))
	require.Error(t, err)
	assert.True(t, r.isBypassed("11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"))
	assert.Contains(t, buf.String(), failureClassPermGenBumpFailed)
}
