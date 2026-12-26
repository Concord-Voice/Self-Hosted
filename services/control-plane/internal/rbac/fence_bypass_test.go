package rbac

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCacheBypass_NilAndEmptyScopes(t *testing.T) {
	var nilBypass *cacheBypass
	now := time.Now()
	nilBypass.markServer("srv", now.Add(time.Minute))
	nilBypass.markUser("usr", now.Add(time.Minute))
	assert.False(t, nilBypass.active("srv", "usr", now))

	b := newCacheBypass()
	b.markServer("", now.Add(time.Minute))
	b.markUser("", now.Add(time.Minute))
	assert.Empty(t, b.servers)
	assert.Empty(t, b.users)
}

func TestCacheBypass_MarkExtendExpireAndOverflow(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	b := newCacheBypass()
	b.now = func() time.Time { return now }

	b.markServer("srv-1", now.Add(time.Minute))
	b.markServer("srv-1", now.Add(3*time.Minute))
	assert.True(t, b.active("srv-1", "usr-other", now.Add(2*time.Minute)))
	assert.False(t, b.active("srv-1", "usr-other", now.Add(4*time.Minute)))

	b.markUser("usr-1", now.Add(time.Minute))
	assert.True(t, b.active("srv-other", "usr-1", now.Add(30*time.Second)))
	assert.False(t, b.active("srv-other", "usr-1", now.Add(2*time.Minute)))

	// Fill past cacheBypassMaxScopes to trigger global overflow and map clearing.
	for i := 0; i < cacheBypassMaxScopes; i++ {
		b.markServer(fmt.Sprintf("srv-%d", i), now.Add(2*time.Minute))
	}
	b.markUser("usr-overflow", now.Add(5*time.Minute))
	assert.True(t, b.active("any-srv", "any-usr", now.Add(4*time.Minute)))
	assert.False(t, b.active("any-srv", "any-usr", now.Add(6*time.Minute)))
	assert.Empty(t, b.servers)
	assert.Empty(t, b.users)
}

func TestResolver_BypassHelpers(t *testing.T) {
	r := &Resolver{}
	assert.False(t, r.isBypassed("srv-1", "usr-1"))
	assert.Equal(t, 5*time.Minute+cacheBypassSafetyMargin, r.bypassDuration())

	r.cache = &PermissionCache{ttl: 2 * time.Minute}
	assert.Equal(t, 2*time.Minute+cacheBypassSafetyMargin, r.bypassDuration())

	r.engageServerBypass("srv-1", errors.New("boom"))
	assert.True(t, r.isBypassed("srv-1", "usr-other"))
	assert.False(t, r.isBypassed("srv-other", "usr-other"))

	r.engageUserBypass("usr-2", errors.New("boom"))
	assert.True(t, r.isBypassed("srv-other", "usr-2"))
}
