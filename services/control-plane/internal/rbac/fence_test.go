package rbac

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/permgen"
)

func newFenceTestCache(t *testing.T) (*PermissionCache, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return NewPermissionCache(rdb), mr
}

func TestPublishPermissionInputChange_ServerAndUser(t *testing.T) {
	ctx := context.Background()
	cache, mr := newFenceTestCache(t)
	r := NewResolver(nil, cache, nil)

	const srv = "11111111-1111-1111-1111-111111111111"
	const usr = "22222222-2222-2222-2222-222222222222"

	require.NoError(t, mr.Set(permgen.UserKey(usr), "u1"))
	require.NoError(t, mr.Set(permgen.ServerKey(srv), "s1"))
	require.NoError(t, cache.Set(ctx, srv, usr, "", PermSendMessages, GenTags{User: "u1", Server: "s1"}))

	// Server bump misses old entry.
	require.NoError(t, r.PublishPermissionInputChange(ctx, ServerPermissionChange(srv)))
	_, ok, _ := cache.Get(ctx, srv, usr, "")
	assert.False(t, ok)

	// Re-cache under new server generation, then bump user on an already-cancelled context.
	tags := cache.Generations(ctx, srv, usr)
	require.NoError(t, cache.Set(ctx, srv, usr, "", PermSendMessages, tags))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	require.NoError(t, r.PublishPermissionInputChange(cancelled, UserPermissionChange(srv, usr, usr, "")))
	_, ok, _ = cache.Get(ctx, srv, usr, "")
	assert.False(t, ok)
}

func TestPublishPermissionInputChange_NilCacheIsNoop(t *testing.T) {
	r := NewResolver(nil, nil, nil)
	assert.NoError(t, r.PublishPermissionInputChange(context.Background(), ServerPermissionChange("s")))
	assert.NoError(t, r.PublishPermissionInputChange(context.Background(), UserPermissionChange("s", "u")))
}
