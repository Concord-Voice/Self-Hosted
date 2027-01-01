package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLimitRedisKeys(t *testing.T) {
	db, rdb := loginFamilyCleanupStores(t)
	ctx := t.Context()
	user, gone := testdb.CreateUser(t, db).String(), uuid.NewString()
	set := func(key string, ttl time.Duration) string {
		require.NoError(t, rdb.Set(ctx, key, "1", ttl).Err())
		return key
	}
	seen := "last_seen:" + user
	require.NoError(t, rdb.Set(ctx, seen, time.Now().Add(-24*time.Hour).Unix(), 0).Err())
	old := "last_seen:" + testdb.CreateUser(t, db).String()
	require.NoError(t, rdb.Set(ctx, old, time.Now().Add(-presence.LastSeenTTL-time.Hour).Unix(), 0).Err())
	counter := set("ratelimit:user:"+user+":x", 0)
	running := set("auth_failures:ip:192.0.2.1", time.Minute)
	method := set("mfa_emailsms_enabled:"+user+":email", 0)
	disabled := set("user_disabled:"+user, 0)
	foreign := set("other-program:"+gone, 0)
	erased := []string{
		set("last_seen:"+gone, time.Hour),
		set("mfa_emailsms_enabled:"+gone+":email", 0),
		set("mfa_emailsms_enabled:"+gone+":sms", 0),
		"attach_orphaned_objects",
		old,
	}
	require.NoError(t, rdb.RPush(ctx, "attach_orphaned_objects", "attachments/x").Err())

	var logs bytes.Buffer
	limitRedisKeys(ctx, db, rdb, logger.NewWithWriter(&logs))

	assert.InDelta(t, presence.LastSeenTTL-24*time.Hour, rdb.TTL(ctx, seen).Val(), float64(time.Minute))
	assert.InDelta(t, lostRedisExpiry, rdb.TTL(ctx, counter).Val(), float64(time.Minute))
	assert.LessOrEqual(t, rdb.TTL(ctx, running).Val(), time.Minute)
	for _, key := range []string{method, disabled, foreign} {
		assert.Equal(t, time.Duration(-1), rdb.TTL(ctx, key).Val(), key)
	}
	assert.Zero(t, rdb.Exists(ctx, erased...).Val())
	assert.NotContains(t, logs.String(), "past its limit")
	assert.NotContains(t, logs.String(), user)
	assert.NotContains(t, logs.String(), gone)

	ended, cancel := context.WithCancel(ctx)
	cancel()
	limitRedisKeys(ended, db, rdb, logger.NewWithWriter(&logs))
	assert.Contains(t, logs.String(), "past its limit or unchecked")
}

// A writer that sets its limit just after the sweep saw the key keeps its own.
func TestLimitRedisKeysLeavesAWriterItsOwnLimit(t *testing.T) {
	db, rdb := loginFamilyCleanupStores(t)
	key := "ratelimit:user:" + uuid.NewString() + ":x"
	require.NoError(t, rdb.Set(t.Context(), key, "1", 0).Err())
	done := make(chan error, 1)
	time.AfterFunc(lostExpiryWait/2, func() { done <- rdb.ExpireNX(t.Context(), key, time.Minute).Err() })
	limitRedisKeys(t.Context(), db, rdb, logger.New("test"))
	require.NoError(t, <-done)
	assert.LessOrEqual(t, rdb.TTL(t.Context(), key).Val(), time.Minute)
}

func TestLimitRedisKeysKeepsAccountKeysWhenTheDatabaseFails(t *testing.T) {
	db, rdb := loginFamilyCleanupStores(t)
	key := "mfa_emailsms_enabled:" + uuid.NewString() + ":email"
	require.NoError(t, rdb.Set(t.Context(), key, "1", 0).Err())
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := deleteErasedAccountKeys(ended, db, rdb, []string{key})
	require.Error(t, err)
	assert.Equal(t, int64(1), rdb.Exists(t.Context(), key).Val())
}
