package entitlements

import (
	"context"
	"errors"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A failure to make a new fill generation must still drop the cached tier, so
// a downgraded user does not keep a premium tier until the TTL expires.
func TestInvalidate_GenerationFailureStillDropsCachedTier(t *testing.T) {
	seedErr := errors.New("entropy unavailable")
	orig := newUserTierGeneration
	newUserTierGeneration = func() (string, error) { return "", seedErr }
	t.Cleanup(func() { newUserTierGeneration = orig })

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	const userID = "11111111-2222-3333-4444-555555555555"
	c := NewCache(rdb, nil)
	require.NoError(t, c.SetTier(context.Background(), userID, "premium"))

	err := c.Invalidate(context.Background(), userID)

	require.ErrorIs(t, err, seedErr)
	assert.False(t, mr.Exists(c.key(userID)), "cached tier must be dropped")
}
