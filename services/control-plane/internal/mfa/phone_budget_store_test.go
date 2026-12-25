package mfa

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestPhoneBudgetStoreRefusalDoesNotChargeOtherKeys(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	operations := &PhoneOperations{limits: rdb}
	ctx := context.Background()
	prefix := "mfa:{phone-budget}:send:"
	require.NoError(t, rdb.Set(ctx, prefix+"account:user-a", phoneOperationMaxSends, 0).Err())
	err := operations.charge(ctx, "send", "user-a", "destination-a")
	require.ErrorIs(t, err, ErrPhoneMFACooldown)
	_, err = rdb.Get(ctx, prefix+"destination:destination-a").Result()
	require.ErrorIs(t, err, redis.Nil)
}

func TestPhoneBudgetCountsOneIPv6NetworkAsOneSource(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { require.NoError(t, rdb.Close()) })
	operations := &PhoneOperations{limits: rdb}
	send := func(ip, id string) error {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
		c.Request.RemoteAddr = net.JoinHostPort(ip, "4000")
		PhoneRequestSource(c)
		return operations.charge(c.Request.Context(), "send", "user-"+id, "destination-"+id)
	}
	for _, id := range []string{"1", "2", "3"} {
		require.NoError(t, send("2001:db8:5:6::"+id, id))
	}
	require.ErrorIs(t, send("2001:db8:5:6::4", "4"), ErrPhoneMFACooldown)
	require.NoError(t, send("2001:db8:5:7::4", "4"), "another network has its own budget")
}

func TestPhoneBudgetStoreFailuresFailClosed(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { require.NoError(t, rdb.Close()) })
	ctx := context.Background()
	key := "mfa:{phone-budget}:check:account:user-a"
	require.NoError(t, rdb.Set(ctx, key, "wrong-type", 0).Err())
	operations := &PhoneOperations{limits: rdb}
	require.ErrorIs(t, operations.charge(ctx, "check", "user-a", "destination-a"), ErrPhoneMFAUnavailable)
	closed := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	require.NoError(t, closed.Close())
	operations.limits = closed
	require.ErrorIs(t, operations.charge(ctx, "check", "user-a", "destination-a"), ErrPhoneMFAUnavailable)
	operations.limits = nil
	require.ErrorIs(t, operations.charge(ctx, "check", "user-a", "destination-a"), ErrPhoneMFAUnavailable)
}

func TestPhoneBudgetRetryHeaderAndRouteContract(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, test := range []struct {
		err  error
		want string
	}{{phoneRetryDelay(7), "7"}, {phoneRetryDelay(0), "30"}, {errors.New("store failure"), "30"}} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		setPhoneRetryAfter(c, test.err)
		require.Equal(t, test.want, w.Header().Get("Retry-After"))
	}
	operations := &PhoneOperations{phone: config.PhoneMFAConfig{Routes: []config.PhoneMFARoute{config.PhoneMFARouteText}}}
	_, err := operations.route(config.PhoneMFARouteWhatsApp)
	require.ErrorIs(t, err, ErrPhoneMFAInvalid)
}
