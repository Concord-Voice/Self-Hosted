package middleware_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestIPBucket(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{name: "ipv4", raw: "198.51.100.19", want: "198.51.100.19"},
		{name: "mapped IPv4", raw: "::ffff:198.51.100.19", want: "198.51.100.19"},
		{name: "native IPv6", raw: "2001:db8:1:2:abcd:ef01:2345:6789", want: "2001:db8:1:2::"},
		{name: "compressed and uppercase IPv6", raw: "2001:DB8:1:2::BEEF", want: "2001:db8:1:2::"},
		{name: "IPv6 zone", raw: "fe80::1234%en0", want: "fe80::"},
		{name: "empty", raw: "", want: "unattributed"},
		{name: "malformed", raw: "not an address", want: "unattributed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, middleware.IPBucket(tc.raw))
		})
	}

	first := middleware.IPBucket("2001:db8:1:2::1")
	for lastByte := 0; lastByte < 256; lastByte++ {
		require.Equalf(t, first, middleware.IPBucket(fmt.Sprintf("2001:db8:1:2::%x", lastByte)), "address %d", lastByte)
	}
	require.NotEqual(t, first, middleware.IPBucket("2001:db8:1:3::1"))
}

func TestClientIPBucketUsesGinClientIP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	var bucket string
	router.GET("/", func(c *gin.Context) {
		bucket = middleware.ClientIPBucket(c)
		c.Status(http.StatusNoContent)
	})

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "192.0.2.9:1234"
	request.Header.Set("X-Forwarded-For", "2001:db8:1:2::99")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	require.Equal(t, "2001:db8:1:2::", bucket)
}

func TestRateLimitByIPAggregatesIPv6Prefix(t *testing.T) {
	ts := setupTS(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/", middleware.RateLimitByIP(ts.Redis, 2, time.Minute), func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})

	for suffix := 1; suffix <= 3; suffix++ {
		writer := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = fmt.Sprintf("[2001:db8:1:2::%x]:1234", suffix)
		router.ServeHTTP(writer, request)
		if suffix <= 2 {
			require.Equal(t, http.StatusNoContent, writer.Code)
		} else {
			require.Equal(t, http.StatusTooManyRequests, writer.Code)
		}
	}

	keys, err := ts.Redis.Keys(t.Context(), "ratelimit:ip:*").Result()
	require.NoError(t, err)
	require.Equal(t, []string{"ratelimit:ip:2001:db8:1:2:::GET:/"}, keys)
}

func newBucketTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

func TestRateLimitAndAuthBanAggregate256IPv6AddressesInPrefix(t *testing.T) {
	rdb := newBucketTestRedis(t)
	gin.SetMode(gin.TestMode)

	rlRouter := gin.New()
	rlRouter.GET("/", middleware.RateLimitByIPFailClosed(rdb, 5, time.Minute), func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})
	for lastByte := 0; lastByte < 256; lastByte++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = fmt.Sprintf("[2001:db8:1:2::%x]:1234", lastByte)
		rlRouter.ServeHTTP(w, req)
		if lastByte < 5 {
			require.Equal(t, http.StatusNoContent, w.Code, "request %d", lastByte)
		} else {
			require.Equal(t, http.StatusTooManyRequests, w.Code, "request %d", lastByte)
		}
	}
	rlKeys, err := rdb.Keys(t.Context(), "ratelimit:ip:*").Result()
	require.NoError(t, err)
	require.Equal(t, []string{"ratelimit:ip:2001:db8:1:2:::GET:/"}, rlKeys)

	banCfg := middleware.AuthBanConfig{Threshold: 10, Window: 15 * time.Minute, Duration: 15 * time.Minute}
	banRouter := gin.New()
	banRouter.POST("/login", middleware.AuthBanCheck(rdb), func(c *gin.Context) {
		if !middleware.RecordAuthFailure(c, rdb, banCfg) {
			return
		}
		c.Status(http.StatusUnauthorized)
	})
	for lastByte := 0; lastByte < 256; lastByte++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/login", nil)
		req.RemoteAddr = fmt.Sprintf("[2001:db8:1:2::%x]:1234", lastByte)
		banRouter.ServeHTTP(w, req)
		if lastByte < 10 {
			require.Equal(t, http.StatusUnauthorized, w.Code, "auth failure %d", lastByte)
		} else {
			require.Equal(t, http.StatusTooManyRequests, w.Code, "auth ban %d", lastByte)
			require.NotEmpty(t, w.Header().Get("Retry-After"))
		}
	}
	banKeys, err := rdb.Keys(t.Context(), "auth_ban:ip:*").Result()
	require.NoError(t, err)
	require.Equal(t, []string{"auth_ban:ip:2001:db8:1:2::"}, banKeys)

	otherPrefix := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = "[2001:db8:1:3::1]:1234"
	banRouter.ServeHTTP(otherPrefix, req)
	require.Equal(t, http.StatusUnauthorized, otherPrefix.Code)
}

func TestRateLimitAndAuthBanShareCounterForIPv4AndMappedIPv6(t *testing.T) {
	rdb := newBucketTestRedis(t)
	gin.SetMode(gin.TestMode)

	rlRouter := gin.New()
	rlRouter.GET("/", middleware.RateLimitByIPFailClosed(rdb, 2, time.Minute), func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})
	for i, remoteAddr := range []string{"198.51.100.7:1234", "[::ffff:198.51.100.7]:1234", "198.51.100.7:5678"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = remoteAddr
		rlRouter.ServeHTTP(w, req)
		if i < 2 {
			require.Equal(t, http.StatusNoContent, w.Code)
		} else {
			require.Equal(t, http.StatusTooManyRequests, w.Code)
		}
	}
	rlKeys, err := rdb.Keys(t.Context(), "ratelimit:ip:*").Result()
	require.NoError(t, err)
	require.Equal(t, []string{"ratelimit:ip:198.51.100.7:GET:/"}, rlKeys)

	banCfg := middleware.AuthBanConfig{Threshold: 2, Window: 15 * time.Minute, Duration: 15 * time.Minute}
	banRouter := gin.New()
	banRouter.POST("/login", middleware.AuthBanCheck(rdb), func(c *gin.Context) {
		if !middleware.RecordAuthFailure(c, rdb, banCfg) {
			return
		}
		c.Status(http.StatusUnauthorized)
	})
	for i, remoteAddr := range []string{"198.51.100.8:1234", "[::ffff:198.51.100.8]:1234", "198.51.100.8:5678", "[::ffff:198.51.100.8]:5678"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/login", nil)
		req.RemoteAddr = remoteAddr
		banRouter.ServeHTTP(w, req)
		if i < 2 {
			require.Equal(t, http.StatusUnauthorized, w.Code)
		} else {
			require.Equal(t, http.StatusTooManyRequests, w.Code)
			require.NotEmpty(t, w.Header().Get("Retry-After"))
		}
	}
}

func TestRateLimitByIPFailClosedNilRedisReturns503(t *testing.T) {
	gin.SetMode(gin.TestMode)
	called := false
	r := gin.New()
	r.GET("/", middleware.RateLimitByIPFailClosed(nil, 5, time.Minute), func(c *gin.Context) {
		called = true
		c.Status(http.StatusNoContent)
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.9:1234"
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.NotEmpty(t, w.Header().Get(middleware.RetryAfterHeader))
	require.False(t, called)
}
