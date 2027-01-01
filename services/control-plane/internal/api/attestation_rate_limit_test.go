package api_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestRouterAttestationRateLimits_Wiring(t *testing.T) {
	sourceBytes, err := os.ReadFile("router.go") //nolint:gosec // G304: fixed test-only source path
	require.NoError(t, err)
	source := string(sourceBytes)

	for _, snippet := range []string{
		"v1.POST(\"/attestation/verify\",\n\t\t\tmiddleware.AuthRequired(cfg.JWTSecret, redis, db, credFence),\n\t\t\tmiddleware.RequireInRecoveryLockdown(db, redis),\n\t\t\tmiddleware.RequireSessionHeaderMatchesToken(),\n\t\t\tmiddleware.RateLimitByUserFailClosed(redis, 30, 1*time.Minute),",
		"v1.POST(\"/attestation/challenge\",\n\t\t\tmiddleware.AuthRequired(cfg.JWTSecret, redis, db, credFence),\n\t\t\tmiddleware.RequireInRecoveryLockdown(db, redis),\n\t\t\tmiddleware.RequireSessionHeaderMatchesToken(),\n\t\t\tmiddleware.RateLimitByUserFailClosed(redis, 30, 1*time.Minute),",
		"v1.POST(\"/internal/attestation/publish/spa\",\n\t\t\tmiddleware.RateLimitByIPFailClosed(redis, 20, 1*time.Minute),",
		"v1.POST(\"/internal/attestation/publish/binary\",\n\t\t\tmiddleware.RateLimitByIPFailClosed(redis, 20, 1*time.Minute),",
	} {
		require.Contains(t, source, snippet)
	}
}

func TestAttestationUserRoutes_RateLimit429AndFailClosed503(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, path := range []string{"/api/v1/attestation/verify", "/api/v1/attestation/challenge"} {
		t.Run(path, func(t *testing.T) {
			mini := miniredis.RunT(t)
			rdb := redis.NewClient(&redis.Options{Addr: mini.Addr()})
			t.Cleanup(func() { _ = rdb.Close() })

			r := gin.New()
			r.POST(path,
				func(c *gin.Context) {
					if uid := c.GetHeader("X-Test-User"); uid != "" {
						c.Set("user_id", uid)
					}
					c.Next()
				},
				middleware.RateLimitByUserFailClosed(rdb, 30, 1*time.Minute),
				func(c *gin.Context) { c.Status(http.StatusOK) },
			)

			doReq := func(userID string) int {
				req := httptest.NewRequest(http.MethodPost, path, nil)
				req.Header.Set("X-Test-User", userID)
				w := httptest.NewRecorder()
				r.ServeHTTP(w, req)
				return w.Code
			}

			for i := 0; i < 30; i++ {
				require.Equal(t, http.StatusOK, doReq("user-1"), "request %d should pass", i+1)
			}
			require.Equal(t, http.StatusTooManyRequests, doReq("user-1"))
			require.Equal(t, http.StatusOK, doReq("user-2"), "separate user has independent bucket")

			// Redis outage fails closed with 503.
			mini.Close()
			require.Equal(t, http.StatusServiceUnavailable, doReq("user-3"))
		})
	}
}

func TestAttestationPublishRoutes_RateLimit429AndFailClosed503(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, path := range []string{
		"/api/v1/internal/attestation/publish/spa",
		"/api/v1/internal/attestation/publish/binary",
	} {
		t.Run(path, func(t *testing.T) {
			mini := miniredis.RunT(t)
			rdb := redis.NewClient(&redis.Options{Addr: mini.Addr()})
			t.Cleanup(func() { _ = rdb.Close() })

			r := gin.New()
			r.POST(path,
				middleware.RateLimitByIPFailClosed(rdb, 20, 1*time.Minute),
				func(c *gin.Context) { c.Status(http.StatusOK) },
			)

			doReq := func(remoteAddr string) int {
				req := httptest.NewRequest(http.MethodPost, path, nil)
				req.RemoteAddr = remoteAddr
				w := httptest.NewRecorder()
				r.ServeHTTP(w, req)
				return w.Code
			}

			for i := 0; i < 20; i++ {
				require.Equal(t, http.StatusOK, doReq("10.0.0.1:1234"), "request %d should pass", i+1)
			}
			require.Equal(t, http.StatusTooManyRequests, doReq("10.0.0.1:1234"))
			require.Equal(t, http.StatusOK, doReq("10.0.0.2:1234"), "separate IP has independent bucket")

			// Redis outage fails closed with 503.
			mini.Close()
			require.Equal(t, http.StatusServiceUnavailable, doReq("10.0.0.3:1234"))
		})
	}
}
