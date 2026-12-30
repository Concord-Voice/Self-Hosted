package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencehistory"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest"
)

const (
	adminRoutesConsoleOrigin = "https://admin.example.org"
	adminRoutesUnlisted      = "https://other.example.org"
	adminRoutesRefusal       = "cross_origin_request"
)

// adminRoutesUserOrigins mirrors ALLOWED_ORIGINS in docker-compose.production.yml
// with DOMAIN=example.org.
func adminRoutesUserOrigins() []string {
	return []string{
		"https://api.example.org",
		"https://example.org",
		"app://concord",
		"app://concord-mobile",
		"spa-cache://concord",
		"https://spa.example.org",
	}
}

func newAdminRoutesRouter(t *testing.T, events securityevent.Emitter, configure ...func(*config.Config)) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { require.NoError(t, rdb.Close()) })
	db, _ := testdb.SetupTestDB(t)
	const instance = "self-hosted"
	natsURL, busKeys := natstest.DisconnectedBus(t)
	cfg := &config.Config{
		BusMAC:        busKeys,
		WSEventBudget: config.WSEventBudgetConfig{Enabled: false, ScalePercent: 100},
		Environment:   "test", InstanceType: instance,
		JWTSecret:        "owned-admin-routes-signing-input", // #nosec G101 -- synthetic fixture signing input
		NATSUrl:          natsURL,                            // Refused loopback port; no NATS daemon or DNS.
		AllowedOrigins:   adminRoutesUserOrigins(),
		MFAEncryptionKey: strings.Repeat("0", 64), MFAEncryptionKeyVersion: 1,
		WebAuthnRPID: "localhost", WebAuthnRPOrigins: []string{"http://localhost:3001"},
		AdminConsoleEnabled:         true,
		AdminWebAuthnRPID:           "admin.example.org",
		AdminWebAuthnRPOrigins:      []string{adminRoutesConsoleOrigin},
		AdminWebAuthnAllowedAAGUIDs: []string{"ee882879-721c-4913-9775-3dfcce97072a"},
		CFAccessAUD:                 "test-access-aud",
		CFAccessTeamDomain:          "https://team.cloudflareaccess.com",
	}
	for _, change := range configure {
		change(cfg)
	}
	router, hub, natsClient, opsRuntime, enforcer, _, closePresence, _, _, _, err := NewRouter(
		t.Context(), db, rdb, cfg, nil, logger.NewWithWriter(io.Discard),
		RouterDependencies{DisableAdministratorOverrideCleanup: true, SecurityEvents: events,
			Store:              &feedbackScreenshotStore{objects: map[string][]byte{}},
			MediaDiskWatermark: media.NewDiskWatermark(true, logger.NewWithWriter(io.Discard)),
			PresenceHistory: presencehistory.NewService(db,
				presencehistory.BuildDisclosure(presencehistory.DisclosureOptions{InstanceType: instance}), true)},
	)
	require.NoError(t, err)
	require.NotNil(t, natsClient, "the router's erasure publisher boot guard requires a handle")
	require.False(t, natsClient.IsConnected(), "no NATS service participates in this fixture")
	t.Cleanup(func() {
		closePresence()
		hub.Shutdown()
		enforcer.Close()
		if closeErr := natsClient.Close(); closeErr != nil &&
			!errors.Is(closeErr, natsclient.ErrDrainSkippedReconnecting) &&
			!errors.Is(closeErr, natsclient.ErrDrainNothingToDo) {
			require.NoError(t, closeErr)
		}
		require.NoError(t, opsRuntime.Stop(context.Background()))
	})
	return router
}

// adminRoutesTarget turns a registered route pattern into a requestable path.
func adminRoutesTarget(pattern string) string {
	segments := strings.Split(pattern, "/")
	for i, segment := range segments {
		switch {
		case strings.HasPrefix(segment, ":"):
			segments[i] = "00000000-0000-0000-0000-000000000001"
		case strings.HasPrefix(segment, "*"):
			segments[i] = "app.js"
		}
	}
	return strings.Join(segments, "/")
}

func serveAdminRoute(router http.Handler, method, target, origin, fetchSite string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if fetchSite != "" {
		req.Header.Set("Sec-Fetch-Site", fetchSite)
	}
	if method == http.MethodOptions {
		req.Header.Set("Access-Control-Request-Method", http.MethodPost)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

// adminRoutesErrorCode returns the JSON "error" member, or "" when there is none.
func adminRoutesErrorCode(w *httptest.ResponseRecorder) string {
	var body struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(w.Body.Bytes(), &body) != nil {
		return ""
	}
	return body.Error
}

func TestNewRouter_AdminRoutesRefuseUserOrigins(t *testing.T) {
	recorder := &eventRecorder{}
	router := newAdminRoutesRouter(t, recorder)

	var adminRoutes []gin.RouteInfo
	registered := map[string]bool{}
	adminHandlers := 0
	for _, route := range router.Routes() {
		underAdmin := strings.HasPrefix(route.Path, "/admin/")
		if strings.HasPrefix(route.Path, "/admin") {
			adminRoutes = append(adminRoutes, route)
			registered[route.Method+" "+route.Path] = true
		}
		// A console handler mounted elsewhere would sit outside the guard.
		if strings.Contains(route.Handler, "/internal/admin.") ||
			strings.Contains(route.Handler, "/internal/opsmetrics.(*AdminHandler)") {
			adminHandlers++
			assert.True(t, underAdmin, "%s %s (%s) must be under /admin/", route.Method, route.Path, route.Handler)
		}
	}
	for _, want := range []string{
		"GET /admin/",
		"GET /admin/assets/*filepath",
		"POST /admin/api/v1/auth/password",
		"GET /admin/api/v1/credentials",
		"GET /admin/api/v1/metrics/current",
		"GET /admin/api/v1/server/status",
	} {
		require.True(t, registered[want], "expected route %q is not registered", want)
	}
	require.NotZero(t, adminHandlers, "no handler name matched the console packages")

	refused := func(t *testing.T, w *httptest.ResponseRecorder) {
		t.Helper()
		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.Equal(t, adminRoutesRefusal, adminRoutesErrorCode(w), "body: %q", w.Body.String())
		assert.Empty(t, w.Header().Get("Access-Control-Allow-Origin"))
		// The guard sits inside the event observer and the security headers.
		assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
		if assert.Len(t, recorder.events, 1, "each refusal emits one event") {
			assert.Equal(t, securityevent.ReasonOriginRejected, recorder.events[0].ReasonCode)
		}
		recorder.events = nil
	}

	origins := append(adminRoutesUserOrigins(), adminRoutesUnlisted)
	for _, route := range adminRoutes {
		target := adminRoutesTarget(route.Path)
		t.Run(route.Method+" "+route.Path, func(t *testing.T) {
			for _, origin := range origins {
				t.Run(origin, func(t *testing.T) {
					refused(t, serveAdminRoute(router, route.Method, target, origin, "same-site"))
					refused(t, serveAdminRoute(router, http.MethodOptions, target, origin, ""))
				})
			}
			t.Run("fetch metadata only", func(t *testing.T) {
				refused(t, serveAdminRoute(router, route.Method, target, "", "same-site"))
			})
			t.Run("console origin control", func(t *testing.T) {
				w := serveAdminRoute(router, route.Method, target, adminRoutesConsoleOrigin, "same-origin")
				assert.NotEqual(t, adminRoutesRefusal, adminRoutesErrorCode(w))
				assert.NotEqual(t, http.StatusNotFound, w.Code, "control must reach a registered route")
				recorder.events = nil
			})
		})
	}

	// gin answers this redirect before any middleware; it must stay data-free.
	t.Run("bare path only redirects", func(t *testing.T) {
		w := serveAdminRoute(router, http.MethodGet, "/admin", adminRoutesUserOrigins()[0], "same-site")
		assert.Equal(t, http.StatusMovedPermanently, w.Code)
		assert.Equal(t, "/admin/", w.Header().Get("Location"))
		assert.Empty(t, w.Header().Get("Access-Control-Allow-Origin"))
	})

	t.Run("user origin keeps CORS outside the console", func(t *testing.T) {
		for _, origin := range adminRoutesUserOrigins() {
			w := serveAdminRoute(router, http.MethodGet, "/health", origin, "same-site")
			assert.Equal(t, http.StatusOK, w.Code, origin)
			assert.Equal(t, origin, w.Header().Get("Access-Control-Allow-Origin"))
			preflight := serveAdminRoute(router, http.MethodOptions, "/health", origin, "")
			assert.Equal(t, http.StatusNoContent, preflight.Code, origin)
			assert.Equal(t, origin, preflight.Header().Get("Access-Control-Allow-Origin"))
		}
	})
}
