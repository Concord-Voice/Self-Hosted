package api

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

const (
	webScopeOrigin       = "https://app.example.org"
	webScopeRefusal      = "web_route_not_allowed"
	webScopeNativeOrigin = "app://concord"
)

// webScopeRows holds one row for each route group: true when the web client may
// call it. A new group fails TestNewRouter_WebOriginScopeCoversEveryRoute until
// it has a row here. The values are literals on purpose. Reading them from
// webRouteGroups would let a wrong production entry agree with itself.
var webScopeRows = map[string]bool{
	"/health":                                 true,
	"/api/v1/age":                             true,
	"/api/v1/auth":                            true,
	"/api/v1/billing":                         true,
	"/api/v1/categories":                      true,
	"/api/v1/channels":                        true,
	"/api/v1/client/config":                   true,
	"/api/v1/directory":                       true,
	"/api/v1/dm/conversations":                true,
	"/api/v1/e2ee":                            true,
	"/api/v1/entitlements":                    true,
	"/api/v1/feedback":                        true,
	"/api/v1/friends":                         true,
	"/api/v1/invites":                         true,
	"/api/v1/klipy":                           true,
	"/api/v1/media":                           true,
	"/api/v1/messages":                        true,
	"/api/v1/mfa":                             true,
	"/api/v1/notifications":                   true,
	"/api/v1/ownership":                       true,
	"/api/v1/privacy":                         true,
	"/api/v1/privacy/erase-account/v2/status": true,
	"/api/v1/redeem":                          true,
	"/api/v1/reports":                         true,
	"/api/v1/server/capabilities":             true,
	"/api/v1/service/descriptor":              true,
	"/api/v1/servers":                         true,
	"/api/v1/sessions":                        true,
	"/api/v1/subscriptions":                   true,
	"/api/v1/users":                           true,
	"/api/v1/voice/soft-presence":             true,
	"/api/v1/ws":                              true,

	"/admin":                             false, // admin console; AdminSameOrigin refuses it first
	"/readyz":                            false, // deploy probe
	"/voice-join-pause":                  false, // loopback operator check
	"/api/v1/admin":                      false, // operator token
	"/api/v1/attestation":                false, // native client attestation
	"/api/v1/authority":                  false, // cancel relay; no web page holds a root key
	"/api/v1/internal":                   false, // service and CI routes
	"/api/v1/service/invites":            false, // self-hosted service owner/admin CLI/desktop API
	"/api/v1/updates":                    false, // desktop updater
	"/api/v1/voice/enforcement-sessions": false, // media plane
	// Routes that no page calls, inside a group that the web client may call.
	"/api/v1/auth/sso/:provider/sign-client-secret": false, // desktop app's main process
	"/api/v1/oidc":                                  false, // OIDC discovery/JWKS/token endpoints
	"/api/v1/oidc/authorize/preview":                true,  // browser consent preview UI
	"/api/v1/oidc/authorize":                        true,  // browser consent submit UI
	"/api/v1/billing/stripe":                        false, // payment webhook
	"/api/v1/dm/conversations/:id/voice/authorize":  false, // media plane
	"/api/v1/feedback/screenshots":                  false, // self-hosted; no client has a withdrawal control yet
	"/api/v1/media/feedback-screenshots":            false, // GitHub's image proxy
}

// webScopeRow returns the longest row that covers a route template.
func webScopeRow(route string) (group string, found bool) {
	for row := range webScopeRows {
		if (route == row || strings.HasPrefix(route, row+"/")) && len(row) > len(group) {
			group, found = row, true
		}
	}
	return group, found
}

func TestNewRouter_WebOriginScopeCoversEveryRoute(t *testing.T) {
	recorder := &eventRecorder{}
	selfHosted := newAdminRoutesRouter(t, recorder, func(cfg *config.Config) {
		cfg.WebClientOrigins = []string{webScopeOrigin}
		cfg.AllowedOrigins = append(cfg.AllowedOrigins, webScopeOrigin)
	})
	hosted := newAdminRoutesRouter(t, recorder, func(cfg *config.Config) {
		cfg.WebClientOrigins = []string{webScopeOrigin}
		cfg.AllowedOrigins = append(cfg.AllowedOrigins, webScopeOrigin)
		// Turn on every group that registers only when configured. A row below
		// goes stale if one of these stops working.
		cfg.KlipyAPIKey = "fake-klipy-key" // pragma: allowlist secret
		cfg.InstanceType = config.InstanceTypeSaaS
		cfg.Billing.SecretKey = "sk_test_fake" // pragma: allowlist secret
		cfg.Billing.KeyMode = config.StripeKeyModeTest
		cfg.Billing.WebhookSecret = "whsec_fake" // pragma: allowlist secret
	})

	used := map[string]bool{}
	routers := map[string]*gin.Engine{}
	routes := hosted.Routes()
	for _, route := range routes {
		routers[route.Method+route.Path] = hosted
	}
	for _, route := range selfHosted.Routes() { // Some routes exist only there.
		if routers[route.Method+route.Path] == nil {
			routers[route.Method+route.Path] = selfHosted
			routes = append(routes, route)
		}
	}
	for _, route := range routes {
		router := routers[route.Method+route.Path]
		group, found := webScopeRow(route.Path)
		if !assert.True(t, found, "%s %s is in no route group: add a row to webScopeRows, and to webRouteGroups if the web client may call it", route.Method, route.Path) {
			continue
		}
		used[group] = true
		if route.Method == http.MethodOptions {
			continue // answered by CORS or a slash redirect, never by a handler
		}
		target := adminRoutesTarget(route.Path)
		send := func(origin string) *httptest.ResponseRecorder {
			recorder.events = nil
			return serveAdminRoute(router, route.Method, target, origin, "")
		}
		t.Run(route.Method+" "+route.Path, func(t *testing.T) {
			w := send(webScopeOrigin)
			if webScopeRows[group] {
				assert.NotEqual(t, webScopeRefusal, adminRoutesErrorCode(w))
				assert.Equal(t, webScopeOrigin, w.Header().Get("Access-Control-Allow-Origin"), "the page must be able to read this answer")
				return
			}
			want := webScopeRefusal
			if group == "/admin" {
				want = adminRoutesRefusal
			}
			assert.Equal(t, http.StatusForbidden, w.Code)
			assert.Equal(t, want, adminRoutesErrorCode(w), "body: %q", w.Body.String())
			assert.Empty(t, w.Header().Get("Access-Control-Allow-Origin"), "the page must not read this answer")
			assert.Equal(t, "private, no-store", w.Header().Get("Cache-Control"))
			if assert.Len(t, recorder.events, 1, "each refusal emits one event") {
				assert.Equal(t, securityevent.ReasonOriginRejected, recorder.events[0].ReasonCode)
			}

			// Native clients and services are not held to the web list.
			for _, origin := range []string{webScopeNativeOrigin, ""} {
				assert.NotEqual(t, webScopeRefusal, adminRoutesErrorCode(send(origin)), "origin %q", origin)
			}
		})
	}

	for row := range webScopeRows {
		assert.True(t, used[row], "row %q covers no registered route: remove it, or enable its group in this fixture", row)
	}
	// The values too: AdminSameOrigin answers /admin first, so a wrong entry there
	// changes no response above.
	for group, allowed := range webRouteGroups {
		row, found := webScopeRows[group]
		assert.True(t, found, "webRouteGroups entry %q has no row in webScopeRows", group)
		assert.Equal(t, row, allowed, "webRouteGroups entry %q disagrees with its row", group)
	}
}

func TestWebOriginScope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const (
		conversation = "/api/v1/dm/conversations/11111111-1111-1111-1111-111111111111"
		authorize    = "/api/v1/dm/conversations/:id/voice/authorize"
		reached      = http.StatusTeapot
		refused      = http.StatusForbidden
	)
	newEngine := func(webOrigins, allowed []string) *gin.Engine {
		engine := gin.New()
		engine.Use(webOriginScope(webOrigins))
		engine.Use(middleware.CORS(allowed))
		handler := func(c *gin.Context) {
			assert.Equal(t, slices.Contains(webOrigins, c.GetHeader("Origin")), c.GetBool(middleware.WebClientOriginKey),
				"the web flag follows the configured origins")
			c.Status(reached)
		}
		engine.GET("/health", handler)
		engine.GET("/healthz", handler)
		engine.GET("/api/v1/updates/*filename", handler)
		engine.GET("/api/v1/dm/conversations/:id/messages", handler)
		engine.POST(authorize, handler)
		return engine
	}
	lookalikes := []string{
		"https://APP.example.org", "https://app.example.org/", "https://app.example.org.evil.example",
		"https://app.example.org:8443", "https://sub.app.example.org", "http://app.example.org", "null",
	}
	serve := func(engine http.Handler, method, target string, origins ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		for _, origin := range origins {
			req.Header.Add("Origin", origin)
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		return w
	}

	for _, tc := range []struct {
		name, method, target string
		want                 int
		logged               string // the route field of the refusal's log line
	}{
		{"allowed group", http.MethodGet, conversation + "/messages", reached, ""},
		{"allowed top-level path", http.MethodGet, "/health", reached, ""},
		{"group name is a whole segment", http.MethodGet, "/healthz", refused, "/healthz"},
		{"unlisted group", http.MethodGet, "/api/v1/updates/latest.yml", refused, "/api/v1/updates/*filename"},
		{"unknown path", http.MethodGet, "/api/v1/nothing", refused, `""`},
		{"wrong case", http.MethodGet, "/HEALTH", refused, `""`},
		{"dot segments are not cleaned", http.MethodGet, "/health/../api/v1/updates/x", refused, `""`},
		{"service route in an allowed group", http.MethodPost, conversation + "/voice/authorize", refused, authorize},
		{"service route with an empty id", http.MethodPost, "/api/v1/dm/conversations//voice/authorize", refused, authorize},
		{"service route with an encoded slash", http.MethodPost, conversation + "%2Fvoice%2Fauthorize", refused, authorize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine := newEngine([]string{webScopeOrigin}, []string{webScopeOrigin})
			w := serve(engine, tc.method, tc.target, webScopeOrigin)
			require.Equal(t, tc.want, w.Code)
			if tc.want == reached {
				return
			}
			assert.JSONEq(t, `{"error":"web_route_not_allowed"}`, w.Body.String())

			// The same request gets gin's normal answer from every other origin.
			for _, origin := range append(lookalikes, webScopeNativeOrigin) {
				assert.NotEqual(t, refused, serve(engine, tc.method, tc.target, origin).Code, origin)
			}
			assert.NotEqual(t, refused, serve(engine, tc.method, tc.target).Code, "no Origin")
		})
	}

	t.Run("judges the Origin value that CORS reflects", func(t *testing.T) {
		engine := newEngine([]string{webScopeOrigin}, []string{webScopeOrigin, webScopeNativeOrigin})
		first := serve(engine, http.MethodGet, "/healthz", webScopeOrigin, webScopeNativeOrigin)
		assert.Equal(t, refused, first.Code)
		second := serve(engine, http.MethodGet, "/healthz", webScopeNativeOrigin, webScopeOrigin)
		assert.Equal(t, reached, second.Code)
		assert.Equal(t, webScopeNativeOrigin, second.Header().Get("Access-Control-Allow-Origin"))
	})

	t.Run("CORS answers preflights", func(t *testing.T) {
		engine := newEngine([]string{webScopeOrigin}, []string{webScopeOrigin})
		for _, target := range []string{conversation + "/messages", "/api/v1/updates/latest.yml"} {
			w := serve(engine, http.MethodOptions, target, webScopeOrigin)
			assert.Equal(t, http.StatusNoContent, w.Code, target)
			assert.Equal(t, webScopeOrigin, w.Header().Get("Access-Control-Allow-Origin"), target)
		}
	})

	t.Run("no web origin configured changes nothing", func(t *testing.T) {
		engine := newEngine(nil, []string{webScopeOrigin})
		for _, origins := range [][]string{{webScopeOrigin}, {""}, {"null"}, nil} {
			assert.Equal(t, reached, serve(engine, http.MethodGet, "/healthz", origins...).Code, "%q", origins)
		}
	})
}
