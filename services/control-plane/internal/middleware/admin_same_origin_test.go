package middleware_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	adminGuardOrigin  = "https://admin.example.test"
	adminGuardForeign = "https://app.example.test"
)

// adminGuardResult is what one request left behind.
type adminGuardResult struct {
	recorder   *httptest.ResponseRecorder
	handlerRan bool
	verdict    middleware.NightwatchVerdict
	marked     bool
}

func serveAdminGuard(method, target string, headers http.Header, guard gin.HandlerFunc) adminGuardResult {
	var result adminGuardResult
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Next()
		result.verdict, result.marked = middleware.NightwatchVerdictFromContext(c)
	})
	r.Use(guard)
	// NoRoute keeps every method and path reachable without registering them.
	r.NoRoute(func(c *gin.Context) {
		result.handlerRan = true
		c.Status(http.StatusNoContent)
	})
	req := httptest.NewRequest(method, target, nil)
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	result.recorder = httptest.NewRecorder()
	r.ServeHTTP(result.recorder, req)
	return result
}

func assertAdminGuardRefused(t *testing.T, got adminGuardResult) {
	t.Helper()
	assert.False(t, got.handlerRan, "a refused request must not reach the handler")
	require.Equal(t, http.StatusForbidden, got.recorder.Code)
	assert.JSONEq(t, `{"error":"cross_origin_request"}`, got.recorder.Body.String())
	assert.Equal(t, "private, no-store", got.recorder.Header().Get("Cache-Control"))
	for name := range got.recorder.Header() {
		assert.False(t, strings.HasPrefix(strings.ToLower(name), "access-control-"), "unexpected response header %s", name)
	}
	require.True(t, got.marked, "a refusal must record a security verdict")
	assert.Equal(t, securityevent.EventSecurityControl, got.verdict.EventType)
	assert.Equal(t, securityevent.OutcomeDenied, got.verdict.Outcome)
	assert.Equal(t, securityevent.SeverityMedium, got.verdict.Severity)
	assert.Equal(t, securityevent.ReasonOriginRejected, got.verdict.Reason)
}

func TestAdminSameOrigin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	// Every spelling here is one the WebAuthn ceremony accepts, plus two that
	// must never act as wildcards.
	guard := middleware.AdminSameOrigin([]string{
		adminGuardOrigin, "https://Slash.Example.TEST/", "https://port.example.test:443",
		"https://path.example.test/admin/", "http://localhost:80", "*", "null", "",
	}, slog.New(slog.DiscardHandler))

	const api = "/admin/api/v1/health"
	headers := func(pairs ...string) http.Header {
		h := http.Header{}
		for i := 0; i < len(pairs); i += 2 {
			h.Add(pairs[i], pairs[i+1])
		}
		return h
	}
	origin := func(values ...string) http.Header { return http.Header{"Origin": values} }
	site := func(values ...string) http.Header { return http.Header{"Sec-Fetch-Site": values} }
	navigation := func(fetchSite string) http.Header {
		return headers("Sec-Fetch-Site", fetchSite, "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document")
	}
	const (
		get  = http.MethodGet
		post = http.MethodPost
	)

	cases := []struct {
		name    string
		method  string
		target  string
		headers http.Header
		allowed bool
	}{
		{"root untouched", get, "/", origin(adminGuardForeign), true},
		{"api untouched", post, "/api/v1/auth/login", headers("Origin", adminGuardForeign, "Sec-Fetch-Site", "cross-site"), true},
		{"sibling prefix untouched", get, "/administrator", headers("Origin", adminGuardForeign, "Sec-Fetch-Site", "cross-site"), true},

		// gin redirects GET /admin itself; a preflight for it does reach the guard.
		{"bare admin path guarded", http.MethodOptions, "/admin", origin(adminGuardForeign), false},
		{"admin root guarded", get, "/admin/", origin(adminGuardForeign), false},
		{"percent-encoded path guarded", get, "/%61dmin/api/v1/health", origin(adminGuardForeign), false},

		{"no headers GET", get, api, nil, true},
		{"no headers POST", post, api, nil, true},

		{"admin origin", post, api, origin(adminGuardOrigin), true},
		{"admin origin mixed case", post, api, origin("HTTPS://Admin.Example.TEST"), true},
		{"configured trailing slash and case", post, api, origin("https://slash.example.test"), true},
		{"configured default https port", post, api, origin("https://port.example.test"), true},
		{"configured default http port", post, api, origin("http://localhost"), true},
		{"configured path", post, api, origin("https://path.example.test"), true},
		{"foreign origin", post, api, origin(adminGuardForeign), false},
		{"suffixed origin", post, api, origin(adminGuardOrigin + ".evil.test"), false},
		{"other port", post, api, origin(adminGuardOrigin + ":8443"), false},
		{"other scheme", post, api, origin("http://admin.example.test"), false},
		{"null origin", post, api, origin("null"), false},
		{"empty origin", post, api, origin(""), false},
		{"wildcard is never an origin", post, api, origin("*"), false},
		{"duplicate origin, foreign second", post, api, origin(adminGuardOrigin, adminGuardForeign), false},
		{"duplicate origin, both allowed", post, api, origin(adminGuardOrigin, adminGuardOrigin), false},
		{"comma-joined origins", post, api, origin(adminGuardOrigin + ", " + adminGuardForeign), false},

		{"same-origin", post, api, site("same-origin"), true},
		{"matching origin and same-origin", post, api, headers("Origin", adminGuardOrigin, "Sec-Fetch-Site", "same-origin"), true},
		{"same-site", get, api, site("same-site"), false},
		{"cross-site", post, api, site("cross-site"), false},
		{"none on the API", get, api, site("none"), false},
		{"empty fetch site", get, api, site(""), false},
		{"comma-joined fetch site", get, api, site("same-origin, cross-site"), false},
		{"duplicate fetch site", get, api, site("same-origin", "cross-site"), false},
		{"matching origin with same-site", post, api, headers("Origin", adminGuardOrigin, "Sec-Fetch-Site", "same-site"), false},
		{"foreign origin with same-origin", post, api, headers("Origin", adminGuardForeign, "Sec-Fetch-Site", "same-origin"), false},

		{"navigate to root, none", get, "/admin/", navigation("none"), true},
		{"navigate to enroll, none", get, "/admin/enroll", navigation("none"), true},
		{"navigate to root, cross-site", get, "/admin/", navigation("cross-site"), true},
		{"navigate to root, same-site", get, "/admin/", navigation("same-site"), true},
		{"navigate to enroll with query", get, "/admin/enroll?x=1", navigation("cross-site"), true},
		{"navigate to asset", get, "/admin/assets/x.js", navigation("cross-site"), false},
		{"navigate to asset, none", get, "/admin/assets/x.js", navigation("none"), false},
		{"navigate to API", get, api, navigation("cross-site"), false},
		{"navigate to API, none", get, api, navigation("none"), false},
		{"navigate to enroll with trailing slash", get, "/admin/enroll/", navigation("none"), false},
		{"navigate to bare admin path", get, "/admin", navigation("none"), false},
		{"POST navigation", post, "/admin/", navigation("cross-site"), false},
		{"HEAD navigation", http.MethodHead, "/admin/", navigation("cross-site"), false},
		{"iframe destination", get, "/admin/", headers("Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe"), false},
		{"cors mode", get, "/admin/", headers("Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "document"), false},
		{"missing mode", get, "/admin/", headers("Sec-Fetch-Site", "cross-site", "Sec-Fetch-Dest", "document"), false},
		{"missing destination", get, "/admin/", headers("Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate"), false},
		{"duplicate mode", get, "/admin/", headers("Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"), false},
		{"duplicate destination", get, "/admin/", headers("Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document", "Sec-Fetch-Dest", "iframe"), false},
		{"duplicate site on navigation", get, "/admin/", headers("Sec-Fetch-Site", "none", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"), false},
		{"navigation does not excuse a foreign origin", get, "/admin/", headers("Origin", adminGuardForeign, "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := serveAdminGuard(tc.method, tc.target, tc.headers, guard)
			if !tc.allowed {
				assertAdminGuardRefused(t, got)
				return
			}
			assert.True(t, got.handlerRan, "an allowed request must reach the handler")
			assert.Equal(t, http.StatusNoContent, got.recorder.Code, got.recorder.Body.String())
			assert.False(t, got.marked, "an allowed request must record no verdict")
		})
	}
}

func TestAdminSameOrigin_NoConfiguredOriginRefusesEveryOrigin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, origin := range []string{adminGuardOrigin, adminGuardForeign, "null", ""} {
		assertAdminGuardRefused(t, serveAdminGuard(http.MethodPost, "/admin/api/v1/health",
			http.Header{"Origin": {origin}, "Sec-Fetch-Site": {"same-origin"}}, middleware.AdminSameOrigin(nil, slog.New(slog.DiscardHandler))))
	}
}

// A console whose own origin is missing from the list cannot sign in, so the
// log has to name the setting. The origin itself is request input: keep it out.
func TestAdminSameOrigin_RefusalLogNamesTheSetting(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var logs bytes.Buffer
	guard := middleware.AdminSameOrigin([]string{"admin.example.test"}, slog.New(slog.NewJSONHandler(&logs, nil)))
	const target = "/admin/api/v1/auth/password"

	serveAdminGuard(http.MethodPost, target, nil, guard)
	assert.Empty(t, logs.String(), "an allowed request must log nothing")

	assertAdminGuardRefused(t, serveAdminGuard(http.MethodPost, target,
		http.Header{"Origin": {adminGuardOrigin}, "Sec-Fetch-Site": {"same-origin"}}, guard))
	assert.Equal(t, 1, strings.Count(logs.String(), "\n"), "one line per refusal")
	assert.Contains(t, logs.String(), `"level":"WARN"`)
	assert.Contains(t, logs.String(), "ADMIN_WEBAUTHN_RP_ORIGINS")
	assert.NotContains(t, logs.String(), adminGuardOrigin)
}
