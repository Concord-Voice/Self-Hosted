package api

import (
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

// webRouteGroups lists the route groups that the web client may call. Keys are
// route templates. The longest one that covers a route wins, and a route under
// none of them is refused. Media signalling is Socket.IO on the media plane, so
// it has no route here.
//
// A route inside an allowed group that no page calls, such as one for another
// service or for the desktop app's main process, needs its own false entry.
// Every group also needs a row in web_origin_scope_test.go.
var webRouteGroups = map[string]bool{
	"/health":                     true,
	"/api/v1/age":                 true,
	"/api/v1/auth":                true,
	"/api/v1/billing":             true,
	"/api/v1/categories":          true,
	"/api/v1/channels":            true,
	"/api/v1/client/config":       true,
	"/api/v1/directory":           true,
	"/api/v1/dm/conversations":    true,
	"/api/v1/e2ee":                true,
	"/api/v1/entitlements":        true,
	"/api/v1/feedback":            true,
	"/api/v1/friends":             true,
	"/api/v1/invites":             true,
	"/api/v1/klipy":               true,
	"/api/v1/media":               true,
	"/api/v1/messages":            true,
	"/api/v1/mfa":                 true,
	"/api/v1/notifications":       true,
	"/api/v1/ownership":           true,
	"/api/v1/privacy":             true,
	"/api/v1/redeem":              true,
	"/api/v1/reports":             true,
	"/api/v1/server/capabilities": true,
	"/api/v1/service/descriptor":  true,
	"/api/v1/servers":             true,
	"/api/v1/sessions":            true,
	"/api/v1/subscriptions":       true,
	"/api/v1/users":               true,
	"/api/v1/voice/soft-presence": true,
	"/api/v1/ws":                  true,

	"/api/v1/auth/sso/:provider/sign-client-secret": false, // desktop app's main process
	"/api/v1/oidc":                                  false, // OIDC discovery/JWKS/token endpoints
	"/api/v1/oidc/authorize/preview":                true,  // browser consent preview UI
	"/api/v1/oidc/authorize":                        true,  // browser consent submit UI
	"/api/v1/billing/stripe":                        false, // payment webhook
	"/api/v1/dm/conversations/:id/voice/authorize":  false, // media plane
	"/api/v1/feedback/screenshots":                  false, // no client has a withdrawal control yet
	"/api/v1/media/feedback-screenshots":            false, // GitHub's image proxy

	// Explicitly pin the receipt route even though its parent is web-allowed:
	// the status-only capability is intentionally callable after logout.
	"/api/v1/privacy/erase-account/v2/status": true,
}

// webOriginScope holds a browser page on a web client origin to webRouteGroups.
//
// Mount it BEFORE CORS, so that a refusal carries no CORS header and the page
// cannot read it. It judges gin's matched template and not the request path: gin
// accepts an empty :id, so a path matcher can disagree with the router about
// which handler runs. Almost no route is registered for OPTIONS, so a preflight
// has no template to judge: CORS answers it, and the request that follows is
// refused here.
//
// Origin is compared exactly as CORS compares it. A request that does not carry
// the web client's Origin passes: a same-origin GET, a no-cors GET from any page,
// or a request with "Origin: null". So a refused route still needs its own checks,
// and a GET there must have no side effect that a plain request can cause.
func webOriginScope(webOrigins []string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method == http.MethodOptions ||
			!slices.Contains(webOrigins, c.GetHeader("Origin")) {
			c.Next()
			return
		}
		c.Set(middleware.WebClientOriginKey, true)
		if webRouteAllowed(c.FullPath()) {
			c.Next()
			return
		}
		middleware.MarkNightwatchVerdict(c, middleware.NightwatchVerdict{
			EventType: securityevent.EventSecurityControl,
			Outcome:   securityevent.OutcomeDenied,
			Severity:  securityevent.SeverityMedium,
			Reason:    securityevent.ReasonOriginRejected,
		})
		c.Header(headerCacheControl, "private, no-store")
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "web_route_not_allowed"})
	}
}

// webRouteAllowed looks up a route template, then each parent in turn. gin
// returns an empty template when no route matched, and that is refused.
func webRouteAllowed(route string) bool {
	for route != "" {
		if allowed, listed := webRouteGroups[route]; listed {
			return allowed
		}
		route = route[:strings.LastIndexByte(route, '/')]
	}
	return false
}
