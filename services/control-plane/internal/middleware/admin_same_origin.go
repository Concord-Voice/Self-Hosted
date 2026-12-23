package middleware

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

const (
	secFetchSiteHeader = "Sec-Fetch-Site"
	adminPathRoot      = "/admin"
	adminConsolePage   = "/admin/"
	adminEnrollPage    = "/admin/enroll"
)

// AdminSameOrigin keeps every /admin path same-origin: only the admin console
// itself may call it from a browser. adminOrigins is the console's own origin
// list (ADMIN_WEBAUTHN_RP_ORIGINS), never the user-facing ALLOWED_ORIGINS.
//
// Mount it on the engine BEFORE CORS. CORS answers every OPTIONS request ahead
// of routing, so a guard on the admin route group would never see a preflight,
// and a request refused here never reaches the code that sets CORS headers.
// Keying on the path also covers admin routes added later.
//
// A request with neither Origin nor Sec-Fetch-Site passes: command-line clients
// and browsers without fetch metadata look like that. Authentication still
// applies to it.
//
// The request's Host is not checked, since a proxy may rewrite it. Keeping
// /admin off the user-facing hosts is the proxy's job.
func AdminSameOrigin(adminOrigins []string, log *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		if !isAdminPath(c.Request.URL.Path) || isAdminSameOriginRequest(c.Request, adminOrigins) {
			c.Next()
			return
		}
		MarkNightwatchVerdict(c, NightwatchVerdict{
			EventType: securityevent.EventSecurityControl,
			Outcome:   securityevent.OutcomeDenied,
			Severity:  securityevent.SeverityMedium,
			Reason:    securityevent.ReasonOriginRejected,
		})
		log.Warn("admin request refused as cross-origin; if it came from the admin console, check ADMIN_WEBAUTHN_RP_ORIGINS")
		c.Header("Cache-Control", "private, no-store")
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross_origin_request"})
	}
}

// isAdminPath takes the DECODED path, which is what gin routes on.
func isAdminPath(path string) bool {
	return path == adminPathRoot || strings.HasPrefix(path, adminPathRoot+"/")
}

func isAdminSameOriginRequest(r *http.Request, adminOrigins []string) bool {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && !isAdminOrigin(origins[0], adminOrigins)) {
		return false
	}
	return len(r.Header.Values(secFetchSiteHeader)) == 0 ||
		hasSingleHeader(r, secFetchSiteHeader, "same-origin") ||
		isAdminPageNavigation(r)
}

// isAdminOrigin compares origins the way the console's WebAuthn sign-in does, so
// no spelling of a configured origin can pass one and fail the other. A value
// with no scheme ("null", "*", empty) never matches, even if configured.
func isAdminOrigin(origin string, adminOrigins []string) bool {
	return strings.Contains(origin, "://") && protocol.IsOriginInHaystack(origin, adminOrigins)
}

// isAdminPageNavigation reports a top-level page load of the console: a typed
// address, an enrollment link, or the return from Cloudflare Access sign-in.
// The browser marks those none or cross-site. Both pages are the same static
// shell, so loading one reads no admin data.
func isAdminPageNavigation(r *http.Request) bool {
	return r.Method == http.MethodGet &&
		(r.URL.Path == adminConsolePage || r.URL.Path == adminEnrollPage) &&
		len(r.Header.Values(secFetchSiteHeader)) == 1 &&
		hasSingleHeader(r, "Sec-Fetch-Mode", "navigate") &&
		hasSingleHeader(r, "Sec-Fetch-Dest", "document")
}

func hasSingleHeader(r *http.Request, name, want string) bool {
	values := r.Header.Values(name)
	return len(values) == 1 && values[0] == want
}
