package middleware

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/gin-gonic/gin"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

const accessHeader = "Cf-Access-Jwt-Assertion"
const ctxAccessEmail = "cf_access_email"

// RequireCloudflareAccess rejects admin requests without a valid Cloudflare Access JWT.
func RequireCloudflareAccess(v *accessVerifier, log *slog.Logger) gin.HandlerFunc {
	if log == nil {
		log = slog.Default()
	}
	v.log = log
	return func(c *gin.Context) {
		raw := c.GetHeader(accessHeader)
		if raw == "" {
			denyAccess(c)
			return
		}
		claims, err := v.Verify(raw)
		if errors.Is(err, errJWKSUnavailable) {
			// An outage of the key source is not a rejected credential: report it
			// as 503 so operators and clients can tell the two apart.
			MarkNightwatchObservation(c, NightwatchObservation{EventType: securityevent.EventDependency, Outcome: securityevent.OutcomeFailure, Severity: securityevent.SeverityMedium, Reason: securityevent.ReasonDependencyUnavailable})
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": errJWKSUnavailable.Error()})
			return
		}
		if err != nil {
			denyAccess(c)
			return
		}
		c.Set(ctxAccessEmail, claims.Email)
		c.Next()
	}
}

func denyAccess(c *gin.Context) {
	// All verifier failures intentionally collapse to one client and event
	// decision, so malformed infrastructure details never enter the schema.
	MarkNightwatchVerdict(c, NightwatchVerdict{EventType: securityevent.EventAuthentication, Outcome: securityevent.OutcomeDenied, Severity: securityevent.SeverityMedium, Reason: securityevent.ReasonCloudflareAccessDenied})
	c.AbortWithStatus(http.StatusForbidden)
}

func cloudflareAccessFailure(_ error) string {
	return "cloudflare_access_denied"
}

// RequireCloudflareAccessFromConfig builds the Cloudflare Access gate from runtime config.
func RequireCloudflareAccessFromConfig(cfg *config.Config, log *slog.Logger) gin.HandlerFunc {
	return RequireCloudflareAccess(newAccessVerifier(cfg.CFAccessTeamDomain, cfg.CFAccessAUD), log)
}
