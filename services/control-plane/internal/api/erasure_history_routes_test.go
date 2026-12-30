package api

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/stretchr/testify/assert"
)

// TestNewRouter_AccountErasureHistoryRoutes pins the complete v2 wire surface.
// These routes are deliberately distinct from the legacy erase-account endpoint:
// a future client must never discover or submit the scoped decision through the
// old contract. Authentication and the production-disabled response are tested
// at the handler boundary; this test only proves that every intended endpoint
// is registered under the versioned privacy namespace.
func TestNewRouter_AccountErasureHistoryRoutes(t *testing.T) {
	router := newAdminRoutesRouter(t, &eventRecorder{}, func(cfg *config.Config) {
		cfg.WebClientOrigins = []string{webScopeOrigin}
		cfg.AllowedOrigins = append(cfg.AllowedOrigins, webScopeOrigin)
	})

	routes := make(map[string]bool, len(router.Routes()))
	for _, route := range router.Routes() {
		routes[route.Method+" "+route.Path] = true
	}

	for _, want := range []string{
		http.MethodGet + " /api/v1/privacy/erase-account/v2/preview",
		http.MethodPost + " /api/v1/privacy/erase-account/v2/prepare",
		http.MethodGet + " /api/v1/privacy/erase-account/v2/review",
		http.MethodPost + " /api/v1/privacy/erase-account/v2/cancel",
		http.MethodPost + " /api/v1/privacy/erase-account/v2/confirm",
		http.MethodPost + " /api/v1/privacy/erase-account/v2/status",
	} {
		assert.True(t, routes[want], "missing versioned erasure-history route %q", want)
	}

	// Every v2 route is intentionally browser-reachable. The common web-origin
	// coverage test exercises their actual CORS and origin behavior; this makes
	// the privacy grouping choice explicit so a later route split cannot silently
	// strand the browser confirmation or post-logout status flow.
	group, found := webScopeRow("/api/v1/privacy/erase-account/v2/status")
	assert.True(t, found)
	assert.Equal(t, "/api/v1/privacy/erase-account/v2/status", group)
	assert.True(t, webScopeRows[group])
}
