//nolint:revive // "api" is the established package name shared with router.go.
package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A reachable sentinel proves deployment denial stops downstream work even for
// a benign provider spelling not recognized by the registry. No SSO state is needed.
func TestRequireSSODeployment_RouteBoundary(t *testing.T) {
	gin.SetMode(gin.TestMode)
	modes := []struct {
		name, raw string
		denied    bool
	}{
		{"self-hosted", "self-hosted", true},
		{"normalized self-hosted", " \tSELF-HOSTED\n", true},
		{"saas", "saas", false},
		{"empty fallback", "", false},
		{"unknown fallback", "enterprise", false},
	}
	routes := []struct{ name, method, suffix string }{
		{"initiate", http.MethodGet, ""},
		{"session", http.MethodPost, "/session"},
		{"complete registration", http.MethodPost, "/complete-registration"},
		{"complete link", http.MethodPost, "/complete-link"},
		{"sign client secret", http.MethodPost, "/sign-client-secret"},
	}
	for _, mode := range modes {
		for _, route := range routes {
			for _, provider := range []string{"google", "apple", "unlisted"} {
				t.Run(mode.name+"/"+route.name+"/"+provider, func(t *testing.T) {
					router := gin.New()
					called := false
					group := router.Group("/api/v1/auth/sso", requireSSODeployment(&config.Config{InstanceType: mode.raw}))
					group.Handle(route.method, "/:provider"+route.suffix, func(c *gin.Context) {
						called = true
						c.Status(http.StatusNoContent)
					})
					w := httptest.NewRecorder()
					router.ServeHTTP(w, httptest.NewRequest(route.method, "/api/v1/auth/sso/"+provider+route.suffix, nil))
					if mode.denied {
						assert.False(t, called, "deployment denial must stop a reachable downstream handler")
						require.Equal(t, http.StatusForbidden, w.Code)
						assert.JSONEq(t, `{"error_code":"sso_disabled_self_hosted"}`, w.Body.String())
					} else {
						assert.True(t, called, "SaaS/fallback deployment must preserve downstream traversal")
						assert.Equal(t, http.StatusNoContent, w.Code)
						assert.Empty(t, w.Body.String())
					}
				})
			}
		}
	}
}

func TestRequireSSODeployment_CVNetIsolation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name     string
		cfg      *config.Config
		method   string
		suffix   string
		wantCode int
		wantErr  string
	}{
		{
			name:     "saas rejects cvnet initiate",
			cfg:      &config.Config{InstanceType: "saas", CVNetSSO: config.CVNetSSOConfig{Enabled: true}},
			method:   http.MethodPost,
			suffix:   "/initiate",
			wantCode: http.StatusForbidden,
			wantErr:  "cvnet_sso_forbidden_on_saas",
		},
		{
			name:     "self-hosted disabled rejects cvnet",
			cfg:      &config.Config{InstanceType: "self-hosted", CVNetSSO: config.CVNetSSOConfig{Enabled: false}},
			method:   http.MethodPost,
			suffix:   "/initiate",
			wantCode: http.StatusForbidden,
			wantErr:  "sso_disabled_self_hosted",
		},
		{
			name:     "self-hosted enabled allows initiate",
			cfg:      &config.Config{InstanceType: "self-hosted", CVNetSSO: config.CVNetSSOConfig{Enabled: true}},
			method:   http.MethodPost,
			suffix:   "/initiate",
			wantCode: http.StatusNoContent,
		},
		{
			name:     "self-hosted enabled allows cancel",
			cfg:      &config.Config{InstanceType: "self-hosted", CVNetSSO: config.CVNetSSOConfig{Enabled: true}},
			method:   http.MethodPost,
			suffix:   "/cancel",
			wantCode: http.StatusNoContent,
		},
		{
			name:     "self-hosted enabled allows session",
			cfg:      &config.Config{InstanceType: "self-hosted", CVNetSSO: config.CVNetSSOConfig{Enabled: true}},
			method:   http.MethodPost,
			suffix:   "/session",
			wantCode: http.StatusNoContent,
		},
		{
			name:     "self-hosted enabled allows complete-registration",
			cfg:      &config.Config{InstanceType: "self-hosted", CVNetSSO: config.CVNetSSOConfig{Enabled: true}},
			method:   http.MethodPost,
			suffix:   "/complete-registration",
			wantCode: http.StatusNoContent,
		},
		{
			name:     "self-hosted enabled rejects complete-link",
			cfg:      &config.Config{InstanceType: "self-hosted", CVNetSSO: config.CVNetSSOConfig{Enabled: true}},
			method:   http.MethodPost,
			suffix:   "/complete-link",
			wantCode: http.StatusForbidden,
			wantErr:  "sso_route_not_supported",
		},
		{
			name:     "self-hosted enabled rejects GET initiate",
			cfg:      &config.Config{InstanceType: "self-hosted", CVNetSSO: config.CVNetSSOConfig{Enabled: true}},
			method:   http.MethodGet,
			suffix:   "",
			wantCode: http.StatusForbidden,
			wantErr:  "sso_route_not_supported",
		},
		{
			name:     "self-hosted enabled rejects sign-client-secret",
			cfg:      &config.Config{InstanceType: "self-hosted", CVNetSSO: config.CVNetSSOConfig{Enabled: true}},
			method:   http.MethodPost,
			suffix:   "/sign-client-secret",
			wantCode: http.StatusForbidden,
			wantErr:  "sso_route_not_supported",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			router := gin.New()
			group := router.Group("/api/v1/auth/sso", requireSSODeployment(tc.cfg))
			group.Handle(tc.method, "/:provider"+tc.suffix, func(c *gin.Context) {
				c.Status(http.StatusNoContent)
			})
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(tc.method, "/api/v1/auth/sso/cvnet"+tc.suffix, nil))
			require.Equal(t, tc.wantCode, w.Code)
			if tc.wantErr != "" {
				assert.JSONEq(t, `{"error_code":"`+tc.wantErr+`"}`, w.Body.String())
			}
		})
	}
}
