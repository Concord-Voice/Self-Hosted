//nolint:revive // "api" is the established package name shared with router.go; renaming is out of scope.
package api

import (
	"database/sql"
	"net/http"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/cfkv"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/oauth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

// requireSSODeployment enforces deployment-mode boundaries before any SSO
// route handler runs:
//   - Self-hosted: Google, Apple, and unknown providers are always rejected with
//     403 sso_disabled_self_hosted. CVNet SSO is allowed ONLY when
//     CVNET_SSO_ENABLED=true and ONLY on POST initiate/cancel/session/complete-registration.
//   - SaaS: CVNet as a relying party is always rejected with
//     403 cvnet_sso_forbidden_on_saas. Google and Apple continue normally.
func requireSSODeployment(cfg *config.Config) gin.HandlerFunc {
	selfHosted := config.IsSelfHostedInstance(cfg.InstanceType)
	cvnetEnabled := cfg.CVNetSSO.Enabled
	return func(c *gin.Context) {
		provider := c.Param("provider")
		if !selfHosted {
			if provider == oauth.CVNetProviderName {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error_code": "cvnet_sso_forbidden_on_saas"})
				return
			}
			c.Next()
			return
		}
		if provider != oauth.CVNetProviderName || !cvnetEnabled {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error_code": "sso_disabled_self_hosted"})
			return
		}
		if !isAllowedSelfHostedCVNetRoute(c.Request.Method, c.FullPath()) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error_code": "sso_route_not_supported"})
			return
		}
		c.Next()
	}
}

func isAllowedSelfHostedCVNetRoute(method, fullPath string) bool {
	if method != http.MethodPost {
		return false
	}
	return strings.HasSuffix(fullPath, "/initiate") ||
		strings.HasSuffix(fullPath, "/cancel") ||
		strings.HasSuffix(fullPath, "/session") ||
		strings.HasSuffix(fullPath, "/complete-registration")
}

// buildOAuthHandler constructs the SSO endpoints handler. Google and Apple
// providers are registered only when their raw enable flags and deployment
// policy allow them. Self-hosted deployments always have an empty registry;
// the SSO route group independently rejects requests before handlers run.
//
// Config.Load still validates the credentials of every raw-enabled provider
// at startup, including on self-hosted deployments. Provider constructor
// failures remain fatal because previously validated configuration has
// unexpectedly regressed.
//
// Google's seed RedirectURI is a fallback — each /sso/google initiate request
// supplies the real loopback URI (via redirect_uri query param), stored in the
// sso_state record and included in the auth URL per RFC 6749 §4.1.3, letting
// concurrent OAuth attempts on different ephemeral loopback ports coexist.
// Apple takes no redirect config at all (#2306): its provider-facing redirect
// is the fixed Worker-bridge callback registered on the Apple Services ID; the
// desktop loopback is private relay metadata (Redis state + KV port) only.
func buildOAuthHandler(
	db *sql.DB,
	redisClient *redis.Client,
	cfg *config.Config,
	authHandler *auth.Handler,
	authorityConfigured bool,
	log *logger.Logger,
) *oauth.Handler {
	registry := oauth.NewRegistry()
	selfHosted := config.IsSelfHostedInstance(cfg.InstanceType)
	if cfg.GoogleSSO.Enabled && !selfHosted {
		provider, err := oauth.NewGoogleProvider(oauth.GoogleConfig{
			ClientID: cfg.GoogleSSO.ClientID,
			// Fallback only — the constructor requires a non-empty RedirectURI,
			// but every production request supplies the real loopback URI via
			// redirect_uri query param (stored in sso_state). See doc comment above.
			RedirectURI: "http://127.0.0.1:0/oauth/callback",
		})
		if err != nil {
			log.Fatal("Failed to construct Google OAuth provider", "error", err)
		}
		registry.Register(provider)
		log.Info("Google SSO enabled", "client_id", cfg.GoogleSSO.ClientID)
	} else {
		log.Info("Google SSO disabled by configuration or deployment policy")
	}

	if cfg.AppleSSO.Enabled && !selfHosted {
		provider, err := oauth.NewAppleProvider(oauth.AppleConfig{
			ClientID:   cfg.AppleSSO.ClientID,
			TeamID:     cfg.AppleSSO.TeamID,
			KeyID:      cfg.AppleSSO.KeyID,
			PrivateKey: cfg.AppleSSO.PrivateKey,
		})
		if err != nil {
			log.Fatal("Failed to construct Apple OAuth provider", "error", err)
		}
		registry.Register(provider)
		log.Info("Apple SSO enabled", "client_id", cfg.AppleSSO.ClientID, "team_id", cfg.AppleSSO.TeamID)
	} else {
		log.Info("Apple SSO disabled by configuration or deployment policy")
	}

	// Cloudflare KV bridge (#973): publishes apple state→loopback-port
	// mappings for the apple-sso-bridge Worker. Typed-nil trap: only assign
	// through the interface variable inside the Enabled branch — a bare
	// `var kvBridge oauth.StatePortPutter` is a true nil interface, whereas
	// assigning `(*cfkv.Client)(nil)` would defeat the handler's nil check.
	var kvBridge oauth.StatePortPutter
	if cfg.CloudflareKVBridge.Enabled {
		kvBridge = cfkv.New(
			cfg.CloudflareKVBridge.AccountID,
			cfg.CloudflareKVBridge.NamespaceID,
			cfg.CloudflareKVBridge.APIToken,
		)
		log.Info("Cloudflare KV bridge enabled (apple-sso-bridge)")
	} else {
		log.Info("Cloudflare KV bridge disabled (CLOUDFLARE_KV_BRIDGE_ENABLED=false)")
	}

	if selfHosted && cfg.CVNetSSO.Enabled {
		provider, err := oauth.NewCVNetProvider(oauth.CVNetConfig{
			Issuer:                 cfg.CVNetSSO.Issuer,
			ClientID:               cfg.CVNetSSO.ClientID,
			AllowInsecureHTTPInDev: cfg.CVNetSSO.AllowInsecureHTTPInDev,
			AllowLoopbackInTest:    cfg.CVNetSSO.AllowInsecureHTTPInDev,
		})
		if err != nil {
			log.Fatal("Failed to construct CVNet SSO provider", "error", err)
		}
		registry.Register(provider)
		log.Info("CVNet SSO enabled", "issuer", cfg.CVNetSSO.Issuer, "client_id", cfg.CVNetSSO.ClientID)
	} else {
		log.Info("CVNet SSO disabled by configuration or deployment policy")
	}

	return oauth.NewHandler(oauth.HandlerDeps{
		Registry:            registry,
		Redis:               redisClient,
		DB:                  db,
		AuthHandler:         authHandler,
		CFKV:                kvBridge,
		Log:                 log,
		RequireMFAAtSignup:  cfg.RequireMFAAtSignup,
		AuthorityConfigured: authorityConfigured,
		SelfHosted:          selfHosted,
		EmailPolicy:         config.EffectiveEmailPolicy(cfg.InstanceType, cfg.EmailPolicy),
		AgePolicy:           config.EffectiveAgePolicy(cfg.InstanceType, cfg.AgePolicy),
	})
}
