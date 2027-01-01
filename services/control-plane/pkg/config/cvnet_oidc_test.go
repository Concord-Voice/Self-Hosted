package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testOIDCHex32A = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	testOIDCHex32B = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
)

func TestLoadCVNetOIDCIssuerConfig_PolicyAndRedaction(t *testing.T) {
	t.Run("disabled by default", func(t *testing.T) {
		cfg := &Config{InstanceType: "saas", Environment: "production"}
		require.NoError(t, loadCVNetOIDCIssuerConfig(cfg))
		assert.False(t, cfg.CVNetOIDCIssuer.Enabled)
		assert.Equal(t, "CVNetOIDCIssuerConfig{Enabled:false}", cfg.CVNetOIDCIssuer.String())
	})

	t.Run("forbidden on self-hosted", func(t *testing.T) {
		t.Setenv("CVNET_OIDC_ISSUER_ENABLED", "true")
		cfg := &Config{InstanceType: "self-hosted", Environment: "production"}
		err := loadCVNetOIDCIssuerConfig(cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "self-hosted")
	})

	t.Run("valid saas production config redacts secrets", func(t *testing.T) {
		t.Setenv("CVNET_OIDC_ISSUER_ENABLED", "true")
		t.Setenv("CVNET_OIDC_ISSUER", "https://api.concordvoice.chat/api/v1/oidc/")
		t.Setenv("CVNET_OIDC_AUTHORIZATION_ENDPOINT", "https://app.concordvoice.chat/oidc/authorize")
		t.Setenv("CVNET_OIDC_PAIRWISE_SECRET", testOIDCHex32A)
		t.Setenv("CVNET_OIDC_KEY_ENCRYPTION_KEY", testOIDCHex32B)
		t.Setenv("CVNET_OIDC_KEY_ENCRYPTION_KEY_VERSION", "2")
		cfg := &Config{InstanceType: "saas", Environment: "production"}
		require.NoError(t, loadCVNetOIDCIssuerConfig(cfg))
		assert.Equal(t, "https://api.concordvoice.chat/api/v1/oidc", cfg.CVNetOIDCIssuer.Issuer)
		assert.Equal(t, 2, cfg.CVNetOIDCIssuer.KeyEncryptionKeyVersion)
		redacted := cfg.CVNetOIDCIssuer.String()
		assert.NotContains(t, redacted, testOIDCHex32A)
		assert.NotContains(t, redacted, testOIDCHex32B)
		assert.Contains(t, redacted, "REDACTED")
	})

	t.Run("rejects http in production and bad suffix", func(t *testing.T) {
		t.Setenv("CVNET_OIDC_ISSUER_ENABLED", "true")
		t.Setenv("CVNET_OIDC_ISSUER", "http://api.concordvoice.chat/api/v1/oidc")
		t.Setenv("CVNET_OIDC_AUTHORIZATION_ENDPOINT", "https://app.concordvoice.chat/oidc/authorize")
		t.Setenv("CVNET_OIDC_PAIRWISE_SECRET", testOIDCHex32A)
		t.Setenv("CVNET_OIDC_KEY_ENCRYPTION_KEY", testOIDCHex32B)
		cfg := &Config{InstanceType: "saas", Environment: "production"}
		require.Error(t, loadCVNetOIDCIssuerConfig(cfg))

		t.Setenv("CVNET_OIDC_ISSUER", "https://api.concordvoice.chat/wrong")
		require.Error(t, loadCVNetOIDCIssuerConfig(cfg))
	})

	t.Run("allows http in development and validates secret lengths", func(t *testing.T) {
		t.Setenv("CVNET_OIDC_ISSUER_ENABLED", "true")
		t.Setenv("CVNET_OIDC_ISSUER", "http://127.0.0.1:8080/api/v1/oidc")
		t.Setenv("CVNET_OIDC_AUTHORIZATION_ENDPOINT", "http://127.0.0.1:3000/oidc/authorize")
		t.Setenv("CVNET_OIDC_PAIRWISE_SECRET", "short")
		t.Setenv("CVNET_OIDC_KEY_ENCRYPTION_KEY", testOIDCHex32B)
		cfg := &Config{InstanceType: "saas", Environment: "development"}
		require.Error(t, loadCVNetOIDCIssuerConfig(cfg))

		t.Setenv("CVNET_OIDC_PAIRWISE_SECRET", testOIDCHex32A)
		t.Setenv("CVNET_OIDC_KEY_ENCRYPTION_KEY", "not-hex-"+strings.Repeat("z", 56))
		require.Error(t, loadCVNetOIDCIssuerConfig(cfg))

		t.Setenv("CVNET_OIDC_KEY_ENCRYPTION_KEY", testOIDCHex32B)
		t.Setenv("CVNET_OIDC_KEY_ENCRYPTION_KEY_VERSION", "0")
		require.Error(t, loadCVNetOIDCIssuerConfig(cfg))

		t.Setenv("CVNET_OIDC_KEY_ENCRYPTION_KEY_VERSION", "1")
		require.NoError(t, loadCVNetOIDCIssuerConfig(cfg))
	})
}

func TestLoadCVNetSSOConfig_Policy(t *testing.T) {
	t.Run("disabled by default", func(t *testing.T) {
		cfg := &Config{InstanceType: "self-hosted", Environment: "production"}
		require.NoError(t, loadCVNetSSOConfig(cfg))
		assert.False(t, cfg.CVNetSSO.Enabled)
		assert.Equal(t, "CVNetSSOConfig{Enabled:false}", cfg.CVNetSSO.String())
	})

	t.Run("saas rejects itself as relying party", func(t *testing.T) {
		t.Setenv("CVNET_SSO_ENABLED", "true")
		t.Setenv("CVNET_SSO_ISSUER", "https://api.concordvoice.chat/api/v1/oidc")
		t.Setenv("CVNET_SSO_CLIENT_ID", "cvrp_1234567890abcdef")
		cfg := &Config{InstanceType: "saas", Environment: "production"}
		err := loadCVNetSSOConfig(cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "saas")
	})

	t.Run("valid self-hosted production config", func(t *testing.T) {
		t.Setenv("CVNET_SSO_ENABLED", "true")
		t.Setenv("CVNET_SSO_ISSUER", "https://api.concordvoice.chat/api/v1/oidc/")
		t.Setenv("CVNET_SSO_CLIENT_ID", "cvrp_1234567890abcdef")
		cfg := &Config{InstanceType: "self-hosted", Environment: "production"}
		require.NoError(t, loadCVNetSSOConfig(cfg))
		assert.True(t, cfg.CVNetSSO.Enabled)
		assert.Equal(t, "https://api.concordvoice.chat/api/v1/oidc", cfg.CVNetSSO.Issuer)
		assert.False(t, cfg.CVNetSSO.AllowInsecureHTTPInDev)
		assert.Contains(t, cfg.CVNetSSO.String(), "cvrp_1234567890abcdef")
	})

	t.Run("rejects missing client id and query in issuer", func(t *testing.T) {
		t.Setenv("CVNET_SSO_ENABLED", "true")
		t.Setenv("CVNET_SSO_ISSUER", "https://api.concordvoice.chat/api/v1/oidc?bad=1")
		t.Setenv("CVNET_SSO_CLIENT_ID", "cvrp_1234567890abcdef")
		cfg := &Config{InstanceType: "self-hosted", Environment: "production"}
		require.Error(t, loadCVNetSSOConfig(cfg))

		t.Setenv("CVNET_SSO_ISSUER", "https://api.concordvoice.chat/api/v1/oidc")
		t.Setenv("CVNET_SSO_CLIENT_ID", "")
		require.Error(t, loadCVNetSSOConfig(cfg))
	})

	t.Run("validates issuer and authorization endpoint URL edge cases", func(t *testing.T) {
		require.Error(t, validateOIDCIssuerURL("", "production", true))
		require.Error(t, validateOIDCIssuerURL("not-a-url", "production", true))
		require.Error(t, validateEndpointURL("", "production"))
		require.Error(t, validateEndpointURL("not-a-url", "production"))
		require.Error(t, validateEndpointURL("https://app.example/oidc/authorize#frag", "production"))
		require.Error(t, validateEndpointURL("http://app.example/oidc/authorize", "production"))
		require.NoError(t, validateEndpointURL("http://127.0.0.1:3000/oidc/authorize", "development"))

		t.Setenv("CVNET_OIDC_ISSUER_ENABLED", "true")
		t.Setenv("CVNET_OIDC_ISSUER", "https://api.concordvoice.chat/api/v1/oidc")
		t.Setenv("CVNET_OIDC_AUTHORIZATION_ENDPOINT", "https://app.example/oidc/authorize#frag")
		t.Setenv("CVNET_OIDC_PAIRWISE_SECRET", testOIDCHex32A)
		t.Setenv("CVNET_OIDC_KEY_ENCRYPTION_KEY", testOIDCHex32B)
		cfg := &Config{InstanceType: "saas", Environment: "production"}
		require.Error(t, loadCVNetOIDCIssuerConfig(cfg))
	})
}
