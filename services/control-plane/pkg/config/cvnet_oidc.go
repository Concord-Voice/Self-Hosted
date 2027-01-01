package config

import (
	"encoding/hex"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
)

const (
	// CVNetOIDCIssuerPath is the canonical path suffix for the CVNet OIDC issuer.
	CVNetOIDCIssuerPath = "/api/v1/oidc"
	cvnetOIDCSecretLen  = 32
)

// CVNetOIDCIssuerConfig configures the SaaS-only CVNet OIDC identity provider
// (Self-Hosted#117). Self-hosted deployments are strictly prohibited from
// enabling the issuer.
type CVNetOIDCIssuerConfig struct {
	Enabled                  bool
	Issuer                   string
	AuthorizationEndpoint    string
	PairwiseSecret           []byte
	KeyEncryptionKey         string
	KeyEncryptionKeyVersion  int
	KeyEncryptionKeysRetired string
}

// String redacts cryptographic secrets so %+v dumps never leak key material.
func (c CVNetOIDCIssuerConfig) String() string {
	if !c.Enabled {
		return "CVNetOIDCIssuerConfig{Enabled:false}"
	}
	return fmt.Sprintf(
		"CVNetOIDCIssuerConfig{Enabled:true Issuer:%q AuthorizationEndpoint:%q KeyVersion:%d PairwiseSecret:[REDACTED %d bytes] KeyEncryptionKey:[REDACTED]}",
		c.Issuer, c.AuthorizationEndpoint, c.KeyEncryptionKeyVersion, len(c.PairwiseSecret),
	)
}

// CVNetSSOConfig configures the self-hosted-only CVNet SSO relying party
// (Self-Hosted#117). SaaS deployments are strictly prohibited from enabling
// CVNet as a relying party for themselves.
type CVNetSSOConfig struct {
	Enabled                bool
	Issuer                 string
	ClientID               string
	AllowInsecureHTTPInDev bool
}

// String formats non-secret relying-party metadata.
func (c CVNetSSOConfig) String() string {
	if !c.Enabled {
		return "CVNetSSOConfig{Enabled:false}"
	}
	return fmt.Sprintf("CVNetSSOConfig{Enabled:true Issuer:%q ClientID:%q}", c.Issuer, c.ClientID)
}

func loadCVNetOIDCIssuerConfig(cfg *Config) error {
	rawEnabled := strings.ToLower(strings.TrimSpace(getEnv("CVNET_OIDC_ISSUER_ENABLED", "false")))
	cfg.CVNetOIDCIssuer.Enabled = rawEnabled == "true"
	if !cfg.CVNetOIDCIssuer.Enabled {
		return nil
	}
	if IsSelfHostedInstance(cfg.InstanceType) {
		return fmt.Errorf("cvnet oidc issuer is forbidden on self-hosted instances")
	}

	issuer := strings.TrimRight(strings.TrimSpace(getEnv("CVNET_OIDC_ISSUER", "")), "/")
	if err := validateOIDCIssuerURL(issuer, cfg.Environment, true); err != nil {
		return fmt.Errorf("CVNET_OIDC_ISSUER: %w", err)
	}
	authEndpoint := strings.TrimSpace(getEnv("CVNET_OIDC_AUTHORIZATION_ENDPOINT", ""))
	if err := validateEndpointURL(authEndpoint, cfg.Environment); err != nil {
		return fmt.Errorf("CVNET_OIDC_AUTHORIZATION_ENDPOINT: %w", err)
	}

	pairwiseHex := strings.TrimSpace(getEnv("CVNET_OIDC_PAIRWISE_SECRET", ""))
	pairwiseBytes, err := decodeHex32(pairwiseHex)
	if err != nil {
		return fmt.Errorf("CVNET_OIDC_PAIRWISE_SECRET: %w", err)
	}

	kekHex := strings.TrimSpace(getEnv("CVNET_OIDC_KEY_ENCRYPTION_KEY", ""))
	if _, err := decodeHex32(kekHex); err != nil {
		return fmt.Errorf("CVNET_OIDC_KEY_ENCRYPTION_KEY: %w", err)
	}

	kekVer := 1
	if rawVer := strings.TrimSpace(getEnv("CVNET_OIDC_KEY_ENCRYPTION_KEY_VERSION", "")); rawVer != "" {
		parsed, convErr := strconv.Atoi(rawVer)
		if convErr != nil || parsed < 1 || parsed > math.MaxInt16 {
			return fmt.Errorf("CVNET_OIDC_KEY_ENCRYPTION_KEY_VERSION must be between 1 and %d", math.MaxInt16)
		}
		kekVer = parsed
	}

	cfg.CVNetOIDCIssuer.Issuer = issuer
	cfg.CVNetOIDCIssuer.AuthorizationEndpoint = authEndpoint
	cfg.CVNetOIDCIssuer.PairwiseSecret = pairwiseBytes
	cfg.CVNetOIDCIssuer.KeyEncryptionKey = kekHex
	cfg.CVNetOIDCIssuer.KeyEncryptionKeyVersion = kekVer
	cfg.CVNetOIDCIssuer.KeyEncryptionKeysRetired = strings.TrimSpace(getEnv("CVNET_OIDC_KEY_ENCRYPTION_KEYS_RETIRED", ""))
	return nil
}

func loadCVNetSSOConfig(cfg *Config) error {
	rawEnabled := strings.ToLower(strings.TrimSpace(getEnv("CVNET_SSO_ENABLED", "false")))
	cfg.CVNetSSO.Enabled = rawEnabled == "true"
	if !cfg.CVNetSSO.Enabled {
		return nil
	}
	if !IsSelfHostedInstance(cfg.InstanceType) {
		return fmt.Errorf("cvnet sso relying party is forbidden on saas deployments")
	}

	issuer := strings.TrimRight(strings.TrimSpace(getEnv("CVNET_SSO_ISSUER", "")), "/")
	if err := validateOIDCIssuerURL(issuer, cfg.Environment, false); err != nil {
		return fmt.Errorf("CVNET_SSO_ISSUER: %w", err)
	}
	clientID := strings.TrimSpace(getEnv("CVNET_SSO_CLIENT_ID", ""))
	if clientID == "" {
		return fmt.Errorf("CVNET_SSO_CLIENT_ID is required when CVNET_SSO_ENABLED=true")
	}

	cfg.CVNetSSO.Issuer = issuer
	cfg.CVNetSSO.ClientID = clientID
	cfg.CVNetSSO.AllowInsecureHTTPInDev = isNonProductionEnv(cfg.Environment)
	return nil
}

func isNonProductionEnv(env string) bool {
	e := strings.ToLower(strings.TrimSpace(env))
	return e == "development" || e == "dev" || e == "test"
}

func validateOIDCIssuerURL(raw, env string, requirePathSuffix bool) error {
	if raw == "" {
		return fmt.Errorf("must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("must be a valid absolute URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("must not include userinfo, query, or fragment")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isNonProductionEnv(env)) {
		return fmt.Errorf("must use https scheme")
	}
	if requirePathSuffix && !strings.HasSuffix(u.Path, CVNetOIDCIssuerPath) {
		return fmt.Errorf("must end with %s", CVNetOIDCIssuerPath)
	}
	return nil
}

func validateEndpointURL(raw, env string) error {
	if raw == "" {
		return fmt.Errorf("must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("must be a valid absolute URL")
	}
	if u.User != nil || u.Fragment != "" {
		return fmt.Errorf("must not include userinfo or fragment")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isNonProductionEnv(env)) {
		return fmt.Errorf("must use https scheme")
	}
	return nil
}

func decodeHex32(raw string) ([]byte, error) {
	if len(raw) != cvnetOIDCSecretLen*2 {
		return nil, fmt.Errorf("must be 64 hex characters (32 bytes)")
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != cvnetOIDCSecretLen {
		return nil, fmt.Errorf("must be valid hex")
	}
	return decoded, nil
}
