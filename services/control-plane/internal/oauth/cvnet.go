package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/sync/singleflight"
)

const (
	// CVNetProviderName is the provider key stored in user_sso_identities.provider.
	CVNetProviderName = "cvnet"

	cvnetMaxResponseBytes   = 256 * 1024
	cvnetDiscoveryCooldown  = 30 * time.Second
	cvnetMaxIssuedAtSkew    = 60 * time.Second
	cvnetMaxSubjectLength   = 255
	cvnetMaxJTILength       = 128
	cvnetReplayKeyPrefix    = "cvnet_oidc_jti:"
	cvnetMinReplayKeyTTL    = 60 * time.Second
	cvnetReplaySafetyBuffer = 60 * time.Second
)

// ErrCVNetSSOUnavailable indicates the upstream CVNet OIDC discovery or JWKS
// endpoint cannot be reached right now. Self-hosted boot never fails on this.
var ErrCVNetSSOUnavailable = errors.New("oauth/cvnet: provider unavailable")

// ErrCVNetSSRFBlocked indicates a resolved upstream address is forbidden.
var ErrCVNetSSRFBlocked = errors.New("oauth/cvnet: destination address blocked")

// CVNetConfig configures the self-hosted-only CVNet relying party.
type CVNetConfig struct {
	Issuer                 string
	ClientID               string
	AllowInsecureHTTPInDev bool
	AllowLoopbackInTest    bool
	HTTPClient             *http.Client
	Cooldown               time.Duration
}

// CVNetEndpoints holds the discovered CVNet OIDC authorization and token URLs.
type CVNetEndpoints struct {
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
}

// CVNetIDClaims holds verified claims extracted from a CVNet ES384 id_token.
type CVNetIDClaims struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	JTI           string
	ExpiresAt     time.Time
}

// Compile-time check that *CVNetProvider implements Provider.
var _ Provider = (*CVNetProvider)(nil)

// CVNetProvider implements the self-hosted-only CVNet OIDC relying party
// using coreos/go-oidc/v3 with pinned ES384 verification, SSRF-safe transport,
// lazy resilient discovery, and caller-owned nonce validation.
type CVNetProvider struct {
	cfg        CVNetConfig
	httpClient *http.Client
	cooldown   time.Duration

	mu          sync.RWMutex
	provider    *oidc.Provider
	verifier    *oidc.IDTokenVerifier
	endpoints   CVNetEndpoints
	lastAttempt time.Time
	flight      singleflight.Group
}

// NewCVNetProvider validates static configuration without performing network
// I/O so self-hosted services always boot cleanly even if CVNet is offline.
func NewCVNetProvider(cfg CVNetConfig) (*CVNetProvider, error) {
	cfg.Issuer = strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/")
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	if cfg.Issuer == "" {
		return nil, fmt.Errorf("oauth/cvnet: issuer is required")
	}
	if cfg.ClientID == "" {
		return nil, fmt.Errorf("oauth/cvnet: client_id is required")
	}
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("oauth/cvnet: issuer must be a valid absolute URL")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !cfg.AllowInsecureHTTPInDev) {
		return nil, fmt.Errorf("oauth/cvnet: issuer must use https")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("oauth/cvnet: issuer must not contain userinfo, query, or fragment")
	}
	cooldown := cfg.Cooldown
	if cooldown <= 0 {
		cooldown = cvnetDiscoveryCooldown
	}
	client := cfg.HTTPClient
	if client == nil {
		client = buildSSRFProtectedHTTPClient(cfg.AllowLoopbackInTest)
	}
	return &CVNetProvider{
		cfg:        cfg,
		httpClient: client,
		cooldown:   cooldown,
	}, nil
}

// Name returns "cvnet".
func (p *CVNetProvider) Name() string { return CVNetProviderName }

// Issuer returns the configured canonical CVNet issuer URL.
func (p *CVNetProvider) Issuer() string { return p.cfg.Issuer }

// ClientID returns the registered relying-party client_id.
func (p *CVNetProvider) ClientID() string { return p.cfg.ClientID }

// AuthorizationURL satisfies Provider using the last discovered authorization
// endpoint (or <issuer>/authorize before discovery has run).
func (p *CVNetProvider) AuthorizationURL(state, nonce, codeChallenge string) string {
	p.mu.RLock()
	base := p.endpoints.AuthorizationEndpoint
	p.mu.RUnlock()
	if base == "" {
		base = p.cfg.Issuer + "/authorize"
	}
	return BuildCVNetAuthURL(base, p.cfg.ClientID, "", "openid", state, nonce, codeChallenge)
}

// BuildCVNetAuthURL constructs a standards-based OIDC authorization URL,
// preserving any query parameters already present on authEndpoint.
func BuildCVNetAuthURL(authEndpoint, clientID, redirectURI, scope, state, nonce, codeChallenge string) string {
	u, err := url.Parse(authEndpoint)
	if err != nil {
		return authEndpoint
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	if redirectURI != "" {
		q.Set("redirect_uri", redirectURI)
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String()
}

// Endpoints ensures OIDC discovery has completed and returns the issuer's
// authorization and token endpoints.
func (p *CVNetProvider) Endpoints(ctx context.Context) (CVNetEndpoints, error) {
	if _, _, err := p.ensureDiscovered(ctx); err != nil {
		return CVNetEndpoints{}, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.endpoints, nil
}

// ValidateIDToken verifies signature, ES384 alg, iss, aud, exp, iat skew,
// non-empty sub/jti, and constant-time caller-owned nonce binding.
func (p *CVNetProvider) ValidateIDToken(ctx context.Context, rawIDToken, expectedNonce string) (*CVNetIDClaims, error) {
	if strings.TrimSpace(rawIDToken) == "" || strings.TrimSpace(expectedNonce) == "" {
		return nil, fmt.Errorf("oauth/cvnet: id_token and nonce are required")
	}
	verifier, _, err := p.ensureDiscovered(ctx)
	if err != nil {
		return nil, err
	}
	idToken, err := verifier.Verify(oidc.ClientContext(ctx, p.httpClient), rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("oauth/cvnet: verify id_token: %w", err)
	}
	if idToken.Issuer != p.cfg.Issuer {
		return nil, fmt.Errorf("oauth/cvnet: unexpected issuer")
	}
	if len(idToken.Subject) == 0 || len(idToken.Subject) > cvnetMaxSubjectLength {
		return nil, fmt.Errorf("oauth/cvnet: invalid subject")
	}
	if idToken.IssuedAt.After(time.Now().Add(cvnetMaxIssuedAtSkew)) {
		return nil, fmt.Errorf("oauth/cvnet: id_token issued in the future")
	}

	var extra struct {
		Nonce         string `json:"nonce"`
		JTI           string `json:"jti"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := idToken.Claims(&extra); err != nil {
		return nil, fmt.Errorf("oauth/cvnet: decode claims: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(extra.Nonce), []byte(expectedNonce)) != 1 {
		return nil, fmt.Errorf("oauth/cvnet: nonce mismatch")
	}
	if extra.JTI == "" || len(extra.JTI) > cvnetMaxJTILength {
		return nil, fmt.Errorf("oauth/cvnet: missing or invalid jti")
	}
	return &CVNetIDClaims{
		Issuer:        idToken.Issuer,
		Subject:       idToken.Subject,
		Email:         strings.TrimSpace(extra.Email),
		EmailVerified: extra.EmailVerified,
		JTI:           extra.JTI,
		ExpiresAt:     idToken.Expiry,
	}, nil
}

func (p *CVNetProvider) ensureDiscovered(ctx context.Context) (*oidc.IDTokenVerifier, *oidc.Provider, error) {
	p.mu.RLock()
	if p.verifier != nil && p.provider != nil {
		v, prov := p.verifier, p.provider
		p.mu.RUnlock()
		return v, prov, nil
	}
	p.mu.RUnlock()

	_, err, _ := p.flight.Do("discover", func() (any, error) {
		return nil, p.discoverOnce(context.WithoutCancel(ctx))
	})
	if err != nil {
		return nil, nil, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.verifier == nil || p.provider == nil {
		return nil, nil, ErrCVNetSSOUnavailable
	}
	return p.verifier, p.provider, nil
}

func (p *CVNetProvider) discoverOnce(ctx context.Context) error {
	p.mu.Lock()
	if p.verifier != nil && p.provider != nil {
		p.mu.Unlock()
		return nil
	}
	now := time.Now()
	if !p.lastAttempt.IsZero() && now.Before(p.lastAttempt.Add(p.cooldown)) {
		p.mu.Unlock()
		return ErrCVNetSSOUnavailable
	}
	p.mu.Unlock()

	failed := true
	defer func() {
		if failed {
			p.mu.Lock()
			p.lastAttempt = time.Now()
			p.mu.Unlock()
		}
	}()

	discoverCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	prov, err := oidc.NewProvider(oidc.ClientContext(discoverCtx, p.httpClient), p.cfg.Issuer)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCVNetSSOUnavailable, err)
	}
	var doc struct {
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		JWKSURI               string `json:"jwks_uri"`
	}
	if err := prov.Claims(&doc); err != nil {
		return ErrCVNetSSOUnavailable
	}
	for _, rawEndpoint := range []string{doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.JWKSURI} {
		if !validDiscoveredEndpoint(rawEndpoint, p.cfg.AllowInsecureHTTPInDev) {
			return ErrCVNetSSOUnavailable
		}
	}
	verifier := prov.VerifierContext(oidc.ClientContext(context.WithoutCancel(ctx), p.httpClient), &oidc.Config{
		ClientID:             p.cfg.ClientID,
		SupportedSigningAlgs: []string{oidc.ES384},
	})
	p.mu.Lock()
	p.provider = prov
	p.verifier = verifier
	p.endpoints = CVNetEndpoints{
		Issuer:                p.cfg.Issuer,
		AuthorizationEndpoint: doc.AuthorizationEndpoint,
		TokenEndpoint:         doc.TokenEndpoint,
	}
	p.lastAttempt = time.Time{}
	p.mu.Unlock()
	failed = false
	return nil
}

// buildSSRFProtectedHTTPClient creates an HTTP client that:
//   - Resolves DNS once and validates every IP against private/loopback/link-local/CGNAT/ULA/multicast ranges.
//   - Dials the validated IP literal directly (defeating DNS rebinding).
//   - Disables HTTP redirects.
//   - Caps response bodies at 256 KiB and enforces TLS 1.2+.
func buildSSRFProtectedHTTPClient(allowLoopback bool) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	base := &http.Transport{
		Proxy:               nil, // Never allow proxy env vars to bypass SSRF checks.
		TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("%w: dns resolution failed", ErrCVNetSSRFBlocked)
			}
			for _, ip := range ips {
				unmapped := ip.Unmap()
				if !isAllowedRemoteIP(unmapped, allowLoopback) {
					return nil, ErrCVNetSSRFBlocked
				}
			}
			target := net.JoinHostPort(ips[0].Unmap().String(), port)
			return dialer.DialContext(ctx, network, target)
		},
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &boundedTransport{
			base:     base,
			maxBytes: cvnetMaxResponseBytes,
		},
	}
}

func validDiscoveredEndpoint(raw string, allowInsecureHTTP bool) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && allowInsecureHTTP)
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
	nat64WellKnown  = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalUse   = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPrefix = netip.MustParsePrefix("2002::/16")
)

func isAllowedRemoteIP(ip netip.Addr, allowLoopback bool) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() ||
		cgnatPrefix.Contains(ip) || benchmarkPrefix.Contains(ip) ||
		nat64WellKnown.Contains(ip) || nat64LocalUse.Contains(ip) ||
		sixToFourPrefix.Contains(ip) {
		return false
	}
	if ip.IsLoopback() {
		return allowLoopback
	}
	return true
}

type boundedTransport struct {
	base     http.RoundTripper
	maxBytes int64
}

func (t *boundedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &limitedReadCloser{
		r: io.LimitReader(resp.Body, t.maxBytes+1),
		c: resp.Body,
	}
	return resp, nil
}

type limitedReadCloser struct {
	r io.Reader
	c io.Closer
}

func (l *limitedReadCloser) Read(p []byte) (int, error) { return l.r.Read(p) }
func (l *limitedReadCloser) Close() error               { return l.c.Close() }

func cvnetReplayKey(issuer, jti string) string {
	sum := sha256.Sum256([]byte(issuer + "\x00" + jti))
	return cvnetReplayKeyPrefix + hex.EncodeToString(sum[:])
}

func cvnetReplayTTL(expiresAt time.Time) time.Duration {
	ttl := time.Until(expiresAt) + cvnetReplaySafetyBuffer
	if ttl < cvnetMinReplayKeyTTL {
		return cvnetMinReplayKeyTTL
	}
	return ttl
}
