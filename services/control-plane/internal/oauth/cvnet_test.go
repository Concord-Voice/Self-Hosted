package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

func TestIsAllowedRemoteIP_BlocksInternalRanges(t *testing.T) {
	blocked := []string{
		"0.0.0.0",
		"10.0.0.1",
		"172.16.5.10",
		"192.168.1.50",
		"169.254.169.254",
		"100.64.0.1",
		"224.0.0.1",
		"fc00::1",
		"fe80::1",
		"::ffff:10.0.0.1",
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw).Unmap()
		assert.False(t, isAllowedRemoteIP(ip, false), "must block %s", raw)
		assert.False(t, isAllowedRemoteIP(ip, true), "must block %s even with allowLoopback", raw)
	}
	assert.False(t, isAllowedRemoteIP(netip.MustParseAddr("127.0.0.1"), false))
	assert.True(t, isAllowedRemoteIP(netip.MustParseAddr("127.0.0.1"), true))
	assert.True(t, isAllowedRemoteIP(netip.MustParseAddr("93.184.216.34"), false))
}

func TestCVNetProvider_VerifyIDTokenAndNegativeControls(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	pubJWK := jose.JSONWebKey{
		Key:       &priv.PublicKey,
		KeyID:     "cvk_test_es384",
		Algorithm: "ES384",
		Use:       "sig",
	}

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/oidc/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		issuer := srv.URL + "/api/v1/oidc"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuer,
			"authorization_endpoint":                srv.URL + "/oidc/authorize",
			"token_endpoint":                        issuer + "/token",
			"jwks_uri":                              issuer + "/jwks",
			"id_token_signing_alg_values_supported": []string{"ES384"},
		})
	})
	mux.HandleFunc("/api/v1/oidc/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pubJWK}})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	issuer := srv.URL + "/api/v1/oidc"
	provider, err := NewCVNetProvider(CVNetConfig{
		Issuer:                 issuer,
		ClientID:               "cvrp_service_a",
		AllowInsecureHTTPInDev: true,
		AllowLoopbackInTest:    true,
		HTTPClient:             srv.Client(),
	})
	require.NoError(t, err)

	sign := func(claims map[string]any) string {
		t.Helper()
		b, mErr := json.Marshal(claims)
		require.NoError(t, mErr)
		signer, sErr := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: priv}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "cvk_test_es384"))
		require.NoError(t, sErr)
		sig, sigErr := signer.Sign(b)
		require.NoError(t, sigErr)
		tok, serErr := sig.CompactSerialize()
		require.NoError(t, serErr)
		return tok
	}

	nonce := strings.Repeat("n", 43)
	now := time.Now().UTC()

	// Valid token passes.
	validTok := sign(map[string]any{
		"iss":            issuer,
		"sub":            "cvp1_stable_sub",
		"aud":            "cvrp_service_a",
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"nonce":          nonce,
		"jti":            "jti-valid-1",
		"email":          "alice@example.test",
		"email_verified": true,
	})
	claims, err := provider.ValidateIDToken(context.Background(), validTok, nonce)
	require.NoError(t, err)
	assert.Equal(t, issuer, claims.Issuer)
	assert.Equal(t, "cvp1_stable_sub", claims.Subject)
	assert.Equal(t, "alice@example.test", claims.Email)
	assert.True(t, claims.EmailVerified)

	// Wrong nonce rejected.
	_, err = provider.ValidateIDToken(context.Background(), validTok, strings.Repeat("x", 43))
	require.Error(t, err)

	// Wrong audience rejected.
	wrongAud := sign(map[string]any{
		"iss": issuer, "sub": "cvp1_a", "aud": "cvrp_other", "iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce, "jti": "jti-aud",
	})
	_, err = provider.ValidateIDToken(context.Background(), wrongAud, nonce)
	require.Error(t, err)

	// Wrong issuer rejected.
	wrongIss := sign(map[string]any{
		"iss": "https://evil.example/api/v1/oidc", "sub": "cvp1_a", "aud": "cvrp_service_a", "iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce, "jti": "jti-iss",
	})
	_, err = provider.ValidateIDToken(context.Background(), wrongIss, nonce)
	require.Error(t, err)

	// Expired token rejected.
	expired := sign(map[string]any{
		"iss": issuer, "sub": "cvp1_a", "aud": "cvrp_service_a", "iat": now.Add(-10 * time.Minute).Unix(),
		"exp": now.Add(-5 * time.Minute).Unix(), "nonce": nonce, "jti": "jti-exp",
	})
	_, err = provider.ValidateIDToken(context.Background(), expired, nonce)
	require.Error(t, err)

	// Missing jti rejected.
	noJTI := sign(map[string]any{
		"iss": issuer, "sub": "cvp1_a", "aud": "cvrp_service_a", "iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
	})
	_, err = provider.ValidateIDToken(context.Background(), noJTI, nonce)
	require.Error(t, err)

	// Future iat rejected.
	futureIAT := sign(map[string]any{
		"iss": issuer, "sub": "cvp1_a", "aud": "cvrp_service_a", "iat": now.Add(5 * time.Minute).Unix(),
		"exp": now.Add(10 * time.Minute).Unix(), "nonce": nonce, "jti": "jti-future",
	})
	_, err = provider.ValidateIDToken(context.Background(), futureIAT, nonce)
	require.Error(t, err)
}

func TestApplyCVNetEmailPolicy(t *testing.T) {
	claims := &CVNetIDClaims{Email: "alice@example.test", EmailVerified: true}
	email, verified := applyCVNetEmailPolicy(config.EmailPolicyDisabled, claims)
	assert.Empty(t, email)
	assert.False(t, verified)

	email, verified = applyCVNetEmailPolicy(config.EmailPolicyOptional, claims)
	assert.Equal(t, "alice@example.test", email)
	assert.True(t, verified)

	email, verified = applyCVNetEmailPolicy(config.EmailPolicyOptional, &CVNetIDClaims{Email: "unv@example.test", EmailVerified: false})
	assert.Empty(t, email)
	assert.False(t, verified)
}

func TestNewCVNetProvider_StaticValidationAndLazyBoot(t *testing.T) {
	_, err := NewCVNetProvider(CVNetConfig{Issuer: "http://example.com/api/v1/oidc", ClientID: "cvrp_a"})
	require.Error(t, err)

	// Unreachable HTTPS issuer constructs cleanly (does not block boot).
	p, err := NewCVNetProvider(CVNetConfig{
		Issuer:   "https://127.0.0.1:1/api/v1/oidc",
		ClientID: "cvrp_a",
		Cooldown: time.Millisecond,
	})
	require.NoError(t, err)
	_, err = p.Endpoints(context.Background())
	require.ErrorIs(t, err, ErrCVNetSSOUnavailable)

	// Missing issuer / client_id / userinfo / query rejected.
	_, err = NewCVNetProvider(CVNetConfig{Issuer: "", ClientID: "c"})
	require.Error(t, err)
	_, err = NewCVNetProvider(CVNetConfig{Issuer: "https://example.com/api/v1/oidc", ClientID: ""})
	require.Error(t, err)
	_, err = NewCVNetProvider(CVNetConfig{Issuer: "https://userinfo@example.com/api/v1/oidc", ClientID: "c"})
	require.Error(t, err)
	_, err = NewCVNetProvider(CVNetConfig{Issuer: "https://example.com/api/v1/oidc?q=1", ClientID: "c"})
	require.Error(t, err)
}

func TestCVNetProvider_AuthURLQueryMergeAndSessionUserInfo(t *testing.T) {
	gin.SetMode(gin.TestMode)
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	pubJWK := jose.JSONWebKey{
		Key:       &priv.PublicKey,
		KeyID:     "cvk_sess_es384",
		Algorithm: "ES384",
		Use:       "sig",
	}

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/oidc/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		issuer := srv.URL + "/api/v1/oidc"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuer,
			"authorization_endpoint":                srv.URL + "/oidc/authorize?tenant=cvnet",
			"token_endpoint":                        issuer + "/token",
			"jwks_uri":                              issuer + "/jwks",
			"id_token_signing_alg_values_supported": []string{"ES384"},
		})
	})
	mux.HandleFunc("/api/v1/oidc/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pubJWK}})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	issuer := srv.URL + "/api/v1/oidc"
	p, err := NewCVNetProvider(CVNetConfig{
		Issuer:                 issuer,
		ClientID:               "cvrp_sess",
		AllowInsecureHTTPInDev: true,
		AllowLoopbackInTest:    true,
		HTTPClient:             srv.Client(),
	})
	require.NoError(t, err)

	eps, err := p.Endpoints(context.Background())
	require.NoError(t, err)
	authURL := BuildCVNetAuthURL(eps.AuthorizationEndpoint, "cvrp_sess", "http://127.0.0.1:43210/oauth/callback", "openid email", "state1", strings.Repeat("n", 43), "challenge1")
	assert.Contains(t, authURL, "tenant=cvnet")
	assert.Contains(t, authURL, "client_id=cvrp_sess")
	assert.Contains(t, authURL, "email")
	assert.NotContains(t, authURL, "tenant=cvnet?")

	sign := func(claims map[string]any) string {
		t.Helper()
		b, mErr := json.Marshal(claims)
		require.NoError(t, mErr)
		signer, sErr := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: priv}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "cvk_sess_es384"))
		require.NoError(t, sErr)
		sig, sigErr := signer.Sign(b)
		require.NoError(t, sigErr)
		tok, serErr := sig.CompactSerialize()
		require.NoError(t, serErr)
		return tok
	}

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	h := &Handler{
		deps: HandlerDeps{
			Redis:       rdb,
			SelfHosted:  true,
			EmailPolicy: config.EmailPolicyRequired,
		},
	}

	nonce := strings.Repeat("n", 43)
	now := time.Now().UTC()

	// Unverified email under EMAIL_POLICY=required returns 403 AND consumes jti.
	unvTok := sign(map[string]any{
		"iss": issuer, "sub": "cvp1_u1", "aud": "cvrp_sess", "iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce, "jti": "jti-unv-1",
		"email": "u@example.test", "email_verified": false,
	})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	_, ok := h.cvnetSessionUserInfo(context.Background(), c, p, nonce, unvTok)
	assert.False(t, ok)
	assert.Equal(t, http.StatusForbidden, w.Code)

	// Replaying the same jti returns 401 invalid_id_token.
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	_, ok = h.cvnetSessionUserInfo(context.Background(), c, p, nonce, unvTok)
	assert.False(t, ok)
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// Valid verified token succeeds.
	okTok := sign(map[string]any{
		"iss": issuer, "sub": "cvp1_u2", "aud": "cvrp_sess", "iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce, "jti": "jti-ok-1",
		"email": "ok@example.test", "email_verified": true,
	})
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	ui, ok := h.cvnetSessionUserInfo(context.Background(), c, p, nonce, okTok)
	require.True(t, ok)
	assert.Equal(t, CVNetProviderName, ui.Provider)
	assert.Equal(t, issuer, ui.ProviderIssuer)
	assert.Equal(t, "ok@example.test", ui.Email)

	// Invalid token returns 401.
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	_, ok = h.cvnetSessionUserInfo(context.Background(), c, p, nonce, "not-a-jwt")
	assert.False(t, ok)
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// Discovered HTTP endpoint rejected when AllowInsecureHTTPInDev is false.
	assert.False(t, validDiscoveredEndpoint("http://evil.example/jwks", false))
	assert.True(t, validDiscoveredEndpoint("https://good.example/jwks", false))
	assert.True(t, validDiscoveredEndpoint("http://127.0.0.1:8080/jwks", true))
	assert.False(t, validDiscoveredEndpoint("ftp://evil.example/jwks", true))
	assert.False(t, validDiscoveredEndpoint("", true))
}

func TestIsAllowedRemoteIP_ExtendedReservedRanges(t *testing.T) {
	for _, raw := range []string{"64:ff9b::10.0.0.1", "64:ff9b:1::1", "2002:0a00:0001::", "198.18.0.1", "ff02::1"} {
		ip := netip.MustParseAddr(raw).Unmap()
		assert.False(t, isAllowedRemoteIP(ip, true), "must block %s", raw)
	}
	assert.False(t, isAllowedRemoteIP(netip.Addr{}, false))
	assert.True(t, isAllowedRemoteIP(netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"), false))
}

func TestCVNetProvider_AccessorsCooldownSSRFAndInitiateWithBody(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Invalid issuer URL rejected.
	_, err := NewCVNetProvider(CVNetConfig{Issuer: "://bad", ClientID: "c"})
	require.Error(t, err)

	// Test server with redirect + discovery.
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/oidc/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		issuer := srv.URL + "/api/v1/oidc"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuer,
			"authorization_endpoint":                srv.URL + "/oidc/authorize",
			"token_endpoint":                        issuer + "/token",
			"jwks_uri":                              issuer + "/jwks",
			"id_token_signing_alg_values_supported": []string{"ES384"},
		})
	})
	mux.HandleFunc("/api/v1/oidc/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{})
	})
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/api/v1/oidc/jwks", http.StatusFound)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	issuer := srv.URL + "/api/v1/oidc"
	p, err := NewCVNetProvider(CVNetConfig{
		Issuer:                 issuer,
		ClientID:               "cvrp_acc",
		AllowInsecureHTTPInDev: true,
		AllowLoopbackInTest:    true,
		HTTPClient:             srv.Client(),
	})
	require.NoError(t, err)
	assert.Equal(t, CVNetProviderName, p.Name())
	assert.Equal(t, issuer, p.Issuer())
	assert.Equal(t, "cvrp_acc", p.ClientID())
	assert.Contains(t, p.AuthorizationURL("s1", "n1", "c1"), issuer+"/authorize")

	// Empty token/nonce rejected.
	_, err = p.ValidateIDToken(context.Background(), "", "n")
	require.Error(t, err)
	_, err = p.ValidateIDToken(context.Background(), "t", "")
	require.Error(t, err)

	// SSRF-protected client with allowLoopback=true reaches httptest and refuses redirects.
	ssrfClient := buildSSRFProtectedHTTPClient(true)
	resp, err := ssrfClient.Get(srv.URL + "/redir")
	require.NoError(t, err)
	assert.Equal(t, http.StatusFound, resp.StatusCode)
	_ = resp.Body.Close()
	_, err = ssrfClient.Get("http://nonexistent.invalid/test")
	require.Error(t, err)

	// Unreachable provider hits cooldown on second call.
	downP, err := NewCVNetProvider(CVNetConfig{
		Issuer:   "https://127.0.0.1:1/api/v1/oidc",
		ClientID: "cvrp_down",
		Cooldown: time.Hour,
	})
	require.NoError(t, err)
	_, err = downP.ValidateIDToken(context.Background(), "tok", strings.Repeat("n", 43))
	require.ErrorIs(t, err, ErrCVNetSSOUnavailable)
	_, err = downP.Endpoints(context.Background())
	require.ErrorIs(t, err, ErrCVNetSSOUnavailable)

	// Bad jwks_uri scheme rejected during discovery.
	var badSrv *httptest.Server
	badMux := http.NewServeMux()
	badMux.HandleFunc("/api/v1/oidc/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		badIssuer := badSrv.URL + "/api/v1/oidc"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 badIssuer,
			"authorization_endpoint": badIssuer + "/authorize",
			"token_endpoint":         badIssuer + "/token",
			"jwks_uri":               "ftp://evil.example/jwks",
		})
	})
	badSrv = httptest.NewServer(badMux)
	defer badSrv.Close()
	badP, err := NewCVNetProvider(CVNetConfig{
		Issuer:                 badSrv.URL + "/api/v1/oidc",
		ClientID:               "cvrp_bad",
		AllowInsecureHTTPInDev: true,
		AllowLoopbackInTest:    true,
		HTTPClient:             badSrv.Client(),
	})
	require.NoError(t, err)
	_, err = badP.Endpoints(context.Background())
	require.ErrorIs(t, err, ErrCVNetSSOUnavailable)

	// Handler.InitiateWithBody flows for cvnet.
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	reg := NewRegistry()
	reg.Register(p)
	h := NewHandler(HandlerDeps{
		Registry:    reg,
		Redis:       rdb,
		SelfHosted:  true,
		EmailPolicy: config.EmailPolicyOptional,
	})
	r := gin.New()
	r.POST("/initiate/:provider", h.InitiateWithBody)

	binding := testClientBindingHeader(t)
	doInit := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/initiate/cvnet", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(clientBindingHeader, binding)
		r.ServeHTTP(w, req)
		return w
	}

	// Bad redirect URI rejected.
	w := doInit(`{"intent":"sign_in","redirect_uri":"http://localhost:43210/oauth/callback","code_challenge":"` + strings.Repeat("a", 43) + `"}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// Happy path with EmailPolicyOptional requests "openid email".
	w = doInit(`{"intent":"sign_in","redirect_uri":"http://127.0.0.1:43210/oauth/callback","code_challenge":"` + strings.Repeat("a", 43) + `"}`)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"scope":"openid email"`)
	assert.Contains(t, w.Body.String(), `"client_id":"cvrp_acc"`)

	// Happy path with EmailPolicyDisabled requests "openid" only.
	h.deps.EmailPolicy = config.EmailPolicyDisabled
	w = doInit(`{"intent":"sign_in","redirect_uri":"http://127.0.0.1:43210/oauth/callback","code_challenge":"` + strings.Repeat("a", 43) + `"}`)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"scope":"openid"`)

	// Unreachable provider returns 503.
	downReg := NewRegistry()
	downReg.Register(downP)
	h.deps.Registry = downReg
	w = doInit(`{"intent":"sign_in","redirect_uri":"http://127.0.0.1:43210/oauth/callback","code_challenge":"` + strings.Repeat("a", 43) + `"}`)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)

	// cvnetSessionUserInfo with unreachable provider returns 503.
	rw := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rw)
	_, ok := h.cvnetSessionUserInfo(context.Background(), c, downP, strings.Repeat("n", 43), "tok")
	assert.False(t, ok)
	assert.Equal(t, http.StatusServiceUnavailable, rw.Code)

	// Closed miniredis on InitiateWithBody returns 500.
	h.deps.Registry = reg
	mr.Close()
	w = doInit(`{"intent":"sign_in","redirect_uri":"http://127.0.0.1:43210/oauth/callback","code_challenge":"` + strings.Repeat("a", 43) + `"}`)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}
