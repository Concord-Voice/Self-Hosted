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

	jose "github.com/go-jose/go-jose/v4"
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
}
