package cvnetoidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testKEK1 = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" // pragma: allowlist secret
	testKEK2 = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" // pragma: allowlist secret
)

func TestKeyring_SealOpenAndAADBinding(t *testing.T) {
	ring1, err := ParseKeyring(testKEK1, 1, "")
	require.NoError(t, err)
	assert.Equal(t, 1, ring1.ActiveVersion())

	ct, nonce, ver, err := ring1.Seal("cvk_111111111111", SigningAlgES384, []byte("secret-pkcs8"))
	require.NoError(t, err)
	assert.Equal(t, 1, ver)

	// Decryption with rotated keyring carrying retired v1 succeeds.
	ring2, err := ParseKeyring(testKEK2, 2, "1:"+testKEK1)
	require.NoError(t, err)
	plain, err := ring2.Open("cvk_111111111111", SigningAlgES384, ver, ct, nonce)
	require.NoError(t, err)
	assert.Equal(t, []byte("secret-pkcs8"), plain)

	// Wrong kid AAD fails closed.
	_, err = ring2.Open("cvk_222222222222", SigningAlgES384, ver, ct, nonce)
	require.Error(t, err)

	// Missing retired version fails closed.
	ringNoRetired, err := ParseKeyring(testKEK2, 2, "")
	require.NoError(t, err)
	_, err = ringNoRetired.Open("cvk_111111111111", SigningAlgES384, ver, ct, nonce)
	require.Error(t, err)

	// Malformed inputs fail closed.
	_, err = ParseKeyring("bad", 1, "")
	require.Error(t, err)
	_, err = ParseKeyring(testKEK1, 0, "")
	require.Error(t, err)
	_, err = ParseKeyring(testKEK1, 1, "1:"+testKEK2)
	require.Error(t, err)
	_, err = ParseKeyring(testKEK1, 1, "invalid_entry")
	require.Error(t, err)
	_, err = ParseKeyring(testKEK1, 1, "0:"+testKEK2)
	require.Error(t, err)
	_, err = ParseKeyring(testKEK1, 1, "2:nothex")
	require.Error(t, err)
	// Short nonce rejected.
	_, err = ring2.Open("cvk_111111111111", SigningAlgES384, ver, ct, []byte("short"))
	require.Error(t, err)
	// Tampered ciphertext rejected.
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0xff
	_, err = ring2.Open("cvk_111111111111", SigningAlgES384, ver, tampered, nonce)
	require.Error(t, err)
	// Wrong alg AAD rejected.
	_, err = ring2.Open("cvk_111111111111", "RS256", ver, ct, nonce)
	require.Error(t, err)
	// Nil keyring rejected.
	var nilRing *Keyring
	_, _, _, err = nilRing.Seal("k", SigningAlgES384, []byte("x"))
	require.Error(t, err)
	_, err = nilRing.Open("k", SigningAlgES384, 1, ct, nonce)
	require.Error(t, err)
}

func TestDerivePairwiseSubject_StableAndServiceScoped(t *testing.T) {
	master := make([]byte, 32)
	saltA := make([]byte, 32)
	saltB := make([]byte, 32)
	saltA[0] = 1
	saltB[0] = 2
	userID := uuid.NewString()

	subA1, err := DerivePairwiseSubject(master, saltA, "cvrp_service_a", userID)
	require.NoError(t, err)
	subA2, err := DerivePairwiseSubject(master, saltA, "cvrp_service_a", userID)
	require.NoError(t, err)
	assert.Equal(t, subA1, subA2)
	assert.True(t, strings.HasPrefix(subA1, "cvp1_"))

	subB, err := DerivePairwiseSubject(master, saltB, "cvrp_service_b", userID)
	require.NoError(t, err)
	assert.NotEqual(t, subA1, subB)

	subOtherUser, err := DerivePairwiseSubject(master, saltA, "cvrp_service_a", uuid.NewString())
	require.NoError(t, err)
	assert.NotEqual(t, subA1, subOtherUser)

	// Invalid arguments rejected.
	_, err = DerivePairwiseSubject([]byte("short"), saltA, "cvrp_a", userID)
	require.Error(t, err)
	_, err = DerivePairwiseSubject(master, []byte("short"), "cvrp_a", userID)
	require.Error(t, err)
	_, err = DerivePairwiseSubject(master, saltA, "", userID)
	require.Error(t, err)
	_, err = DerivePairwiseSubject(master, saltA, "cvrp_a", "not-a-uuid")
	require.Error(t, err)
}

func TestRedirectAndPKCEValidation(t *testing.T) {
	assert.NoError(t, ValidateLoopbackRedirectStrict("http://127.0.0.1:43210/oauth/callback"))
	assert.Error(t, ValidateLoopbackRedirectStrict(""))
	assert.Error(t, ValidateLoopbackRedirectStrict("http://127.0.0.1:43210/oauth/callback\n"))
	assert.Error(t, ValidateLoopbackRedirectStrict("://bad"))
	assert.Error(t, ValidateLoopbackRedirectStrict("http://127.0.0.1/oauth/callback"))
	assert.Error(t, ValidateLoopbackRedirectStrict("http://127.0.0.1:80/oauth/callback"))
	assert.Error(t, ValidateLoopbackRedirectStrict("http://localhost:43210/oauth/callback"))
	assert.Error(t, ValidateLoopbackRedirectStrict("https://127.0.0.1:43210/oauth/callback"))
	assert.Error(t, ValidateLoopbackRedirectStrict("http://127.0.0.1:43210/oauth/callback?x=1"))
	assert.Error(t, ValidateLoopbackRedirectStrict("http://127.0.0.1:43210/other"))

	assert.NoError(t, ValidateExplicitRedirectURI("https://service.example/callback"))
	assert.Error(t, ValidateExplicitRedirectURI("relative/path"))
	assert.Error(t, ValidateExplicitRedirectURI("https://service.example/*"))
	assert.Error(t, ValidateExplicitRedirectURI("http://service.example/callback"))
	assert.Error(t, ValidateExplicitRedirectURI("https://service.example/../callback"))
	assert.Error(t, ValidateClientRedirect(nil, "https://service.example/callback"))
	assert.Error(t, ValidateClientRedirect(&Client{RedirectPolicy: "unknown"}, "https://service.example/callback"))

	assert.NoError(t, ValidateServiceOriginMetadata("https://192.168.1.25:8443"))
	assert.NoError(t, ValidateServiceOriginMetadata("http://nas.local:8080"))
	assert.Error(t, ValidateServiceOriginMetadata("relative/origin"))
	assert.Error(t, ValidateServiceOriginMetadata("https://user:pass@nas.local")) // pragma: allowlist secret; trufflehog:ignore -- synthetic URL fixture
	assert.Error(t, ValidateServiceOriginMetadata("ftp://nas.local"))
	assert.Error(t, ValidateDisplayName("bad\u202ename"))

	verifier := strings.Repeat("a", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	assert.True(t, ValidatePKCEChallenge(challenge))
	assert.True(t, VerifyPKCEVerifier(verifier, challenge))
	assert.False(t, VerifyPKCEVerifier("short", challenge))
	assert.False(t, VerifyPKCEVerifier(strings.Repeat("b", 43), challenge))
	assert.False(t, ValidatePKCEChallenge("too-short"))
	assert.True(t, ValidateNonce(strings.Repeat("N", 43)))
	assert.False(t, ValidateNonce("short"))
}

func TestValidateRequestedScopes(t *testing.T) {
	scopes, ok := validateRequestedScopes("openid", false)
	assert.True(t, ok)
	assert.Equal(t, []string{"openid"}, scopes)

	scopes, ok = validateRequestedScopes("openid email", false)
	assert.True(t, ok)
	assert.Equal(t, []string{"openid"}, scopes)

	scopes, ok = validateRequestedScopes("openid email", true)
	assert.True(t, ok)
	assert.Equal(t, []string{"openid", "email"}, scopes)

	scopes, ok = validateRequestedScopes("email openid email", false)
	assert.True(t, ok)
	assert.Equal(t, []string{"openid"}, scopes)

	scopes, ok = validateRequestedScopes("email openid email", true)
	assert.True(t, ok)
	assert.Equal(t, []string{"openid", "email"}, scopes)

	_, ok = validateRequestedScopes("openid email profile", false)
	assert.False(t, ok)

	_, ok = validateRequestedScopes("openid profile", false)
	assert.False(t, ok)

	_, ok = validateRequestedScopes("openid profile", true)
	assert.False(t, ok)

	_, ok = validateRequestedScopes("email", false)
	assert.False(t, ok)

	_, ok = validateRequestedScopes("email", true)
	assert.False(t, ok)

	_, ok = validateRequestedScopes("", true)
	assert.False(t, ok)
}

func TestDisabledHandlerFailsClosed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := NewHandler(HandlerDeps{Enabled: false})
	r := gin.New()
	r.GET("/.well-known/openid-configuration", h.Discovery)
	r.GET("/jwks", h.JWKS)
	r.POST("/authorize/preview", h.AuthorizePreview)
	r.POST("/authorize", h.Authorize)
	r.POST("/token", h.Token)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/.well-known/openid-configuration"},
		{http.MethodGet, "/jwks"},
		{http.MethodPost, "/authorize/preview"},
		{http.MethodPost, "/authorize"},
		{http.MethodPost, "/token"},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		r.ServeHTTP(w, req)
		assert.Equal(t, http.StatusNotFound, w.Code, tc.path)
		assert.Contains(t, w.Body.String(), "oidc_issuer_disabled")
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	}
}

func TestSignIDToken_ES384HeaderAndMinimalClaims(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	now := time.Now().UTC()
	tok, err := SignIDToken(&ActiveKey{KID: "cvk_unit_1", Alg: SigningAlgES384, PrivateKey: priv}, IDTokenClaims{
		Issuer:    "https://api.concordvoice.chat/api/v1/oidc",
		Subject:   "cvp1_subject_abc",
		Audience:  "cvrp_service_a",
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(5 * time.Minute).Unix(),
		AuthTime:  now.Unix(),
		Nonce:     strings.Repeat("n", 43),
		JTI:       uuid.NewString(),
	})
	require.NoError(t, err)

	parsed, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.ES384})
	require.NoError(t, err)
	require.Len(t, parsed.Signatures, 1)
	assert.Equal(t, "cvk_unit_1", parsed.Signatures[0].Header.KeyID)
	assert.Equal(t, "JWT", parsed.Signatures[0].Header.ExtraHeaders[jose.HeaderType])

	payload, err := parsed.Verify(&priv.PublicKey)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(payload, &decoded))
	assert.Equal(t, "cvp1_subject_abc", decoded["sub"])
	assert.NotContains(t, decoded, "email")
	assert.NotContains(t, decoded, "email_verified")

	_, err = SignIDToken(nil, IDTokenClaims{})
	require.ErrorIs(t, err, ErrNoActiveSigningKey)
}

func TestAppendQueryParamsAndDecodeBoundedJSON(t *testing.T) {
	out := appendQueryParams("http://127.0.0.1:43210/oauth/callback", map[string]string{
		"code":  "abc",
		"state": "xyz",
	})
	assert.Contains(t, out, "code=abc")
	assert.Contains(t, out, "state=xyz")

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"unknown":true}`))
	var dst authorizeRequest
	assert.False(t, decodeBoundedJSON(c, &dst))
	assert.Equal(t, http.StatusBadRequest, w.Code)
}
