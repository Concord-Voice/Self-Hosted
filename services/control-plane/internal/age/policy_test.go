package age

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestBuildPolicy_Default(t *testing.T) {
	t.Parallel()

	p := BuildPolicy("")
	assert.Equal(t, PolicyVersion, p.PolicyVersion)
	assert.Equal(t, ObligationSchemaVersion, p.ObligationSchemaVersion)
	require.Len(t, p.Jurisdictions, 5)
	assert.Equal(t, "AU", p.Jurisdictions[0].Code)
	assert.Equal(t, 2, p.Jurisdictions[0].Level)
	assert.Equal(t, "SG", p.Jurisdictions[1].Code)
	assert.Equal(t, 2, p.Jurisdictions[1].Level)
	assert.Equal(t, "US-LA", p.Jurisdictions[2].Code)
	assert.Equal(t, 1, p.Jurisdictions[2].Level)
	assert.Equal(t, "US-TX", p.Jurisdictions[3].Code)
	assert.Equal(t, 1, p.Jurisdictions[3].Level)
	assert.Equal(t, "US-UT", p.Jurisdictions[4].Code)
	assert.Equal(t, 1, p.Jurisdictions[4].Level)
	assert.True(t, p.VPNPolicy.RequiresNegativeCertification)
	assert.False(t, p.VPNPolicy.ForcesLevel2)
	assert.Equal(t, "medium", p.VPNPolicy.ConfidenceCap)
	assert.Equal(t, "block", p.Level2Policy.Action)
	assert.Empty(t, p.Level2Policy.VerifierURL)
}

func TestBuildPolicy_MatchesParityFixture(t *testing.T) {
	t.Parallel()

	fixtureBytes, err := os.ReadFile("testdata/age-jurisdiction-policy-v1.json")
	require.NoError(t, err)

	var fixturePolicy JurisdictionPolicy
	require.NoError(t, json.Unmarshal(fixtureBytes, &fixturePolicy))
	assert.Equal(t, fixturePolicy, BuildPolicy(""))
}

func TestBuildPolicy_ValidRedirectURL(t *testing.T) {
	t.Parallel()

	p := BuildPolicy("https://verify.example.com/age")
	assert.Equal(t, "redirect", p.Level2Policy.Action)
	assert.Equal(t, "https://verify.example.com/age", p.Level2Policy.VerifierURL)
}

func TestBuildPolicy_InvalidURLFailsClosedToBlock(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{
		"http://verify.example.com/age",
		"https://localhost/age",
		"https://127.0.0.1/age",
		"https://user:pass@verify.example.com/age", // pragma: allowlist secret; trufflehog:ignore -- synthetic URL, not a credential
		"https://verify.example.com/age#frag",
	} {
		p := BuildPolicy(bad)
		assert.Equal(t, "block", p.Level2Policy.Action, "url=%s", bad)
		assert.Empty(t, p.Level2Policy.VerifierURL, "url=%s", bad)
	}
}

func TestGetPolicy_IPAndHeaderBlindAndZeroDBRedisTouch(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	// Nil db and nil redis prove structurally zero persistence/cache I/O.
	h := NewHandlerWithPolicy(nil, nil, nil, "", logger.New("test"))
	r := gin.New()
	r.GET("/api/v1/age/policy", h.GetPolicy)

	req1 := httptest.NewRequest(http.MethodGet, "/api/v1/age/policy", nil)
	req1.RemoteAddr = "198.51.100.7:12345"
	req1.Header.Set("X-Forwarded-For", "203.0.113.42")
	req1.Header.Set("X-Real-IP", "203.0.113.42")
	req1.Header.Set("CF-IPCountry", "AU")
	req1.Header.Set("CF-Region-Code", "TX")
	req1.Header.Set("Accept-Language", "en-AU")
	req1.Header.Set("Cookie", "session=should-be-ignored")

	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/age/policy", nil)
	req2.RemoteAddr = "192.0.2.9:54321"
	req2.Header.Set("CF-IPCountry", "US")
	req2.Header.Set("Accept-Language", "fr-CA")

	w1 := httptest.NewRecorder()
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w1, req1)
	r.ServeHTTP(w2, req2)

	require.Equal(t, http.StatusOK, w1.Code)
	require.Equal(t, http.StatusOK, w2.Code)
	assert.Equal(t, "public, max-age=3600", w1.Header().Get("Cache-Control"))
	assert.Equal(t, "application/json; charset=utf-8", w1.Header().Get("Content-Type"))
	assert.Equal(t, w1.Body.Bytes(), w2.Body.Bytes())
}

func TestAgeRoutes_LoggerEmitsZeroClientIP(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	var buf bytes.Buffer
	log := logger.NewWithWriter(&buf)
	h := NewHandlerWithPolicy(nil, nil, nil, "", log)

	r := gin.New()
	r.Use(middleware.RequestID())
	r.Use(middleware.Logger(log))
	r.GET("/api/v1/age/policy", h.GetPolicy)
	r.GET("/api/v1/age/status", h.GetStatus)
	r.PUT("/api/v1/age/claim", h.SubmitClaim)
	r.POST("/api/v1/age/resync", h.ResyncClaim)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/age/policy"},
		{http.MethodGet, "/api/v1/age/status"},
		{http.MethodPut, "/api/v1/age/claim"},
		{http.MethodPost, "/api/v1/age/resync"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.RemoteAddr = "198.51.100.7:12345"
		req.Header.Set("X-Forwarded-For", "203.0.113.42")
		req.Header.Set("X-Real-IP", "203.0.113.42")
		req.Header.Set("CF-IPCountry", "AU")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
	}

	logged := buf.String()
	assert.NotEmpty(t, logged)
	assert.NotContains(t, logged, "203.0.113.42")
	assert.NotContains(t, logged, "198.51.100.7")
	assert.NotContains(t, logged, "CF-IPCountry")
	assert.NotContains(t, logged, "AU")
}
