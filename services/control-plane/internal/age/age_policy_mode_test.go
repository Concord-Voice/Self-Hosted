package age

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAgePolicyMode_StaticAndNonDisabling(t *testing.T) {
	gin.SetMode(gin.TestMode)

	h := NewHandlerWithPolicy(nil, nil, nil, "", logger.New("test"))
	h.SetAgePolicy(config.AgePolicyDisabled)

	r := gin.New()
	r.GET("/api/v1/age/policy", h.GetPolicy)
	r.PUT("/api/v1/age/claim", h.SubmitClaim)
	r.POST("/api/v1/age/resync", h.ResyncClaim)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/age/policy", nil))
	require.Equal(t, http.StatusOK, w.Code)
	var policy JurisdictionPolicy
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &policy))
	assert.Equal(t, config.AgePolicyDisabled, policy.AgePolicy)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPut, "/api/v1/age/claim"},
		{http.MethodPost, "/api/v1/age/resync"},
	} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		require.Equal(t, http.StatusConflict, rec.Code)
		var body map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, "age_policy_disabled", body["code"])
		assert.Equal(t, "age_policy_disabled", body["error_code"])
	}

	h.SetAgePolicy("unknown")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/age/policy", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &policy))
	assert.Equal(t, config.AgePolicyEnabled, policy.AgePolicy)
}
