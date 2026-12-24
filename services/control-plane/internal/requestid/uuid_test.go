package requestid

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const canonicalUUID = "c0ffee00-abcd-4ef0-8abc-0123456789ab"

func TestCanonical_AcceptsUUIDSpellings(t *testing.T) {
	cases := map[string]string{
		"canonical": canonicalUUID,
		"uppercase": strings.ToUpper(canonicalUUID),
		"braces":    "{" + canonicalUUID + "}",
		"URN":       "urn:uuid:" + canonicalUUID,
		"raw hex":   strings.ReplaceAll(canonicalUUID, "-", ""),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := Canonical(raw)
			require.NoError(t, err)
			assert.Equal(t, canonicalUUID, got)
		})
	}
}

func TestCanonical_RejectsMalformedUUID(t *testing.T) {
	got, err := Canonical("not-a-uuid")
	require.Error(t, err)
	assert.Empty(t, got)
}

func TestParam_MalformedUUIDDoesNotMutateResponse(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Params = gin.Params{{Key: "id", Value: "not-a-uuid"}}

	got, err := Param(context, "id")
	require.Error(t, err)
	assert.Empty(t, got)
	assert.Equal(t, http.StatusOK, recorder.Code, "Param leaves status selection to the handler")
	assert.Empty(t, recorder.Body.String(), "Param must not write an error body")
	assert.False(t, context.IsAborted(), "Param must not abort the handler chain")
}

func TestCanonicalServerParams(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/:id/:role_id", CanonicalServerParams(), func(c *gin.Context) {
		c.String(http.StatusOK, c.Param("id")+" "+c.Param("role_id"))
	})
	upper := strings.ToUpper(canonicalUUID)
	for name, tc := range map[string]struct {
		id, role string
		status   int
		body     string
	}{
		"canonical":          {canonicalUUID, canonicalUUID, http.StatusOK, canonicalUUID + " " + canonicalUUID},
		"uppercase":          {upper, upper, http.StatusOK, canonicalUUID + " " + canonicalUUID},
		"braces":             {"{" + upper + "}", canonicalUUID, http.StatusOK, canonicalUUID + " " + canonicalUUID},
		"raw hex":            {strings.ReplaceAll(upper, "-", ""), canonicalUUID, http.StatusOK, canonicalUUID + " " + canonicalUUID},
		"not a UUID":         {"me", canonicalUUID, http.StatusOK, "me " + canonicalUUID},
		"URN":                {"urn:uuid:" + canonicalUUID, canonicalUUID, http.StatusBadRequest, `{"error":"Invalid server ID"}`},
		"unknown quotes":     {"x" + canonicalUUID + "y", canonicalUUID, http.StatusBadRequest, `{"error":"Invalid server ID"}`},
		"opening brace only": {"{" + canonicalUUID + "y", canonicalUUID, http.StatusBadRequest, `{"error":"Invalid server ID"}`},
		"closing brace only": {"x" + canonicalUUID + "}", canonicalUUID, http.StatusBadRequest, `{"error":"Invalid server ID"}`},
		"URN for a child":    {canonicalUUID, "urn:uuid:" + canonicalUUID, http.StatusBadRequest, `{"error":"Invalid ID"}`},
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/"+tc.id+"/"+tc.role, nil))
			assert.Equal(t, tc.status, w.Code)
			assert.Equal(t, tc.body, w.Body.String())
		})
	}
}
