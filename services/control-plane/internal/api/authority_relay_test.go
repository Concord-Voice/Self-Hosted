package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A bound relay gets the request as it came, and its answer is the route's.
func TestAuthorityRelayHandlerServesTheRelay(t *testing.T) {
	router := gin.New()
	router.POST("/relay", authorityRelayHandler(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		assert.NoError(t, err)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write(body)
	})))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/relay", strings.NewReader("a cancel")))
	assert.Equal(t, http.StatusAccepted, w.Code)
	assert.Equal(t, "a cancel", w.Body.String())

	// The shared test server passes no relay, so only the source shows that the
	// router passes one on.
	raw, err := os.ReadFile("router.go")
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(string(raw), "authorityRelayHandler(dependencies.AuthorityRelay),"))
}
