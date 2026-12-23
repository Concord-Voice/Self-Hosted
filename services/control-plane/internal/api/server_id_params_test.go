package api_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// uuid.Parse accepts spellings PostgreSQL refuses, so a handler that checks an
// id with it and then uses the raw spelling in SQL answers 500. The sweep reads
// the real route table, so a new server route is covered when it is added.
func TestServerRoutesRefuseIDsPostgresCannotRead(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "idsweepowner")
	serverID := ts.CreateTestServer(t, owner.ID, "ID Sweep")
	param := regexp.MustCompile(`:[A-Za-z_]+`)

	swept := 0
	for _, route := range ts.Router.Routes() {
		if !strings.HasPrefix(route.Path, "/api/v1/servers/:id") {
			continue
		}
		swept++
		names := param.FindAllString(route.Path, -1)
		for _, odd := range names {
			path := param.ReplaceAllStringFunc(route.Path, func(name string) string {
				id := uuid.NewString()
				if name == ":id" {
					id = serverID
				}
				if name == odd {
					return "urn:uuid:" + id
				}
				return id
			})
			w := ts.DoRequest(route.Method, path, map[string]interface{}{}, testhelpers.AuthHeaders(owner.AccessToken))
			assert.Less(t, w.Code, http.StatusInternalServerError, "%s %s with an odd %s: %s", route.Method, route.Path, odd, w.Body.String())
			// The billing routes only ever use the parsed id, so they accept it.
			if !strings.Contains(route.Path, "/billing/") && !strings.Contains(route.Path, "/afterburner") {
				assert.Equal(t, http.StatusBadRequest, w.Code, "%s %s with an odd %s: %s", route.Method, route.Path, odd, w.Body.String())
			}
		}
	}
	require.Greater(t, swept, 50, "the sweep must see the server routes")
}
