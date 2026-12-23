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
// The billing routes are not registered here; they use only the parsed id.
func TestServerRoutesRefuseIDsPostgresCannotRead(t *testing.T) {
	adminToken := strings.Repeat("sweep-", 6)
	t.Setenv("TEST_DIRECTORY_ADMIN_TOKEN", adminToken)
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "idsweepowner")
	serverID := ts.CreateTestServer(t, owner.ID, "ID Sweep")
	headers := testhelpers.AuthHeaders(owner.AccessToken)
	headers["X-Admin-Token"] = []string{adminToken}
	param := regexp.MustCompile(`:[A-Za-z_]+`)

	swept, sweptAdmin := 0, 0
	for _, route := range ts.Router.Routes() {
		switch {
		case strings.HasPrefix(route.Path, "/api/v1/servers/:id"):
			swept++
		case strings.HasPrefix(route.Path, "/api/v1/admin/directory/servers/:id"):
			sweptAdmin++
		default:
			continue
		}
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
			want := `{"error":"Invalid ID"}`
			if odd == ":id" {
				want = `{"error":"Invalid server ID"}`
			}
			w := ts.DoRequest(route.Method, path, map[string]interface{}{}, headers)
			assert.Equal(t, http.StatusBadRequest, w.Code, "%s %s with an odd %s", route.Method, route.Path, odd)
			assert.Equal(t, want, w.Body.String(), "%s %s with an odd %s", route.Method, route.Path, odd)
		}
	}
	require.Greater(t, swept, 50, "the sweep must see the server routes")
	require.Equal(t, 2, sweptAdmin, "the sweep must see delist and reinstate")
}
