package servers_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// uuid.Parse accepts spellings PostgreSQL refuses, so an id could pass the
// handler's check and then fail in the database as a 500.
func TestServerRoutesRefuseIDsPostgresCannotRead(t *testing.T) {
	ts := setupTS(t)
	routes := []struct{ method, suffix string }{
		{http.MethodGet, ""},
		{http.MethodGet, "/entitlements"},
		{http.MethodPatch, ""},
		{http.MethodDelete, ""},
	}
	call := func(t *testing.T, method, suffix string, spell func(string) string) (int, map[string]interface{}) {
		t.Helper()
		user := newInlineOwner(t, ts)
		serverID := ts.CreateTestServer(t, user.ID, "Spelling")
		var body interface{}
		if method == http.MethodPatch {
			body = map[string]interface{}{"name": "Renamed"}
		}
		w := ts.DoRequest(method, pathServersSlash+spell(serverID)+suffix, body, testhelpers.AuthHeaders(user.AccessToken))
		var resp map[string]interface{}
		testhelpers.ParseJSON(t, w, &resp)
		return w.Code, resp
	}
	for _, r := range routes {
		for name, spell := range map[string]func(string) string{
			"urn":            func(id string) string { return "urn:uuid:" + id },
			"unknown quotes": func(id string) string { return "x" + id + "y" },
		} {
			t.Run(r.method+r.suffix+"/"+name, func(t *testing.T) {
				code, resp := call(t, r.method, r.suffix, spell)
				require.Equal(t, http.StatusBadRequest, code, resp)
				assert.Equal(t, "Invalid server ID", resp["error"])
			})
		}
		for name, spell := range map[string]func(string) string{
			"canonical":  func(id string) string { return id },
			"uppercase":  strings.ToUpper,
			"no hyphens": func(id string) string { return strings.ReplaceAll(id, "-", "") },
			"braces":     func(id string) string { return "{" + id + "}" },
		} {
			t.Run(r.method+r.suffix+"/"+name+" still works", func(t *testing.T) {
				code, resp := call(t, r.method, r.suffix, spell)
				require.Equal(t, http.StatusOK, code, resp)
			})
		}
	}
}
