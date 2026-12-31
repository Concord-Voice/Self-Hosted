package servers_test

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/activepresence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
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

type recordingDeleter struct{ keys []string }

func (d *recordingDeleter) DeleteObject(_ context.Context, key string) error {
	d.keys = append(d.keys, key)
	return nil
}

// plainTxRail runs the delete in an ordinary transaction. This test is about
// what follows the commit.
type plainTxRail struct{ db *sql.DB }

func (r plainTxRail) WithGatedRevocationTx(ctx context.Context, _ []uuid.UUID, begin func() func(), run func(*sql.Tx) error) error {
	defer begin()()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	return run(tx)      // the delete commits
}

func (plainTxRail) CapturePlansTx(context.Context, *sql.Tx, []activepresence.Plan) error { return nil }

func (plainTxRail) CompleteAlreadyGated(context.Context, *sql.Tx, []activepresence.PlanKey) error {
	return nil
}

// The stored image is named after the canonical id. Removing it through another
// spelling used to clear the column and leave the file.
func TestUpdateServerRemovesTheStoredImageForAnySpelling(t *testing.T) {
	ts := setupTS(t)
	store := &recordingDeleter{}
	h := servers.NewHandler(ts.DB, logger.New("test"), ts.Hub,
		rbac.NewResolver(ts.DB, rbac.NewPermissionCache(ts.Redis), logger.New("test")), fixedServerTierResolver{})
	h.SetRedis(ts.Redis)
	h.SetMediaStore(store)
	h.SetActivePlanRail(plainTxRail{db: ts.DB})
	r := gin.New()
	r.PATCH("/servers/:id", middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil),
		requestid.CanonicalServerParams(), h.UpdateServer)
	r.DELETE("/servers/:id", middleware.AuthRequired(testhelpers.TestJWTSecret, ts.Redis, ts.DB, nil),
		requestid.CanonicalServerParams(), h.DeleteServer)

	user := newInlineOwner(t, ts)
	serverID := ts.CreateTestServer(t, user.ID, "Spelling")
	req := httptest.NewRequest(http.MethodPatch, "/servers/"+strings.ToUpper(serverID),
		strings.NewReader(`{"name":"Spelling","icon_url":null,"banner_url":null}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+user.AccessToken)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	images := []string{"server-icons/" + serverID, "server-banners/" + serverID}
	assert.ElementsMatch(t, images, store.keys)

	// Deleting the server removes them too: the public routes read by key alone.
	store.keys = nil
	req = httptest.NewRequest(http.MethodDelete, "/servers/"+strings.ToUpper(serverID), nil)
	req.Header.Set("Authorization", "Bearer "+user.AccessToken)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.ElementsMatch(t, images, store.keys)
}
