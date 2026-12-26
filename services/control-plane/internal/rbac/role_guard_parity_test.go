package rbac_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

type countingPresencePlan struct{}

func (countingPresencePlan) HasWork() bool { return false }

type countingPresenceRecheck struct {
	calls atomic.Int64
}

func (c *countingPresenceRecheck) PrepareCapture(context.Context, string, []string, *string) (rbac.PresenceRecheckPlan, error) {
	c.calls.Add(1)
	return countingPresencePlan{}, nil
}

func (c *countingPresenceRecheck) CaptureVisibility(context.Context, *sql.Tx, rbac.PresenceRecheckPlan) error {
	return nil
}

func (c *countingPresenceRecheck) Execute(rbac.PresenceRecheckPlan) {}

func (c *countingPresenceRecheck) Abandon(rbac.PresenceRecheckPlan, string) {}

func newRoleGuardParityRouter(ts *testhelpers.TestServer, recheck rbac.PresenceRecheck) *gin.Engine {
	cache := rbac.NewPermissionCache(ts.Redis)
	resolver := rbac.NewResolver(ts.DB, cache, logger.New("test"))
	h := rbac.NewHandler(ts.DB, logger.New("test"), ts.Redis, nil, resolver, cache, nil)
	h.SetPresenceRecheck(recheck)

	r := gin.New()
	r.Use(func(c *gin.Context) {
		if uid := c.GetHeader("X-Test-User-ID"); uid != "" {
			c.Set("user_id", uid)
		}
		c.Next()
	})
	r.POST("/api/v1/servers/:id/members/:user_id/roles", h.AssignRole)
	r.DELETE("/api/v1/servers/:id/members/:user_id/roles/:role_id", h.UnassignRole)
	r.DELETE("/api/v1/servers/:id/roles/:role_id", h.DeleteRole)
	return r
}

func doParityReq(r *gin.Engine, method, path string, body any, userID string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User-ID", userID)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestRoleGuardParity_DenialsNeverPrepareCapture(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	recheck := &countingPresenceRecheck{}
	router := newRoleGuardParityRouter(ts, recheck)

	owner := ts.CreateTestUser(t, "parity_owner_"+uuid.NewString()[:8]+"@example.com")
	actor := ts.CreateTestUser(t, "parity_actor_"+uuid.NewString()[:8]+"@example.com")
	plain := ts.CreateTestUser(t, "parity_plain_"+uuid.NewString()[:8]+"@example.com")
	target := ts.CreateTestUser(t, "parity_target_"+uuid.NewString()[:8]+"@example.com")
	serverID := ts.CreateTestServer(t, owner.ID, "parity-srv")
	ts.AddMemberToServer(t, serverID, actor.ID, "member")
	ts.AddMemberToServer(t, serverID, plain.ID, "member")
	ts.AddMemberToServer(t, serverID, target.ID, "member")
	chID := ts.CreateTestChannel(t, serverID, "general")
	catID := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, 'cat', 0)`, catID, serverID)
	require.NoError(t, err)

	actorRole := insertRoleAt(t, ts, serverID, "assigner", 10, rbac.PermManageRoles|rbac.PermManageRolesAssign|rbac.PermViewTextChannels)
	aboveRole := insertRoleAt(t, ts, serverID, "above", 20, 0)
	chAllowRole := insertRoleAt(t, ts, serverID, "ch-allow", 5, 0)
	catAllowRole := insertRoleAt(t, ts, serverID, "cat-allow", 5, 0)
	chDenyRole := insertRoleAt(t, ts, serverID, "ch-deny", 5, 0)

	assignMemberRole(t, ts, serverID, actor.ID, actorRole)
	assignMemberRole(t, ts, serverID, target.ID, chDenyRole)

	_, err = ts.DB.Exec(
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES (gen_random_uuid(), $1, 'role', $2, $3, 0)`,
		chID, chAllowRole, int64(rbac.PermManageAllMessages),
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
		 VALUES (gen_random_uuid(), $1, 'role', $2, $3, 0)`,
		catID, catAllowRole, int64(rbac.PermManageAllMessages),
	)
	require.NoError(t, err)
	_, err = ts.DB.Exec(
		`INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		 VALUES (gen_random_uuid(), $1, 'role', $2, 0, $3)`,
		chID, chDenyRole, int64(rbac.PermManageAllMessages),
	)
	require.NoError(t, err)

	cases := []struct {
		name   string
		method string
		path   string
		body   any
		userID string
	}{
		{
			name:   "missing PermManageRolesAssign",
			method: "POST",
			path:   fmt.Sprintf("/api/v1/servers/%s/members/%s/roles", serverID, target.ID),
			body:   map[string]any{"role_id": chAllowRole},
			userID: plain.ID,
		},
		{
			name:   "hierarchy violation on assign",
			method: "POST",
			path:   fmt.Sprintf("/api/v1/servers/%s/members/%s/roles", serverID, target.ID),
			body:   map[string]any{"role_id": aboveRole},
			userID: actor.ID,
		},
		{
			name:   "channel ALLOW conferral gap on assign",
			method: "POST",
			path:   fmt.Sprintf("/api/v1/servers/%s/members/%s/roles", serverID, target.ID),
			body:   map[string]any{"role_id": chAllowRole},
			userID: actor.ID,
		},
		{
			name:   "category ALLOW conferral gap on assign",
			method: "POST",
			path:   fmt.Sprintf("/api/v1/servers/%s/members/%s/roles", serverID, target.ID),
			body:   map[string]any{"role_id": catAllowRole},
			userID: actor.ID,
		},
		{
			name:   "lifted channel DENY on unassign",
			method: "DELETE",
			path:   fmt.Sprintf("/api/v1/servers/%s/members/%s/roles/%s", serverID, target.ID, chDenyRole),
			userID: actor.ID,
		},
		{
			name:   "lifted channel DENY on delete role",
			method: "DELETE",
			path:   fmt.Sprintf("/api/v1/servers/%s/roles/%s", serverID, chDenyRole),
			userID: actor.ID,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := recheck.calls.Load()
			w := doParityReq(router, tc.method, tc.path, tc.body, tc.userID)
			assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.Equal(t, before, recheck.calls.Load(), "denied request must never call PrepareCapture")
		})
	}
}
