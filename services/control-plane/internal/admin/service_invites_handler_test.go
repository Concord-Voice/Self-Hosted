package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestAdminServiceInvites_SaaSReturns404(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{
		cfg:            &config.Config{InstanceType: "saas"},
		serviceInvites: serviceinvites.NewService(nil, uuid.New()),
	}
	r := gin.New()
	r.GET("/admin/api/v1/service-invites", h.ListServiceInvites)
	r.POST("/admin/api/v1/service-invites", h.IssueServiceInvite)
	r.DELETE("/admin/api/v1/service-invites/:id", h.RevokeServiceInvite)

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/admin/api/v1/service-invites"},
		{http.MethodPost, "/admin/api/v1/service-invites"},
		{http.MethodDelete, "/admin/api/v1/service-invites/" + uuid.New().String()},
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s %s: expected 404 on SaaS, got %d", tc.method, tc.path, w.Code)
		}
	}
}

func TestAdminServiceInvites_Validation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &Handler{
		cfg:            &config.Config{InstanceType: "self-hosted"},
		serviceInvites: serviceinvites.NewService(nil, uuid.New()),
	}
	r := gin.New()
	r.POST("/admin/api/v1/service-invites", func(c *gin.Context) {
		if id := c.GetHeader("X-Admin-ID"); id != "" {
			c.Set(adminIDContextKey, id)
		}
		c.Next()
	}, h.IssueServiceInvite)
	r.DELETE("/admin/api/v1/service-invites/:id", func(c *gin.Context) {
		if id := c.GetHeader("X-Admin-ID"); id != "" {
			c.Set(adminIDContextKey, id)
		}
		c.Next()
	}, h.RevokeServiceInvite)

	adminID := uuid.New().String()

	// Invalid JSON
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/admin/api/v1/service-invites", bytes.NewBufferString("{bad"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Admin-ID", adminID)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid json, got %d", w.Code)
	}

	// Missing admin ID
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/admin/api/v1/service-invites", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing admin id, got %d", w.Code)
	}

	// Negative TTL
	body, _ := json.Marshal(map[string]any{"ttl_seconds": -5})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/admin/api/v1/service-invites", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Admin-ID", adminID)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative ttl, got %d", w.Code)
	}

	// Overflow TTL
	body, _ = json.Marshal(map[string]any{"ttl_seconds": int64(1<<62 - 1)})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/admin/api/v1/service-invites", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Admin-ID", adminID)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for overflow ttl, got %d", w.Code)
	}

	// Revoke invalid UUID
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/admin/api/v1/service-invites/bad-id", nil)
	req.Header.Set("X-Admin-ID", adminID)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid invite id, got %d", w.Code)
	}

	// Revoke missing admin ID
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/admin/api/v1/service-invites/"+uuid.New().String(), nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing admin id on revoke, got %d", w.Code)
	}
}

func TestRunServiceInviteAndRoleCLI_Validation(t *testing.T) {
	var stdout, stderr bytes.Buffer
	deps := adminCtlDeps{
		stdout:         &stdout,
		stderr:         &stderr,
		serviceInvites: serviceinvites.NewService(nil, uuid.New()),
	}
	ctx := context.Background()

	if err := runServiceInviteCLI(ctx, adminCtlDeps{stderr: &stderr}, nil); err == nil {
		t.Fatalf("expected error when serviceInvites is nil")
	}
	if err := runServiceInviteCLI(ctx, deps, nil); err == nil {
		t.Fatalf("expected usage error")
	}
	if err := runServiceInviteCLI(ctx, deps, []string{"bogus"}); err == nil {
		t.Fatalf("expected unknown action error")
	}
	if err := runServiceInviteCLI(ctx, deps, []string{"issue", "--ttl", "not-a-duration"}); err == nil {
		t.Fatalf("expected invalid ttl error")
	}
	if err := runServiceInviteCLI(ctx, deps, []string{"revoke", "--id", "not-a-uuid"}); err == nil {
		t.Fatalf("expected invalid uuid error")
	}
	if err := runServiceRoleCLI(ctx, adminCtlDeps{stderr: &stderr}, nil); err == nil {
		t.Fatalf("expected error when serviceInvites is nil")
	}
	if err := runServiceRoleCLI(ctx, deps, nil); err == nil {
		t.Fatalf("expected usage error")
	}
	if err := runServiceRoleCLI(ctx, deps, []string{"grant", "--user", "not-a-uuid"}); err == nil {
		t.Fatalf("expected invalid user uuid error")
	}
	if err := runServiceRoleCLI(ctx, deps, []string{"grant", "--user", uuid.New().String(), "--role", "super"}); err == nil {
		t.Fatalf("expected invalid role error")
	}
	if err := runServiceRoleCLI(ctx, deps, []string{"bogus", "--user", uuid.New().String()}); err == nil {
		t.Fatalf("expected unknown action error")
	}
}

func TestAdminServiceInvites_IntegrationLifecycle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()

	id, err := database.EnsureServerIdentity(ctx, db, "")
	require.NoError(t, err)
	svc := serviceinvites.NewService(db, id.PublicServiceID)

	var adminID string
	require.NoError(t, db.QueryRowContext(ctx,
		`INSERT INTO admin_users (username, password_hash, status)
		 VALUES ($1, 'unused-hash', 'active') RETURNING id::text`,
		"svcinv_"+uuid.New().String()[:8],
	).Scan(&adminID))
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM admin_users WHERE id = $1`, adminID)
	})

	h := &Handler{
		cfg:            &config.Config{InstanceType: "self-hosted"},
		audit:          NewAuditLog(db),
		log:            logger.NewWithWriter(&bytes.Buffer{}),
		serviceInvites: svc,
	}
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(adminIDContextKey, adminID)
		c.Next()
	})
	r.POST("/admin/api/v1/service-invites", h.IssueServiceInvite)
	r.GET("/admin/api/v1/service-invites", h.ListServiceInvites)
	r.DELETE("/admin/api/v1/service-invites/:id", h.RevokeServiceInvite)

	body, _ := json.Marshal(map[string]any{"ttl_seconds": 3600, "note": "admin test"})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/admin/api/v1/service-invites", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	var issuedResp struct {
		Invite serviceinvites.InviteSummary `json:"invite"`
		Code   string                       `json:"code"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &issuedResp))
	require.NotEmpty(t, issuedResp.Code)

	// List -> 200.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/api/v1/service-invites?limit=10", nil))
	require.Equal(t, http.StatusOK, w.Code)

	// Revoke -> 200, repeat -> 409, unknown -> 404.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/admin/api/v1/service-invites/"+issuedResp.Invite.ID.String(), nil))
	require.Equal(t, http.StatusOK, w.Code)

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/admin/api/v1/service-invites/"+issuedResp.Invite.ID.String(), nil))
	require.Equal(t, http.StatusConflict, w.Code)

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/admin/api/v1/service-invites/"+uuid.New().String(), nil))
	require.Equal(t, http.StatusNotFound, w.Code)

	// writeAdminServiceInviteError fallback mappings.
	for _, tc := range []struct {
		err  error
		code int
	}{
		{serviceinvites.ErrTooManyActiveInvites, http.StatusConflict},
		{serviceinvites.ErrInvalidRequest, http.StatusBadRequest},
		{errors.New("boom"), http.StatusInternalServerError},
	} {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		h.writeAdminServiceInviteError(c, tc.err)
		require.Equal(t, tc.code, rec.Code)
	}
}

func TestRunServiceInviteAndRoleCLI_Integration(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()

	id, err := database.EnsureServerIdentity(ctx, db, "")
	require.NoError(t, err)
	svc := serviceinvites.NewService(db, id.PublicServiceID)

	var stdout, stderr bytes.Buffer
	deps := adminCtlDeps{stdout: &stdout, stderr: &stderr, serviceInvites: svc}

	require.NoError(t, runServiceInviteCLI(ctx, deps, []string{"issue", "--kind", "owner_bootstrap", "--ttl", "1h", "--note", "boot"}))
	require.NoError(t, runServiceInviteCLI(ctx, deps, []string{"issue", "--kind", "member", "--ttl", "2h"}))
	require.NoError(t, runServiceInviteCLI(ctx, deps, []string{"list", "--limit", "10"}))

	items, err := svc.List(ctx, 10)
	require.NoError(t, err)
	require.NotEmpty(t, items)
	require.NoError(t, runServiceInviteCLI(ctx, deps, []string{"revoke", "--id", items[0].ID.String()}))

	userID := uuid.New()
	_, err = db.ExecContext(ctx,
		`INSERT INTO users (id, email, username, password_hash, email_verified)
		 VALUES ($1, $2, $3, 'test-hash', TRUE)`,
		userID, "cli-role-"+userID.String()[:8]+"@example.test", "cr_"+userID.String()[:8],
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM service_roles WHERE user_id = $1`, userID)
		_, _ = db.Exec(`DELETE FROM users WHERE id = $1`, userID)
	})

	require.NoError(t, runServiceRoleCLI(ctx, deps, []string{"grant", "--user", userID.String(), "--role", "admin"}))
	require.NoError(t, runServiceRoleCLI(ctx, deps, []string{"revoke", "--user", userID.String()}))

	// Exercise adminctl dispatch for both new verbs.
	code := RunAdminCtlForTest(ctx, db, nil, nil, &stdout, "https://admin.example.org", []string{"service-invite", "list"})
	require.Equal(t, 0, code)
	code = RunAdminCtlForTest(ctx, db, nil, nil, &stdout, "https://admin.example.org", []string{"service-role", "revoke", "--user", userID.String()})
	require.Equal(t, 0, code)
}
