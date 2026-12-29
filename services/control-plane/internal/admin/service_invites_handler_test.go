package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serviceinvites"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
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
