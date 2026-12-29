package serviceinvites

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func TestRejectQuerySecretMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RejectQuerySecretMiddleware())
	r.POST("/register", func(c *gin.Context) { c.Status(http.StatusOK) })

	for _, target := range []string{
		"/register?service_invite_code=secret",
		"/register?invite_code=secret",
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, target, nil)
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", target, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("expected no-store/no-referrer headers for %s", target)
		}
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/register", nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 without query secret, got %d", w.Code)
	}
}

func TestRequireServiceInviteIssuerSaaSRefused(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := NewService(nil, uuid.New())
	r := gin.New()
	r.GET("/service/invites", RequireServiceInviteIssuer(svc, false), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/service/invites", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on SaaS, got %d", w.Code)
	}
}

func TestRequireServiceInviteIssuerRequiresUserID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := NewService(nil, uuid.New())
	r := gin.New()
	r.GET("/service/invites", RequireServiceInviteIssuer(svc, true), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/service/invites", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without user_id, got %d", w.Code)
	}
}
