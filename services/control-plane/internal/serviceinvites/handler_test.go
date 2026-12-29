package serviceinvites

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func TestParseTTLSeconds(t *testing.T) {
	cases := []struct {
		name    string
		in      int64
		want    time.Duration
		wantErr bool
	}{
		{name: "zero uses default", in: 0, want: DefaultTTL},
		{name: "min allowed", in: int64(MinTTL / time.Second), want: MinTTL},
		{name: "max allowed", in: int64(MaxTTL / time.Second), want: MaxTTL},
		{name: "negative rejected", in: -60, wantErr: true},
		{name: "below min rejected", in: int64(MinTTL/time.Second) - 1, wantErr: true},
		{name: "above max rejected", in: int64(MaxTTL/time.Second) + 1, wantErr: true},
		{name: "int64 overflow rejected", in: 1<<62 - 1, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTTLSeconds(tc.in)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("expected ErrInvalidRequest, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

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

func TestRequireServiceInviteIssuerInvalidUserID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := NewService(nil, uuid.New())
	r := gin.New()
	r.GET("/service/invites", func(c *gin.Context) {
		c.Set("user_id", "not-a-uuid")
		c.Next()
	}, RequireServiceInviteIssuer(svc, true), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/service/invites", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for malformed user_id, got %d", w.Code)
	}
}

func TestHandlerValidationErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := NewHandler(NewService(nil, uuid.New()))
	r := gin.New()
	r.POST("/service/invites", func(c *gin.Context) {
		if u := c.GetHeader("X-Test-User"); u != "" {
			c.Set("user_id", u)
		}
		c.Next()
	}, h.Issue)
	r.DELETE("/service/invites/:id", func(c *gin.Context) {
		if u := c.GetHeader("X-Test-User"); u != "" {
			c.Set("user_id", u)
		}
		c.Next()
	}, h.Revoke)

	uid := uuid.New().String()

	// Malformed JSON
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/service/invites", bytes.NewBufferString("{bad"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", uid)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed json, got %d", w.Code)
	}

	// Missing user_id
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/service/invites", nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing user_id, got %d", w.Code)
	}

	// Negative TTL rejected with 400
	body, _ := json.Marshal(map[string]any{"ttl_seconds": -10})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/service/invites", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", uid)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative ttl, got %d", w.Code)
	}

	// Overflow TTL rejected with 400
	body, _ = json.Marshal(map[string]any{"ttl_seconds": int64(1<<62 - 1)})
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/service/invites", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", uid)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for overflow ttl, got %d", w.Code)
	}

	// Revoke invalid UUID
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/service/invites/not-a-uuid", nil)
	req.Header.Set("X-Test-User", uid)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid invite id, got %d", w.Code)
	}

	// Revoke missing user_id
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/service/invites/"+uuid.New().String(), nil)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoke without user_id, got %d", w.Code)
	}
}

func TestWriteServiceInviteErrorMappings(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		err      error
		wantCode int
	}{
		{ErrNotFound, http.StatusNotFound},
		{ErrAlreadyTerminal, http.StatusConflict},
		{ErrTooManyActiveInvites, http.StatusConflict},
		{ErrForbidden, http.StatusForbidden},
		{ErrOwnerExists, http.StatusConflict},
		{ErrInvalidRequest, http.StatusBadRequest},
		{errors.New("boom"), http.StatusInternalServerError},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		writeServiceInviteError(c, tc.err)
		if w.Code != tc.wantCode {
			t.Fatalf("err=%v: got %d, want %d", tc.err, w.Code, tc.wantCode)
		}
	}
}
