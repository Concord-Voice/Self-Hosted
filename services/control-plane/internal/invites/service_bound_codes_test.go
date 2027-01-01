package invites

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servicecodes"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func TestServiceBoundCommunityInviteGuards(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svcA := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	svcB := uuid.MustParse("22222222-2222-4222-8222-222222222222")

	// nil DB ensures issuer/kind mismatches never reach the database.
	h := NewHandler(nil, nil, nil, nil)
	h.SetServiceID(svcA)

	inv := models.ServerInvite{Code: "AbCdEf23"}
	h.enrichInvite(&inv)
	if inv.ServiceID != svcA.String() {
		t.Fatalf("ServiceID = %q, want %q", inv.ServiceID, svcA.String())
	}
	if inv.StructuredCode != "cvci1."+svcA.String()+".AbCdEf23" {
		t.Fatalf("StructuredCode = %q", inv.StructuredCode)
	}

	router := gin.New()
	router.POST("/invites/preview", h.PreviewInvite)
	router.POST("/invites/join", h.JoinServer)
	router.GET("/invites/:code", h.GetInviteInfo)

	foreignCode, _ := servicecodes.FormatCommunityInvite(svcB, "AbCdEf23")
	friendCode, _ := servicecodes.FormatFriendCode(svcA, "AbCdEf23")

	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{"preview body issuer mismatch", http.MethodPost, "/invites/preview", `{"code":"` + foreignCode + `"}`, http.StatusNotFound},
		{"preview body kind mismatch", http.MethodPost, "/invites/preview", `{"code":"` + friendCode + `"}`, http.StatusBadRequest},
		{"join issuer mismatch", http.MethodPost, "/invites/join", `{"code":"` + foreignCode + `"}`, http.StatusNotFound},
		{"join kind mismatch", http.MethodPost, "/invites/join", `{"code":"` + friendCode + `"}`, http.StatusBadRequest},
		{"get path issuer mismatch", http.MethodGet, "/invites/" + foreignCode, "", http.StatusNotFound},
		{"get path kind mismatch", http.MethodGet, "/invites/" + friendCode, "", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", w.Code, tc.wantStatus, w.Body.String())
			}
		})
	}
}
