package friends

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servicecodes"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func TestServiceBoundFriendCodeGuards(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svcA := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	svcB := uuid.MustParse("22222222-2222-4222-8222-222222222222")

	// nil DB ensures issuer/kind mismatches never reach the database.
	h := NewHandler(nil, nil, nil)
	h.SetServiceID(svcA)

	fc := friendCodeResponse{Code: "XyZ23456"}
	h.enrichFriendCode(&fc)
	if fc.ServiceID != svcA.String() {
		t.Fatalf("ServiceID = %q, want %q", fc.ServiceID, svcA.String())
	}
	if fc.StructuredCode != "cvfc1."+svcA.String()+".XyZ23456" {
		t.Fatalf("StructuredCode = %q", fc.StructuredCode)
	}

	router := gin.New()
	router.POST("/friends/codes/preview", h.PreviewFriendCodeBody)
	router.POST("/friends/codes/claim", h.ClaimFriendCodeBody)
	router.GET("/friends/codes/:code", h.PreviewFriendCode)
	router.POST("/friends/codes/:code/claim", h.ClaimFriendCode)

	foreignCode, _ := servicecodes.FormatFriendCode(svcB, "XyZ23456")
	communityCode, _ := servicecodes.FormatCommunityInvite(svcA, "XyZ23456")

	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{"preview body issuer mismatch", http.MethodPost, "/friends/codes/preview", `{"code":"` + foreignCode + `"}`, http.StatusNotFound},
		{"preview body kind mismatch", http.MethodPost, "/friends/codes/preview", `{"code":"` + communityCode + `"}`, http.StatusBadRequest},
		{"claim body issuer mismatch", http.MethodPost, "/friends/codes/claim", `{"code":"` + foreignCode + `"}`, http.StatusNotFound},
		{"claim body kind mismatch", http.MethodPost, "/friends/codes/claim", `{"code":"` + communityCode + `"}`, http.StatusBadRequest},
		{"get path issuer mismatch", http.MethodGet, "/friends/codes/" + foreignCode, "", http.StatusNotFound},
		{"get path kind mismatch", http.MethodGet, "/friends/codes/" + communityCode, "", http.StatusBadRequest},
		{"claim path issuer mismatch", http.MethodPost, "/friends/codes/" + foreignCode + "/claim", "", http.StatusNotFound},
		{"claim path kind mismatch", http.MethodPost, "/friends/codes/" + communityCode + "/claim", "", http.StatusBadRequest},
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
