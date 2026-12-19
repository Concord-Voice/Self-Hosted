package invites

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestDecodePutVanityRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name, body string
		ok         bool
		code       int
	}{
		{"valid", `{"slug":"valid-slug","mfa_code":"123456"}`, true, http.StatusOK},
		{"malformed", `{`, false, http.StatusBadRequest},
		{"trailing document", `{"slug":"valid-slug"} {}`, false, http.StatusBadRequest},
		{"unknown field", `{"unknown":1}`, false, http.StatusBadRequest},
		{"too large", `{"slug":"` + strings.Repeat("a", vanityMaxBodyBytes) + `"}`, false, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPut, "/", strings.NewReader(tc.body))
			req, ok := decodePutVanityRequest(c)
			if ok != tc.ok || w.Code != tc.code {
				t.Fatalf("ok=%v code=%d, want ok=%v code=%d", ok, w.Code, tc.ok, tc.code)
			}
			if ok && (req.Slug != "valid-slug" || req.MFACode != "123456") {
				t.Fatalf("decoded %+v", req)
			}
		})
	}
}
