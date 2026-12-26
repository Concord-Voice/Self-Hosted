package members

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two moderation routes share a 512-code-point reason contract. Keep the
// boundary test at the request binding layer: len(string) would count UTF-8
// bytes and silently make the routes disagree for non-ASCII reasons.
func TestModerationReasonRequestBoundary(t *testing.T) {
	gin.SetMode(gin.TestMode)

	bind := func(t *testing.T, body any, target any) error {
		t.Helper()
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(encoded))
		c.Request.Header.Set("Content-Type", "application/json")
		return c.ShouldBindJSON(target)
	}

	for _, route := range []struct {
		name string
		bind func(t *testing.T, reason string) error
	}{
		{
			name: "ban",
			bind: func(t *testing.T, reason string) error {
				var req BanRequest
				return bind(t, BanRequest{Reason: reason}, &req)
			},
		},
		{
			name: "timeout",
			bind: func(t *testing.T, reason string) error {
				var req TimeoutMemberRequest
				return bind(t, TimeoutMemberRequest{DurationSeconds: 60, Reason: reason}, &req)
			},
		},
	} {
		t.Run(route.name, func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				reason  string
				wantErr bool
			}{
				{name: "512 ASCII code points", reason: strings.Repeat("a", 512)},
				{name: "512 multibyte code points", reason: strings.Repeat("🦀", 512)},
				{name: "513 ASCII code points", reason: strings.Repeat("a", 513), wantErr: true},
				{name: "513 multibyte code points", reason: strings.Repeat("🦀", 513), wantErr: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					err := route.bind(t, tc.reason)
					if tc.wantErr {
						require.Error(t, err)
						var validationErr validator.ValidationErrors
						assert.ErrorAs(t, err, &validationErr)
						return
					}
					assert.NoError(t, err)
				})
			}
		})
	}
}

func TestModerationReasonCharacterPolicy(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reason  string
		wantErr bool
	}{
		{name: "allowed horizontal tab", reason: "first\tsecond"},
		{name: "allowed line feed", reason: "first\nsecond"},
		{name: "allowed carriage return", reason: "first\rsecond"},
		{name: "allowed multibyte whitespace", reason: "before\u00a0after"},
		{name: "NUL rejected", reason: "before\x00after", wantErr: true},
		{name: "C0 escape rejected", reason: "before\x1bafter", wantErr: true},
		{name: "DEL rejected", reason: "before\x7fafter", wantErr: true},
		{name: "C1 control rejected", reason: "before\u0085after", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateModerationReason(tc.reason)
			if tc.wantErr {
				assert.ErrorIs(t, err, errInvalidReason)
				return
			}
			assert.NoError(t, err)
		})
	}
}
