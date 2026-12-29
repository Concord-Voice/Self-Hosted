package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
)

func TestRequireVerifiedEmailForPolicy(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name          string
		policy        string
		hasEmail      *bool
		emailVerified bool
		wantStatus    int
	}{
		{"required unverified blocked", config.EmailPolicyRequired, boolPtr(true), false, http.StatusForbidden},
		{"required no-email blocked", config.EmailPolicyRequired, boolPtr(false), false, http.StatusForbidden},
		{"required verified allowed", config.EmailPolicyRequired, boolPtr(true), true, http.StatusOK},
		{"optional no-email allowed", config.EmailPolicyOptional, boolPtr(false), false, http.StatusOK},
		{"optional with-email unverified blocked", config.EmailPolicyOptional, boolPtr(true), false, http.StatusForbidden},
		{"optional legacy token missing has_email fails closed", config.EmailPolicyOptional, nil, false, http.StatusForbidden},
		{"optional verified allowed", config.EmailPolicyOptional, boolPtr(true), true, http.StatusOK},
		{"disabled allows unverified", config.EmailPolicyDisabled, boolPtr(true), false, http.StatusOK},
		{"disabled allows no-email", config.EmailPolicyDisabled, boolPtr(false), false, http.StatusOK},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			r.GET("/t", func(c *gin.Context) {
				c.Set("email_verified", tc.emailVerified)
				if tc.hasEmail != nil {
					c.Set("has_email", *tc.hasEmail)
				}
				c.Next()
			}, RequireVerifiedEmailForPolicy(tc.policy), func(c *gin.Context) {
				c.Status(http.StatusOK)
			})
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/t", nil))
			assert.Equal(t, tc.wantStatus, w.Code)
		})
	}
}

func TestHasEmailFromClaims(t *testing.T) {
	assert.True(t, hasEmailFromClaims(jwt.MapClaims{}), "absent has_email must fail closed as true")
	assert.True(t, hasEmailFromClaims(jwt.MapClaims{"has_email": true}))
	assert.False(t, hasEmailFromClaims(jwt.MapClaims{"has_email": false}))
}

func boolPtr(v bool) *bool { return &v }
