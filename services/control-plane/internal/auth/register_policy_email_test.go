package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsValidRegistrationEmail(t *testing.T) {
	for addr, want := range map[string]bool{
		"alice@example.com":          true,
		"alice+tag@mail.example.com": true,
		`"john"@example.com`:         true,
		"":                           false,
		"alice":                      false,
		"alice@localhost":            false,
		"root@[127.0.0.1]":           false,
		"x@[169.254.169.254]":        false,
		"a@10.0.0.5":                 false,
		"Alice <alice@example.com>":  false,
		"alice@example.com\r\nBcc: b@example.com":                         false,
		strings.Repeat("a", 60) + "@" + strings.Repeat("b.", 100) + "com": false,
	} {
		assert.Equal(t, want, isValidRegistrationEmail(addr), "%q", addr)
	}
}

// An unknown identifier takes the same path as a wrong password: the guess is
// counted before the hash runs.
func TestHandleUnknownLoginIdentifier(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, mini, _ := newLoginAttemptRig(t)
	key := unknownLoginLockoutKey("nobody")
	attempt := func(password string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		h.handleUnknownLoginIdentifier(context.Background(), c, "nobody", password)
		return w
	}

	assert.Equal(t, http.StatusUnauthorized, attempt("wrong").Code)
	n, err := mini.Get("login_attempts:" + key)
	require.NoError(t, err)
	assert.Equal(t, "1", n)

	ipFailures := func() (counters []string) {
		for _, k := range mini.Keys() {
			if strings.HasPrefix(k, "auth_failures:") {
				v, err := mini.Get(k)
				require.NoError(t, err)
				counters = append(counters, v)
			}
		}
		return counters
	}
	require.Equal(t, []string{"1"}, ipFailures())

	// The threshold was used up by guesses that are still being checked. This
	// one must be refused as locked, not hashed and counted as a wrong password.
	require.NoError(t, mini.Set("login_attempts:"+key, "5"))
	assert.Equal(t, http.StatusUnauthorized, attempt("wrong").Code)
	assert.True(t, mini.Exists("login_lockout:"+key), "the guess over the threshold must lock")
	assert.Equal(t, []string{"1"}, ipFailures())
}
