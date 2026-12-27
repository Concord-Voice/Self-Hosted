package auth_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLoginRouterRequestRecordExcludesSignInMarkers drives the real router so
// this cannot pass merely because a direct handler fixture bypasses the request
// logger. Each result must leave exactly one coarse request record, while the
// synthetic request values stay out of general output.
func TestLoginRouterRequestRecordExcludesSignInMarkers(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "cv865-name-marker")

	const (
		emailMarker     = "cv865.address.marker@example.test"
		nameMarker      = "cv865-name-marker"
		bodyIDMarker    = "cv865-body-id-marker"
		bodyAddress     = "cv865-body-address-marker"
		requestIDMarker = "86500000-0000-4000-8000-000000000865"
	)
	_, err := ts.DB.Exec(`UPDATE users SET email = $1, display_name = $2 WHERE id = $3`, emailMarker, nameMarker, user.ID)
	require.NoError(t, err)
	ts.PeerAddr = "[2001:db8:865::42]:4321"

	headers := http.Header{}
	headers.Set(headerContentType, contentTypeJSON)
	headers.Set("X-Request-ID", requestIDMarker)

	for _, tc := range []struct {
		name     string
		password string
		want     int
	}{
		{name: "denied credentials", password: testWrongPassword, want: http.StatusUnauthorized},
		{name: "successful credentials", password: testhelpers.TestAuthPlaintext, want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := ts.CaptureLogs(t)
			response := ts.DoRequest(http.MethodPost, pathLogin, map[string]string{
				"email":        emailMarker,
				"password":     tc.password,
				"body_id":      bodyIDMarker,
				"display_name": nameMarker,
				"address":      bodyAddress,
			}, headers)

			require.Equal(t, tc.want, response.Code)
			require.True(t, response.Header().Get("X-Request-ID") == requestIDMarker)

			out := logs.String()
			require.Equal(t, 1, strings.Count(out, `msg="HTTP Request"`))
			for _, marker := range []string{
				emailMarker, nameMarker, bodyIDMarker, bodyAddress,
				requestIDMarker, "2001:db8:865::42", tc.password, user.ID,
				"user_id=", "request_id=", "remember_me=",
			} {
				assert.False(t, strings.Contains(out, marker))
			}
		})
	}
}
