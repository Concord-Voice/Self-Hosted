package api_test

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// TestEnrollmentRouteIsRateLimitedAndAuthenticated drives both enrollment
// routes through the real router. The shared test server wires no enroller,
// so an authenticated call reaching the handler answers 404 with the code;
// gin's own 404 for an unregistered path carries no JSON code.
func TestEnrollmentRouteIsRateLimitedAndAuthenticated(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	for username, path := range map[string]string{
		"enrollroute":     "/api/v1/users/me/keys/enrollment",
		"enrollchallenge": "/api/v1/users/me/keys/enrollment/challenge",
	} {
		t.Run(path, func(t *testing.T) {
			// A user per route: the limiter keys on the user and the path.
			user := ts.CreateTestUser(t, username)

			w := ts.DoRequest(http.MethodPost, path, map[string]string{}, nil)
			require.Equal(t, http.StatusUnauthorized, w.Code, "the route needs a bearer token")

			for call := 1; call <= 3; call++ {
				w = ts.DoRequest(http.MethodPost, path, map[string]string{}, testhelpers.AuthHeaders(user.AccessToken))
				require.Equal(t, http.StatusNotFound, w.Code, "call %d", call)
				var got map[string]string
				testhelpers.ParseJSON(t, w, &got)
				require.Equal(t, "authority_not_configured", got["code"], "call %d reaches the handler", call)
			}
			w = ts.DoRequest(http.MethodPost, path, map[string]string{}, testhelpers.AuthHeaders(user.AccessToken))
			assert.Equal(t, http.StatusTooManyRequests, w.Code, "the fourth call in a minute is limited")
		})
	}
}

// TestRelayRouteIsOpenAndRateLimited drives the cancel relay's route with no
// token. The shared test server wires no relay, so the handler answers 404 with
// the code. The limit is per source, and it runs before the handler.
func TestRelayRouteIsOpenAndRateLimited(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	call := func() int {
		w := ts.DoRequest(http.MethodPost, "/api/v1/authority/relay", map[string]string{}, nil)
		if w.Code == http.StatusNotFound {
			assert.JSONEq(t, `{"error":"Account authority is not configured","code":"authority_not_configured"}`, w.Body.String())
		}
		return w.Code
	}
	for n := 1; n <= 60; n++ {
		require.Equal(t, http.StatusNotFound, call(), "call %d", n)
	}
	assert.Equal(t, http.StatusTooManyRequests, call(), "the 61st call in a minute is limited")
}

// TestRouterWiresTheAuthorityEnroller pins the one line that hands the
// router's dependency to the users handler: the shared test server passes no
// enroller, so the route test above cannot tell a missing line from a nil one.
func TestRouterWiresTheAuthorityEnroller(t *testing.T) {
	raw, err := os.ReadFile("router.go")
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(string(raw), "usersHandler.SetAuthorityEnroller(dependencies.AuthorityEnroller)"))
}
