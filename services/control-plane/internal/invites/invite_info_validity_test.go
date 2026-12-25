package invites_test

import (
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetInviteInfoDeadInviteBody(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	owner := ts.CreateTestUser(t, "deadinvowner")
	viewer := ts.CreateTestUser(t, "deadinvviewer")
	serverID := ts.CreateTestServer(t, owner.ID, "Secret Server Name")

	revokedCode := createInviteCode(t, ts, owner.AccessToken, serverID)
	_, err := ts.DB.Exec(`UPDATE server_invites SET is_revoked = true WHERE code = $1`, revokedCode)
	require.NoError(t, err)

	expiredCode := createInviteCode(t, ts, owner.AccessToken, serverID)
	_, err = ts.DB.Exec(`UPDATE server_invites SET expires_at = NOW() - INTERVAL '1 minute' WHERE code = $1`, expiredCode)
	require.NoError(t, err)

	exhaustedCode := createInviteCode(t, ts, owner.AccessToken, serverID)
	_, err = ts.DB.Exec(`UPDATE server_invites SET max_uses = 1, use_count = 1 WHERE code = $1`, exhaustedCode)
	require.NoError(t, err)

	for name, code := range map[string]string{
		"revoked":   revokedCode,
		"expired":   expiredCode,
		"exhausted": exhaustedCode,
	} {
		t.Run(name, func(t *testing.T) {
			w := ts.DoRequest(http.MethodGet, "/api/v1/invites/"+code, nil, testhelpers.AuthHeaders(viewer.AccessToken))
			require.Equal(t, http.StatusOK, w.Code)
			assert.JSONEq(t, `{"valid":false}`, w.Body.String())
		})
	}

	t.Run("unknown_stays_404", func(t *testing.T) {
		w := ts.DoRequest(http.MethodGet, "/api/v1/invites/ZZZZZZZZ", nil, testhelpers.AuthHeaders(viewer.AccessToken))
		assert.Equal(t, http.StatusNotFound, w.Code)
	})

	t.Run("malformed_stays_400", func(t *testing.T) {
		w := ts.DoRequest(http.MethodGet, "/api/v1/invites/!bad!", nil, testhelpers.AuthHeaders(viewer.AccessToken))
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})
}
