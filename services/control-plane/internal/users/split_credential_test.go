package users_test

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// A legacy account changes to the split credential only through the upgrade,
// which proves its private key. The writer rules are tested in splitcredential.
func TestSessionRoutesRefuseASplitCredentialForALegacyAccount(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "sessionsplit")
	publicKey, wrapped, _ := testhelpers.E2EETestKeys()
	next := ts.NewSplitCredential(t, 1)
	for path, method := range map[string]string{"/api/v1/users/me/password": "POST", "/api/v1/users/me/keys": "PUT"} {
		for newPassword, refused := range map[string]struct {
			status int
			code   string
		}{
			next.Auth:           {http.StatusConflict, `"credential_upgrade_required"`},
			"Another-Passw0rd!": {http.StatusBadRequest, `"invalid_credential"`}, // pragma: allowlist secret
		} {
			w := ts.DoRequest(method, path, map[string]any{
				"current_password": user.Password, "new_password": newPassword, "wrapped_private_key": wrapped,
				"key_derivation_salt": base64.StdEncoding.EncodeToString(next.Salt[:]), "key_derivation_alg": splitcredential.Protocol,
				"credential_descriptor": next.String(), "account_key_generation": 1,
				"public_key": publicKey, "acknowledge_data_loss": true,
			}, testhelpers.AuthHeaders(user.AccessToken))
			require.Equal(t, refused.status, w.Code, "%s: %s", path, w.Body.String())
			require.Contains(t, w.Body.String(), refused.code, path)
		}
	}
}
