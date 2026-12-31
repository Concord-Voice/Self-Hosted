package mfa_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// An account on the split credential never sends its password. Reveal and
// rotate take the derived credential in the password field, and refuse the
// typed password.
func TestTOTPRevealAndRotate_SplitCredential(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "splittotp")
	secret, backupCodes := enrollTOTP(t, ts, user)
	credential := ts.NewSplitCredential(t, 1)
	ts.SplitAccount(t, user.ID, credential)

	post := func(path string, body map[string]any, want int) {
		t.Helper()
		w := ts.DoRequest(http.MethodPost, "/api/v1/mfa/totp/"+path, body, testhelpers.AuthHeaders(user.AccessToken))
		require.Equal(t, want, w.Code, w.Body.String())
	}
	reveal := func(password string, want int) {
		t.Helper()
		_, err := ts.DB.Exec(`UPDATE user_mfa_totp SET last_used_step = 0 WHERE user_id = $1`, user.ID)
		require.NoError(t, err)
		code, err := totp.GenerateCode(secret, time.Now())
		require.NoError(t, err)
		post("reveal", map[string]any{"password": password, "code": code}, want)
	}
	begin := func(password string, want int) {
		t.Helper()
		post("rotate/begin", map[string]any{"password": password, "method": "backup_code", "mfa_code": backupCodes[0]}, want)
	}

	reveal(testPassword, http.StatusForbidden)
	reveal(credential.Auth, http.StatusOK)
	begin(testPassword, http.StatusForbidden)
	begin(credential.Auth, http.StatusOK)
}
