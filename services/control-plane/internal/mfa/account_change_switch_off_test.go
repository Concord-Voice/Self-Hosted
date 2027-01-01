package mfa_test

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// requireNoRecoveryRows proves that an account change left no trace of the
// recovery window.
func requireNoRecoveryRows(t *testing.T, ts *testhelpers.TestServer, userID string) {
	t.Helper()
	for _, q := range []string{
		`SELECT COUNT(*) FROM account_recovery_states WHERE user_id = $1`,
		`SELECT COUNT(*) FROM account_recovery_snapshots WHERE user_id = $1`,
		`SELECT COUNT(*) FROM account_change_challenges WHERE user_id = $1`,
		`SELECT COUNT(*) FROM user_email_reservations WHERE user_id = $1 AND reason = 'pending_change'`,
	} {
		var n int
		require.NoError(t, ts.DB.QueryRow(q, userID).Scan(&n), q)
		require.Zero(t, n, q)
	}
}

// With ACCOUNT_RECOVERY_WINDOW off, which is the default, a new device of an
// account with a second factor changes the email as before: no extra factor, no
// recovery window, no reservation and no new response field.
func TestSwitchOff_EmailChangeFromANewDeviceWorksAsBefore(t *testing.T) {
	ts := setupTS(t)
	u, _ := userWithBackupEmail(t, ts, "offemail")
	s := newDeviceSession(t, ts, u)

	w := s.post(ts, newDeviceEmailBegin, map[string]any{"new_email": "off-" + uuid.NewString()[:8] + "@example.test", "password": u.Password})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.ElementsMatch(t, []string{"change_id", "email"}, slices.Collect(maps.Keys(jsonBody(t, w))))
	requireNoRecoveryRows(t, ts, u.ID)

	ts.ClearRateLimits(t)
	changeID, newEmail := beginEmailChange(t, ts, s.token, "")
	w = confirmEmailChange(ts, s.token, changeID)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	access, _ := tokensOf(t, w)
	require.NotEmpty(t, access)
	var email string
	require.NoError(t, ts.DB.QueryRow(`SELECT email FROM users WHERE id = $1`, u.ID).Scan(&email))
	require.Equal(t, newEmail, email)
	requireNoRecoveryRows(t, ts, u.ID)
}

// The same for the password. The fields of the hardened change are ignored, so
// they can neither replace the current password nor reset the account's keys.
func TestSwitchOff_PasswordChangeFromANewDeviceWorksAsBefore(t *testing.T) {
	ts := setupTS(t)
	u, _ := userWithBackupEmail(t, ts, "offpassword")
	s := newDeviceSession(t, ts, u)

	body := passwordChangeBody("")
	body["forgot_password"], body["e2ee_reset"], body["acknowledge_data_loss"] = true, true, true
	body["public_key"] = "ignored"
	body["supplemental_mfa"] = map[string]any{"method": "email_code", "challenge_id": uuid.NewString(), "code": newDeviceCode}
	w := s.post(ts, newDevicePassword, body)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "Current password, new password, and re-wrapped keys are required")
	require.True(t, ts.PasswordMatches(t, u.ID, u.Password))

	var before, after string
	const publicKey = `SELECT string_agg(encode(public_key, 'hex') || key_version, ',') FROM public_keys WHERE user_id = $1`
	require.NoError(t, ts.DB.QueryRow(publicKey, u.ID).Scan(&before))
	body["current_password"] = u.Password // pragma: allowlist secret
	w = s.post(ts, newDevicePassword, body)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.True(t, ts.PasswordMatches(t, u.ID, "AnotherPass123!x"))
	require.NoError(t, ts.DB.QueryRow(publicKey, u.ID).Scan(&after))
	require.Equal(t, before, after)
	requireNoRecoveryRows(t, ts, u.ID)
}

func TestSwitchOff_NewRoutesDoNotExist(t *testing.T) {
	routes := []string{
		"/api/v1/auth/sso/google/reauth/begin",
		"/api/v1/auth/sso/google/reauth/complete",
		"/api/v1/users/me/account-change/secondary-mfa/send",
		"/api/v1/users/me/password/forgot/send-code",
	}
	for _, on := range []bool{false, true} {
		if on {
			t.Setenv("TEST_ACCOUNT_RECOVERY_WINDOW", "true")
		}
		ts := setupTS(t)
		u := ts.CreateTestUser(t, fmt.Sprintf("offroutes%v", on))
		for _, path := range routes {
			w := ts.DoRequest(http.MethodPost, path, map[string]any{}, testhelpers.AuthHeaders(u.AccessToken))
			// Gin answers an unknown route with its own plain text.
			require.Equal(t, !on, w.Code == http.StatusNotFound && w.Body.String() == "404 page not found", "%s on=%v: %d %s", path, on, w.Code, w.Body.String())
		}
	}
}

// A change begun while the switch was off never had the device check. It has no
// reservation, and once the switch is on it can't be confirmed.
func TestSwitchTurnedOn_EmailChangeBegunBeforeCannotBeConfirmed(t *testing.T) {
	ts := setupRecoveryTS(t)
	u := ts.CreateTestUser(t, "switchedon")
	changeID, _ := beginEmailChange(t, ts, u.AccessToken, "")
	_, err := ts.DB.Exec(`DELETE FROM user_email_reservations WHERE user_id = $1 AND reason = 'pending_change'`, u.ID)
	require.NoError(t, err)

	w := confirmEmailChange(ts, u.AccessToken, changeID)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "Email change request expired or not found")
	var email string
	require.NoError(t, ts.DB.QueryRow(`SELECT email FROM users WHERE id = $1`, u.ID).Scan(&email))
	require.Equal(t, u.Email, email)
	requireNoRecoveryRows(t, ts, u.ID)
}
