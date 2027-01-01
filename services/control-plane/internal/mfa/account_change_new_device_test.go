package mfa_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

const (
	newDeviceEmailBegin = "/api/v1/users/me/email/begin"
	newDevicePassword   = "/api/v1/users/me/password" //nolint:gosec // a URL
	newDeviceCode       = "246802"
)

// setupRecoveryTS is setupTS with ACCOUNT_RECOVERY_WINDOW on.
func setupRecoveryTS(t *testing.T) *testhelpers.TestServer {
	t.Helper()
	t.Setenv("TEST_ACCOUNT_RECOVERY_WINDOW", "true")
	return setupTS(t)
}

type deviceSession struct{ token, machine string }

func (s deviceSession) post(ts *testhelpers.TestServer, path string, body any) *httptest.ResponseRecorder {
	return s.do(ts, http.MethodPost, path, body)
}

func (s deviceSession) do(ts *testhelpers.TestServer, method, path string, body any) *httptest.ResponseRecorder {
	h := testhelpers.AuthHeaders(s.token)
	if s.machine != "" {
		h.Set("X-Machine-Id", s.machine)
	}
	return ts.DoRequest(method, path, body, h)
}

// newDeviceSession signs in with the password on a device the account has never used.
func newDeviceSession(t *testing.T, ts *testhelpers.TestServer, u testhelpers.TestUser) deviceSession {
	t.Helper()
	machine := uuid.NewString()
	w := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": u.Email, "password": u.Password}, http.Header{"X-Machine-Id": {machine}})
	access, _ := tokensOf(t, w)
	return deviceSession{token: access, machine: machine}
}

// knownDeviceSession gives the user's own session the refresh row of a device
// first seen three days ago.
func knownDeviceSession(t *testing.T, ts *testhelpers.TestServer, u testhelpers.TestUser) deviceSession {
	t.Helper()
	machine := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, machine_id, created_at)
		VALUES ($1, $2, $3, NOW() + INTERVAL '1 day', $4, NOW() - INTERVAL '3 days')`,
		testhelpers.AccessIdentityForToken(t, u.AccessToken).SID, u.ID, uuid.NewString(), machine)
	require.NoError(t, err)
	return deviceSession{token: u.AccessToken, machine: machine}
}

func userWithBackupEmail(t *testing.T, ts *testhelpers.TestServer, name string) (user testhelpers.TestUser, backupID string) {
	t.Helper()
	user = ts.CreateTestUser(t, name)
	makeUserRisky(t, ts, user.ID)
	return user, seedMatureBackupEmail(t, ts, user.ID, "bk-"+uuid.NewString()[:8]+"@example.test")
}

func passwordChangeBody(current string) map[string]any {
	_, wrapped, salt := testhelpers.E2EETestKeys()
	return map[string]any{
		"current_password": current, "new_password": "AnotherPass123!x",
		"wrapped_private_key": wrapped, "key_derivation_salt": salt,
	}
}

// forgotPassword asks for the mailbox code and answers with it.
func forgotPassword(t *testing.T, ts *testhelpers.TestServer, s deviceSession) *httptest.ResponseRecorder {
	t.Helper()
	w := s.post(ts, newDevicePassword+"/forgot/send-code", nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var sent struct {
		ID string `json:"challenge_id"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &sent))
	_, err := ts.DB.Exec(`UPDATE account_change_challenges SET code_hash = decode($1, 'hex') WHERE id = $2`, sha256HexTest(newDeviceCode), sent.ID)
	require.NoError(t, err)
	body := passwordChangeBody("")
	delete(body, "current_password")
	body["forgot_password"] = true
	body["supplemental_mfa"] = map[string]any{"method": "email_code", "challenge_id": sent.ID, "code": newDeviceCode}
	return s.post(ts, newDevicePassword, body)
}

func requireRefusal(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	require.Equal(t, status, w.Code, w.Body.String())
	var body struct {
		Code string `json:"code"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, code, body.Code, w.Body.String())
}

func TestNewDevice_TrustingItselfDoesNotSkipSecondFactor(t *testing.T) {
	ts := setupRecoveryTS(t)
	u, _ := userWithBackupEmail(t, ts, "selftrust")
	s := newDeviceSession(t, ts, u)
	w := s.post(ts, "/api/v1/mfa/trusted-devices", map[string]any{"device_name": "x", "password": u.Password})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	requireRefusal(t, s.post(ts, newDeviceEmailBegin, map[string]any{"new_email": "new-self@example.test", "password": u.Password}),
		http.StatusForbidden, "secondary_mfa_required")
	requireRefusal(t, s.post(ts, newDevicePassword, passwordChangeBody(u.Password)), http.StatusForbidden, "secondary_mfa_required")
}

func TestNewDevice_RemovingTheFactorMakesTheChangeWait(t *testing.T) {
	ts := setupRecoveryTS(t)
	u, backupID := userWithBackupEmail(t, ts, "removefactor")
	s := newDeviceSession(t, ts, u)
	w := s.do(ts, http.MethodDelete, "/api/v1/mfa/backup-emails/"+backupID, map[string]any{"password": u.Password})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	begin := func() *httptest.ResponseRecorder {
		return s.post(ts, newDeviceEmailBegin, map[string]any{"new_email": "new-removed@example.test", "password": u.Password})
	}
	requireRefusal(t, begin(), http.StatusForbidden, "secondary_mfa_not_ready")
	requireRefusal(t, s.post(ts, newDevicePassword, passwordChangeBody(u.Password)), http.StatusForbidden, "secondary_mfa_not_ready")

	_, err := ts.DB.Exec(`UPDATE account_factor_removals SET removed_at = NOW() - INTERVAL '73 hours' WHERE user_id = $1`, u.ID)
	require.NoError(t, err)
	w = begin()
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestForgotPassword_RefusesWhatAccountRecoveryRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, reserved, flags string
		hardened, redisSMS    bool
	}{
		{name: "reserved SMS without a phone", reserved: "{sms}", flags: "{}"},
		{name: "SMS flag", reserved: "{}", flags: "{email,sms}", hardened: true},
		{name: "SMS marker in Redis", reserved: "{}", flags: "{}", hardened: true, redisSMS: true},
		{name: "unknown reserved factor", reserved: "{future_factor}", flags: "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := setupRecoveryTS(t)
			u := ts.CreateTestUser(t, "forgotpolicy")
			s := knownDeviceSession(t, ts, u)
			_, err := ts.DB.Exec(`UPDATE users SET recovery_only_methods = $1, mfa_methods = $2, recovery_hardened = $3 WHERE id = $4`, tc.reserved, tc.flags, tc.hardened, u.ID)
			require.NoError(t, err)
			if tc.redisSMS {
				require.NoError(t, ts.Redis.Set(context.Background(), "mfa_emailsms_enabled:"+u.ID+":sms", "1", 0).Err())
			}
			w := forgotPassword(t, ts, s)
			require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
			require.True(t, ts.PasswordMatches(t, u.ID, u.Password))
		})
	}
}

func TestForgotPassword_KnownDeviceStillOwesTheRecoveryFactor(t *testing.T) {
	ts := setupRecoveryTS(t)
	u := ts.CreateTestUser(t, "forgotowed")
	enrollTOTP(t, ts, u)
	_, err := ts.DB.Exec(`UPDATE users SET recovery_only_methods = '{totp}' WHERE id = $1`, u.ID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE user_mfa_totp SET matures_at = NOW() - INTERVAL '1 hour' WHERE user_id = $1`, u.ID)
	require.NoError(t, err)
	w := forgotPassword(t, ts, knownDeviceSession(t, ts, u))
	require.NotEqual(t, http.StatusOK, w.Code, w.Body.String())
	require.True(t, ts.PasswordMatches(t, u.ID, u.Password))
}

func TestEmailChange_SendLimitFollowsTheMailbox(t *testing.T) {
	ts := setupRecoveryTS(t)
	u := ts.CreateTestUser(t, "sendlimit")
	s := knownDeviceSession(t, ts, u)
	send := func(addr string) int {
		ts.ClearRateLimits(t) // stands for waiting out the per-minute route limit
		return s.post(ts, newDeviceEmailBegin, map[string]any{"new_email": addr, "password": u.Password}).Code
	}
	const target = "target@bystander.test"
	require.Equal(t, http.StatusBadRequest, send("1 <"+target+">"))
	require.Equal(t, http.StatusBadRequest, send("<"+target+">"))
	for range 5 {
		require.Equal(t, http.StatusOK, send(target))
	}
	require.Equal(t, http.StatusTooManyRequests, send(target))
	require.Equal(t, http.StatusTooManyRequests, send("target+1@bystander.test"))
}

// A refresh writes the device it came from into the session's new row, and the
// login family keeps its age. Neither makes that device a known one.
func TestNewDevice_RefreshDoesNotMakeItKnown(t *testing.T) {
	for _, tc := range []struct{ name, ownerMachine, machine, addr string }{
		{"other machine, same address", uuid.NewString(), uuid.NewString(), ""},
		{"no machine id, other address", "", "", "198.51.100.7:4321"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := setupRecoveryTS(t)
			u, _ := userWithBackupEmail(t, ts, "refreshdevice")
			h := http.Header{}
			if tc.ownerMachine != "" {
				h.Set("X-Machine-Id", tc.ownerMachine)
			}
			_, refresh := tokensOf(t, ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": u.Email, "password": u.Password}, h))
			// Stands for three days passing: created_at is otherwise immutable.
			conn, err := testhelpers.AdminDB(t).Conn(t.Context())
			require.NoError(t, err)
			_, err = conn.ExecContext(t.Context(), `SET session_replication_role = replica`)
			require.NoError(t, err)
			_, err = conn.ExecContext(t.Context(), `UPDATE login_families SET created_at = created_at - INTERVAL '3 days' WHERE user_id = $1`, u.ID)
			require.NoError(t, err)
			_, err = conn.ExecContext(t.Context(), `RESET session_replication_role`)
			require.NoError(t, err)
			require.NoError(t, conn.Close())

			ts.PeerAddr = tc.addr
			rh := http.Header{"X-Refresh-Token": {refresh}}
			if tc.machine != "" {
				rh.Set("X-Machine-Id", tc.machine)
			}
			access, _ := tokensOf(t, ts.DoRequest(http.MethodPost, "/api/v1/auth/refresh", nil, rh))
			requireRefusal(t, forgotPassword(t, ts, deviceSession{token: access, machine: tc.machine}), http.StatusForbidden, "secondary_mfa_required")
		})
	}
}

func TestSecondaryBackupEmailCode_DailyLimit(t *testing.T) {
	ts := setupRecoveryTS(t)
	u, backupID := userWithBackupEmail(t, ts, "dailycodes")
	s := newDeviceSession(t, ts, u)
	send := func() *httptest.ResponseRecorder {
		ts.ClearRateLimits(t) // stands for waiting out the per-minute windows
		w := s.post(ts, newDevicePassword, passwordChangeBody(u.Password))
		var ch struct {
			ID string `json:"secondary_challenge_id"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ch))
		require.NotEmpty(t, ch.ID, w.Body.String())
		return s.post(ts, "/api/v1/users/me/account-change/secondary-mfa/send",
			map[string]any{"challenge_id": ch.ID, "method": "backup_email", "backup_email_id": backupID})
	}
	for range 10 {
		w := send()
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}
	require.Equal(t, http.StatusTooManyRequests, send().Code)
}
