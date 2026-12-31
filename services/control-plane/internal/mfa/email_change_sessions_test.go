package mfa_test

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

const emailChangeCode = "246810"

// beginEmailChange runs the real begin endpoint. The mailed code is random, so
// its stored hash is swapped for the hash of emailChangeCode.
func beginEmailChange(t *testing.T, ts *testhelpers.TestServer, access, mfaCode string) (changeID, newEmail string) {
	t.Helper()
	newEmail = "moved-" + uuid.NewString()[:8] + "@example.test"
	w := ts.DoRequest(http.MethodPost, "/api/v1/users/me/email/begin",
		map[string]any{"new_email": newEmail, "password": testPassword, "mfa_code": mfaCode}, testhelpers.AuthHeaders(access))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	changeID, _ = jsonBody(t, w)["change_id"].(string)
	require.NotEmpty(t, changeID)

	key := "primary_email_change:" + changeID
	stored, err := ts.Redis.Get(t.Context(), key).Result()
	require.NoError(t, err)
	parts := strings.Split(stored, ":")
	require.GreaterOrEqual(t, len(parts), 3)
	require.Len(t, parts[2], 64)
	parts[2] = sha256HexTest(emailChangeCode)
	require.NoError(t, ts.Redis.Set(t.Context(), key, strings.Join(parts, ":"), 10*time.Minute).Err())
	return changeID, newEmail
}

func confirmEmailChange(ts *testhelpers.TestServer, access, changeID string) *httptest.ResponseRecorder {
	return ts.DoRequest(http.MethodPost, "/api/v1/users/me/email/confirm",
		map[string]any{"change_id": changeID, "code": emailChangeCode}, testhelpers.AuthHeaders(access))
}

// A confirmed email change ends every earlier session for good: its refresh row
// is revoked, so it gets a plain 401 from any device.
func TestEmailChangeRevokesEveryEarlierSession(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "emailrevoke")
	secret, _ := enrollTOTP(t, ts, owner)
	const machine, otherMachine = "aaaaaaaa-1111-4111-8111-111111111111", "bbbbbbbb-2222-4222-8222-222222222222"

	login := ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": owner.Email, "password": testPassword},
		http.Header{headerMachineID: {machine}})
	challenge, _ := jsonBody(t, login)["mfa_challenge_token"].(string)
	require.NotEmpty(t, challenge, login.Body.String())
	_, earlier := tokensOf(t, ts.DoRequest(http.MethodPost, urlMFAVerify,
		map[string]any{"mfa_challenge_token": challenge, "method": "totp", "code": totpNow(t, secret)}, http.Header{headerMachineID: {machine}}))

	// The step just used is spent, so begin proves the next one.
	next, err := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	require.NoError(t, err)
	changeID, _ := beginEmailChange(t, ts, owner.AccessToken, next)
	_, kept := tokensOf(t, confirmEmailChange(ts, owner.AccessToken, changeID))

	require.Equal(t, 1, liveSessions(t, ts.DB, owner.ID), "only the new session stays")
	for _, id := range []string{machine, otherMachine} {
		w := ts.DoRequest(http.MethodPost, "/api/v1/auth/refresh", nil, http.Header{"X-Refresh-Token": {earlier}, headerMachineID: {id}})
		require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
		require.NotContains(t, w.Body.String(), "mfa_challenge_token")
	}
	require.Equal(t, http.StatusOK, refreshWith(ts, kept).Code, "the new session is unaffected")
}

func TestEmailChangeClosesOtherSessionsSockets(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "emailsocket")
	other, _ := tokensOf(t, passwordLogin(ts, owner))

	srv := httptest.NewServer(ts.Router)
	t.Cleanup(srv.Close)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/api/v1/ws", testhelpers.AuthHeaders(other))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	// An error reply proves that the hub registered the socket.
	require.NoError(t, conn.WriteJSON(map[string]any{"type": "subscribe_server", "data": map[string]any{"server_id": "not-a-uuid"}}))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)))
	for frame := map[string]any{}; frame["type"] != "error"; {
		frame = map[string]any{}
		require.NoError(t, conn.ReadJSON(&frame))
	}

	changeID, _ := beginEmailChange(t, ts, owner.AccessToken, "")
	require.Equal(t, http.StatusOK, confirmEmailChange(ts, owner.AccessToken, changeID).Code)

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	for err == nil {
		_, _, err = conn.ReadMessage()
	}
	// gorilla hides os.ErrDeadlineExceeded, so ask for the timeout itself.
	var netErr net.Error
	require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "the socket stayed open: %v", err)
}

// The email change stays committed, but the response carries no tokens when the
// account changed between the commit and the mint. The Redis hook orders them.
func TestEmailChangeMintsNothingAfterAccountChange(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *testhelpers.TestServer, testhelpers.TestUser){
		"MFA turned on": func(t *testing.T, ts *testhelpers.TestServer, moved testhelpers.TestUser) {
			moved.AccessToken, _ = tokensOf(t, passwordLogin(ts, moved))
			enrollTOTP(t, ts, moved)
		},
		"account disabled": func(t *testing.T, ts *testhelpers.TestServer, moved testhelpers.TestUser) {
			_, err := ts.DB.Exec(`UPDATE users SET disabled = TRUE, disabled_reason = 'age_verification', disabled_at = NOW() WHERE id = $1`, moved.ID)
			require.NoError(t, err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			ts := setupTS(t)
			user := ts.CreateTestUser(t, "emailmint")
			changeID, newEmail := beginEmailChange(t, ts, user.AccessToken, "")
			var once sync.Once
			ran := false
			ts.Redis.AddHook(redisCmdHook(func(cmd redis.Cmder) {
				if cmd.Name() != "del" || !strings.Contains(fmt.Sprint(cmd.Args()...), changeID) {
					return
				}
				once.Do(func() {
					moved := user
					moved.Email = newEmail
					change(t, ts, moved)
					ran = true
				})
			}))

			w := confirmEmailChange(ts, user.AccessToken, changeID)
			require.True(t, ran)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.NotContains(t, w.Body.String(), "access_token")
			require.NotContains(t, w.Body.String(), "refresh_token")
			var email sql.NullString
			require.NoError(t, ts.DB.QueryRow(`SELECT email FROM users WHERE id = $1`, user.ID).Scan(&email))
			require.Equal(t, newEmail, email.String)
		})
	}
}
