package sessions_test

import (
	"context"
	"database/sql"
	"net/http"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/sessions"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// agedSession is one session issued 100 days before a revocation that lies age
// in the past, so an issue date cannot stand in for the revocation date.
func agedSession(t *testing.T, ts *testhelpers.TestServer, userID, ip, age string) string {
	t.Helper()
	id := createSession(t, ts, userID, "Laptop", ip)
	_, err := ts.DB.Exec(`UPDATE refresh_tokens SET revoked_at = now() - $2::interval,
		created_at = now() - $2::interval - interval '100 days', last_used_at = now() - $2::interval,
		predecessor_id = gen_random_uuid() WHERE id = $1`, id, age)
	require.NoError(t, err)
	return id
}

type storedSession struct {
	device, ip, agent, machine sql.NullString
	created, used              sql.NullTime
	evidence                   string
}

func readStored(t *testing.T, ts *testhelpers.TestServer, id string) (s storedSession) {
	t.Helper()
	require.NoError(t, ts.DB.QueryRow(`SELECT device_name, ip_address::text, user_agent, machine_id, created_at, last_used_at,
		concat_ws('|', user_id, token_hash, predecessor_id, expires_at, revoked_at)
		FROM refresh_tokens WHERE id = $1`, id).
		Scan(&s.device, &s.ip, &s.agent, &s.machine, &s.created, &s.used, &s.evidence))
	return s
}

func pastSessionsJSON(t *testing.T, ts *testhelpers.TestServer, token string) []interface{} {
	t.Helper()
	w := ts.DoRequest(http.MethodGet, sessionsPath, nil, testhelpers.AuthHeaders(token))
	require.Equal(t, http.StatusOK, w.Code)
	var body map[string]interface{}
	testhelpers.ParseJSON(t, w, &body)
	return testhelpers.JSONField[[]interface{}](t, body, "past_sessions")
}

func sweep(t *testing.T, ts *testhelpers.TestServer) int64 {
	t.Helper()
	n, err := sessions.SweepRevokedSignals(t.Context(), ts.DB)
	require.NoError(t, err)
	return n
}

func TestRevokedSessionLosesEachSignalAtItsOwnLimit(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "signalage")
	active := createSession(t, ts, user.ID, "Active", "192.0.2.9")
	fresh := agedSession(t, ts, user.ID, "192.0.2.10", "59 minutes")
	reduced := agedSession(t, ts, user.ID, "192.0.2.77", "61 minutes")
	reduced6 := agedSession(t, ts, user.ID, "2001:db8:1234:5678::9", "29 days 23 hours")
	day31 := agedSession(t, ts, user.ID, "192.0.2.12", "31 days")
	day46 := agedSession(t, ts, user.ID, "192.0.2.13", "46 days")

	ids := []string{active, fresh, reduced, reduced6, day31, day46}
	before := map[string]storedSession{}
	for _, id := range ids {
		before[id] = readStored(t, ts, id)
	}
	list := pastSessionsJSON(t, ts, user.AccessToken)
	require.Len(t, list, 3, "the view ends at 30 days even when no cleanup has run")

	assert.EqualValues(t, 4, sweep(t, ts))

	assert.Equal(t, list, pastSessionsJSON(t, ts, user.AccessToken), "the list reads the same after the reduction")
	assert.Equal(t, before[active], readStored(t, ts, active), "an active session keeps every comparison")
	assert.Equal(t, before[fresh], readStored(t, ts, fresh))
	for id, network := range map[string]string{reduced: "192.0.2.0/24", reduced6: "2001:db8:1234::/48"} {
		got := readStored(t, ts, id)
		assert.Equal(t, network, got.ip.String)
		assert.False(t, got.machine.Valid)
		assert.Equal(t, before[id].agent, got.agent)
		assert.Equal(t, before[id].evidence, got.evidence)
	}
	for _, id := range []string{day31, day46} {
		assert.Equal(t, storedSession{evidence: before[id].evidence}, readStored(t, ts, id), "only the reuse evidence is left")
	}

	assert.Zero(t, sweep(t, ts), "a second pass changes nothing")
	overdue, oldest, err := sessions.OverdueRevokedSignals(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.Zero(t, overdue)
	assert.Zero(t, oldest)
}

// A held row is counted, does not block the pass, and goes at the next one by
// the same deadline. A row past day 90 that the row cleanup missed counts too.
func TestOverdueSignalsAreCountedUntilTheyGo(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "signalheld")
	held := agedSession(t, ts, user.ID, "192.0.2.20", "31 days")
	other := agedSession(t, ts, user.ID, "192.0.2.21", "31 days")

	tx, err := ts.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = tx.Exec(`SELECT 1 FROM refresh_tokens WHERE id = $1 FOR UPDATE`, held)
	require.NoError(t, err)
	assert.EqualValues(t, 1, sweep(t, ts))
	assert.False(t, readStored(t, ts, other).ip.Valid)
	overdue, oldest, err := sessions.OverdueRevokedSignals(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.EqualValues(t, 1, overdue)
	assert.InDelta(t, (31*24 - 1), oldest.Hours(), 0.1, "the full address was due one hour after revocation")

	require.NoError(t, tx.Rollback())
	assert.EqualValues(t, 1, sweep(t, ts))
	assert.False(t, readStored(t, ts, held).ip.Valid)

	_, err = ts.DB.Exec(`UPDATE refresh_tokens SET revoked_at = now() - interval '91 days' WHERE id = $1`, held)
	require.NoError(t, err)
	overdue, oldest, err = sessions.OverdueRevokedSignals(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.EqualValues(t, 1, overdue)
	assert.InDelta(t, 24, oldest.Hours(), 0.1)
}

// Authority and reuse detection do not depend on the fields that the sweep
// clears: a replay is refused on day 31 as on day 0, and the live session works.
func TestClearedSessionStaysRefusedAndItsSuccessorWorks(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "signalreuse")
	do := func(path string, body interface{}, cookie string) (code int, next string) {
		w := ts.DoRequest(http.MethodPost, path, body, http.Header{"Cookie": {"refresh_token=" + cookie}})
		for _, c := range w.Result().Cookies() {
			if c.Name == "refresh_token" {
				next = c.Value
			}
		}
		return w.Code, next
	}
	code, first := do("/api/v1/auth/login", map[string]string{"email": user.Email, "password": testhelpers.TestAuthPlaintext}, "")
	require.Equal(t, http.StatusOK, code)
	code, second := do("/api/v1/auth/refresh", nil, first)
	require.Equal(t, http.StatusOK, code)
	require.NotEqual(t, first, second)
	_, err := ts.DB.Exec(`UPDATE refresh_tokens SET revoked_at = now() - interval '31 days' WHERE user_id = $1 AND revoked_at IS NOT NULL`, user.ID)
	require.NoError(t, err)
	assert.EqualValues(t, 1, sweep(t, ts))

	code, _ = do("/api/v1/auth/refresh", nil, first)
	assert.Equal(t, http.StatusUnauthorized, code)
	code, _ = do("/api/v1/auth/refresh", nil, second)
	assert.Equal(t, http.StatusOK, code)
}

func TestSignalSweepReportsAFailure(t *testing.T) {
	ts := setupTS(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := sessions.SweepRevokedSignals(ctx, ts.DB)
	assert.ErrorIs(t, err, context.Canceled)
	_, _, err = sessions.OverdueRevokedSignals(ctx, ts.DB)
	assert.ErrorIs(t, err, context.Canceled)
}
