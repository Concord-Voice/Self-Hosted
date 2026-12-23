package mfa_test

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	authpkg "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/require"
)

// These cases overlap a password-only session with the transaction that turns
// MFA on. The session must owe the new factor whichever of the two the users
// row lock lets through first.

const overlapEnableSQL = `UPDATE users SET mfa_methods = '{totp}', mfa_enabled = TRUE, mfa_enabled_at = clock_timestamp() WHERE id = $1`

func passwordLogin(ts *testhelpers.TestServer, user testhelpers.TestUser) *httptest.ResponseRecorder {
	return ts.DoRequest(http.MethodPost, urlAuthLogin, map[string]any{"email": user.Email, "password": testPassword}, nil)
}

func refreshWith(ts *testhelpers.TestServer, refreshToken string) *httptest.ResponseRecorder {
	return ts.DoRequest(http.MethodPost, "/api/v1/auth/refresh", nil, http.Header{"X-Refresh-Token": {refreshToken}})
}

func refreshTokenOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	testhelpers.ParseJSON(t, w, &body)
	require.NotEmpty(t, body.RefreshToken)
	return body.RefreshToken
}

func liveSessions(t *testing.T, db *sql.DB, userID string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL`, userID).Scan(&n))
	return n
}

// whileHolding runs lockSQL on the user's row in a transaction, starts request,
// waits until request is blocked on that transaction, runs before and commits.
func whileHolding(t *testing.T, db *sql.DB, userID, lockSQL string, before func(*sql.Tx), request func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(lockSQL, userID)
	require.NoError(t, err)
	var blocker int
	require.NoError(t, tx.QueryRow(`SELECT pg_backend_pid()`).Scan(&blocker))

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request() }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)))`, blocker).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 10*time.Millisecond, "the request must wait on the users row")
	if before != nil {
		before(tx)
	}
	require.NoError(t, tx.Commit())
	select {
	case w := <-done:
		return w
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not finish after the commit")
		return nil
	}
}

func TestRefreshOverlappingMFAEnableOwesUpgrade(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "overlaprefresh")
	session := refreshTokenOf(t, passwordLogin(ts, user))
	before := liveSessions(t, ts.DB, user.ID)

	w := whileHolding(t, ts.DB, user.ID, overlapEnableSQL, nil, func() *httptest.ResponseRecorder {
		return refreshWith(ts, session)
	})

	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "mfa_upgrade_required")
	require.Equal(t, before, liveSessions(t, ts.DB, user.ID), "the refused refresh neither spent the session nor minted one")
	require.Equal(t, http.StatusForbidden, refreshWith(ts, session).Code, "the session still owes the upgrade")
}

// The re-check spends the enrolling session's upgrade bypass and rotates once.
func TestRefreshOverlappingMFAEnableHonoursUpgradeBypass(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "overlapbypass")
	session := refreshTokenOf(t, passwordLogin(ts, user))
	var sessionID string
	require.NoError(t, ts.DB.QueryRow(`SELECT id FROM refresh_tokens WHERE token_hash = $1`, authpkg.HashRefreshToken(session)).Scan(&sessionID))
	before := liveSessions(t, ts.DB, user.ID)

	w := whileHolding(t, ts.DB, user.ID, overlapEnableSQL, func(tx *sql.Tx) {
		var enabledAt time.Time
		require.NoError(t, tx.QueryRow(`SELECT mfa_enabled_at FROM users WHERE id = $1`, user.ID).Scan(&enabledAt))
		require.NoError(t, ts.Redis.Set(t.Context(), authpkg.MFAUpgradeBypassKey(user.ID, sessionID), authpkg.MFAUpgradeBypassValue(enabledAt), time.Minute).Err())
	}, func() *httptest.ResponseRecorder { return refreshWith(ts, session) })

	successor := refreshTokenOf(t, w)
	require.Equal(t, before, liveSessions(t, ts.DB, user.ID), "one session replaced one session")
	require.Zero(t, ts.Redis.Exists(t.Context(), authpkg.MFAUpgradeBypassKey(user.ID, sessionID)).Val(), "the re-check spent the bypass")
	require.Equal(t, http.StatusOK, refreshWith(ts, successor).Code, "a proved session owes nothing more")
}

func TestPasswordLoginOverlappingMFAEnableIsRefused(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "overlaplogin")
	before := liveSessions(t, ts.DB, user.ID)

	w := whileHolding(t, ts.DB, user.ID, overlapEnableSQL, nil, func() *httptest.ResponseRecorder {
		return passwordLogin(ts, user)
	})

	require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "refresh_token")
	require.Equal(t, before, liveSessions(t, ts.DB, user.ID), "no session was minted")
	retry := passwordLogin(ts, user)
	require.Equal(t, http.StatusOK, retry.Code, retry.Body.String())
	require.Contains(t, retry.Body.String(), "mfa_challenge_token")
}

// A legacy sms entry with no verified phone: MFA is on, but a password sign-in
// owes no factor.
func TestPasswordLoginOwingNoFactorStillMintsWhenMFAIsOn(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "overlaplegacysms")
	_, err := ts.DB.Exec(overlapEnableSQL, user.ID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE users SET mfa_methods = '{sms}' WHERE id = $1`, user.ID)
	require.NoError(t, err)

	refreshTokenOf(t, passwordLogin(ts, user))
}

// The enable's transaction can begin before a mint that takes the users row
// first. mfa_enabled_at must still be later than that session's created_at.
func TestMFAEnabledAtIsLaterThanASessionMintedAheadOfIt(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "overlapstamp")
	session := refreshTokenOf(t, passwordLogin(ts, user))
	auth := testhelpers.AuthHeaders(user.AccessToken)
	setup := ts.DoRequest(http.MethodPost, urlTOTPSetup, map[string]any{"password": testPassword}, auth)
	require.Equal(t, http.StatusOK, setup.Code, setup.Body.String())
	var body struct {
		Secret string `json:"secret"`
	}
	testhelpers.ParseJSON(t, setup, &body)
	verified := verifySetupWithPreviousStep(t, ts, auth, body.Secret)
	require.Equal(t, http.StatusOK, verified.Code, verified.Body.String())

	w := whileHolding(t, ts.DB, user.ID, `SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE`, func(tx *sql.Tx) {
		_, err := tx.Exec(`UPDATE refresh_tokens SET created_at = clock_timestamp() WHERE user_id = $1`, user.ID)
		require.NoError(t, err)
	}, func() *httptest.ResponseRecorder {
		return ts.DoRequest(http.MethodPost, urlTOTPConfirmSetup, nil, auth)
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	refreshed := refreshWith(ts, session)
	require.Equal(t, http.StatusForbidden, refreshed.Code, refreshed.Body.String())
	require.Contains(t, refreshed.Body.String(), "mfa_upgrade_required")
}

// Enrolling exempts the enrolling session from its own challenge. A replay of
// the token it replaced must not spend that exemption.
func TestGraceReplayDoesNotSpendTheEnrollmentBypass(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "overlapgrace")
	_, spent := tokensOf(t, passwordLogin(ts, user))
	access, live := tokensOf(t, refreshWith(ts, spent))
	stageTOTP(t, ts, access)
	on := ts.DoRequest(http.MethodPost, urlTOTPConfirmSetup, nil, testhelpers.AuthHeaders(access))
	require.Equal(t, http.StatusOK, on.Code, on.Body.String())
	before := liveSessions(t, ts.DB, user.ID)

	replay := refreshWith(ts, spent)

	require.Equal(t, http.StatusUnauthorized, replay.Code, replay.Body.String())
	require.Equal(t, before, liveSessions(t, ts.DB, user.ID))
	require.Equal(t, http.StatusOK, refreshWith(ts, live).Code, "the enrolling session still spends it")
}
