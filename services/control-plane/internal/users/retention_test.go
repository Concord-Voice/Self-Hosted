package users_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sweepReplaced(t *testing.T, ts *testhelpers.TestServer) int64 {
	t.Helper()
	n, err := users.SweepReplacedDetails(t.Context(), ts.DB)
	require.NoError(t, err)
	return n
}

func countRows(t *testing.T, ts *testhelpers.TestServer, query string, args ...any) (n int) {
	t.Helper()
	require.NoError(t, ts.DB.QueryRow(query, args...).Scan(&n))
	return n
}

func addressAvailable(t *testing.T, ts *testhelpers.TestServer, email string) error {
	t.Helper()
	tx, err := ts.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer tx.Rollback() //nolint:errcheck
	return auth.CheckAddressAvailableTx(t.Context(), tx, email, "", "")
}

func TestRenameKeepsTheCooldownWithoutTheOldName(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "beforename")
	_, err := ts.DB.Exec(`UPDATE users SET username_changed_at = now() - interval '2 years' WHERE id = $1`, user.ID)
	require.NoError(t, err)

	rename := func(name string) int {
		return ts.DoRequest(http.MethodPatch, "/api/v1/users/me", map[string]string{"username": name}, testhelpers.AuthHeaders(user.AccessToken)).Code
	}
	require.Equal(t, http.StatusOK, rename("aftername"))
	assert.Zero(t, countRows(t, ts, `SELECT count(*) FROM username_history`), "a rename stores no name pair")

	// What an older server wrote goes at the next pass, and the cooldown stays.
	_, err = ts.DB.Exec(`INSERT INTO username_history (user_id, old_username, new_username, changed_at)
		VALUES ($1, 'beforename', 'aftername', now() - interval '46 days')`, user.ID)
	require.NoError(t, err)
	count, oldest, err := users.OverdueReplacedDetails(t.Context(), ts.DB)
	require.NoError(t, err)
	assert.EqualValues(t, 1, count)
	assert.InDelta(t, (46 * 24 * time.Hour).Hours(), oldest.Hours(), 1)
	assert.EqualValues(t, 1, sweepReplaced(t, ts))
	assert.Equal(t, http.StatusForbidden, rename("thirdname"))
}

func TestAddressReservationEndsOnTimeAndNotBefore(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "reserver")
	_, err := ts.DB.Exec(`INSERT INTO user_email_reservations (user_id, normalized_email, reason, reserved_until) VALUES
		($1, 'live@example.test', 'displaced_primary', now() + interval '1 minute'),
		($1, 'ended@example.test', 'displaced_primary', now() - interval '1 second')`, user.ID)
	require.NoError(t, err)

	assert.EqualValues(t, 1, sweepReplaced(t, ts))
	assert.Equal(t, 1, countRows(t, ts, `SELECT count(*) FROM user_email_reservations WHERE normalized_email = 'live@example.test'`))
	require.ErrorIs(t, addressAvailable(t, ts, "live@example.test"), auth.ErrEmailAddressTaken)
	require.NoError(t, addressAvailable(t, ts, "ended@example.test"))
	assert.Zero(t, sweepReplaced(t, ts), "a second pass has nothing to do")
}

func TestAbandonedBackupAddressGoesAndConfirmedOnesStay(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "backupowner")
	add := func(email, age string, verified bool) {
		_, err := ts.DB.Exec(`INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, created_at, verified_at)
			VALUES ($1, $2, $2, $2, now() - $3::interval, CASE WHEN $4 THEN now() END)`, user.ID, email, age, verified)
		require.NoError(t, err)
	}
	add("abandoned@example.test", "61 minutes", false)
	add("waiting@example.test", "59 minutes", false)
	add("confirmed@example.test", "400 days", true)

	// A confirmation that is under way holds the row, so the pass leaves it.
	tx, err := ts.DB.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = tx.Exec(`UPDATE user_backup_emails SET verified_at = now() WHERE normalized_email = 'abandoned@example.test'`)
	require.NoError(t, err)
	assert.Zero(t, sweepReplaced(t, ts))
	require.NoError(t, tx.Rollback())

	assert.EqualValues(t, 1, sweepReplaced(t, ts))
	assert.Equal(t, 2, countRows(t, ts, `SELECT count(*) FROM user_backup_emails WHERE user_id = $1`, user.ID))
	assert.Zero(t, countRows(t, ts, `SELECT count(*) FROM user_backup_emails WHERE normalized_email = 'abandoned@example.test'`))
}

func TestReplacedAgeAttestationGoesAndTheDecisionStays(t *testing.T) {
	ts := setupTS(t)
	assured, attested := ts.CreateTestUser(t, "assured"), ts.CreateTestUser(t, "attested")
	for id, provider := range map[string]any{assured.ID: "google", attested.ID: nil} {
		_, err := ts.DB.Exec(`INSERT INTO age_verification_records (user_id, valid_age, nsfw_auth, assurance_provider,
				assured_date, assurance_signature, attestation_signature, attestation_date, client_signature, client_version, signature_key_version)
			VALUES ($1, true, true, $2::text, now(), $2::text, 'older-claim', now(), 'current', '1', 1)`, id, provider)
		require.NoError(t, err)
	}
	const decision = `SELECT count(*) FROM age_verification_records WHERE user_id = $1 AND valid_age AND nsfw_auth
		AND client_signature = 'current' AND (attestation_signature IS NOT NULL) = $2 AND (attestation_date IS NOT NULL) = $2`

	assert.EqualValues(t, 1, sweepReplaced(t, ts))
	assert.Equal(t, 1, countRows(t, ts, decision, assured.ID, false))
	assert.Equal(t, 1, countRows(t, ts, decision, attested.ID, true), "an attestation that still decides is kept")
}

func TestReplacedDetailsSweepWorksInBatchesAndReportsFailure(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "manynames")
	_, err := ts.DB.Exec(`INSERT INTO username_history (user_id, old_username, new_username)
		SELECT $1, 'a' || n, 'b' || n FROM generate_series(1, 2001) n`, user.ID)
	require.NoError(t, err)
	assert.EqualValues(t, 2001, sweepReplaced(t, ts))

	ended, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = users.SweepReplacedDetails(ended, ts.DB)
	require.Error(t, err)
	_, _, err = users.OverdueReplacedDetails(ended, ts.DB)
	require.Error(t, err)
}
