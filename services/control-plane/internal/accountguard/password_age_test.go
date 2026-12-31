package accountguard_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountguard"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func TestKeepPasswordAgeTx(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()
	userID := testdb.CreateUser(t, db)
	_, err := db.Exec(`UPDATE users SET password_matures_at = '2020-01-02', password_enrolled_at = '2020-01-01' WHERE id = $1`, userID)
	require.NoError(t, err)
	age := func() (matures, enrolled string) {
		t.Helper()
		require.NoError(t, db.QueryRow(`SELECT password_matures_at::text, password_enrolled_at::text FROM users WHERE id = $1`, userID).Scan(&matures, &enrolled))
		return matures, enrolled
	}
	const newHash = `UPDATE users SET password_hash = 'another' WHERE id = $1` // #nosec G101 -- a query, not a credential. pragma: allowlist secret // pragma: allowlist secret
	matures, enrolled := age()

	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, accountguard.KeepPasswordAgeTx(t.Context(), tx, userID, func() error {
		_, err := tx.ExecContext(t.Context(), newHash, userID)
		return err
	}))
	require.NoError(t, tx.Commit())
	gotMatures, gotEnrolled := age()
	require.Equal(t, []string{matures, enrolled}, []string{gotMatures, gotEnrolled})

	require.Error(t, accountguard.KeepPasswordAgeTx(t.Context(), nil, userID, nil))
	tx, err = db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	failed := errors.New("write failed")
	require.ErrorIs(t, accountguard.KeepPasswordAgeTx(t.Context(), tx, userID, func() error { return failed }), failed)
	require.Error(t, accountguard.KeepPasswordAgeTx(t.Context(), tx, uuid.New(), nil), "no such account")
	require.NoError(t, tx.Rollback())

	// Without it, the trigger stamps the new hash as a new password.
	_, err = db.Exec(`UPDATE users SET password_hash = 'a third' WHERE id = $1`, userID)
	require.NoError(t, err)
	_, gotEnrolled = age()
	require.NotEqual(t, enrolled, gotEnrolled)
}
