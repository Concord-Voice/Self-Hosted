package auth

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Sign-up writes the registration marker in Promote's transaction, after the
// public_keys row, only while the authority client is configured (spec
// § 5.1). Promote runs on the runtime pool, as the control plane does; the
// owner pool reads the binding and installs the failing trigger.

const markerPassword = "TestPassword123!" // pragma: allowlist secret

// markerPromote stores a pending registration and promotes it through a
// PendingRepo whose authority flag is configured.
func markerPromote(t *testing.T, db *sql.DB, configured bool) (email, pendingID, userID string, err error) {
	t.Helper()
	ctx := context.Background()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	email = "marker-" + suffix + "@test.concord.chat"
	hash, err := HashPassword(markerPassword)
	require.NoError(t, err)
	repo := &PendingRepo{db: db, authorityConfigured: configured}
	pendingID, _, _, err = repo.InsertOrTakeover(ctx, InsertParams{
		Email:             email,
		Username:          "marker" + suffix,
		PasswordHash:      hash,
		WrappedPrivateKey: []byte{0x01},
		KeyDerivationSalt: []byte{0x02},
		KeyDerivationAlg:  "argon2id",
		PublicKey:         []byte("marker-ek-" + suffix),
	}, markerPassword)
	require.NoError(t, err)
	userID, err = repo.Promote(ctx, pendingID, email, func() error { return nil })
	return email, pendingID, userID, err
}

// markerRefuseInserts installs a BEFORE INSERT trigger on
// account_key_bindings that raises, and drops it at cleanup.
func markerRefuseInserts(t *testing.T, owner *sql.DB) {
	t.Helper()
	_, err := owner.Exec(`CREATE OR REPLACE FUNCTION auth_marker_test_refuse() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'auth_marker_test_refuse'; END $$`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, dropErr := owner.Exec(`DROP TRIGGER IF EXISTS auth_marker_test_refuse ON account_key_bindings;
			DROP FUNCTION IF EXISTS auth_marker_test_refuse()`)
		assert.NoError(t, dropErr)
	})
	_, err = owner.Exec(`CREATE TRIGGER auth_marker_test_refuse BEFORE INSERT ON account_key_bindings
		FOR EACH ROW EXECUTE FUNCTION auth_marker_test_refuse()`)
	require.NoError(t, err)
}

func markerCount(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(query, args...).Scan(&n))
	return n
}

func TestPromoteWritesTheMarkerWhenConfigured(t *testing.T) {
	runtime, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	owner := dbtest.AdminDB(t)

	_, _, userID, err := markerPromote(t, runtime, true)
	require.NoError(t, err)

	assert.Equal(t, 1, markerCount(t, owner, `SELECT count(*) FROM account_key_bindings WHERE user_id = $1`, userID))
	var status, receipt string
	var marked bool
	require.NoError(t, owner.QueryRow(`SELECT status, registered_at IS NOT NULL, receipt
		FROM account_key_bindings WHERE user_id = $1`, userID).Scan(&status, &marked, &receipt))
	assert.Equal(t, "unenrolled", status)
	assert.True(t, marked, "registered_at is the marker")
	assert.Equal(t, "none", receipt)
}

func TestPromoteWritesNoMarkerWhenUnset(t *testing.T) {
	runtime, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	owner := dbtest.AdminDB(t)

	_, _, userID, err := markerPromote(t, runtime, false)
	require.NoError(t, err)

	assert.Equal(t, 1, markerCount(t, owner, `SELECT count(*) FROM public_keys WHERE user_id = $1`, userID),
		"control: the account exists with its key")
	assert.Zero(t, markerCount(t, owner, `SELECT count(*) FROM account_key_bindings WHERE user_id = $1`, userID))
}

func TestPromoteFailsWhenTheMarkerFails(t *testing.T) {
	runtime, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	owner := dbtest.AdminDB(t)
	markerRefuseInserts(t, owner)
	userKeys := markerCount(t, owner, `SELECT count(*) FROM user_keys`)
	publicKeys := markerCount(t, owner, `SELECT count(*) FROM public_keys`)

	email, pendingID, userID, err := markerPromote(t, runtime, true)
	require.ErrorContains(t, err, "auth_marker_test_refuse", "the marker INSERT is what failed")
	assert.Empty(t, userID)

	assert.Zero(t, markerCount(t, owner, `SELECT count(*) FROM users WHERE email = $1`, email))
	assert.Equal(t, userKeys, markerCount(t, owner, `SELECT count(*) FROM user_keys`))
	assert.Equal(t, publicKeys, markerCount(t, owner, `SELECT count(*) FROM public_keys`))
	assert.Equal(t, 1, markerCount(t, owner, `SELECT count(*) FROM pending_registrations WHERE id = $1`, pendingID),
		"the rollback keeps the pending registration")
}
