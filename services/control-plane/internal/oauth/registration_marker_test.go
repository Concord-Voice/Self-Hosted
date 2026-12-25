package oauth

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SSO sign-up writes the registration marker in createSSOUser's transaction,
// after the public_keys row, only while the authority client is configured
// (spec § 5.1). createSSOUser runs on the runtime pool inside a transaction
// that commits only on success, as CompleteRegistration does; the owner pool
// reads the binding and installs the failing trigger.

// ssoMarkerCreate runs createSSOUser for a fresh identity.
func ssoMarkerCreate(t *testing.T, db *sql.DB, configured bool) (email, userID, errCode string, err error) {
	t.Helper()
	ctx := context.Background()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	email = "sso-marker-" + suffix + "@test.concord.chat"
	hash, err := auth.HashPassword("TestPassword123!") // pragma: allowlist secret
	require.NoError(t, err)

	h := NewHandler(HandlerDeps{DB: db, AuthorityConfigured: configured})
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback: %v", rbErr)
		}
	}()
	userID, errCode, err = h.createSSOUser(ctx, tx, &createSSOUserParams{
		Info:     &ssoTokenPayload{Provider: "google", ProviderUserID: "sso-marker-" + suffix, ProviderEmail: email},
		Hash:     hash,
		Username: "ssomarker" + suffix,
		Wrapped:  []byte{0x01},
		Salt:     []byte{0x02},
		PubKey:   []byte("sso-marker-ek-" + suffix),
	})
	if err == nil {
		require.NoError(t, tx.Commit())
	}
	return email, userID, errCode, err
}

func ssoMarkerCount(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(query, args...).Scan(&n))
	return n
}

func TestCreateSSOUserWritesTheMarkerWhenConfigured(t *testing.T) {
	runtime, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	owner := dbtest.AdminDB(t)

	_, userID, errCode, err := ssoMarkerCreate(t, runtime, true)
	require.NoError(t, err)
	require.Empty(t, errCode)

	assert.Equal(t, 1, ssoMarkerCount(t, owner, `SELECT count(*) FROM account_key_bindings WHERE user_id = $1`, userID))
	var status, receipt string
	var marked bool
	require.NoError(t, owner.QueryRow(`SELECT status, registered_at IS NOT NULL, receipt
		FROM account_key_bindings WHERE user_id = $1`, userID).Scan(&status, &marked, &receipt))
	assert.Equal(t, "unenrolled", status)
	assert.True(t, marked, "registered_at is the marker")
	assert.Equal(t, "none", receipt)
}

func TestCreateSSOUserWritesNoMarkerWhenUnset(t *testing.T) {
	runtime, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	owner := dbtest.AdminDB(t)

	_, userID, errCode, err := ssoMarkerCreate(t, runtime, false)
	require.NoError(t, err)
	require.Empty(t, errCode)

	assert.Equal(t, 1, ssoMarkerCount(t, owner, `SELECT count(*) FROM public_keys WHERE user_id = $1`, userID),
		"control: the account exists with its key")
	assert.Zero(t, ssoMarkerCount(t, owner, `SELECT count(*) FROM account_key_bindings WHERE user_id = $1`, userID))
}

func TestCreateSSOUserFailsWhenTheMarkerFails(t *testing.T) {
	runtime, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	owner := dbtest.AdminDB(t)
	_, err := owner.Exec(`CREATE OR REPLACE FUNCTION oauth_marker_test_refuse() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'oauth_marker_test_refuse'; END $$`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, dropErr := owner.Exec(`DROP TRIGGER IF EXISTS oauth_marker_test_refuse ON account_key_bindings;
			DROP FUNCTION IF EXISTS oauth_marker_test_refuse()`)
		assert.NoError(t, dropErr)
	})
	_, err = owner.Exec(`CREATE TRIGGER oauth_marker_test_refuse BEFORE INSERT ON account_key_bindings
		FOR EACH ROW EXECUTE FUNCTION oauth_marker_test_refuse()`)
	require.NoError(t, err)
	publicKeys := ssoMarkerCount(t, owner, `SELECT count(*) FROM public_keys`)

	email, _, errCode, err := ssoMarkerCreate(t, runtime, true)
	require.ErrorContains(t, err, "oauth_marker_test_refuse", "the marker INSERT is what failed")
	assert.Equal(t, "binding_insert_failed", errCode)
	assert.Equal(t, http.StatusInternalServerError, httpStatusForCreateUserError(errCode))

	assert.Zero(t, ssoMarkerCount(t, owner, `SELECT count(*) FROM users WHERE email = $1`, email))
	assert.Equal(t, publicKeys, ssoMarkerCount(t, owner, `SELECT count(*) FROM public_keys`))
	assert.Zero(t, ssoMarkerCount(t, owner, `SELECT count(*) FROM user_sso_identities WHERE provider_email = $1`, email))
}
