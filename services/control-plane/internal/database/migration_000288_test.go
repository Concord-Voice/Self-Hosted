package database_test

import (
	"os"
	"regexp"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Migration 000288: the account authority realms this server has used.

const (
	m288UpPath   = "../../migrations/000288_authority_realms.up.sql"
	m288DownPath = "../../migrations/000288_authority_realms.down.sql"
)

func TestMigration000288RoundTripSeedsKnownRealms(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	p := m260GoodRow("pending")
	for range 2 {
		user := m260SeedUser(t, tx)
		_, err = tx.Exec(`INSERT INTO account_key_bindings (user_id, status) VALUES ($1, 'unenrolled')`, user)
		require.NoError(t, err)
		_, err = tx.Exec(`UPDATE account_key_bindings
			   SET status = 'pending', realm_id = $2, request_id = $3, intent_digest = $4, root_digest = $5,
			       ek_binding_digest = $6, key_version = 1, credential_epoch_digest = $7, receipt = 'none'
			 WHERE user_id = $1`,
			user, p.realmID, uuid.New(), p.intentDigest, p.rootDigest, p.ekDigest, p.epochDigest)
		require.NoError(t, err)
	}
	serverID := uuid.New()
	_, err = tx.Exec(`INSERT INTO server_identity (credential_realm, synthetic_key) VALUES ($1, $2)`, serverID, make([]byte, 32))
	require.NoError(t, err)
	for range 2 {
		_, err = tx.Exec(migrationReadFile(t, m288DownPath))
		require.NoError(t, err)
		_, err = tx.Exec(migrationReadFile(t, m288UpPath))
		require.NoError(t, err)
	}
	var realms []string
	rows, err := tx.Query(`SELECT realm_id FROM authority_realms`)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var realm string
		require.NoError(t, rows.Scan(&realm))
		realms = append(realms, realm)
	}
	require.NoError(t, rows.Err())
	require.ElementsMatch(t, []string{p.realmID.(uuid.UUID).String(), serverID.String()}, realms)
}

func TestMigration000288RuntimeRights(t *testing.T) {
	runtime, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	_, err := runtime.Exec(`INSERT INTO authority_realms (realm_id) VALUES ($1)`, uuid.New())
	require.NoError(t, err)
	for _, statement := range []string{
		`UPDATE authority_realms SET realm_id = gen_random_uuid()`,
		`DELETE FROM authority_realms`,
		`TRUNCATE authority_realms`,
	} {
		_, err = runtime.Exec(statement)
		migrationRequirePQError(t, err, "42501", "")
	}
}

// The statement that `concord-selfhost authority init` runs, read from the
// script, so that the two cannot drift apart.
func TestAuthoritySetupTakesTheServerRealmOnce(t *testing.T) {
	script, err := os.ReadFile("../../../../infrastructure/deploy/selfhost-authority.sh")
	require.NoError(t, err)
	match := regexp.MustCompile(`(?m)^readonly AUTHORITY_REALM_SQL='([^']+)'$`).FindSubmatch(script)
	require.NotNil(t, match)

	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	owner := testdb.AdminDB(t)
	take := func() []string {
		var realms []string
		rows, err := owner.Query(string(match[1]))
		require.NoError(t, err)
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var realm string
			require.NoError(t, rows.Scan(&realm))
			realms = append(realms, realm)
		}
		require.NoError(t, rows.Err())
		return realms
	}

	require.Empty(t, take(), "no server id yet")
	id, err := database.EnsureServerIdentity(t.Context(), db, "")
	require.NoError(t, err)
	require.Equal(t, []string{id.CredentialRealm.String()}, take(), "the first setup")
	second, third := take(), take()
	require.Len(t, second, 1)
	require.Len(t, third, 1)
	require.NotEqual(t, id.CredentialRealm.String(), second[0])
	require.NotEqual(t, second[0], third[0])
	require.ElementsMatch(t, []string{id.CredentialRealm.String(), second[0], third[0]}, usedRealms(t, db))
}
