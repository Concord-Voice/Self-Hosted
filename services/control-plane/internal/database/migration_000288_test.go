package database_test

import (
	"os"
	"regexp"
	"strings"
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

func TestMigration000288RoundTripSeedsTheServerID(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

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
	require.ElementsMatch(t, []string{serverID.String()}, realms)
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

// authoritySQL reads a statement that concord-selfhost runs from its script, so
// that the two cannot drift apart.
func authoritySQL(t *testing.T, pattern string) string {
	t.Helper()
	script, err := os.ReadFile("../../../../infrastructure/deploy/selfhost-authority.sh")
	require.NoError(t, err)
	match := regexp.MustCompile(pattern).FindSubmatch(script)
	require.NotNil(t, match, pattern)
	return string(match[1])
}

func TestAuthoritySetupTakesTheServerRealmOnce(t *testing.T) {
	setup := authoritySQL(t, `(?m)^readonly AUTHORITY_REALM_SQL='([^']+)'$`)
	ready := authoritySQL(t, `-c '(SELECT count\(\*\) FROM server_identity [^']+)'\)" == 1`)
	// Without -q, psql would print a command tag after the realm.
	authoritySQL(t, `-qAt -c "(\$AUTHORITY_REALM_SQL)"`)

	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	owner := testdb.AdminDB(t)
	take := func() []string {
		var realms []string
		rows, err := owner.Query(setup)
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

	isReady := func() (n int) {
		require.NoError(t, owner.QueryRow(ready).Scan(&n))
		return n
	}

	require.Zero(t, isReady())
	require.Empty(t, take(), "no server id yet")
	id, err := database.EnsureServerIdentity(t.Context(), db, "")
	require.NoError(t, err)
	require.Equal(t, 1, isReady())
	require.Equal(t, []string{id.CredentialRealm.String()}, take(), "the first setup")
	second, third := take(), take()
	require.Len(t, second, 1)
	require.Len(t, third, 1)
	require.NotEqual(t, id.CredentialRealm.String(), second[0])
	require.NotEqual(t, second[0], third[0])
	require.ElementsMatch(t, []string{id.CredentialRealm.String(), second[0], third[0]}, usedRealms(t, db))
}

// What `concord-selfhost up` runs for a database restored from an older backup.
func TestAuthorityUpRecordsItsRealm(t *testing.T) {
	note := authoritySQL(t, `-c "(INSERT INTO authority_realms [^"]+)"`)
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	realm := uuid.NewString()
	require.Contains(t, note, "$1")
	for range 2 {
		_, err := testdb.AdminDB(t).Exec(strings.ReplaceAll(note, "$1", realm))
		require.NoError(t, err)
	}
	require.Equal(t, []string{realm}, usedRealms(t, db))
}
