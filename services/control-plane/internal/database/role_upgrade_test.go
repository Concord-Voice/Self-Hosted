package database_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file" // file:// migration source
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// The schema a self-host install ran before the runtime roles existed.
const roleUpgradePreviousVersion = 228

// scramVerifierScript is resolved at package init, before any test changes
// directory.
var scramVerifierScript, _ = filepath.Abs(filepath.Join("..", "..", "..", "..", "infrastructure", "deploy", "selfhost-scram-verifier.py"))

// upgradeDB creates a scratch database for the upgrade test and removes it,
// and the roles 000229 creates for it, at cleanup.
func upgradeDB(t *testing.T) (owner *sql.DB, ownerURL *url.URL, name string) {
	t.Helper()
	testdb.SetupTestDB(t)
	shared := testdb.AdminDB(t)
	var base string
	require.NoError(t, shared.QueryRow(`SELECT current_database()`).Scan(&base))
	name = base + "_role_upgrade"
	quoted := pq.QuoteIdentifier(name)
	_, err := shared.Exec(`DROP DATABASE IF EXISTS ` + quoted + ` WITH (FORCE)`)
	require.NoError(t, err)
	_, err = shared.Exec(`CREATE DATABASE ` + quoted)
	require.NoError(t, err)
	rt, app := database.RuntimeRoleNames(name)
	adm := "concord_admin_rt_" + strings.TrimPrefix(rt, "concord_rt_")
	t.Cleanup(func() {
		ctx := context.Background()
		if owner != nil {
			_ = owner.Close()
		}
		_, dropErr := shared.ExecContext(ctx, `DROP DATABASE IF EXISTS `+quoted+` WITH (FORCE)`)
		assert.NoError(t, dropErr)
		for _, role := range []string{adm, app, rt} {
			_, dropErr = shared.ExecContext(ctx, `DROP ROLE IF EXISTS `+pq.QuoteIdentifier(role))
			assert.NoError(t, dropErr)
		}
	})
	ownerURL, err = url.Parse(testdb.DatabaseURL())
	require.NoError(t, err)
	ownerURL.Path = "/" + name
	owner, err = sql.Open("postgres", ownerURL.String())
	require.NoError(t, err)
	require.NoError(t, owner.Ping())
	return owner, ownerURL, name
}

// scramVerifierTimeout bounds one verifier run, as the ensure step does.
const scramVerifierTimeout = 30 * time.Second

// scramVerifier runs the deploy tooling's verifier script as the ensure step
// does: every credential (the password, and for --check the stored verifier)
// goes on stdin, one line each, and argv holds flags only.
func scramVerifier(t *testing.T, args []string, stdinLines ...string) (string, error) {
	t.Helper()
	require.NotEmpty(t, scramVerifierScript)
	ctx, cancel := context.WithTimeout(context.Background(), scramVerifierTimeout)
	defer cancel()
	argv := append([]string{"-I", scramVerifierScript}, args...)
	for _, arg := range argv {
		for _, line := range stdinLines {
			require.NotContains(t, arg, line, "no credential on argv")
		}
	}
	cmd := exec.CommandContext(ctx, "python3", argv...) // #nosec G204 -- fixed test script, flags only
	cmd.Stdin = strings.NewReader(strings.Join(stdinLines, "\n") + "\n")
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	require.NoError(t, ctx.Err(), "the verifier script ran past its timeout")
	return strings.TrimSpace(out.String()), err
}

// ensureLogin is the deploy ensure step: set the login role's verifier unless
// the stored one already matches the password.
func ensureLogin(t *testing.T, owner *sql.DB, app, password string) (changed bool) {
	t.Helper()
	var stored sql.NullString
	require.NoError(t, owner.QueryRow(`SELECT rolpassword FROM pg_authid WHERE rolname = $1`, app).Scan(&stored))
	if stored.Valid {
		if _, err := scramVerifier(t, []string{"--check"}, password, stored.String); err == nil {
			return false
		}
	}
	verifier, err := scramVerifier(t, nil, password)
	require.NoError(t, err)
	_, err = owner.Exec(`ALTER ROLE ` + pq.QuoteIdentifier(app) + ` LOGIN PASSWORD ` + pq.QuoteLiteral(verifier))
	require.NoError(t, err)
	return true
}

func tableCounts(t *testing.T, db *sql.DB) map[string]int64 {
	t.Helper()
	rows, err := db.Query(`SELECT tablename FROM pg_tables WHERE schemaname = 'public'
		AND tablename NOT IN ('schema_migrations', 'runtime_role_registry', 'audit_holds') ORDER BY tablename`)
	require.NoError(t, err)
	var names []string
	for rows.Next() {
		var n string
		require.NoError(t, rows.Scan(&n))
		names = append(names, n)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	counts := make(map[string]int64, len(names))
	for _, n := range names {
		var c int64
		require.NoError(t, db.QueryRow(`SELECT count(*) FROM `+pq.QuoteIdentifier(n)).Scan(&c))
		counts[n] = c
	}
	return counts
}

func schemaMigrations(t *testing.T, db *sql.DB) (version int64, dirty bool) {
	t.Helper()
	require.NoError(t, db.QueryRow(`SELECT version, dirty FROM schema_migrations`).Scan(&version, &dirty))
	return version, dirty
}

// TestRoleUpgrade_FromPreviousSchema upgrades a seeded database from the
// schema before 000229, as the self-host update does: apply as the owner, run
// the ensure step, then connect as the runtime login role.
func TestRoleUpgrade_FromPreviousSchema(t *testing.T) {
	owner, ownerURL, name := upgradeDB(t)
	_, app := database.RuntimeRoleNames(name)

	driver, err := postgres.WithInstance(owner, &postgres.Config{})
	require.NoError(t, err)
	m, err := migrate.NewWithDatabaseInstance("file://../../migrations", "postgres", driver)
	require.NoError(t, err)
	require.NoError(t, m.Migrate(roleUpgradePreviousVersion))

	for range 3 {
		testdb.CreateUser(t, owner)
	}
	before := tableCounts(t, owner)
	require.EqualValues(t, 3, before["users"])

	t.Chdir(filepath.Join("..", ".."))
	require.NoError(t, database.RunMigrations(owner))
	afterOwner := tableCounts(t, owner)
	for tbl, want := range before {
		assert.Equal(t, want, afterOwner[tbl], "upgrade kept rows in %s", tbl)
	}
	raw := make([]byte, 32)
	_, err = rand.Read(raw)
	require.NoError(t, err)
	password := hex.EncodeToString(raw)
	require.True(t, ensureLogin(t, owner, app, password))

	runtimeURL := *ownerURL
	runtimeURL.User = url.UserPassword(app, password)
	runtime, err := sql.Open("postgres", runtimeURL.String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = runtime.Close() })
	var current string
	require.NoError(t, runtime.QueryRow(`SELECT current_user`).Scan(&current))
	require.Equal(t, app, current)
	assert.Equal(t, afterOwner, tableCounts(t, runtime), "the runtime role reads every row the upgrade kept")

	_, err = runtime.Exec(`CREATE TABLE role_upgrade_probe (x int)`)
	var pqErr *pq.Error
	require.True(t, errors.As(err, &pqErr), "CREATE TABLE as the runtime role must fail")
	assert.Equal(t, "42501", string(pqErr.Code))

	// A second update applies nothing and leaves the login unchanged.
	version, dirty := schemaMigrations(t, owner)
	var rolpassword string
	require.NoError(t, owner.QueryRow(`SELECT rolpassword FROM pg_authid WHERE rolname = $1`, app).Scan(&rolpassword))
	require.NoError(t, database.RunMigrations(owner))
	assert.False(t, ensureLogin(t, owner, app, password), "login unchanged")
	againVersion, againDirty := schemaMigrations(t, owner)
	assert.Equal(t, version, againVersion)
	assert.Equal(t, dirty, againDirty)
	var againPassword string
	require.NoError(t, owner.QueryRow(`SELECT rolpassword FROM pg_authid WHERE rolname = $1`, app).Scan(&againPassword))
	assert.Equal(t, rolpassword, againPassword)
	assert.True(t, strings.HasPrefix(rolpassword, "SCRAM-SHA-256$4096:"))
}
