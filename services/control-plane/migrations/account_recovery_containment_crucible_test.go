package migrations_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL or DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, db.Ping())
	return db
}

func execMigrationFile(t *testing.T, db *sql.DB, name string) error {
	t.Helper()
	path := filepath.Join(".", name)
	body, err := os.ReadFile(path) // #nosec G304 -- test reads fixed migration filenames in this directory.
	require.NoError(t, err)
	_, err = db.Exec(string(body))
	return err
}

func requirePQCode(t *testing.T, err error, want string) {
	t.Helper()
	require.Error(t, err)
	var pqErr *pq.Error
	require.True(t, errors.As(err, &pqErr), "expected *pq.Error, got %T: %v", err, err)
	require.Equal(t, want, string(pqErr.Code), "unexpected SQLSTATE: %s (%s)", pqErr.Code, pqErr.Message)
}

func runtimeRoleName(t *testing.T, db *sql.DB) string {
	t.Helper()
	var dbName string
	require.NoError(t, db.QueryRow(`SELECT current_database()`).Scan(&dbName))
	sum := sha256.Sum256([]byte(dbName))
	return "concord_rt_" + hex.EncodeToString(sum[:])[:32]
}

func insertTestUserAndSnapshot(t *testing.T, db *sql.DB) (uuid.UUID, uuid.UUID) {
	t.Helper()
	userID := uuid.New()
	suffix := userID.String()[:8]
	email := fmt.Sprintf("rec937-%s@example.test", suffix)
	username := "rec937_" + suffix
	_, err := db.Exec(`
		INSERT INTO users (id, username, email, password_hash)
		VALUES ($1, $2, $3, 'test-hash')
	`, userID, username, email)
	require.NoError(t, err)

	snapshotID := uuid.New()
	_, err = db.Exec(`
		INSERT INTO account_recovery_snapshots (
			id, user_id, trigger_kind,
			old_username, new_username,
			old_primary_email, new_primary_email,
			old_primary_email_norm, new_primary_email_norm,
			old_password_hash, expires_at
		) VALUES (
			$1, $2, 'email_change',
			$3, $3,
			$4, $5,
			$4, $5,
			'old-hash', $6
		)
	`, snapshotID, userID, username, email, "new-"+email, time.Now().Add(24*time.Hour))
	require.NoError(t, err)

	return userID, snapshotID
}

func TestAccountRecoveryContainmentMigrations_RoundTripAndGuards(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	var hasRecoveryStates bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT to_regclass('account_recovery_states') IS NOT NULL`).Scan(&hasRecoveryStates))
	if !hasRecoveryStates {
		t.Skip("account_recovery_states not present; test requires a database migrated through 000301+")
	}

	// Ensure starting from 000302/000303 applied (or apply them idempotently if test DB stopped at 301).
	var hasPortalSessions bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT to_regclass('recovery_portal_sessions') IS NOT NULL`).Scan(&hasPortalSessions))
	if !hasPortalSessions {
		require.NoError(t, execMigrationFile(t, db, "000302_account_recovery_containment_crucible.up.sql"))
		require.NoError(t, execMigrationFile(t, db, "000303_validate_account_recovery_containment_checks.up.sql"))
	}

	// Verify append-only runtime grants on account_recovery_iocs and account_recovery_remediations.
	rt := runtimeRoleName(t, db)
	var hasRT bool
	require.NoError(t, db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, rt).Scan(&hasRT))
	if hasRT {
		for _, tbl := range []string{"account_recovery_iocs", "account_recovery_remediations"} {
			var canSel, canIns, canUpd, canDel bool
			require.NoError(t, db.QueryRowContext(ctx, `
				SELECT
					has_table_privilege($1, $2, 'SELECT'),
					has_table_privilege($1, $2, 'INSERT'),
					has_table_privilege($1, $2, 'UPDATE'),
					has_table_privilege($1, $2, 'DELETE')
			`, rt, tbl).Scan(&canSel, &canIns, &canUpd, &canDel))
			require.True(t, canSel, "%s should allow SELECT to %s", tbl, rt)
			require.True(t, canIns, "%s should allow INSERT to %s", tbl, rt)
			require.False(t, canUpd, "%s must revoke UPDATE from %s", tbl, rt)
			require.False(t, canDel, "%s must revoke DELETE from %s", tbl, rt)
		}
	}

	// Verify all constraints added to account_recovery_states by 000302 are validated by 000303.
	for _, con := range []string{
		"account_recovery_states_containment_snapshot_fkey",
		"account_recovery_states_containment_device_hash_check",
		"account_recovery_states_crucible_stage_check",
		"account_recovery_states_crucible_passed_check",
	} {
		var validated bool
		require.NoError(t, db.QueryRowContext(ctx, `
			SELECT convalidated
			FROM pg_constraint
			WHERE conname = $1
			  AND conrelid = 'account_recovery_states'::regclass
		`, con).Scan(&validated))
		require.True(t, validated, "constraint %s must be validated", con)
	}

	userID, snapshotID := insertTestUserAndSnapshot(t, db)
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM users WHERE id = $1`, userID)
	})

	// 1. Fail-closed guard: active in_recovery / crucible_stage <> 'none'.
	_, err := db.Exec(`
		INSERT INTO account_recovery_states (
			user_id, state, recovery_started_at, containment_snapshot_id, crucible_stage
		) VALUES ($1, 'in_recovery', NOW(), $2, 'pending_channels')
	`, userID, snapshotID)
	require.NoError(t, err)
	requirePQCode(t, execMigrationFile(t, db, "000302_account_recovery_containment_crucible.down.sql"), "55000")

	// Clear state guard.
	_, err = db.Exec(`
		UPDATE account_recovery_states
		SET state = 'none', recovery_started_at = NULL, crucible_stage = 'none'
		WHERE user_id = $1
	`, userID)
	require.NoError(t, err)

	// 2. Fail-closed guard: unexpired unrevoked recovery_portal_sessions row.
	sessionID := uuid.New()
	tokenHash := bytes.Repeat([]byte{0x11}, 32)
	deviceHash := bytes.Repeat([]byte{0x22}, 32)
	_, err = db.Exec(`
		INSERT INTO recovery_portal_sessions (
			id, token_hash, user_id, snapshot_id, device_credential_hash,
			purpose, expires_at
		) VALUES ($1, $2, $3, $4, $5, 'containment', NOW() + interval '30 minutes')
	`, sessionID, tokenHash, userID, snapshotID, deviceHash)
	require.NoError(t, err)
	requirePQCode(t, execMigrationFile(t, db, "000302_account_recovery_containment_crucible.down.sql"), "55000")

	_, err = db.Exec(`UPDATE recovery_portal_sessions SET revoked_at = NOW() WHERE id = $1`, sessionID)
	require.NoError(t, err)

	// 3. Fail-closed guard: account_recovery_iocs row.
	iocID := uuid.New()
	_, err = db.Exec(`
		INSERT INTO account_recovery_iocs (
			id, user_id, snapshot_id, kind, value_digest, metadata_redacted, expires_at
		) VALUES ($1, $2, $3, 'session', $4, '{"ip_prefix":"192.0.2.0/24"}'::jsonb, NOW() + interval '90 days')
	`, iocID, userID, snapshotID, bytes.Repeat([]byte{0x33}, 32))
	require.NoError(t, err)
	requirePQCode(t, execMigrationFile(t, db, "000302_account_recovery_containment_crucible.down.sql"), "55000")

	_, err = db.Exec(`DELETE FROM account_recovery_iocs WHERE id = $1`, iocID)
	require.NoError(t, err)

	// 4. Fail-closed guard: account_recovery_remediations row.
	remID := uuid.New()
	_, err = db.Exec(`
		INSERT INTO account_recovery_remediations (
			id, user_id, snapshot_id, portal_session_id, action
		) VALUES ($1, $2, $3, $4, 'change_password')
	`, remID, userID, snapshotID, sessionID)
	require.NoError(t, err)
	requirePQCode(t, execMigrationFile(t, db, "000302_account_recovery_containment_crucible.down.sql"), "55000")

	_, err = db.Exec(`DELETE FROM account_recovery_remediations WHERE id = $1`, remID)
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM users WHERE id = $1`, userID)
	require.NoError(t, err)

	// Full clean down -> up -> validate round-trip.
	require.NoError(t, execMigrationFile(t, db, "000303_validate_account_recovery_containment_checks.down.sql"))
	require.NoError(t, execMigrationFile(t, db, "000302_account_recovery_containment_crucible.down.sql"))

	require.NoError(t, db.QueryRowContext(ctx, `SELECT to_regclass('recovery_portal_sessions') IS NOT NULL`).Scan(&hasPortalSessions))
	require.False(t, hasPortalSessions, "recovery_portal_sessions should be dropped after 000302 down")

	require.NoError(t, execMigrationFile(t, db, "000302_account_recovery_containment_crucible.up.sql"))
	require.NoError(t, execMigrationFile(t, db, "000303_validate_account_recovery_containment_checks.up.sql"))
}
