package database_test

import (
	"bytes"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Migration 000261: storage for the split login credential (ADR-0051, spec
// docs/superpowers/specs/2026-12-24-split-credential-server-design.md § 2).

const (
	m261UpPath      = "../../migrations/000261_split_credentials.up.sql"
	m261DownPath    = "../../migrations/000261_split_credentials.down.sql"
	m261DownMessage = "cannot drop split credential storage while an account or a pending sign-up uses it"

	m261Split = `UPDATE users SET password_hash = 'h1', credential_protocol = 'split-auth-wrap-v1', -- pragma: allowlist secret
		credential_descriptor = 'd1', credential_generation = 1 WHERE id = $1`
	m261Pending = `INSERT INTO pending_registrations
		(email, username, password_hash, wrapped_private_key, key_derivation_salt, public_key, expires_at, credential_descriptor)
		VALUES ('m261@example.test', 'm261', 'h', '\x01', '\x01', '\x01', NOW(), $1)`
)

func m261Applied(t *testing.T, tx *sql.Tx) bool {
	t.Helper()
	var columns, tables, functions int
	require.NoError(t, tx.QueryRow(`SELECT
		(SELECT count(*) FROM information_schema.columns
		  WHERE table_schema = current_schema()
		    AND (table_name, column_name) IN (('users', 'credential_protocol'), ('users', 'credential_descriptor'),
		        ('users', 'credential_generation'), ('pending_registrations', 'credential_descriptor'))),
		(SELECT count(*) FROM information_schema.tables
		  WHERE table_schema = current_schema() AND table_name IN ('server_identity', 'credential_upgrade_tickets')),
		(SELECT count(*) FROM pg_proc WHERE proname IN ('account_credential_guard', 'account_credential_insert_guard'))`,
	).Scan(&columns, &tables, &functions))
	if columns+tables+functions == 0 {
		return false
	}
	require.Equal(t, []int{4, 2, 2}, []int{columns, tables, functions}, "the storage must be there whole or not at all")
	return true
}

func TestMigration000261RoundTrip(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	up, down := migrationReadFile(t, m261UpPath), migrationReadFile(t, m261DownPath)
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	user := m260SeedUser(t, tx)
	require.True(t, m261Applied(t, tx))
	for round := 0; round < 2; round++ {
		_, err = tx.Exec(down)
		require.NoError(t, err)
		require.False(t, m261Applied(t, tx))
		_, err = tx.Exec(up)
		require.NoError(t, err)
		require.True(t, m261Applied(t, tx))
	}
	var protocol string
	var descriptor sql.NullString
	var generation int64
	require.NoError(t, tx.QueryRow(`SELECT credential_protocol, credential_descriptor, credential_generation
		FROM users WHERE id = $1`, user).Scan(&protocol, &descriptor, &generation))
	require.Equal(t, "legacy", protocol)
	require.False(t, descriptor.Valid)
	require.Zero(t, generation)
}

func TestMigration000261DownRefusesSplitCredentials(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	down := migrationReadFile(t, m261DownPath)

	t.Run("pending sign-up", func(t *testing.T) {
		tx, err := db.Begin()
		require.NoError(t, err)
		defer migrationRollback(t, tx)
		_, err = tx.Exec(m261Pending, "d1")
		require.NoError(t, err)
		_, err = tx.Exec(down)
		migrationRequirePQError(t, err, "23001", "")
		require.ErrorContains(t, err, m261DownMessage)
	})
	t.Run("account, under the lock", func(t *testing.T) {
		user := m260SeedUser(t, db)
		m260DeleteUserAtCleanup(t, db, user)
		migrationRequireGuardRunsUnderLock(t, db, down, "users", m261DownMessage, func(tx *sql.Tx) error {
			_, err := tx.Exec(m261Split, user)
			return err
		})
	})
}

func TestMigration000261GuardAndShape(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	legacy, split := m260SeedUser(t, tx), m260SeedUser(t, tx)
	_, err = tx.Exec(m261Split, split)
	require.NoError(t, err, "an upgrade writes all four columns")

	const guard, shape = "23001", "23514"
	for _, tc := range []struct {
		name, set, code string
		user            uuid.UUID
	}{
		{"legacy password change", `password_hash = 'h2'`, "", legacy}, // pragma: allowlist secret
		{"legacy descriptor", `credential_descriptor = 'd1'`, shape, legacy},
		{"legacy generation", `credential_generation = 1`, shape, legacy},
		{"upgrade with the old hash", `credential_protocol = 'split-auth-wrap-v1', credential_descriptor = 'd1', credential_generation = 1`, guard, legacy},
		{"upgrade at generation 2", `password_hash = 'h1', credential_protocol = 'split-auth-wrap-v1', credential_descriptor = 'd1', credential_generation = 2`, guard, legacy},          // pragma: allowlist secret
		{"upgrade without a descriptor", `password_hash = 'h1', credential_protocol = 'split-auth-wrap-v1', credential_generation = 1`, guard, legacy},                                   // pragma: allowlist secret
		{"unknown protocol", `password_hash = 'h1', credential_protocol = 'other', credential_descriptor = 'd1', credential_generation = 1`, shape, legacy},                              // pragma: allowlist secret
		{"oversized descriptor", `password_hash = 'h1', credential_protocol = 'split-auth-wrap-v1', credential_descriptor = repeat('d', 257), credential_generation = 1`, shape, legacy}, // pragma: allowlist secret

		{"next credential", `password_hash = 'h2', credential_descriptor = 'd2', credential_generation = 2`, "", split}, // pragma: allowlist secret
		{"unrelated column", `bio = 'x'`, "", split},
		{"same values", `password_hash = 'h1', credential_descriptor = 'd1', credential_generation = 1`, "", split}, // pragma: allowlist secret
		{"hash alone", `password_hash = 'h2'`, guard, split},                                                        // pragma: allowlist secret
		{"descriptor alone", `credential_descriptor = 'd2'`, guard, split},
		{"generation alone", `credential_generation = 2`, guard, split},
		{"same generation", `password_hash = 'h2', credential_descriptor = 'd2'`, guard, split},                               // pragma: allowlist secret
		{"skipped generation", `password_hash = 'h2', credential_descriptor = 'd2', credential_generation = 3`, guard, split}, // pragma: allowlist secret
		{"kept descriptor", `password_hash = 'h2', credential_generation = 2`, guard, split},                                  // pragma: allowlist secret
		{"kept hash", `credential_descriptor = 'd2', credential_generation = 2`, guard, split},
		{"back to legacy", `password_hash = 'h2', credential_protocol = 'legacy', credential_descriptor = NULL, credential_generation = 0`, guard, split}, // pragma: allowlist secret
	} {
		t.Run(tc.name, func(t *testing.T) {
			agSavepoint(t, tx, func() {
				_, err := tx.Exec(`SET LOCAL session_replication_role = replica`)
				require.NoError(t, err, "the guard must hold in replica mode too")
				_, err = tx.Exec(agSQL(`UPDATE users SET %s WHERE id = $1`, tc.set), tc.user)
				if tc.code == "" {
					require.NoError(t, err)
					return
				}
				migrationRequirePQError(t, err, tc.code, "")
			})
		})
	}
}

// An older server knows no descriptor. It must not turn a pending split sign-up
// into a legacy account.
func TestMigration000261InsertGuard(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	const promote = `INSERT INTO users (email, username, password_hash) VALUES ('M261@example.test', 'm261', $1)`
	const split = `INSERT INTO users (email, username, password_hash, credential_protocol, credential_descriptor, credential_generation)
		VALUES ('m261@example.test', 'm261', $1, 'split-auth-wrap-v1', 'd1', 1)`
	for _, tc := range []struct {
		name, insert, hash string
		descriptor         any
		refused            bool
	}{
		{"legacy account from a split sign-up", promote, "h", "d1", true},
		{"split account from a split sign-up", split, "h", "d1", false},
		{"legacy account from a legacy sign-up", promote, "h", nil, false},
		{"another credential for the address", promote, "other", "d1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agSavepoint(t, tx, func() {
				_, err := tx.Exec(`SET LOCAL session_replication_role = replica`)
				require.NoError(t, err)
				_, err = tx.Exec(m261Pending, tc.descriptor)
				require.NoError(t, err)
				_, err = tx.Exec(tc.insert, tc.hash)
				if tc.refused {
					migrationRequirePQError(t, err, "23001", "")
					return
				}
				require.NoError(t, err)
			})
		})
	}
}

func TestMigration000261RuntimeRights(t *testing.T) {
	runtime, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	owner := testdb.AdminDB(t)

	const insert = `INSERT INTO server_identity (credential_realm, synthetic_key) VALUES ($1, $2)`
	key := bytes.Repeat([]byte{1}, 32)
	_, err := runtime.Exec(insert, uuid.New(), key[:31])
	migrationRequirePQError(t, err, "23514", "server_identity_synthetic_key_check")
	_, err = runtime.Exec(insert, uuid.New(), key)
	require.NoError(t, err)
	_, err = runtime.Exec(insert, uuid.New(), key)
	migrationRequirePQError(t, err, "23505", "server_identity_pkey")
	_, err = runtime.Exec(`INSERT INTO server_identity (singleton, credential_realm, synthetic_key) VALUES (FALSE, $1, $2)`, uuid.New(), key)
	migrationRequirePQError(t, err, "23514", "server_identity_singleton_check")
	for _, statement := range []string{
		`UPDATE server_identity SET credential_realm = gen_random_uuid()`,
		`DELETE FROM server_identity`,
		`TRUNCATE server_identity`,
	} {
		_, err = runtime.Exec(statement)
		migrationRequirePQError(t, err, "42501", "")
	}

	user := m260SeedUser(t, owner)
	m260DeleteUserAtCleanup(t, owner, user)
	digest := bytes.Repeat([]byte{2}, 32)
	_, err = runtime.Exec(`INSERT INTO credential_upgrade_tickets (ticket_digest, user_id, account_key_generation, expires_at)
		VALUES ($1, $2, 1, NOW() + INTERVAL '5 minutes')`, digest, user)
	require.NoError(t, err)
	_, err = runtime.Exec(`UPDATE credential_upgrade_tickets SET replay_marker = $2 WHERE ticket_digest = $1`, digest, key[:31])
	migrationRequirePQError(t, err, "23514", "credential_upgrade_tickets_replay_marker_check")
	_, err = runtime.Exec(`UPDATE credential_upgrade_tickets SET replay_marker = $2 WHERE ticket_digest = $1`, digest, key)
	require.NoError(t, err)
	_, err = runtime.Exec(`DELETE FROM credential_upgrade_tickets WHERE ticket_digest = $1`, digest)
	require.NoError(t, err)
}
