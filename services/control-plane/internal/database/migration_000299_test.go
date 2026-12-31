package database_test

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const migration000299Check = "23514" // check_violation

func migration000299SQL(t *testing.T, direction string) string {
	t.Helper()
	recovery := migrationReadFile(t, "../../migrations/000299_account_recovery_window."+direction+".sql")
	validate := migrationReadFile(t, "../../migrations/000300_validate_phone_mfa_secondary_purpose."+direction+".sql")
	if direction == "down" {
		return validate + "\n" + recovery
	}
	return recovery + "\n" + validate
}

func migration000299Fresh(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { migrationRollback(t, tx) })
	_, err = tx.Exec(migration000299SQL(t, "down"))
	require.NoError(t, err, "down must run on the migrated schema")
	_, err = tx.Exec(migration000299SQL(t, "up"))
	require.NoError(t, err, "up must run after down")
	return tx
}

func migration000299TableExists(t *testing.T, tx *sql.Tx, name string) bool {
	t.Helper()
	var exists bool
	require.NoError(t, tx.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, name).Scan(&exists))
	return exists
}

func migration000299ConstraintDef(t *testing.T, tx *sql.Tx, table, conname string) (def string, validated bool) {
	t.Helper()
	err := tx.QueryRow(`
		SELECT pg_get_constraintdef(c.oid), c.convalidated
		FROM pg_constraint c
		JOIN pg_class r ON r.oid = c.conrelid
		WHERE r.relname = $1 AND c.conname = $2
	`, table, conname).Scan(&def, &validated)
	if err == sql.ErrNoRows {
		return "", false
	}
	require.NoError(t, err)
	return def, validated
}

func migration000299ExpectCheck(t *testing.T, tx *sql.Tx, query string, args ...any) {
	t.Helper()
	_, err := tx.Exec(`SAVEPOINT m299`)
	require.NoError(t, err)
	_, err = tx.Exec(query, args...)
	migrationRequirePQError(t, err, migration000299Check, "")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT m299`)
	require.NoError(t, err)
}

func migration000299SeedPhoneGeneration(t *testing.T, tx *sql.Tx) uuid.UUID {
	t.Helper()
	var genID uuid.UUID
	err := tx.QueryRow(`
		INSERT INTO phone_mfa_provider_generations (service_namespace, provider_service_sid, state)
		VALUES ($1, $2, 'active')
		RETURNING generation_id
	`, "m299-ns-"+uuid.NewString(), "VA00000000000000000000000000000000").Scan(&genID)
	require.NoError(t, err)
	return genID
}

func TestMigration000299_StaticInvariants(t *testing.T) {
	files := []string{
		"../../migrations/000299_account_recovery_window.up.sql",
		"../../migrations/000299_account_recovery_window.down.sql",
		"../../migrations/000300_validate_phone_mfa_secondary_purpose.up.sql",
		"../../migrations/000300_validate_phone_mfa_secondary_purpose.down.sql",
	}
	forbiddenCols := []string{"enrolled_at", "enrol_class", "matures_at"}
	for _, f := range files {
		content := strings.ToLower(migrationReadFile(t, f))
		assert.NotContains(t, content, "alter table users", "%s must not alter users table", f)
		for _, col := range forbiddenCols {
			assert.NotContains(t, content, col, "%s must not use forbidden column name %q", f, col)
		}
	}

	up000299 := migrationReadFile(t, "../../migrations/000299_account_recovery_window.up.sql")
	assert.Contains(t, up000299, "SET LOCAL lock_timeout = '3s';")
	assert.Contains(t, up000299, "phone_mfa_operations_purpose_check_v2")
	assert.Contains(t, up000299, "'secondary_mfa'")
	assert.Contains(t, up000299, "NOT VALID")

	down000299 := migrationReadFile(t, "../../migrations/000299_account_recovery_window.down.sql")
	assert.Contains(t, down000299, "SET LOCAL lock_timeout = '3s';")
	assert.Contains(t, down000299, "to_regclass('account_recovery_states')")
	assert.Contains(t, down000299, "to_regclass('phone_mfa_operations')")
	assert.Contains(t, down000299, "LOCK TABLE account_recovery_states IN ACCESS EXCLUSIVE MODE")
	assert.Contains(t, down000299, "LOCK TABLE phone_mfa_operations IN ACCESS EXCLUSIVE MODE")
	assert.Contains(t, down000299, "RAISE EXCEPTION")
	assert.Contains(t, down000299, "VALIDATE CONSTRAINT phone_mfa_operations_purpose_check")

	up000300 := migrationReadFile(t, "../../migrations/000300_validate_phone_mfa_secondary_purpose.up.sql")
	assert.Contains(t, up000300, "SET LOCAL lock_timeout = '3s';")
	assert.Contains(t, up000300, "VALIDATE CONSTRAINT phone_mfa_operations_purpose_check")

	down000300 := strings.TrimSpace(migrationReadFile(t, "../../migrations/000300_validate_phone_mfa_secondary_purpose.down.sql"))
	for _, line := range strings.Split(down000300, "\n") {
		trimmed := strings.TrimSpace(line)
		assert.True(t, trimmed == "" || strings.HasPrefix(trimmed, "--"),
			"000300 down migration must be a comment-only no-op, got: %q", line)
	}
}

func TestMigration000299_UpDownUpRoundTrip(t *testing.T) {
	testhelpers.SetupTestServer(t)
	tx := migration000299Fresh(t, testhelpers.AdminDB(t))

	tables := []string{
		"account_recovery_states",
		"account_recovery_snapshots",
		"account_change_challenges",
		"sso_reauth_proofs",
		"account_factor_removals",
	}
	for _, tbl := range tables {
		assert.True(t, migration000299TableExists(t, tx, tbl), "table %s should exist after up", tbl)
	}

	def, validated := migration000299ConstraintDef(t, tx, "phone_mfa_operations", "phone_mfa_operations_purpose_check")
	assert.Contains(t, def, "secondary_mfa")
	assert.True(t, validated, "000300 must leave purpose CHECK validated")

	_, err := tx.Exec(migration000299SQL(t, "down"))
	require.NoError(t, err)
	for _, tbl := range tables {
		assert.False(t, migration000299TableExists(t, tx, tbl), "table %s should be dropped after down", tbl)
	}
	def, validated = migration000299ConstraintDef(t, tx, "phone_mfa_operations", "phone_mfa_operations_purpose_check")
	assert.NotEmpty(t, def)
	assert.NotContains(t, def, "secondary_mfa")
	assert.True(t, validated, "down must leave original 5-value CHECK validated")

	_, err = tx.Exec(migration000299SQL(t, "up"))
	require.NoError(t, err, "up must reapply cleanly after down")
	for _, tbl := range tables {
		assert.True(t, migration000299TableExists(t, tx, tbl), "table %s should exist after reapply", tbl)
	}
	def, validated = migration000299ConstraintDef(t, tx, "phone_mfa_operations", "phone_mfa_operations_purpose_check")
	assert.Contains(t, def, "secondary_mfa")
	assert.True(t, validated)
}

func TestMigration000299_RefusesRollbackWithActiveRecoveryState(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{
			name: "recovery_eligible",
			query: `INSERT INTO account_recovery_states
				(user_id, state, eligible_opened_at, eligible_expires_at, last_trigger_kind)
				VALUES ($1, 'recovery_eligible', now(), now() + interval '48 hours', 'email_change')`,
		},
		{
			name: "in_recovery",
			query: `INSERT INTO account_recovery_states
				(user_id, state, recovery_started_at, last_trigger_kind)
				VALUES ($1, 'in_recovery', now(), 'password_change')`,
		},
		{
			name: "future_post_recovery",
			query: `INSERT INTO account_recovery_states
				(user_id, state, post_recovery_until, last_trigger_kind)
				VALUES ($1, 'post_recovery', now() + interval '24 hours', 'forgot_password_reset')`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := testhelpers.SetupTestServer(t)
			user := ts.CreateTestUser(t, "m299_"+tc.name)
			tx := migration000299Fresh(t, testhelpers.AdminDB(t))

			_, err := tx.Exec(tc.query, user.ID)
			require.NoError(t, err)

			_, err = tx.Exec(migration000299SQL(t, "down"))
			require.ErrorContains(t, err, "refusing downgrade")
		})
	}
}

func TestMigration000299_RefusesRollbackWithSecondaryMFAPurpose(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "m299_sec_mfa")
	tx := migration000299Fresh(t, testhelpers.AdminDB(t))

	genID := migration000299SeedPhoneGeneration(t, tx)
	_, err := tx.Exec(`
		INSERT INTO phone_mfa_operations
			(user_id, purpose, factor_revision, destination_digest, provider_generation, expires_at)
		VALUES
			($1, 'secondary_mfa', $2, $3, $4, now() + interval '10 minutes')
	`, user.ID, uuid.New(), strings.Repeat("a", 64), genID)
	require.NoError(t, err)

	_, err = tx.Exec(migration000299SQL(t, "down"))
	require.ErrorContains(t, err, "refusing downgrade")
}

func TestMigration000299_Constraints(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "m299_constraints")
	tx := migration000299Fresh(t, testhelpers.AdminDB(t))

	// account_recovery_states: recovery_eligible requires valid window timestamps.
	migration000299ExpectCheck(t, tx, `
		INSERT INTO account_recovery_states (user_id, state)
		VALUES ($1, 'recovery_eligible')
	`, user.ID)

	// account_recovery_snapshots: TOTP tuple must be all-or-nothing with key_version > 0.
	migration000299ExpectCheck(t, tx, `
		INSERT INTO account_recovery_snapshots (
			user_id, trigger_kind, old_username, new_username,
			old_primary_email, new_primary_email,
			old_primary_email_norm, new_primary_email_norm,
			old_password_hash,
			totp_secret_enc, expires_at
		) VALUES (
			$1, 'email_change', 'olduser', 'newuser',
			'old@example.com', 'new@example.com',
			'old@example.com', 'new@example.com',
			'oldhash',
			decode('0102', 'hex'), now() + interval '48 hours'
		)
	`, user.ID)

	// account_recovery_snapshots: JSONB fields must be arrays.
	migration000299ExpectCheck(t, tx, `
		INSERT INTO account_recovery_snapshots (
			user_id, trigger_kind, old_username, new_username,
			old_primary_email, new_primary_email,
			old_primary_email_norm, new_primary_email_norm,
			old_password_hash,
			backup_emails_snapshot, expires_at
		) VALUES (
			$1, 'email_change', 'olduser', 'newuser',
			'old@example.com', 'new@example.com',
			'old@example.com', 'new@example.com',
			'oldhash',
			'{}'::jsonb, now() + interval '48 hours'
		)
	`, user.ID)

	// account_change_challenges: code_hash must be 32 bytes when present.
	migration000299ExpectCheck(t, tx, `
		INSERT INTO account_change_challenges (
			user_id, action_kind, login_family_id, code_hash, expires_at
		) VALUES (
			$1, 'email_change_secondary', $2, decode('010203', 'hex'), now() + interval '10 minutes'
		)
	`, user.ID, uuid.New())

	// account_change_challenges: send_count bounded to 0..3.
	migration000299ExpectCheck(t, tx, `
		INSERT INTO account_change_challenges (
			user_id, action_kind, login_family_id, send_count, expires_at
		) VALUES (
			$1, 'email_change_secondary', $2, 4, now() + interval '10 minutes'
		)
	`, user.ID, uuid.New())

	// sso_reauth_proofs: token_hash must be 32 bytes.
	migration000299ExpectCheck(t, tx, `
		INSERT INTO sso_reauth_proofs (
			token_hash, user_id, provider, purpose, login_family_id, expires_at
		) VALUES (
			decode('010203', 'hex'), $1, 'google', 'account.email_change', $2, now() + interval '5 minutes'
		)
	`, user.ID, uuid.New())
}

func TestMigration000299_RecordsFactorRemovals(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	const totp = `INSERT INTO user_mfa_totp (user_id, totp_secret_enc, totp_secret_nonce, enabled, confirmed) VALUES ($1, '\x01', '\x02', true, $2)`
	const backup = `INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at) VALUES ($1, 'b@example.test', 'b@example.test', 'b@example.test', CASE WHEN $2 THEN now() END)`
	const passkey = `INSERT INTO user_mfa_webauthn (user_id, credential_id, public_key, credential_name) SELECT $1, '\x01', '\x02', 'key' WHERE $2`
	for _, tc := range []struct {
		name, add, remove string
		usable, recorded  bool
	}{
		{"authenticator deleted", totp, `DELETE FROM user_mfa_totp WHERE user_id = $1`, true, true},
		{"authenticator switched off", totp, `UPDATE user_mfa_totp SET enabled = false WHERE user_id = $1`, true, true},
		{"authenticator used", totp, `UPDATE user_mfa_totp SET enabled = true, last_used_step = 1 WHERE user_id = $1`, true, false},
		{"unfinished authenticator deleted", totp, `DELETE FROM user_mfa_totp WHERE user_id = $1`, false, false},
		{"passkey deleted", passkey, `DELETE FROM user_mfa_webauthn WHERE user_id = $1`, true, true},
		{"backup email deleted", backup, `DELETE FROM user_backup_emails WHERE user_id = $1`, true, true},
		{"unverified backup email deleted", backup, `DELETE FROM user_backup_emails WHERE user_id = $1`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := ts.CreateTestUser(t, "m299"+uuid.NewString()[:8])
			_, err := ts.DB.Exec(tc.add, user.ID, tc.usable)
			require.NoError(t, err)
			_, err = ts.DB.Exec(tc.remove, user.ID)
			require.NoError(t, err)
			var recorded bool
			require.NoError(t, ts.DB.QueryRow(`SELECT EXISTS (SELECT 1 FROM account_factor_removals WHERE user_id = $1)`, user.ID).Scan(&recorded))
			require.Equal(t, tc.recorded, recorded)
		})
	}

	t.Run("deleting the account records nothing", func(t *testing.T) {
		tx := migration000299Fresh(t, testhelpers.AdminDB(t))
		var id string
		require.NoError(t, tx.QueryRow(`INSERT INTO users (username, email, password_hash) VALUES ('m299gone', 'm299gone@example.test', 'x') RETURNING id::text`).Scan(&id))
		_, err := tx.Exec(totp, id, true)
		require.NoError(t, err)
		_, err = tx.Exec(`DELETE FROM users WHERE id = $1`, id)
		require.NoError(t, err)
	})
}
