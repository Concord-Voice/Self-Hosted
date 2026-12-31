package database_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000290: the authenticator app's name and last-used time.
// Everything runs in a transaction that is rolled back.

func m290SQL(t *testing.T, direction string) string {
	t.Helper()
	contents, err := os.ReadFile(filepath.Clean("../../migrations/000290_add_totp_name_and_last_used." + direction + ".sql"))
	require.NoError(t, err)
	return string(contents)
}

func TestMigration000290_RoundTripAndChecks(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	applied := migrationSchemaSnapshot(t, tx, "user_mfa_totp")
	_, err = tx.Exec(m290SQL(t, "down"))
	require.NoError(t, err)
	assert.NotEqual(t, applied, migrationSchemaSnapshot(t, tx, "user_mfa_totp"))

	// An authenticator from before this change.
	user := uuid.New()
	_, err = tx.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'm290', 'm290@example.test', 'x')`, user)
	require.NoError(t, err)
	_, err = tx.Exec(`INSERT INTO user_mfa_totp (user_id, totp_secret_enc, totp_secret_nonce) VALUES ($1, '\x01', '\x01')`, user)
	require.NoError(t, err)

	_, err = tx.Exec(m290SQL(t, "up"))
	require.NoError(t, err)
	assert.Equal(t, applied, migrationSchemaSnapshot(t, tx, "user_mfa_totp"))
	var name string
	var used *string
	require.NoError(t, tx.QueryRow(`SELECT authenticator_name, last_used_at FROM user_mfa_totp WHERE user_id = $1`, user).Scan(&name, &used))
	assert.Equal(t, "Authenticator App", name)
	assert.Nil(t, used)

	rename := func(name string) error {
		_, err := tx.Exec(`UPDATE user_mfa_totp SET authenticator_name = $1 WHERE user_id = $2`, name, user)
		return err
	}
	// 64 characters, not 64 bytes.
	require.NoError(t, rename(strings.Repeat("é", 64)))
	for label, refused := range map[string]string{
		"empty":             "",
		"blank":             "   ",
		"too long":          strings.Repeat("a", 65),
		"too long, padded":  strings.Repeat(" ", 60) + "phone",
		"control character": "my\nphone",
	} {
		t.Run(label, func(t *testing.T) {
			_, err := tx.Exec("SAVEPOINT refused")
			require.NoError(t, err)
			migrationRequirePQError(t, rename(refused), "23514", "user_mfa_totp_authenticator_name_check")
			_, err = tx.Exec("ROLLBACK TO SAVEPOINT refused")
			require.NoError(t, err)
		})
	}
}
