package database_test

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigrations263To265Schema(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()

	t.Run("user_mfa_webauthn has passkey and backup flag columns", func(t *testing.T) {
		for _, col := range []string{"is_passkey", "backup_eligible", "backup_state", "credential_algorithm"} {
			var exists bool
			err := db.QueryRow(`
				SELECT EXISTS (
					SELECT 1 FROM information_schema.columns
					WHERE table_schema = 'public'
					  AND table_name = 'user_mfa_webauthn'
					  AND column_name = $1
				)
			`, col).Scan(&exists)
			require.NoError(t, err)
			assert.True(t, exists, "%s column should exist on user_mfa_webauthn", col)
		}
	})

	t.Run("user_backup_emails, user_email_reservations, and email_mfa_target_id exist", func(t *testing.T) {
		for _, tbl := range []string{"user_backup_emails", "user_email_reservations"} {
			var tableExists bool
			err := db.QueryRow(`
				SELECT EXISTS (
					SELECT 1 FROM information_schema.tables
					WHERE table_schema = 'public'
					  AND table_name = $1
				)
			`, tbl).Scan(&tableExists)
			require.NoError(t, err)
			assert.True(t, tableExists, "%s table should exist", tbl)
		}

		var colExists bool
		err := db.QueryRow(`
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = 'public'
				  AND table_name = 'users'
				  AND column_name = 'email_mfa_target_id'
			)
		`).Scan(&colExists)
		require.NoError(t, err)
		assert.True(t, colExists, "email_mfa_target_id column should exist on users")
	})

	t.Run("users.setup_completed_at is fail-closed with no default value", func(t *testing.T) {
		var columnDefault *string
		var isNullable string
		err := db.QueryRow(`
			SELECT column_default, is_nullable
			FROM information_schema.columns
			WHERE table_schema = 'public'
			  AND table_name = 'users'
			  AND column_name = 'setup_completed_at'
		`).Scan(&columnDefault, &isNullable)
		require.NoError(t, err)
		assert.Nil(t, columnDefault, "setup_completed_at must have no DEFAULT so new rows stay fail-closed")
		assert.Equal(t, "YES", isNullable)
	})

	t.Run("legal consent columns exist on pending_registrations and users", func(t *testing.T) {
		for _, check := range []struct {
			table string
			col   string
		}{
			{"pending_registrations", "terms_accepted"},
			{"pending_registrations", "privacy_accepted"},
			{"users", "terms_accepted_at"},
			{"users", "privacy_accepted_at"},
		} {
			var exists bool
			err := db.QueryRow(`
				SELECT EXISTS (
					SELECT 1 FROM information_schema.columns
					WHERE table_schema = 'public'
					  AND table_name = $1
					  AND column_name = $2
				)
			`, check.table, check.col).Scan(&exists)
			require.NoError(t, err)
			assert.True(t, exists, "%s.%s should exist", check.table, check.col)
		}
	})
}
