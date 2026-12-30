package database_test

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"
)

// Migration 000289: the version from which the server makes split credentials.
func TestMigration000289(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	up := migrationReadFile(t, "../../migrations/000289_split_credential_activation.up.sql")
	down := migrationReadFile(t, "../../migrations/000289_split_credential_activation.down.sql")
	const refusal = "cannot roll back while an account or a pending sign-up has a split credential"

	for name, tc := range map[string]struct{ split, refused bool }{
		"no split credential": {},
		"account":             {split: true, refused: true},
		"pending sign-up":     {refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			// The state that 000261 leaves behind, whatever an earlier test did.
			_, err = tx.Exec(`DO $$ DECLARE c record; BEGIN
				FOR c IN SELECT conname, replace(pg_get_constraintdef(oid), ' NOT VALID', '') AS def FROM pg_constraint
					WHERE conname IN ('users_credential_protocol_check', 'users_credential_shape') LOOP
					EXECUTE format('ALTER TABLE users DROP CONSTRAINT %I, ADD CONSTRAINT %I %s NOT VALID', c.conname, c.conname, c.def);
				END LOOP;
			END $$`)
			require.NoError(t, err)
			user := m260SeedUser(t, tx)
			switch {
			case tc.split:
				_, err = tx.Exec(m261Split, user)
			case tc.refused:
				_, err = tx.Exec(m261Pending, "d1")
			default:
				_, err = tx.Exec(m261Pending, nil) // a legacy sign-up does not block
			}
			require.NoError(t, err)

			// The up stands on every state that the server can be in.
			_, err = tx.Exec(up)
			require.NoError(t, err)
			var validated int
			require.NoError(t, tx.QueryRow(`SELECT count(*) FROM pg_constraint
				WHERE conname IN ('users_credential_protocol_check', 'users_credential_shape') AND convalidated`).Scan(&validated))
			require.Equal(t, 2, validated)

			_, err = tx.Exec(down)
			if !tc.refused {
				require.NoError(t, err)
				return
			}
			migrationRequirePQError(t, err, "23001", "")
			require.ErrorContains(t, err, refusal)
		})
	}

	t.Run("an upgrade that commits while the down waits", func(t *testing.T) {
		user := m260SeedUser(t, db)
		m260DeleteUserAtCleanup(t, db, user)
		migrationRequireGuardRunsUnderLock(t, db, down, "users", refusal, func(tx *sql.Tx) error {
			_, err := tx.Exec(m261Split, user)
			return err
		})
	})
}
