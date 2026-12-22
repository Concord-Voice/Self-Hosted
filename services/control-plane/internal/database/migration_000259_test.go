package database_test

import (
	"testing"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

func TestMigration000259Rollback(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	up := migrationReadFile(t, "../../migrations/000259_independent_email_phone_mfa.up.sql")
	down := migrationReadFile(t, "../../migrations/000259_independent_email_phone_mfa.down.sql")
	preferred := "totp"
	for _, tc := range []struct {
		name     string
		paired   bool
		revision int64
		method   *string
	}{
		{name: "defaults"},
		{name: "active pairing", paired: true},
		{name: "past policy change", revision: 2},
		{name: "preferred method", method: &preferred},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, tx)
			id := migration000189SeedUser(t, tx)
			_, err = tx.Exec(`UPDATE users SET email_phone_hardened=$2,email_phone_revision=$3,last_login_mfa_method=$4 WHERE id=$1`, id, tc.paired, tc.revision, tc.method)
			require.NoError(t, err)
			_, err = tx.Exec("SAVEPOINT before_down")
			require.NoError(t, err)
			_, err = tx.Exec(down)
			if tc.paired || tc.revision != 0 || tc.method != nil {
				var refusal *pq.Error
				require.ErrorAs(t, err, &refusal)
				require.Equal(t, "restrict_violation", refusal.Code.Name())
				_, err = tx.Exec("ROLLBACK TO SAVEPOINT before_down")
				require.NoError(t, err)
			} else {
				require.NoError(t, err)
				var remaining int
				require.NoError(t, tx.QueryRow(`SELECT count(*) FROM pg_attribute WHERE attrelid='users'::regclass AND NOT attisdropped AND attname IN ('email_phone_hardened','email_phone_revision','last_login_mfa_method')`).Scan(&remaining))
				require.Zero(t, remaining)
				_, err = tx.Exec(up)
				require.NoError(t, err)
			}
			var paired bool
			var revision int64
			var method *string
			require.NoError(t, tx.QueryRow(`SELECT email_phone_hardened,email_phone_revision,last_login_mfa_method FROM users WHERE id=$1`, id).Scan(&paired, &revision, &method))
			require.Equal(t, tc.paired, paired)
			require.Equal(t, tc.revision, revision)
			require.Equal(t, tc.method, method)
		})
	}
}
