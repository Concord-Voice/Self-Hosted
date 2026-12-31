package database_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Migration 000296: audit records expire, and the sign-in notice keeps its time.
func TestMigration000296RoundTrip(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := tx.Exec(query, args...)
		require.NoError(t, err)
	}
	up := migrationReadFile(t, "../../migrations/000296_audit_expiry.up.sql")
	down := migrationReadFile(t, "../../migrations/000296_audit_expiry.down.sql")
	exec(down)

	// signIn adds an admin whose only sign-in was five days ago.
	signIn := func(name, detail string) string {
		var id string
		require.NoError(t, tx.QueryRow(`INSERT INTO admin_users (username, password_hash) VALUES ($1, 'x') RETURNING id`, name).Scan(&id))
		exec(`INSERT INTO admin_audit_log (admin_id, ts, event_type, result, detail) VALUES ($1, now() - interval '5 days', 'login_success', 'success', $2)`, id, detail)
		return id
	}
	zero := signIn("m296zero", `{"notice_session":"a","admins_added":0,"notice_cursor":7}`)
	acked := signIn("m296acked", `{"notice_session":"b","admins_added":2,"notice_cursor":9}`)
	exec(`INSERT INTO admin_audit_log (admin_id, event_type, result, detail) VALUES ($1, 'signin_notice_ack', 'success', '{"notice_cursor":9}')`, acked)
	legacy := signIn("m296legacy", `{}`)
	open := signIn("m296open", `{"notice_session":"c","admins_added":1,"notice_cursor":9}`)
	exec(up)
	for id, want := range map[string]bool{zero: true, acked: true, legacy: true, open: false} {
		var kept bool
		require.NoError(t, tx.QueryRow(`SELECT signin_notice_at IS NOT DISTINCT FROM now() - interval '5 days' FROM admin_users WHERE id = $1`, id).Scan(&kept))
		require.Equal(t, want, kept, id)
	}

	exec(`INSERT INTO audit_holds (store, record_id, record, basis, custodian, review_at) VALUES ('audit_log', 'x', '{}', 'case', 'lead', now())`)
	exec(`SAVEPOINT held`)
	_, err = tx.Exec(down)
	migrationRequirePQError(t, err, "55000", "")
	exec(`ROLLBACK TO SAVEPOINT held`)
	exec(`DELETE FROM audit_holds`)
	exec(down)
	exec(up)
}
