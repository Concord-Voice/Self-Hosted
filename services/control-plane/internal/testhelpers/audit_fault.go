package testhelpers

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"
)

// FailAuditInserts installs a BEFORE INSERT trigger on audit_log that raises an
// exception whenever NEW.action matches an action registered by this helper.
// Multiple actions may be registered on the same database concurrently; each
// entry is removed in t.Cleanup.
func FailAuditInserts(t *testing.T, db *sql.DB, action string) {
	t.Helper()

	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS concord_test_audit_faults (action TEXT PRIMARY KEY)`)
	require.NoError(t, err)

	_, err = db.Exec(
		`INSERT INTO concord_test_audit_faults (action) VALUES ($1) ON CONFLICT (action) DO NOTHING`,
		action,
	)
	require.NoError(t, err)

	_, err = db.Exec(`
		CREATE OR REPLACE FUNCTION concord_test_fail_audit_insert() RETURNS TRIGGER AS $$
		BEGIN
			IF EXISTS (SELECT 1 FROM concord_test_audit_faults WHERE action = NEW.action) THEN
				RAISE EXCEPTION 'concord test: forced audit_log insert failure for %', NEW.action;
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
	`)
	require.NoError(t, err)

	_, err = db.Exec(`
		DROP TRIGGER IF EXISTS concord_test_fail_audit_insert_trg ON audit_log;
		CREATE TRIGGER concord_test_fail_audit_insert_trg
		BEFORE INSERT ON audit_log
		FOR EACH ROW EXECUTE FUNCTION concord_test_fail_audit_insert();
	`)
	require.NoError(t, err)

	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM concord_test_audit_faults WHERE action = $1`, action)
		_, _ = db.Exec(`
			DO $$
			BEGIN
				IF NOT EXISTS (SELECT 1 FROM concord_test_audit_faults) THEN
					DROP TRIGGER IF EXISTS concord_test_fail_audit_insert_trg ON audit_log;
					DROP FUNCTION IF EXISTS concord_test_fail_audit_insert();
					DROP TABLE IF EXISTS concord_test_audit_faults;
				END IF;
			END;
			$$;
		`)
	})
}
