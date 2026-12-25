package testhelpers

import (
	"database/sql"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// FailAuditInserts installs a BEFORE INSERT trigger on audit_log that raises an
// exception whenever NEW.action equals action. The trigger and function are
// dropped in t.Cleanup.
func FailAuditInserts(t *testing.T, db *sql.DB, action string) {
	t.Helper()
	// Fixed trigger/function names replace any previous fault installed by this
	// helper on the same database connection.
	const fnName = "concord_test_fail_audit_insert"
	const trgName = "concord_test_fail_audit_insert_trg"

	// #nosec G201 -- test-only helper; fnName is a constant and action is SQL-escaped.
	stmtFn := fmt.Sprintf(`
		CREATE OR REPLACE FUNCTION %s() RETURNS TRIGGER AS $$
		BEGIN
			IF NEW.action = '%s' THEN
				RAISE EXCEPTION 'concord test: forced audit_log insert failure for %%', NEW.action;
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
	`, fnName, escapeSQLString(action))
	_, err := db.Exec(stmtFn)
	require.NoError(t, err)

	stmtTrg := fmt.Sprintf(`
		DROP TRIGGER IF EXISTS %s ON audit_log;
		CREATE TRIGGER %s
		BEFORE INSERT ON audit_log
		FOR EACH ROW EXECUTE FUNCTION %s();
	`, trgName, trgName, fnName)
	_, err = db.Exec(stmtTrg)
	require.NoError(t, err)

	t.Cleanup(func() {
		_, _ = db.Exec(fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON audit_log`, trgName))
		_, _ = db.Exec(fmt.Sprintf(`DROP FUNCTION IF EXISTS %s()`, fnName))
	})
}

func escapeSQLString(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r == '\'' {
			out = append(out, '\'', '\'')
			continue
		}
		out = append(out, r)
	}
	return string(out)
}
