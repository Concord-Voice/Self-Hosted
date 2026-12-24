package database_test

import (
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/stretchr/testify/require"
)

// Each foreign-key lookup must stay indexed during factor withdrawal and
// operation cleanup. The runner sends one migration file as one query.
func TestMigration000223To000226PhoneReferences(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)
	for _, tc := range []struct{ file, table, column, index string }{
		{"000223_index_phone_operations_factor", "phone_mfa_operations", "factor_id", "phone_mfa_operations_factor_idx"},
		{"000224_index_phone_consent_factor", "phone_mfa_consent_events", "factor_id", "phone_mfa_consent_events_factor_idx"},
		{"000225_index_phone_recovery_operation", "mfa_recovery_phone_proofs", "operation_id", "mfa_recovery_phone_proofs_operation_idx"},
		{"000226_index_phone_recovery_factor", "mfa_recovery_phone_proofs", "factor_id", "mfa_recovery_phone_proofs_factor_idx"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			base := "../../migrations/" + tc.file
			up := migrationStatements(t, base+".up.sql")
			down := migrationStatements(t, base+".down.sql")
			require.Len(t, up, 1)
			require.Len(t, down, 1)
			require.Contains(t, up[0], "CREATE INDEX CONCURRENTLY IF NOT EXISTS "+tc.index)
			require.Equal(t, "DROP INDEX CONCURRENTLY IF EXISTS "+tc.index, down[0])
			var valid bool
			var definition string
			require.NoError(t, db.QueryRow(`SELECT indisready AND indisvalid, pg_get_indexdef(indexrelid)
      FROM pg_index WHERE indexrelid=to_regclass($1)`, tc.index).Scan(&valid, &definition))
			require.True(t, valid)
			require.Contains(t, definition, "ON public."+tc.table+" USING btree ("+tc.column+") WHERE ("+tc.column+" IS NOT NULL)")
		})
	}
}
