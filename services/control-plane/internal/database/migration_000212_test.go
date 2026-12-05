package database_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// Migration 000212 indexes tier1_erasure_delete_obligations by byte order for
// the unresolved profile upload cap. That the cap's query uses it is pinned in
// internal/media (TestUnresolvedProfileUploadEvidenceQuery_UsesCollateCIndex).

// Each file is one CONCURRENTLY statement (see migrationStatements).
func TestMigration000212_IsSingleConcurrentStatement(t *testing.T) {
	for file, want := range map[string]string{
		"../../migrations/000212_tier1_erasure_obligation_key_c_index.up.sql":   `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_tier1_erasure_obligations_key_c ON tier1_erasure_delete_obligations (storage_key COLLATE "C")`,
		"../../migrations/000212_tier1_erasure_obligation_key_c_index.down.sql": "DROP INDEX CONCURRENTLY IF EXISTS idx_tier1_erasure_obligations_key_c",
	} {
		assert.Equal(t, []string{want}, migrationStatements(t, file), file)
	}
}

func TestMigration000212_IndexIsValid(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	t.Cleanup(cleanup)

	var valid bool
	var def string
	require.NoError(t, db.QueryRow(`
		SELECT i.indisvalid, pg_get_indexdef(i.indexrelid)
		FROM pg_index i
		WHERE i.indexrelid = to_regclass('idx_tier1_erasure_obligations_key_c')`).Scan(&valid, &def))
	assert.True(t, valid)
	assert.Contains(t, def, `ON public.tier1_erasure_delete_obligations USING btree (storage_key COLLATE "C")`)
}
