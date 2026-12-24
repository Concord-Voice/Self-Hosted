package migrationrunner_test

import (
	"database/sql"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// Migration 000211 saves every any-rank flag in
// any_rank_rollback_state when it goes down, and the next up reads it back. The
// table is named only through current_schema(), never public., so both files
// must act on the schema where the table lives even when the RBAC tables
// resolve elsewhere on the search_path (the #2624 shape).
//
// If migrations above 000211 have landed, restore the 000211 boundary first, as
// voiceTransportHistorical167Boundary does.
func TestVoiceAnyRankRollback_RespectsCurrentSchema(t *testing.T) {
	const (
		moveOn     = int64(1048576)
		moveFilled = int64(34360786944)
	)
	for _, schema := range []string{"public", "non_public", "non_public_with_stale_public_copy"} {
		t.Run(schema, func(t *testing.T) {
			down := voiceAnyRankMigrationSQL(t, "down")
			up := voiceAnyRankMigrationSQL(t, "up")
			var db *sql.DB
			if schema == "public" {
				_, _ = testhelpers.SetupTestDB(t)
				db = ownerPool(t) // rollback DDL needs the table owner
			} else {
				db = freshSchemaDB(t)
			}
			// One outer transaction, rolled back at cleanup, restores the shared
			// public tables whatever the files do.
			tx, err := db.Begin()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, tx.Rollback()) })
			if schema != "public" {
				// current_schema() is the throwaway schema; the RBAC tables
				// still resolve in public.
				_, err = tx.Exec(`SELECT set_config('search_path', quote_ident(current_schema()) || ', public', true)`)
				require.NoError(t, err)
			}
			var current string
			require.NoError(t, tx.QueryRow(`SELECT current_schema()`).Scan(&current))
			if schema == "public" {
				require.Equal(t, "public", current)
			} else {
				require.NotEqual(t, "public", current, "the regression must reach an active non-public schema")
			}

			owner, server, role := uuid.New(), uuid.New(), uuid.New()
			_, err = tx.Exec(`INSERT INTO users (id, email, username, password_hash, age_verified, email_verified)
				VALUES ($1, $2 || '@test.local', 'u_' || left($2, 8), 'x', true, true)`, owner, owner.String())
			require.NoError(t, err)
			_, err = tx.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 's_' || left($2, 8), $3)`, server, server.String(), owner)
			require.NoError(t, err)
			_, err = tx.Exec(`INSERT INTO roles (id, server_id, name, position, permissions, is_default, is_managed)
				VALUES ($1, $2, 'cleared', 5, $3, FALSE, FALSE)`, role, server, moveOn)
			require.NoError(t, err)

			_, err = tx.Exec(down)
			require.NoError(t, err, "the real down must run")
			require.False(t, anyRankStateAbsent(t, tx, "current_schema()"), "the down must leave the table in current_schema()")
			if schema == "non_public" {
				var publicAbsent bool
				require.NoError(t, tx.QueryRow(`SELECT to_regclass('public.any_rank_rollback_state') IS NULL`).Scan(&publicAbsent))
				assert.True(t, publicAbsent, "the down must not create the table in public")
			}
			if schema == "non_public_with_stale_public_copy" {
				// A first upgrade: drop the current-schema table, then plant a
				// stale copy in public that the up must neither read nor drop.
				_, err = tx.Exec(`DROP TABLE ` + pq.QuoteIdentifier(current) + `.any_rank_rollback_state`)
				require.NoError(t, err)
				_, err = tx.Exec(`CREATE TABLE public.any_rank_rollback_state (
					kind TEXT, parent_id UUID, row_id UUID, merged_any_rank BIGINT)`)
				require.NoError(t, err)
				_, err = tx.Exec(`INSERT INTO public.any_rank_rollback_state (kind, parent_id, merged_any_rank)
					VALUES ('role', $1, 0)`, role)
				require.NoError(t, err)
			}

			_, err = tx.Exec(up)
			require.NoError(t, err, "the real up must run without a 42P01 or a skipped step")

			var perms int64
			require.NoError(t, tx.QueryRow(`SELECT permissions FROM roles WHERE id = $1`, role).Scan(&perms))
			if schema == "non_public_with_stale_public_copy" {
				assert.Equal(t, moveFilled, perms, "a first upgrade backfills Move any rank")
				var rows int
				require.NoError(t, tx.QueryRow(`SELECT COUNT(*) FROM public.any_rank_rollback_state`).Scan(&rows))
				assert.Equal(t, 1, rows, "the public copy keeps its one row")
			} else {
				assert.Equal(t, moveOn, perms, "a rolled-back role holds its saved flags, not the backfill")
			}
			assert.True(t, anyRankStateAbsent(t, tx, "current_schema()"), "the up drops the table in current_schema()")
		})
	}
}

// anyRankStateAbsent reports whether any_rank_rollback_state is missing from
// the schema named by the SQL expression schemaExpr.
func anyRankStateAbsent(t *testing.T, tx *sql.Tx, schemaExpr string) bool {
	t.Helper()
	var absent bool
	require.NoError(t, tx.QueryRow(`SELECT to_regclass(format('%I.any_rank_rollback_state', `+schemaExpr+`)) IS NULL`).Scan(&absent))
	return absent
}

func voiceAnyRankMigrationSQL(t *testing.T, direction string) string {
	t.Helper()
	dir := strings.TrimPrefix(controlPlaneMigrations(t), "file://")
	contents, err := fs.ReadFile(os.DirFS(dir), "000211_voice_any_rank_permissions."+direction+".sql")
	require.NoError(t, err)
	require.NotEmpty(t, contents, "the integration test must execute the actual migration")
	return string(contents)
}
