package database_test

import (
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000209 takes ACCESS EXCLUSIVE on roles and both override tables
// before it reads a row, so a writer that is still in flight when the up
// starts cannot commit an out-of-catalog row between the strip and the six
// CHECKs (migration-review M3).
//
// It is the up-direction sibling of migrationRequireGuardRunsUnderLock
// (migration_000178_test.go), with the same primitives: the writer's row is
// uncommitted when the up starts, the up parks on its LOCK TABLE, the row
// commits, and the outcome shows which came first. That helper expects the
// down to REFUSE the late row; here the up must STRIP it. An up that read its
// rows before it held the lock would strip a snapshot without the late row, and
// ADD CONSTRAINT would then fail with 23514 on that row.
func TestMigration000209_UpTakesItsLocksBeforeItStrips(t *testing.T) {
	for _, tc := range []struct {
		name  string
		table string
		// write runs in the still-open writer transaction on the down schema
		// and returns a check of the committed result after the up.
		write func(t *testing.T, f *migration209Fixture, tx *sql.Tx) func(t *testing.T)
	}{
		{"channel override", "channel_permission_overrides", func(t *testing.T, f *migration209Fixture, tx *sql.Tx) func(t *testing.T) {
			channel := f.channel(t, "m209-lock-channel", "text")
			var id string
			require.NoError(t, tx.QueryRow(
				`INSERT INTO channel_permission_overrides (channel_id, target_type, target_id, allow, deny)
				 VALUES ($1, 'role', $2, $3, $4) RETURNING id`,
				channel, uuid.New().String(), m209Send|m209Kick, m209Ban).Scan(&id))
			return func(t *testing.T) {
				a, d := f.channelBits(t, id)
				requireBits(t, m209Send, 0, a, d, "the late channel row is stripped, not rejected")
				assert.Equal(t, 1, f.receipts(t, "channel", id), "and has a receipt")
			}
		}},
		{"category override", "category_permission_overrides", func(t *testing.T, f *migration209Fixture, tx *sql.Tx) func(t *testing.T) {
			category := f.category(t, "m209-lock-category")
			var id string
			require.NoError(t, tx.QueryRow(
				`INSERT INTO category_permission_overrides (category_id, target_type, target_id, allow, deny)
				 VALUES ($1, 'role', $2, $3, $4) RETURNING id`,
				category, uuid.New().String(), m209Send|m209Kick, m209Ban).Scan(&id))
			return func(t *testing.T) {
				a, d := f.categoryBits(t, id)
				requireBits(t, m209Send, 0, a, d, "the late category row is stripped, not rejected")
				assert.Equal(t, 1, f.receipts(t, "category", id), "and has a receipt")
			}
		}},
		{"role bit 30", "roles", func(t *testing.T, f *migration209Fixture, tx *sql.Tx) func(t *testing.T) {
			var id string
			require.NoError(t, f.ts.DB.QueryRow(
				`SELECT id FROM roles WHERE server_id = $1 AND is_default`, f.server).Scan(&id))
			_, err := tx.Exec(`UPDATE roles SET permissions = permissions | $2 WHERE id = $1`, id, m209Bit30)
			require.NoError(t, err)
			return func(t *testing.T) {
				assert.Zero(t, f.roleBits(t, id)&m209Bit30, "the late bit 30 is stripped from the role")
				assert.Equal(t, 1, f.receipts(t, "role", id), "and has a receipt")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMigration209Fixture(t, "lock")
			f.goDown(t)
			probe, err := sql.Open("postgres", testdb.DatabaseURL())
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, probe.Close()) })

			writer, err := f.ts.DB.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, writer)
			verify := tc.write(t, f, writer)

			upTx, err := f.ts.DB.Begin()
			require.NoError(t, err)
			defer migrationRollback(t, upTx)
			result := make(chan error, 1)
			go func() {
				_, execErr := upTx.Exec(f.up)
				result <- execErr
			}()

			testdb.WaitForRelationLockWaiter(t, probe, tc.table, "AccessExclusiveLock")
			require.NoError(t, writer.Commit())

			require.NoError(t, <-result, "the up strips the row that committed while it waited for its lock")
			require.NoError(t, upTx.Commit())
			require.True(t, f.applied(t))
			verify(t)
		})
	}
}
