package database_test

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigration000210_ProtectedCapacityAndErasure(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	_, _, channelID, authorID, conversationID := migration000206Fixture(t, db)
	guestID := testhelpers.CreateUser(t, db)
	var serverID uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT server_id FROM channels WHERE id = $1`, channelID).Scan(&serverID))

	// Keep activation and all successor state local to this case. The fixture's
	// two committed messages prove cutover accounts for existing 000208 spend.
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued`)
	require.NoError(t, err)
	_, err = tx.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued + 5 WHERE shard = 0`)
	require.NoError(t, err)
	var publicPool, protectedPool, guestPool uuid.UUID
	require.NoError(t, tx.QueryRow(`SELECT message_id_quota_create_pool(true, 1)`).Scan(&publicPool))
	require.NoError(t, tx.QueryRow(`SELECT message_id_quota_create_pool(false, 3)`).Scan(&protectedPool))
	require.NoError(t, tx.QueryRow(`SELECT message_id_quota_create_pool(false, 1)`).Scan(&guestPool))
	_, err = tx.Exec(`SELECT message_id_quota_bind_author($1, $2)`, authorID, protectedPool)
	require.NoError(t, err)
	_, err = tx.Exec(`SELECT message_id_quota_bind_author($1, $2)`, guestID, guestPool)
	require.NoError(t, err)
	_, err = tx.Exec(`SELECT message_id_quota_bind_server($1, $2)`, serverID, protectedPool)
	require.NoError(t, err)
	_, err = tx.Exec(`SELECT message_id_quota_activate()`)
	require.NoError(t, err)
	var legacy, ceiling, funded int64
	require.NoError(t, tx.QueryRow(`SELECT legacy_issued, installation_ceiling, funded FROM message_id_quota_capacity WHERE singleton`).Scan(&legacy, &ceiling, &funded))
	assert.EqualValues(t, 2, legacy)
	assert.EqualValues(t, 7, ceiling)
	assert.EqualValues(t, 5, funded)
	var oldRemaining int64
	require.NoError(t, tx.QueryRow(`SELECT sum(max_issued - issued) FROM message_id_reservation_quota`).Scan(&oldRemaining))
	assert.Zero(t, oldRemaining, "activation seals the legacy shards")
	_, err = tx.Exec(`SAVEPOINT capacity_reset`)
	require.NoError(t, err)
	_, err = tx.Exec(`UPDATE message_id_quota_capacity SET activated = FALSE WHERE singleton`)
	require.Error(t, err, "active capacity cannot return to legacy mode")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT capacity_reset`)
	require.NoError(t, err)

	// An author bound to a different pool spends public capacity in this
	// server. A full public pool cannot consume either protected pool.
	publicID := uuid.New()
	_, err = tx.Exec(`INSERT INTO messages (id, channel_id, user_id, content, key_version) VALUES ($1, $2, $3, 'public', 1)`, publicID, channelID, guestID)
	require.NoError(t, err)
	rejectedID := uuid.New()
	migration000210ExpectCapacity(t, tx, `INSERT INTO messages (id, channel_id, user_id, content, key_version) VALUES ($1, $2, $3, 'rejected', 1)`, rejectedID, channelID, guestID)
	var count int
	require.NoError(t, tx.QueryRow(`SELECT count(*) FROM message_id_reservations WHERE message_id = $1`, rejectedID).Scan(&count))
	assert.Zero(t, count, "refusal must roll back the reservation")
	var guestUsage int
	require.NoError(t, tx.QueryRow(`SELECT issued FROM message_id_reservation_account_usage WHERE user_id = $1`, guestID).Scan(&guestUsage))
	assert.Equal(t, 1, guestUsage, "refusal must roll back the account debit")

	protectedID := uuid.New()
	_, err = tx.Exec(`INSERT INTO messages (id, channel_id, user_id, content, key_version) VALUES ($1, $2, $3, 'protected', 1)`, protectedID, channelID, authorID)
	require.NoError(t, err)
	result, err := tx.Exec(`INSERT INTO messages (id, channel_id, user_id, content, key_version) VALUES ($1, $2, $3, 'retry', 1) ON CONFLICT (id) DO NOTHING`, protectedID, channelID, authorID)
	require.NoError(t, err)
	affected, err := result.RowsAffected()
	require.NoError(t, err)
	assert.Zero(t, affected)

	// The sender, not the conversation creator, selects the DM pool.
	_, err = tx.Exec(`INSERT INTO dm_messages (id, conversation_id, user_id, content, key_version) VALUES ($1, $2, $3, 'guest dm', 1)`, uuid.New(), conversationID, guestID)
	require.NoError(t, err)
	_, err = tx.Exec(`INSERT INTO dm_messages (id, conversation_id, user_id, content, key_version) VALUES ($1, $2, $3, 'protected dm', 1)`, uuid.New(), conversationID, authorID)
	require.NoError(t, err)
	assert.EqualValues(t, 1, migration000210PoolUsage(t, tx, publicPool))
	assert.EqualValues(t, 1, migration000210PoolUsage(t, tx, guestPool))
	assert.EqualValues(t, 2, migration000210PoolUsage(t, tx, protectedPool), "retry must not charge twice")
	_, err = tx.Exec(`SAVEPOINT active_down_attempt`)
	require.NoError(t, err)
	down := migrationReadFile(t, "../../migrations/000210_message_id_quota_isolation.down.sql")
	_, err = tx.Exec(down)
	require.ErrorContains(t, err, "refusing to discard message ID quota configuration")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT active_down_attempt`)
	require.NoError(t, err)

	_, err = tx.Exec(`DELETE FROM users WHERE id = $1`, authorID)
	require.NoError(t, err)
	require.NoError(t, tx.QueryRow(`SELECT count(*) FROM message_id_quota_author_bindings WHERE user_id = $1`, authorID).Scan(&count))
	assert.Zero(t, count)
	assert.EqualValues(t, 2, migration000210PoolUsage(t, tx, protectedPool), "erasure must not refund spent capacity")
	require.NoError(t, tx.QueryRow(`SELECT funded FROM message_id_quota_capacity WHERE singleton`).Scan(&funded))
	assert.EqualValues(t, 5, funded, "erasure must not refund funded capacity")
}

func TestMigration000210_ConcurrentGrantsCannotOverfund(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	// Concurrent calls need committed configuration on separate connections.
	// Reset this one-way state only in the disposable database before its
	// ordinary fixture cleanup runs.
	defer func() {
		_, err := testdb.ExecReplica(db, `
			TRUNCATE message_id_quota_author_bindings, message_id_quota_server_bindings,
				message_id_quota_pool_shards, message_id_quota_pools, message_id_quota_capacity;
			INSERT INTO message_id_quota_capacity (singleton) VALUES (TRUE)`)
		assert.NoError(t, err)
	}()

	_, err := db.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued`)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued + 2 WHERE shard = 0`)
	require.NoError(t, err)
	var poolID uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT message_id_quota_create_pool(true, 1)`).Scan(&poolID))
	_, err = db.Exec(`SELECT message_id_quota_activate()`)
	require.NoError(t, err)

	results := make([]error, 2)
	var workers sync.WaitGroup
	for i := range results {
		workers.Add(1)
		go func(i int) {
			defer workers.Done()
			_, results[i] = db.Exec(`SELECT message_id_quota_grant($1, 1)`, poolID)
		}(i)
	}
	workers.Wait()
	var successes int
	for _, grantErr := range results {
		if grantErr == nil {
			successes++
		} else {
			assert.ErrorContains(t, grantErr, "invalid quota grant")
		}
	}
	assert.Equal(t, 1, successes)
	var funded, total int64
	require.NoError(t, db.QueryRow(`SELECT funded FROM message_id_quota_capacity WHERE singleton`).Scan(&funded))
	require.NoError(t, db.QueryRow(`SELECT sum(max_issued) FROM message_id_quota_pool_shards WHERE pool_id = $1`, poolID).Scan(&total))
	assert.EqualValues(t, 2, funded)
	assert.Equal(t, funded, total)
}

func TestMigration000210_ConcurrentSpendHonorsPoolCeiling(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	defer func() {
		_, err := testdb.ExecReplica(db, `
			TRUNCATE message_id_quota_author_bindings, message_id_quota_server_bindings,
				message_id_quota_pool_shards, message_id_quota_pools, message_id_quota_capacity;
			INSERT INTO message_id_quota_capacity (singleton) VALUES (TRUE)`)
		assert.NoError(t, err)
	}()
	_, _, channelID, _, _ := migration000206Fixture(t, db)
	users := make([]uuid.UUID, 4)
	ids := make([]uuid.UUID, len(users))
	for i := range users {
		users[i] = testhelpers.CreateUser(t, db)
		ids[i] = uuid.New()
	}
	_, err := db.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued`)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued + 2 WHERE shard = 0`)
	require.NoError(t, err)
	var poolID uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT message_id_quota_create_pool(true, 2)`).Scan(&poolID))
	_, err = db.Exec(`SELECT message_id_quota_activate()`)
	require.NoError(t, err)

	results := make([]error, len(users))
	start := make(chan struct{})
	var workers sync.WaitGroup
	for i := range users {
		workers.Add(1)
		go func(i int) {
			defer workers.Done()
			<-start
			_, results[i] = db.Exec(`INSERT INTO messages (id, channel_id, user_id, content, key_version)
				VALUES ($1, $2, $3, 'concurrent', 1)`, ids[i], channelID, users[i])
		}(i)
	}
	close(start)
	workers.Wait()
	var successes int
	for i, insertErr := range results {
		if insertErr == nil {
			successes++
			continue
		}
		migrationRequirePQError(t, insertErr, "23514", "message_id_reservation_global_quota")
		migration000208RequireAbsent(t, db, ids[i])
		var accountRows int
		require.NoError(t, db.QueryRow(`SELECT count(*) FROM message_id_reservation_account_usage WHERE user_id = $1`, users[i]).Scan(&accountRows))
		assert.Zero(t, accountRows, "rejected insert must roll back account debit")
	}
	assert.Equal(t, 2, successes)
	var issued int64
	require.NoError(t, db.QueryRow(`SELECT sum(issued) FROM message_id_quota_pool_shards WHERE pool_id = $1`, poolID).Scan(&issued))
	assert.EqualValues(t, 2, issued)
}

func TestMigration000210_RejectsOverfundingAndUnsafeDown(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	_, _, _, _, _ = migration000206Fixture(t, db)

	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued`)
	require.NoError(t, err)
	_, err = tx.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued + 2 WHERE shard = 0`)
	require.NoError(t, err)
	var publicPool uuid.UUID
	require.NoError(t, tx.QueryRow(`SELECT message_id_quota_create_pool(true, 3)`).Scan(&publicPool))

	_, err = tx.Exec(`SAVEPOINT activation_attempt`)
	require.NoError(t, err)
	_, err = tx.Exec(`SELECT message_id_quota_activate()`)
	require.ErrorContains(t, err, "invalid quota allocation")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT activation_attempt`)
	require.NoError(t, err)
	var activated bool
	require.NoError(t, tx.QueryRow(`SELECT activated FROM message_id_quota_capacity WHERE singleton`).Scan(&activated))
	assert.False(t, activated)
	var remaining int64
	require.NoError(t, tx.QueryRow(`SELECT sum(max_issued - issued) FROM message_id_reservation_quota`).Scan(&remaining))
	assert.EqualValues(t, 2, remaining, "failed activation must preserve the legacy budget")

	_, err = tx.Exec(`SAVEPOINT down_attempt`)
	require.NoError(t, err)
	down := migrationReadFile(t, "../../migrations/000210_message_id_quota_isolation.down.sql")
	_, err = tx.Exec(down)
	require.ErrorContains(t, err, "refusing to discard message ID quota configuration")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT down_attempt`)
	require.NoError(t, err)
	var pools int
	require.NoError(t, tx.QueryRow(`SELECT count(*) FROM message_id_quota_pools WHERE pool_id = $1`, publicPool).Scan(&pools))
	assert.Equal(t, 1, pools, "refused downgrade must preserve staged allocation")
}

func TestMigration000210_PostActivationPoolFundingIsBounded(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued`)
	require.NoError(t, err)
	_, err = tx.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued + 4 WHERE shard = 0`)
	require.NoError(t, err)
	var publicPool uuid.UUID
	require.NoError(t, tx.QueryRow(`SELECT message_id_quota_create_pool(true, 1)`).Scan(&publicPool))
	_, err = tx.Exec(`SELECT message_id_quota_activate()`)
	require.NoError(t, err)
	var protectedPool uuid.UUID
	require.NoError(t, tx.QueryRow(`SELECT message_id_quota_create_pool(false, 2)`).Scan(&protectedPool))
	_, err = tx.Exec(`SAVEPOINT excess_pool`)
	require.NoError(t, err)
	var excessPool uuid.UUID
	err = tx.QueryRow(`SELECT message_id_quota_create_pool(false, 2)`).Scan(&excessPool)
	require.ErrorContains(t, err, "invalid quota allocation")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT excess_pool`)
	require.NoError(t, err)
	var funded, poolCap int64
	var poolCount int
	require.NoError(t, tx.QueryRow(`SELECT funded FROM message_id_quota_capacity WHERE singleton`).Scan(&funded))
	require.NoError(t, tx.QueryRow(`SELECT sum(max_issued) FROM message_id_quota_pool_shards WHERE pool_id = $1`, protectedPool).Scan(&poolCap))
	require.NoError(t, tx.QueryRow(`SELECT count(*) FROM message_id_quota_pools`).Scan(&poolCount))
	assert.EqualValues(t, 3, funded)
	assert.EqualValues(t, 2, poolCap)
	assert.Equal(t, 2, poolCount)
}

func TestMigration000210_ResizeStagedPoolAfterLegacySpend(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	_, _, channelID, authorID, _ := migration000206Fixture(t, db)
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)
	_, err = tx.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued`)
	require.NoError(t, err)
	_, err = tx.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued + 2 WHERE shard = 0`)
	require.NoError(t, err)
	var poolID uuid.UUID
	require.NoError(t, tx.QueryRow(`SELECT message_id_quota_create_pool(true, 2)`).Scan(&poolID))
	_, err = tx.Exec(`INSERT INTO messages (id, channel_id, user_id, content, key_version)
		VALUES ($1, $2, $3, 'legacy', 1)`, uuid.New(), channelID, authorID)
	require.NoError(t, err)
	_, err = tx.Exec(`SAVEPOINT invalid_activation`)
	require.NoError(t, err)
	_, err = tx.Exec(`SELECT message_id_quota_activate()`)
	require.ErrorContains(t, err, "invalid quota allocation")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT invalid_activation`)
	require.NoError(t, err)
	_, err = tx.Exec(`SELECT message_id_quota_resize_staged_pool($1, 1)`, poolID)
	require.NoError(t, err)
	_, err = tx.Exec(`SELECT message_id_quota_activate()`)
	require.NoError(t, err)
	var legacy, funded int64
	require.NoError(t, tx.QueryRow(`SELECT legacy_issued, funded FROM message_id_quota_capacity WHERE singleton AND activated`).Scan(&legacy, &funded))
	assert.EqualValues(t, 3, legacy)
	assert.EqualValues(t, 1, funded)
}

func TestMigration000210_ActivationPreservesConcurrentCeilingRaise(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	defer func() {
		_, err := testdb.ExecReplica(db, `
			TRUNCATE message_id_quota_author_bindings, message_id_quota_server_bindings,
				message_id_quota_pool_shards, message_id_quota_pools, message_id_quota_capacity;
			INSERT INTO message_id_quota_capacity (singleton) VALUES (TRUE)`)
		assert.NoError(t, err)
	}()
	_, err := db.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued`)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE message_id_reservation_quota SET max_issued = issued + 1 WHERE shard = 0`)
	require.NoError(t, err)
	var poolID uuid.UUID
	require.NoError(t, db.QueryRow(`SELECT message_id_quota_create_pool(true, 1)`).Scan(&poolID))

	raise, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, raise)
	_, err = raise.Exec(`UPDATE message_id_reservation_quota SET max_issued = max_issued + 1 WHERE shard = 0`)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := db.Conn(ctx)
	require.NoError(t, err)
	defer func() { assert.NoError(t, conn.Close()) }()
	var pid int
	require.NoError(t, conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	activation := make(chan error, 1)
	go func() {
		_, activateErr := conn.ExecContext(ctx, `SELECT message_id_quota_activate()`)
		activation <- activateErr
	}()
	require.Eventually(t, func() bool {
		var waiting bool
		queryErr := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks
			WHERE pid = $1 AND relation = 'message_id_reservation_quota'::regclass AND NOT granted)`, pid).Scan(&waiting)
		return queryErr == nil && waiting
	}, 3*time.Second, 10*time.Millisecond, "activation must wait for the concurrent ceiling update")
	require.NoError(t, raise.Commit())
	require.NoError(t, <-activation)
	var ceiling, funded int64
	require.NoError(t, db.QueryRow(`SELECT installation_ceiling, funded FROM message_id_quota_capacity WHERE singleton`).Scan(&ceiling, &funded))
	assert.EqualValues(t, 2, ceiling, "activation must snapshot the committed raise")
	assert.EqualValues(t, 1, funded)
}

func migration000210PoolUsage(t *testing.T, tx *sql.Tx, poolID uuid.UUID) int64 {
	t.Helper()
	var issued int64
	require.NoError(t, tx.QueryRow(`SELECT COALESCE(sum(issued), 0) FROM message_id_quota_pool_shards WHERE pool_id = $1`, poolID).Scan(&issued))
	return issued
}

func migration000210ExpectCapacity(t *testing.T, tx *sql.Tx, query string, args ...any) {
	t.Helper()
	_, err := tx.Exec(`SAVEPOINT capacity_attempt`)
	require.NoError(t, err)
	_, err = tx.Exec(query, args...)
	migrationRequirePQError(t, err, "23514", "message_id_reservation_global_quota")
	_, err = tx.Exec(`ROLLBACK TO SAVEPOINT capacity_attempt`)
	require.NoError(t, err)
	_, err = tx.Exec(`RELEASE SAVEPOINT capacity_attempt`)
	require.NoError(t, err)
}
