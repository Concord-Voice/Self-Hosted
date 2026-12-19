package users

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasureclear"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// failErasureAt installs a trigger that raises on the named statement until
// the returned function drops it.
func failErasureAt(t *testing.T, table, condition string) func() {
	t.Helper()
	// The runtime role cannot run DDL, so the fixture installs the trigger
	// as the owner; it still fires for the runtime role's statements.
	admin := testdb.AdminDB(t)
	_, err := admin.Exec(fmt.Sprintf(`
		CREATE OR REPLACE FUNCTION fail_erasure_job_test() RETURNS trigger AS $$
		BEGIN
			IF %s THEN RAISE EXCEPTION 'erasure job test failure'; END IF;
			RETURN NEW;
		END $$ LANGUAGE plpgsql;
		CREATE TRIGGER fail_erasure_job_test BEFORE INSERT ON %s
			FOR EACH ROW EXECUTE FUNCTION fail_erasure_job_test();`, condition, table))
	require.NoError(t, err)
	drop := func() {
		_, err := admin.Exec(`DROP TRIGGER IF EXISTS fail_erasure_job_test ON ` + table + `;
			DROP FUNCTION IF EXISTS fail_erasure_job_test()`)
		require.NoError(t, err)
	}
	t.Cleanup(drop)
	return drop
}

func erasureProgress(t *testing.T, db *sql.DB, userID uuid.UUID) (done, pending int) {
	t.Helper()
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FILTER (WHERE done), COUNT(*) FILTER (WHERE NOT done)
		FROM account_erasure_fence_progress WHERE user_id = $1`, userID).Scan(&done, &pending))
	return done, pending
}

func disabledFor(t *testing.T, db *sql.DB, userID uuid.UUID) (bool, string) {
	t.Helper()
	var disabled bool
	var reason sql.NullString
	require.NoError(t, db.QueryRow(`SELECT disabled, disabled_reason FROM users WHERE id = $1`, userID).Scan(&disabled, &reason))
	return disabled, reason.String
}

// TestErasureJobFencesInBatchesAndDeletesAccountLast walks the job one batch
// at a time: each batch commits at most 50 channels, the account stays (and
// stays disabled) while any channel is pending, and the final step refuses
// until nothing is pending.
func TestErasureJobFencesInBatchesAndDeletesAccountLast(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	_, first := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 60)
	_, second := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 30)
	service := newFencedAccountService(t, db)
	ctx := testdb.ActorContext(context.Background(), t, db, erased.String())

	require.NoError(t, service.enqueueAccountErasure(ctx,
		AccountErasureRequest{Actor: loginfamilyIdentityForTest(ctx, erased), testBypassProof: true}, nil))
	disabled, reason := disabledFor(t, db, erased)
	assert.True(t, disabled, "the request disables the account before any fence")
	assert.Equal(t, "account_erasure", reason)
	done, pending := erasureProgress(t, db, erased)
	require.Zero(t, done+pending, "the request records no channel under the users lock")
	err := service.finishErasureJob(context.Background(), erased, "")
	require.ErrorIs(t, err, ErrErasureFencePending, "the account row is deleted only after the enumeration")

	chunks, err := service.runErasureEnumeration(context.Background(), erased, nil)
	require.NoError(t, err)
	require.Len(t, chunks, 1)
	_, pending = erasureProgress(t, db, erased)
	require.Equal(t, len(first)+len(second), pending, "the job records every channel to fence")

	err = service.finishErasureJob(context.Background(), erased, "")
	require.ErrorIs(t, err, ErrErasureFencePending, "the account row is deleted only when nothing is pending")
	require.Equal(t, 1, countUsers(t, db, erased))

	batches := 0
	for {
		stat, err := service.runErasureFenceBatch(context.Background(), erased)
		require.NoError(t, err)
		if stat.Channels == 0 {
			break
		}
		batches++
		assert.LessOrEqual(t, stat.Channels, erasureFenceBatchSize)
		require.Equal(t, 1, countUsers(t, db, erased), "the account outlives every fence batch")
	}
	assert.Equal(t, 2, batches)

	require.NoError(t, service.finishErasureJob(context.Background(), erased, ""))
	assert.Equal(t, 0, countUsers(t, db, erased))
	for _, channelID := range append(first, second...) {
		revoked, successor, found := channelRevocations(t, db, channelID)
		require.True(t, found)
		assert.Equal(t, 1, revoked)
		assert.Equal(t, 2, successor)
	}
	var jobs int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM account_erasure_jobs`).Scan(&jobs))
	assert.Zero(t, jobs, "the account delete cascades the job and its progress")
}

// TestErasureJobResumesAfterMidJobFailure fails the second batch, then runs the
// job again: the first batch's fences stay committed and are not repeated.
func TestErasureJobResumesAfterMidJobFailure(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	_, channels := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 70)
	service := newFencedAccountService(t, db)

	// Fail once 50 revocations (the first batch) exist.
	drop := failErasureAt(t, "key_revocations", "(SELECT COUNT(*) FROM key_revocations) >= 50")
	err := eraseForTest(t, db, service, erased)
	require.ErrorIs(t, err, ErrErasureQueued, "a job that fails after the request commits is queued, not lost")
	require.Equal(t, 1, countUsers(t, db, erased))
	done, pending := erasureProgress(t, db, erased)
	assert.Equal(t, 50, done, "the first batch committed with its progress")
	assert.Equal(t, 20, pending)
	disabled, _ := disabledFor(t, db, erased)
	assert.True(t, disabled)

	drop()
	require.NoError(t, service.RunAccountErasureJob(context.Background(), erased))
	assert.Equal(t, 0, countUsers(t, db, erased))
	for _, channelID := range channels {
		revoked, successor, found := channelRevocations(t, db, channelID)
		require.True(t, found)
		assert.Equal(t, 1, revoked, "a resumed job does not fence a channel twice")
		assert.Equal(t, 2, successor)
	}
}

// budgetAfterChecks is a budget spent from its (checks+1)th check on, so a run
// starts exactly checks transactions.
func budgetAfterChecks(checks int) erasureBudget {
	return func() bool {
		checks--
		return checks < 0
	}
}

// TestErasureRequestBudgetQueuesTheJobForTheWorker: a request whose budget is
// spent starts no further job transaction, answers ErrErasureQueued without
// the final transaction and releases the job's lease, so the worker resumes
// the multi-batch job at once and finishes it.
func TestErasureRequestBudgetQueuesTheJobForTheWorker(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	_, first := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 60)
	_, second := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 30)
	channels := append(first, second...)
	service := newFencedAccountService(t, db)
	ctx := testdb.ActorContext(context.Background(), t, db, erased.String())

	err := service.deleteAccountWithin(ctx,
		AccountErasureRequest{Actor: loginfamilyIdentityForTest(ctx, erased), testBypassProof: true},
		erasureBudgetUntil(time.Now().Add(-time.Second)))
	require.ErrorIs(t, err, ErrErasureQueued)
	require.ErrorIs(t, err, errErasureBudgetSpent)
	require.Equal(t, 1, countUsers(t, db, erased), "the final transaction does not start")
	disabled, reason := disabledFor(t, db, erased)
	assert.True(t, disabled, "the request committed the job")
	assert.Equal(t, "account_erasure", reason)
	var released bool
	require.NoError(t, db.QueryRow(`SELECT lease_until <= NOW() FROM account_erasure_jobs WHERE user_id = $1`,
		erased).Scan(&released))
	assert.True(t, released, "the request releases the job's lease")

	// Checked between fence batches: the enumeration chunk, the enumeration's
	// completion and one batch run, then the budget stops the run before the
	// next batch and the final transaction.
	_, err = service.runErasureJob(context.Background(), erased, "", budgetAfterChecks(3))
	require.ErrorIs(t, err, ErrErasureQueued)
	require.ErrorIs(t, err, errErasureBudgetSpent)
	done, pending := erasureProgress(t, db, erased)
	assert.Equal(t, erasureFenceBatchSize, done, "exactly one batch committed")
	assert.Equal(t, len(channels)-erasureFenceBatchSize, pending)
	require.Equal(t, 1, countUsers(t, db, erased), "the final transaction does not start")

	assert.True(t, service.resumeOneErasureJob(context.Background(), time.Now()), "the worker resumes the released job at once")
	assert.Equal(t, 0, countUsers(t, db, erased))
	for _, channelID := range channels {
		revoked, successor, found := channelRevocations(t, db, channelID)
		require.True(t, found)
		assert.Equal(t, 1, revoked)
		assert.Equal(t, 2, successor)
	}
}

// TestErasureJobAudienceCoversServersLeftInEarlierBatches: the final step's
// Custom Status clear reaches the co-members of servers the job already left,
// from the audience the request stored.
func TestErasureJobAudienceCoversServersLeftInEarlierBatches(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased, peer := testdb.CreateUser(t, db), testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	testdb.CreateUser(t, db) // an unrelated account stays out of the audience
	seedKeyedServer(t, db, owner, []uuid.UUID{erased, peer}, 3)
	_, err := db.Exec(`INSERT INTO user_presence_settings (user_id, custom_text_tier) VALUES ($1, 2)`, erased)
	require.NoError(t, err)

	service := newFencedAccountService(t, db)
	publisher, clears := observeErasureClear(t, erased)
	service.SetNATS(publisher)
	service.SetErasureClearKey(erasureclear.DeriveKey(unresolvedErasureClearTestSecret))
	ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
	require.NoError(t, service.enqueueAccountErasure(ctx,
		AccountErasureRequest{Actor: loginfamilyIdentityForTest(ctx, erased), testBypassProof: true}, nil))
	_, err = service.runErasureEnumeration(context.Background(), erased, nil)
	require.NoError(t, err)
	stat, err := service.runErasureFenceBatch(context.Background(), erased)
	require.NoError(t, err)
	require.Equal(t, 3, stat.Channels)
	var members int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM server_members WHERE user_id = $1`, erased).Scan(&members))
	require.Zero(t, members, "the batch left the server")

	require.NoError(t, service.RunAccountErasureJob(context.Background(), erased))
	requireErasureClear(t, clears, erased, owner, peer)
}

// TestErasureWorkerResumesALapsedJob: a request that fails releases its lease;
// the worker leaves a job alone while a lease runs, then leases and finishes
// it once the lease lapses.
func TestErasureWorkerResumesALapsedJob(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 2)
	service := newFencedAccountService(t, db)

	drop := failErasureAt(t, "account_deletions", "TRUE")
	require.ErrorIs(t, eraseForTest(t, db, service, erased), ErrErasureQueued)
	drop()
	var released bool
	require.NoError(t, db.QueryRow(`SELECT lease_until <= NOW() FROM account_erasure_jobs WHERE user_id = $1`,
		erased).Scan(&released))
	assert.True(t, released, "the failed request releases its lease")

	// A run in progress (the worker's or a repeated request's) holds a lease.
	_, err := db.Exec(`UPDATE account_erasure_jobs SET lease_until = NOW() + INTERVAL '5 minutes' WHERE user_id = $1`, erased)
	require.NoError(t, err)
	assert.False(t, service.resumeOneErasureJob(context.Background(), time.Now()), "a held lease keeps the worker off the job")
	require.Equal(t, 1, countUsers(t, db, erased))

	_, err = db.Exec(`UPDATE account_erasure_jobs SET lease_until = NOW() - INTERVAL '1 second' WHERE user_id = $1`, erased)
	require.NoError(t, err)
	assert.True(t, service.resumeOneErasureJob(context.Background(), time.Now()))
	assert.Equal(t, 0, countUsers(t, db, erased))
}

// TestErasureEnumerationReadsMembershipsAfterTheRequest: the job enumerates
// after the request commits and outside the users lock. A server the account
// left between the request and the enumeration is not recorded (its removal
// path owns that fence), a channel created meanwhile is recorded, and a
// channel created after its server's chunk is recorded by the batch that
// leaves the server.
func TestErasureEnumerationReadsMembershipsAfterTheRequest(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	leftServer, leftChannels := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 3)
	keptServer, keptChannels := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 3)
	service := newFencedAccountService(t, db)
	ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
	require.NoError(t, service.enqueueAccountErasure(ctx,
		AccountErasureRequest{Actor: loginfamilyIdentityForTest(ctx, erased), testBypassProof: true}, nil))

	_, err := db.Exec(`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, leftServer, erased)
	require.NoError(t, err)
	beforeChunk := seedKeyedChannel(t, db, keptServer, owner, erased)

	// Another transaction holds the account's users row for the whole
	// enumeration: the enumeration must not wait on it.
	holder, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Rollback() })
	_, err = holder.Exec(`SELECT id FROM users WHERE id = $1 FOR UPDATE`, erased)
	require.NoError(t, err)
	enumerateCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = service.runErasureEnumeration(enumerateCtx, erased, nil)
	require.NoError(t, err, "the enumeration runs outside the users lock")
	require.NoError(t, holder.Rollback())

	afterChunk := seedKeyedChannel(t, db, keptServer, owner, erased)
	require.NoError(t, service.RunAccountErasureJob(context.Background(), erased))
	assert.Equal(t, 0, countUsers(t, db, erased))
	for _, channelID := range leftChannels {
		_, _, found := channelRevocations(t, db, channelID)
		assert.False(t, found, "a server left before the enumeration is not fenced by the job")
	}
	for _, channelID := range append(append(keptChannels, beforeChunk), afterChunk) {
		revoked, successor, found := channelRevocations(t, db, channelID)
		require.True(t, found, "every channel of a server the account still belonged to is fenced")
		assert.Equal(t, 1, revoked)
		assert.Equal(t, 2, successor)
	}
}

// TestErasureEnumerationResumesAfterMidEnumerationFailure fails the second
// enumeration chunk, then runs the job again: the first chunk stays recorded,
// the cursor resumes after it, and every channel is fenced once.
func TestErasureEnumerationResumesAfterMidEnumerationFailure(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	seedScaleServers(t, db, owner, erased, 3, 500)
	var servers []uuid.UUID
	rows, err := db.Query(`SELECT id FROM servers WHERE owner_id = $1 ORDER BY id`, owner)
	require.NoError(t, err)
	for rows.Next() {
		var id uuid.UUID
		require.NoError(t, rows.Scan(&id))
		servers = append(servers, id)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	require.Len(t, servers, 3)
	service := newFencedAccountService(t, db)
	service.channelKeyFencer = undeliveredFencer{service.channelKeyFencer}

	drop := failErasureAt(t, "account_erasure_fence_progress", fmt.Sprintf("NEW.server_id = '%s'", servers[2]))
	err = eraseForTest(t, db, service, erased)
	require.ErrorIs(t, err, ErrErasureQueued, "a job that fails while enumerating is queued, not lost")
	done, pending := erasureProgress(t, db, erased)
	assert.Equal(t, 1000, done+pending, "the first chunk (two servers) stays recorded")
	assert.Zero(t, done, "no batch runs before the enumeration completes")
	var cursor uuid.NullUUID
	var enumerated bool
	require.NoError(t, db.QueryRow(`SELECT enumerated, enumerated_through FROM account_erasure_jobs WHERE user_id = $1`,
		erased).Scan(&enumerated, &cursor))
	assert.False(t, enumerated)
	assert.Equal(t, servers[1], cursor.UUID, "the cursor names the last committed server")

	drop()
	require.NoError(t, service.RunAccountErasureJob(context.Background(), erased))
	assert.Equal(t, 0, countUsers(t, db, erased))
	var fenced, twice int
	require.NoError(t, db.QueryRow(`
		SELECT COUNT(DISTINCT kr.channel_id), COUNT(*) - COUNT(DISTINCT kr.channel_id)
		FROM key_revocations kr JOIN channels c ON c.id = kr.channel_id
		WHERE c.server_id = ANY($1::uuid[])`, pq.Array(servers)).Scan(&fenced, &twice))
	assert.Equal(t, 1500, fenced)
	assert.Zero(t, twice, "a resumed enumeration fences no channel twice")
}

// seedKeyedChannel adds one text channel at epoch 1 for the given users.
func seedKeyedChannel(t *testing.T, db *sql.DB, serverID uuid.UUID, users ...uuid.UUID) uuid.UUID {
	t.Helper()
	channelID := uuid.New()
	_, err := db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'late', 'text')`, channelID, serverID)
	require.NoError(t, err)
	for _, user := range users {
		_, err := db.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'wrapped', 1)`,
			channelID, user)
		require.NoError(t, err)
	}
	return channelID
}
