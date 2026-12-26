package users

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// failErasureStatement installs a trigger on table that raises for the named
// event when condition holds. A deferred trigger raises at COMMIT, which drives
// the commit-error branch of a job step; an immediate one raises on the
// statement itself.
func failErasureStatement(t *testing.T, name, table, events, condition string, deferred bool) {
	t.Helper()
	timing := fmt.Sprintf("BEFORE %s ON %s FOR EACH ROW", events, table)
	if deferred {
		timing = fmt.Sprintf("CONSTRAINT TRIGGER %s_t AFTER %s ON %s DEFERRABLE INITIALLY DEFERRED FOR EACH ROW",
			name, events, table)
	}
	create := fmt.Sprintf("CREATE TRIGGER %s_t %s", name, timing)
	if deferred {
		create = "CREATE " + timing
	}
	// The runtime role cannot run DDL, so the fixture installs the trigger
	// as the owner; it still fires for the runtime role's statements.
	admin := testdb.AdminDB(t)
	_, err := admin.Exec(fmt.Sprintf(`
		CREATE OR REPLACE FUNCTION %[1]s_f() RETURNS trigger AS $$
		BEGIN
			IF %[2]s THEN RAISE EXCEPTION 'erasure coverage failure %[1]s'; END IF;
			IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
			RETURN NEW;
		END $$ LANGUAGE plpgsql;
		%[3]s EXECUTE FUNCTION %[1]s_f();`, name, condition, create))
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec(fmt.Sprintf(`DROP TRIGGER IF EXISTS %[1]s_t ON %[2]s; DROP FUNCTION IF EXISTS %[1]s_f()`, name, table))
		require.NoError(t, err)
	})
}

func enqueueForTest(ctx context.Context, service *AccountService, userID uuid.UUID) error {
	return service.enqueueAccountErasure(ctx,
		AccountErasureRequest{Actor: loginfamilyIdentityForTest(ctx, userID), testBypassProof: true}, nil)
}

func countRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(query, args...).Scan(&n))
	return n
}

// A failing step of the request transaction rolls the whole request back: the
// account is not disabled and no job is queued, so a retry starts clean.
func TestErasureEnqueueFailureRollsBackTheRequest(t *testing.T) {
	for _, tc := range []struct {
		name, table, events, condition, want string
		deferred                             bool
	}{
		{"disable account", "users", "UPDATE", "NEW.disabled_reason = 'account_erasure'", "disable account", false},
		{"insert job", "account_erasure_jobs", "INSERT", "TRUE", "insert job", false},
		{"commit", "account_erasure_jobs", "INSERT", "TRUE", "commit", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, cleanup := testdb.SetupTestDB(t)
			t.Cleanup(cleanup)
			erased := testdb.CreateUser(t, db)
			service := newFencedAccountService(t, db)
			failErasureStatement(t, "enqueue_fail", tc.table, tc.events, tc.condition, tc.deferred)
			ctx := testdb.ActorContext(context.Background(), t, db, erased.String())

			err := enqueueForTest(ctx, service, erased)

			require.ErrorContains(t, err, tc.want)
			disabled, _ := disabledFor(t, db, erased)
			assert.False(t, disabled, "a failed request does not disable the account")
			assert.Zero(t, countRows(t, db, `SELECT COUNT(*) FROM account_erasure_jobs`), "a failed request queues no job")
		})
	}
}

// The request refuses an actor that is not the account (here: no such user), and
// queues nothing.
func TestErasureEnqueueRefusesAnUnknownAccount(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	service := newFencedAccountService(t, db)
	ghost := uuid.New()
	ctx := context.Background()

	require.Error(t, enqueueForTest(ctx, service, ghost))
	assert.Zero(t, countRows(t, db, `SELECT COUNT(*) FROM account_erasure_jobs`))
}

// A repeated request keeps the audience an earlier one stored: the job may have
// left the server whose co-member only that capture holds. A shown Custom
// Status also stores the graph-presence audience.
func TestErasureEnqueueKeepsAnEarlierAudienceOnARepeatedRequest(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased, peer := testdb.CreateUser(t, db), testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	serverID, _ := seedKeyedServer(t, db, owner, []uuid.UUID{erased, peer}, 1)
	_, err := db.Exec(`INSERT INTO user_presence_settings (user_id, master_enabled, custom_text_tier, custom_text)
		VALUES ($1, TRUE, 2, 'busy')`, erased)
	require.NoError(t, err)
	service := newFencedAccountService(t, db)
	ctx := testdb.ActorContext(context.Background(), t, db, erased.String())

	require.NoError(t, enqueueForTest(ctx, service, erased))
	var first, graph pq.StringArray
	require.NoError(t, db.QueryRow(`SELECT ARRAY(SELECT unnest(custom_text_audience)::text), ARRAY(SELECT unnest(graph_presence_audience)::text)
		FROM account_erasure_jobs WHERE user_id = $1`, erased).Scan(&first, &graph))
	assert.ElementsMatch(t, []string{owner.String(), peer.String()}, []string(first))
	assert.ElementsMatch(t, []string(first), []string(graph), "a shown Custom Status stores the same set for the graph capture")

	// The peer leaves before the second request; the stored audience must keep it.
	_, err = db.Exec(`DELETE FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, peer)
	require.NoError(t, err)
	// The first request terminated the login family it ran under, so the
	// repeat arrives under a fresh one.
	ctx = testdb.ActorContext(context.Background(), t, db, erased.String())
	require.NoError(t, enqueueForTest(ctx, service, erased))
	var second pq.StringArray
	require.NoError(t, db.QueryRow(`SELECT ARRAY(SELECT unnest(custom_text_audience)::text)
		FROM account_erasure_jobs WHERE user_id = $1`, erased).Scan(&second))
	assert.ElementsMatch(t, []string{owner.String(), peer.String()}, []string(second))
	assert.Equal(t, 1, countRows(t, db, `SELECT COUNT(*) FROM account_erasure_jobs WHERE user_id = $1`, erased),
		"a repeated request updates the one job")
}

// A failing enumeration step surfaces its error and leaves the job unfinished,
// so the worker resumes it instead of the final step running on partial data.
func TestErasureEnumerationFailuresLeaveTheJobUnfinished(t *testing.T) {
	for _, tc := range []struct {
		name, condition, want string
		withServer, deferred  bool
	}{
		{"mark complete", "NEW.enumerated", "mark complete", false, false},
		{"mark complete commit", "NEW.enumerated", "commit", false, true},
		{"advance cursor", "NEW.enumerated_through IS NOT NULL", "advance cursor", true, false},
		{"chunk commit", "NEW.enumerated_through IS NOT NULL", "commit", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, cleanup := testdb.SetupTestDB(t)
			t.Cleanup(cleanup)
			owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
			if tc.withServer {
				seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 2)
			}
			service := newFencedAccountService(t, db)
			ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
			require.NoError(t, enqueueForTest(ctx, service, erased))
			failErasureStatement(t, "enumerate_fail", "account_erasure_jobs", "UPDATE", tc.condition, tc.deferred)

			_, err := service.runErasureEnumeration(context.Background(), erased, nil)

			require.ErrorContains(t, err, tc.want)
			var enumerated bool
			require.NoError(t, db.QueryRow(`SELECT enumerated FROM account_erasure_jobs WHERE user_id = $1`, erased).Scan(&enumerated))
			assert.False(t, enumerated, "a failed step does not mark the enumeration complete")
			assert.Zero(t, countRows(t, db, `SELECT COUNT(*) FROM account_erasure_fence_progress WHERE user_id = $1`, erased),
				"a failed chunk records no channel")
		})
	}
}

// An enumeration run on a finished job reports finished without recording or
// advancing anything.
func TestErasureEnumerationIsIdempotentOnceComplete(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	_, channels := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 3)
	service := newFencedAccountService(t, db)
	ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
	require.NoError(t, enqueueForTest(ctx, service, erased))

	first, err := service.runErasureEnumeration(context.Background(), erased, nil)
	require.NoError(t, err)
	require.Len(t, first, 1)
	assert.Equal(t, len(channels), first[0].Channels)
	again, err := service.runErasureEnumeration(context.Background(), erased, nil)
	require.NoError(t, err)
	assert.Empty(t, again, "a completed enumeration records no further chunk")
	_, pending := erasureProgress(t, db, erased)
	assert.Equal(t, len(channels), pending)
}

// A failing fence batch rolls its transaction back: its rows stay pending, the
// account stays, and the server is not left.
func TestErasureFenceBatchFailuresRollBackTheBatch(t *testing.T) {
	for _, tc := range []struct {
		name, table, events, condition, want string
		deferred                             bool
	}{
		{"record channels", "account_erasure_fence_progress", "INSERT", "TRUE", "record channels", false},
		{"leave server", "server_members", "DELETE", "TRUE", "leave server", false},
		{"mark done", "account_erasure_fence_progress", "UPDATE", "NEW.done", "mark done", false},
		{"commit", "account_erasure_fence_progress", "UPDATE", "NEW.done", "commit", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, cleanup := testdb.SetupTestDB(t)
			t.Cleanup(cleanup)
			owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
			serverID, channels := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 3)
			service := newFencedAccountService(t, db)
			ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
			require.NoError(t, enqueueForTest(ctx, service, erased))
			_, err := service.runErasureEnumeration(context.Background(), erased, nil)
			require.NoError(t, err)
			failErasureStatement(t, "batch_fail", tc.table, tc.events, tc.condition, tc.deferred)

			_, err = service.runErasureFenceBatch(context.Background(), erased)

			require.ErrorContains(t, err, tc.want)
			done, pending := erasureProgress(t, db, erased)
			assert.Zero(t, done, "a failed batch marks nothing done")
			assert.Equal(t, len(channels), pending)
			assert.True(t, membershipExists(t, db, serverID, erased), "a failed batch does not leave the server")
			for _, channelID := range channels {
				_, _, found := channelRevocations(t, db, channelID)
				assert.False(t, found, "a failed batch commits no fence")
			}
		})
	}
}

// With no fencer wired, a batch with pending channels refuses instead of
// marking them done unfenced.
func TestErasureFenceBatchRefusesWithoutAFencer(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 2)
	ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
	require.NoError(t, enqueueForTest(ctx, newFencedAccountService(t, db), erased))
	_, err := newFencedAccountService(t, db).runErasureEnumeration(context.Background(), erased, nil)
	require.NoError(t, err)
	unwired := NewAccountService(db, logger.New("test"))

	_, err = unwired.runErasureFenceBatch(context.Background(), erased)

	require.ErrorIs(t, err, ErrChannelKeyFencerUnavailable)
	done, pending := erasureProgress(t, db, erased)
	assert.Zero(t, done)
	assert.Equal(t, 2, pending)
}

// deletingFencer reports a channel its rotation deleted, as a fence does for an
// incomplete channel whose initial key distribution can no longer finish.
type deletingFencer struct {
	ChannelKeyFencer
	deleted []string
}

func (f deletingFencer) FenceKnownLossTx(ctx context.Context, tx *sql.Tx, serverID, actor, removed string, channelIDs []string) ([]keyrotation.Rotation, map[string][]string, error) {
	rotations, denied, err := f.ChannelKeyFencer.FenceKnownLossTx(ctx, tx, serverID, actor, removed, channelIDs)
	if err != nil {
		return nil, nil, err
	}
	// Reported twice, so the callback must still fire once per channel.
	rotations = append(rotations, keyrotation.Rotation{ServerID: serverID, DeletedChannelIDs: f.deleted})
	return rotations, denied, nil
}

// After a batch commits, each channel its fence deleted is announced to its
// server once, with the server it belongs to.
func TestErasureFenceBatchAnnouncesDeletedChannelsOnce(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	serverID, _ := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 2)
	service := newFencedAccountService(t, db)
	first, second := uuid.NewString(), uuid.NewString()
	gone := []string{first, second, first}
	service.channelKeyFencer = undeliveredFencer{deletingFencer{service.channelKeyFencer, gone}}
	type announcement struct{ server, channel string }
	var announced []announcement
	service.SetChannelDeletedBroadcaster(func(server, channel string, _ []string) {
		announced = append(announced, announcement{server, channel})
	})
	ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
	require.NoError(t, enqueueForTest(ctx, service, erased))
	_, err := service.runErasureEnumeration(context.Background(), erased, nil)
	require.NoError(t, err)

	stat, err := service.runErasureFenceBatch(context.Background(), erased)

	require.NoError(t, err)
	assert.Equal(t, 2, stat.Channels)
	assert.Equal(t, []announcement{{serverID.String(), first}, {serverID.String(), second}}, announced)
}

// The worker leases a lapsed job on its tick and stops when its context ends.
func TestErasureWorkerRunsLapsedJobsUntilCancelled(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	_, channels := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 2)
	service := newFencedAccountService(t, db)
	ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
	require.NoError(t, enqueueForTest(ctx, service, erased))
	_, err := db.Exec(`UPDATE account_erasure_jobs SET lease_until = NOW() - INTERVAL '1 second' WHERE user_id = $1`, erased)
	require.NoError(t, err)

	workerCtx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		service.RunErasureWorker(workerCtx, 10*time.Millisecond)
		close(stopped)
	}()

	require.Eventually(t, func() bool { return countUsers(t, db, erased) == 0 }, 30*time.Second, 20*time.Millisecond,
		"the worker finishes the lapsed job")
	cancel()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the worker did not stop after its context ended")
	}
	for _, channelID := range channels {
		revoked, _, found := channelRevocations(t, db, channelID)
		require.True(t, found)
		assert.Equal(t, 1, revoked)
	}
}

// An older job that keeps failing does not hold back a newer one: one pass
// moves past the failure, which keeps its lease, and finishes the newer job.
func TestErasureWorkerPassMovesPastAFailingJob(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, failing, runnable := testdb.CreateUser(t, db), testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	seedKeyedServer(t, db, owner, []uuid.UUID{failing, runnable}, 2)
	service := newFencedAccountService(t, db)
	for _, user := range []uuid.UUID{failing, runnable} {
		ctx := testdb.ActorContext(context.Background(), t, db, user.String())
		require.NoError(t, enqueueForTest(ctx, service, user))
	}
	_, err := db.Exec(`UPDATE account_erasure_jobs SET lease_until = NOW() - INTERVAL '1 second',
		requested_at = CASE WHEN user_id = $1 THEN NOW() - INTERVAL '1 hour' ELSE NOW() END
		WHERE user_id IN ($1, $2)`, failing, runnable)
	require.NoError(t, err)
	failErasureStatement(t, "worker_starve", "account_erasure_fence_progress", "UPDATE",
		fmt.Sprintf("NEW.done AND NEW.user_id = '%s'", failing), false)

	service.runErasureWorkerPass(context.Background())

	assert.Equal(t, 0, countUsers(t, db, runnable), "the newer job finishes in the same pass")
	assert.Equal(t, 1, countUsers(t, db, failing), "the failing job leaves its account")
	var leased bool
	require.NoError(t, db.QueryRow(`SELECT lease_until > NOW() FROM account_erasure_jobs WHERE user_id = $1`, failing).Scan(&leased))
	assert.True(t, leased, "the failing job keeps its lease")
}

// A worker pass uses one fixed database cutoff. Jobs whose leases lapse after
// that cutoff wait for the next pass even if a slow earlier job lets real time
// advance beyond their lease.
func TestErasureWorkerPassDefersJobsThatLapseAfterItsCutoff(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	first, later := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	service := newFencedAccountService(t, db)
	for _, userID := range []uuid.UUID{first, later} {
		ctx := testdb.ActorContext(context.Background(), t, db, userID.String())
		require.NoError(t, enqueueForTest(ctx, service, userID))
	}

	var now time.Time
	require.NoError(t, db.QueryRow(`SELECT NOW()`).Scan(&now))
	cutoff := now.Add(-10 * time.Minute)
	_, err := db.Exec(`
		UPDATE account_erasure_jobs
		SET lease_until = CASE
			WHEN user_id = $1 THEN $3::timestamptz
			ELSE $4
		END,
		requested_at = CASE
			WHEN user_id = $1 THEN $3::timestamptz
			ELSE $4
		END
		WHERE user_id IN ($1, $2)`,
		first, later, cutoff.Add(-time.Minute), cutoff.Add(time.Minute))
	require.NoError(t, err)

	assert.True(t, service.resumeOneErasureJob(context.Background(), cutoff))
	assert.False(t, service.resumeOneErasureJob(context.Background(), cutoff),
		"the later job was not eligible at the pass cutoff")
	assert.Equal(t, 1, countUsers(t, db, later), "the later job has not been run")
	var attempts int
	require.NoError(t, db.QueryRow(`SELECT attempts FROM account_erasure_jobs WHERE user_id = $1`, later).Scan(&attempts))
	assert.Zero(t, attempts)
}

// A job the worker cannot finish keeps its lease and is reported with its
// failure class, attempt count and redacted error, never the account; from
// erasureJobAlertAttempts attempts it is reported at Error. An unreachable
// database is reported as a lease failure with its error. Neither is fatal to
// a service without a logger.
func TestErasureWorkerReportsFailuresByClass(t *testing.T) {
	t.Run("job did not finish", func(t *testing.T) {
		db, cleanup := testdb.SetupTestDB(t)
		t.Cleanup(cleanup)
		owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
		seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 2)
		service := newFencedAccountService(t, db)
		var out bytes.Buffer
		service.log = logger.NewWithWriter(&out)
		ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
		require.NoError(t, enqueueForTest(ctx, service, erased))
		_, err := db.Exec(`UPDATE account_erasure_jobs SET lease_until = NOW() - INTERVAL '1 second' WHERE user_id = $1`, erased)
		require.NoError(t, err)
		failErasureStatement(t, "worker_fail", "account_erasure_fence_progress", "UPDATE", "NEW.done", false)

		assert.True(t, service.resumeOneErasureJob(context.Background(), time.Now()), "a leased job counts though it failed")

		assert.Contains(t, out.String(), "level=WARN")
		assert.Contains(t, out.String(), "Account erasure job did not finish")
		assert.Contains(t, out.String(), "failure_class=erasure_job ")
		assert.Contains(t, out.String(), "attempts=1")
		assert.Contains(t, out.String(), "erasure coverage failure worker_fail", "the log carries the error")
		assert.NotContains(t, out.String(), erased.String(), "the log names no account")
		assert.Equal(t, 1, countUsers(t, db, erased), "the unfinished job leaves the account")
		var leased bool
		require.NoError(t, db.QueryRow(`SELECT lease_until > NOW() FROM account_erasure_jobs WHERE user_id = $1`, erased).Scan(&leased))
		assert.True(t, leased, "the failed job keeps its lease so it retries after the lease")
	})

	t.Run("job keeps failing", func(t *testing.T) {
		db, cleanup := testdb.SetupTestDB(t)
		t.Cleanup(cleanup)
		owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
		seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 2)
		service := newFencedAccountService(t, db)
		var out bytes.Buffer
		service.log = logger.NewWithWriter(&out)
		ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
		require.NoError(t, enqueueForTest(ctx, service, erased))
		_, err := db.Exec(`UPDATE account_erasure_jobs SET lease_until = NOW() - INTERVAL '1 second', attempts = $2
			WHERE user_id = $1`, erased, erasureJobAlertAttempts-1)
		require.NoError(t, err)
		failErasureStatement(t, "worker_stuck", "account_erasure_fence_progress", "UPDATE", "NEW.done", false)

		assert.True(t, service.resumeOneErasureJob(context.Background(), time.Now()), "a leased job counts though it failed")

		assert.Contains(t, out.String(), "level=ERROR")
		assert.Contains(t, out.String(), "Account erasure job keeps failing")
		assert.Contains(t, out.String(), "failure_class=erasure_job_stuck")
		assert.Contains(t, out.String(), fmt.Sprintf("attempts=%d", erasureJobAlertAttempts))
		assert.Contains(t, out.String(), "erasure coverage failure worker_stuck")
		assert.NotContains(t, out.String(), erased.String(), "the log names no account")
	})

	t.Run("job did not finish without a logger", func(t *testing.T) {
		db, cleanup := testdb.SetupTestDB(t)
		t.Cleanup(cleanup)
		owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
		seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 2)
		service := newFencedAccountService(t, db)
		service.log = nil
		ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
		require.NoError(t, enqueueForTest(ctx, service, erased))
		_, err := db.Exec(`UPDATE account_erasure_jobs SET lease_until = NOW() - INTERVAL '1 second' WHERE user_id = $1`, erased)
		require.NoError(t, err)
		failErasureStatement(t, "worker_nolog_fail", "account_erasure_fence_progress", "UPDATE", "NEW.done", false)

		assert.NotPanics(t, func() { assert.True(t, service.resumeOneErasureJob(context.Background(), time.Now())) })
	})

	t.Run("lease unavailable", func(t *testing.T) {
		closed, err := sql.Open("postgres", os.Getenv("DATABASE_URL"))
		require.NoError(t, err)
		require.NoError(t, closed.Close())
		withLog := NewAccountService(closed, logger.New("test"))
		var out bytes.Buffer
		withLog.log = logger.NewWithWriter(&out)

		assert.False(t, withLog.resumeOneErasureJob(context.Background(), time.Now()))
		assert.Contains(t, out.String(), "erasure_job_lease")
		assert.Contains(t, out.String(), "database is closed", "the log carries the lease error")

		withoutLog := NewAccountService(closed, nil)
		assert.NotPanics(t, func() { assert.False(t, withoutLog.resumeOneErasureJob(context.Background(), time.Now())) })
	})
}

// Running the job again after the erasure committed (a run racing the one
// that finished it) finds the account gone and reports the job finished: the
// enumeration finds no job and no account, and a fence batch no account.
func TestErasureJobRerunAfterErasureFindsItFinished(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	service := newFencedAccountService(t, db)
	ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
	require.NoError(t, enqueueForTest(ctx, service, erased))
	require.NoError(t, service.RunAccountErasureJob(context.Background(), erased))
	require.Zero(t, countUsers(t, db, erased))

	require.NoError(t, service.RunAccountErasureJob(context.Background(), erased))

	_, err := service.runErasureFenceBatch(context.Background(), erased)
	require.ErrorIs(t, err, ErrUserNotFound, "the batch step finds the account gone")
	assert.NoError(t, queuedUnlessErased(err), "the job treats a gone account as finished")
	assert.ErrorIs(t, queuedUnlessErased(errors.New("batch failed")), ErrErasureQueued)
}

// The worker's error text names no identifier and cannot break the log line.
func TestErasureLogErrorRedactsIdentifiersAndLineBreaks(t *testing.T) {
	id := uuid.New()
	err := errors.Join(fmt.Errorf("erasure batch: server %s", id), errors.New("pq: failed\r\nforged=line\x1b"))

	text := erasureLogError(err)

	assert.Equal(t, "erasure batch: server <id>; pq: failed; forged=line", text)
	assert.NotContains(t, text, id.String())
}
