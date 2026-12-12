package users

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// undeliveredFencer fences as the wrapped fencer does and skips the
// post-commit revocation cues: the test hub is not running, so a broadcast
// would wait out its timeout and the job time would measure that wait.
type undeliveredFencer struct{ ChannelKeyFencer }

func (undeliveredFencer) CompleteChannelAuthorityMutationWithRotations(context.Context, string, []string, rbac.PresenceRecheckPlan, []keyrotation.Rotation, map[string][]string) {
}

// seedScaleServers creates servers non-owned by member, each with
// channelsPerServer text channels at epoch 1 for the owner and the member.
func seedScaleServers(t *testing.T, db *sql.DB, owner, member uuid.UUID, servers, channelsPerServer int) {
	t.Helper()
	_, err := db.Exec(`
		WITH s AS (
			INSERT INTO servers (id, name, owner_id)
			SELECT gen_random_uuid(), 'scale-' || g, $1 FROM generate_series(1, $3) g
			RETURNING id
		), m AS (
			INSERT INTO server_members (server_id, user_id)
			SELECT s.id, u FROM s CROSS JOIN unnest(ARRAY[$1::uuid, $2::uuid]) u
		)
		INSERT INTO channels (id, server_id, name, type)
		SELECT gen_random_uuid(), s.id, 'c' || g, 'text' FROM s CROSS JOIN generate_series(1, $4) g`,
		owner, member, servers, channelsPerServer)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version)
		SELECT c.id, u, 'wrapped', 1
		FROM channels c JOIN servers s ON s.id = c.server_id
		CROSS JOIN unnest(ARRAY[$1::uuid, $2::uuid]) u
		WHERE s.owner_id = $1`, owner, member)
	require.NoError(t, err)
}

type fenceScaleResult struct {
	duration      time.Duration
	peakLocks     int
	longestWait   time.Duration
	revokedRows   int
	fencedServers int
}

// measureErasureFence runs the erasure's server channel fence step alone, in a
// transaction that holds the account's user row as the erasure does, and
// samples the step's lock count and the longest lock wait from a second
// connection. The transaction is rolled back.
func measureErasureFence(t *testing.T, db *sql.DB, service *AccountService, member uuid.UUID) fenceScaleResult {
	t.Helper()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	var pid int
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = $1 FOR UPDATE`, member).Scan(new(uuid.UUID)))

	var result fenceScaleResult
	var mu sync.Mutex
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
			var locks int
			var wait sql.NullFloat64
			if err := db.QueryRow(`SELECT COUNT(*) FROM pg_locks WHERE pid = $1`, pid).Scan(&locks); err != nil {
				continue
			}
			if err := db.QueryRow(`SELECT EXTRACT(EPOCH FROM MAX(now() - state_change))
				FROM pg_stat_activity WHERE wait_event_type = 'Lock'`).Scan(&wait); err != nil {
				continue
			}
			mu.Lock()
			result.peakLocks = max(result.peakLocks, locks)
			if wait.Valid {
				result.longestWait = max(result.longestWait, time.Duration(wait.Float64*float64(time.Second)))
			}
			mu.Unlock()
		}
	}()

	start := time.Now()
	fences, err := service.fenceErasedServerChannelsTx(ctx, tx, member.String())
	elapsed := time.Since(start)
	close(stop)
	<-sampled
	require.NoError(t, err)

	require.NoError(t, tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM key_revocations`).Scan(&result.revokedRows))
	result.duration = elapsed
	result.fencedServers = len(fences)
	return result
}

// TestEraseFenceWorstCase measures the erasure's server channel fence step in
// one transaction: one 50-channel server (a job batch), a realistic membership
// (20 servers x 50 channels) and the stress case (100 servers x 500 channels,
// the per-server channel maximum). Spec OQ-8 limits the step to 500 ms on the
// realistic case and 2 s on the stress case.
//
// Measured 2026-12-11 on the local test Postgres (postgres:16-alpine in
// Docker), per-channel visibility walk -> set-based fence for a departed
// non-member:
//
//	batch50    230 ms  -> 17 ms
//	realistic  5.15 s  -> 160 ms
//	stress     4 m 0 s -> 7.4-8.3 s
//
// The realistic limit now holds and is asserted. The stress case still
// exceeds 2 s in one transaction, which is why the erasure fences in
// committed batches of at most 50 channels; it is measured and logged here,
// not asserted.
func TestEraseFenceWorstCase(t *testing.T) {
	if testing.Short() {
		t.Skip("scale measurement")
	}
	cases := []struct {
		name              string
		servers, channels int
		limit             time.Duration // zero: measured, not asserted
	}{
		{"batch50", 1, 50, 0},
		{"realistic", 20, 50, 500 * time.Millisecond},
		{"stress", 100, 500, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, cleanup := testdb.SetupTestDB(t)
			t.Cleanup(cleanup)
			owner, member := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
			seedScaleServers(t, db, owner, member, tc.servers, tc.channels)

			result := measureErasureFence(t, db, newFencedAccountService(t, db), member)
			t.Logf("erasure fence %s: servers=%d channels=%d duration=%s peak_locks=%d longest_lock_wait=%s",
				tc.name, tc.servers, tc.servers*tc.channels, result.duration, result.peakLocks, result.longestWait)
			assert.Equal(t, tc.servers, result.fencedServers)
			assert.Equal(t, tc.servers*tc.channels, result.revokedRows)
			if tc.limit > 0 {
				assert.Less(t, result.duration, tc.limit, "the fence step exceeds its spec OQ-8 limit")
			}
		})
	}
}

// TestEraseJobScale runs the whole erasure job (request transaction,
// enumeration chunks, 50-channel fence batches, final transaction) and reports
// the request transaction, the longest and mean lock hold of the chunks and
// of the batches, and the total job time. Post-commit cues are left out
// (undeliveredFencer).
//
// Asserted (spec OQ-8): the request transaction under 500 ms realistic and
// 2 s stress, and every enumeration chunk and fence batch under 2 s.
func TestEraseJobScale(t *testing.T) {
	if testing.Short() {
		t.Skip("scale measurement")
	}
	cases := []struct {
		name              string
		servers, channels int
	}{
		{"realistic", 20, 50},
		{"stress", 100, 500},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, cleanup := testdb.SetupTestDB(t)
			t.Cleanup(cleanup)
			owner, member := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
			seedScaleServers(t, db, owner, member, tc.servers, tc.channels)
			service := newFencedAccountService(t, db)
			service.channelKeyFencer = undeliveredFencer{service.channelKeyFencer}
			ctx := testdb.ActorContext(context.Background(), t, db, member.String())

			start := time.Now()
			require.NoError(t, service.enqueueAccountErasure(ctx,
				AccountErasureRequest{Actor: loginfamilyIdentityForTest(ctx, member), testBypassProof: true}, nil))
			request := time.Since(start)
			stats, err := service.runErasureJob(context.Background(), member, "")
			total := time.Since(start)
			require.NoError(t, err)

			holds := func(stats []ErasureBatchStat) (longest, mean time.Duration, channels int) {
				var sum time.Duration
				for _, stat := range stats {
					longest = max(longest, stat.Hold)
					sum += stat.Hold
					channels += stat.Channels
				}
				return longest, sum / time.Duration(max(len(stats), 1)), channels
			}
			chunkLongest, chunkMean, recorded := holds(stats.enumerations)
			longest, mean, channels := holds(stats.batches)
			for _, stat := range stats.batches {
				assert.LessOrEqual(t, stat.Channels, erasureFenceBatchSize)
			}
			t.Logf("erasure job %s: channels=%d request_tx=%s chunks=%d longest_chunk_hold=%s mean_chunk_hold=%s batches=%d longest_batch_hold=%s mean_batch_hold=%s total=%s",
				tc.name, channels, request, len(stats.enumerations), chunkLongest, chunkMean, len(stats.batches), longest, mean, total)
			assert.Equal(t, tc.servers*tc.channels, recorded)
			assert.Equal(t, tc.servers*tc.channels, channels)
			assert.Equal(t, 0, countUsers(t, db, member))
			assert.Less(t, longest, 2*time.Second, "a fence batch exceeds the spec OQ-8 stress limit")
			assert.Less(t, chunkLongest, 2*time.Second, "an enumeration chunk exceeds the spec OQ-8 stress limit")
			assert.Less(t, request, 2*time.Second, "the request transaction exceeds the spec OQ-8 stress limit")
			if tc.name == "realistic" {
				assert.Less(t, request, 500*time.Millisecond, "the request transaction exceeds the spec OQ-8 realistic limit")
			}
		})
	}
}
