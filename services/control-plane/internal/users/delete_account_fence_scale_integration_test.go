package users

import (
	"context"
	"database/sql"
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
			stats, err := service.runErasureJob(context.Background(), member, "", nil)
			total := time.Since(start)
			require.NoError(t, err)

			holds := func(stats []erasureBatchStat) (longest, mean time.Duration, channels int) {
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
