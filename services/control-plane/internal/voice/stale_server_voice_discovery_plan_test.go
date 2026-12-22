package voice_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voice"
	"github.com/stretchr/testify/require"
)

// leaseIndex is the ordered sweep index migration 000132 creates.
const leaseIndex = "idx_voice_participants_lifecycle_observed_at"

// inlineVolatileCutoffSQL is the pre-fix shape: the cutoff written directly
// against the column. It exists ONLY as this test's falsification control --
// production must never issue it. Without it the Index Cond assertion below
// could pass against a planner that reports every predicate that way, and the
// guard would be vacuous.
const inlineVolatileCutoffSQL = `
	SELECT participant.channel_id, participant.user_id, channel.server_id
	FROM voice_participants AS participant
	JOIN channels AS channel ON channel.id = participant.channel_id
	WHERE participant.lifecycle_observed_at <=
	      clock_timestamp() - ($1::bigint * INTERVAL '1 second')
	ORDER BY participant.lifecycle_observed_at,
	         participant.channel_id,
	         participant.user_id
	LIMIT $2;
`

// TestStaleServerVoiceDiscoveryUsesAnIndexRangeBound pins the PLAN SHAPE of the
// lease sweep, which no behavioural test can observe: a Filter and an Index
// Cond return identical rows and differ only in how much of the index the
// planner must walk to find them.
//
// The sweep runs every reconcile tick. Because LIMIT counts MATCHING rows, a
// Filter in the steady state -- no expired participants, which is the normal
// case -- reads the whole active-participant index before returning zero
// candidates, making the pass proportional to concurrent voice users rather
// than to expired rows.
func TestStaleServerVoiceDiscoveryUsesAnIndexRangeBound(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()

	ctx := context.Background()
	const limit = 50
	leaseSeconds := int64(presence.ActivityStateTTL / time.Second)

	production := explain(ctx, t, db, voice.StaleServerVoiceDiscoverySQLForTest(), leaseSeconds, limit)
	leaseScan := scanNodeFor(t, production, leaseIndex)
	require.Contains(t, leaseScan, "Index Cond:",
		"lease discovery must bind the cutoff so the predicate is an index range bound\nplan:\n%s", production)
	require.NotContains(t, leaseScan, "Filter:",
		"a Filter means LIMIT counts matching rows over the whole index\nplan:\n%s", production)

	// Falsification control: the shape the fix replaced must still produce the
	// Filter the assertions above reject. If this stops holding, the assertions
	// are no longer discriminating and the guard above proves nothing.
	inline := explain(ctx, t, db, inlineVolatileCutoffSQL, leaseSeconds, limit)
	inlineScan := scanNodeFor(t, inline, leaseIndex)
	require.Contains(t, inlineScan, "Filter:",
		"control lost its teeth: the inline volatile cutoff no longer plans as a Filter\nplan:\n%s", inline)
	require.NotContains(t, inlineScan, "Index Cond:",
		"control lost its teeth: the inline volatile cutoff now binds as a range\nplan:\n%s", inline)
}

// explain returns the EXPLAIN text for query with the competing plans disabled.
//
// Which scan is cheapest depends on row counts, statistics and autoanalyze
// timing, and a sequential scan plus a sort can win even on a seeded table.
// This test is about something else: once the ordered lease index is used, is
// the cutoff a range bound or a filter? That follows from the predicate's form
// alone. Without sequential scans, bitmap scans and full sorts, the lease index
// is the only way to produce the sweep's ORDER BY, at any table size.
func explain(ctx context.Context, t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err, "begin explain")
	defer func() { require.NoError(t, tx.Rollback(), "roll back explain") }()
	_, err = tx.ExecContext(ctx, `SET LOCAL enable_seqscan = off;
		SET LOCAL enable_bitmapscan = off;
		SET LOCAL enable_sort = off`)
	require.NoError(t, err, "disable competing plans")

	rows, err := tx.QueryContext(ctx, "EXPLAIN (COSTS OFF) "+query, args...)
	require.NoError(t, err, "explain lease discovery")
	defer func() { require.NoError(t, rows.Close(), "close explain rows") }()

	var plan strings.Builder
	for rows.Next() {
		var line string
		require.NoError(t, rows.Scan(&line), "scan explain line")
		plan.WriteString(line)
		plan.WriteByte('\n')
	}
	require.NoError(t, rows.Err(), "iterate explain rows")
	return plan.String()
}

// scanNodeFor returns the plan lines belonging to the scan of index, i.e. the
// scan line itself plus the deeper-indented qualifier lines under it. Matching
// the whole plan would let a qualifier from the unrelated channels_pkey scan
// satisfy an assertion about the lease index.
func scanNodeFor(t *testing.T, plan, index string) string {
	t.Helper()

	lines := strings.Split(plan, "\n")
	start := -1
	for i, line := range lines {
		if strings.Contains(line, index) {
			start = i
			break
		}
	}
	require.GreaterOrEqual(t, start, 0, "plan never scans %s\nplan:\n%s", index, plan)

	node := []string{lines[start]}
	depth := len(lines[start]) - len(strings.TrimLeft(lines[start], " "))
	for _, line := range lines[start+1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line)-len(strings.TrimLeft(line, " ")) <= depth {
			break
		}
		node = append(node, line)
	}
	return strings.Join(node, "\n")
}
