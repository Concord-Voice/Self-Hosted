package media

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The unresolved-evidence count reaches tier1_erasure_delete_obligations
// through migration 000212's COLLATE "C" index, also under a generic plan.
// The table keeps a permanent tombstone for every deleted profile key, so a
// sequential scan here grows with every user's history while the upload holds
// the user row lock. The index serves the ranges only when the predicate
// names COLLATE "C"; the primary key cannot serve them under en_US.
func TestUnresolvedProfileUploadEvidenceQuery_UsesCollateCIndex(t *testing.T) {
	db, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)

	tx, err := db.Begin()
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	// Planner choice only: no data is needed, so forbid the alternatives.
	// Plain and index-only scans are off too. Under the LIMIT the planner may
	// otherwise walk the whole COLLATE "C" index with the ranges as a Filter,
	// depending on the table's visibility map, so the plan flipped between
	// runs. A bitmap scan needs an index condition, so the only plan left
	// that uses the index is the one this test asserts.
	for _, stmt := range []string{
		`SET LOCAL enable_seqscan = off`,
		`SET LOCAL enable_indexscan = off`,
		`SET LOCAL enable_indexonlyscan = off`,
		`SET LOCAL plan_cache_mode = force_generic_plan`,
		`PREPARE evidence_plan AS ` + unresolvedProfileUploadEvidenceQuery,
	} {
		_, err = tx.Exec(stmt)
		require.NoError(t, err, stmt)
	}
	id := uuid.NewString()
	// EXPLAIN EXECUTE takes no bind parameters, so the arguments are literals.
	args := []string{
		pq.QuoteLiteral(id), "20",
		pq.QuoteLiteral("avatars/" + id + "/"), pq.QuoteLiteral("avatars/" + id + "0"),
		pq.QuoteLiteral("banners/" + id + "/"), pq.QuoteLiteral("banners/" + id + "0"),
	}
	rows, err := tx.Query(`EXPLAIN EXECUTE evidence_plan(` + strings.Join(args, ", ") + `)`)
	require.NoError(t, err)
	var plan strings.Builder
	for rows.Next() {
		var line string
		require.NoError(t, rows.Scan(&line))
		plan.WriteString(line + "\n")
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	// Each range must be an index condition. Naming the index is not enough:
	// without COLLATE "C" the planner still walks this index end to end and
	// applies the ranges as a Filter.
	assert.Equal(t, 2, strings.Count(plan.String(), "Bitmap Index Scan on idx_tier1_erasure_obligations_key_c"), plan.String())
	for _, line := range strings.Split(plan.String(), "\n") {
		if strings.Contains(line, "Filter:") {
			assert.NotContains(t, line, "storage_key", plan.String())
		}
	}
}

// The ranges match exactly the keys under the user's avatar and banner
// prefixes: not the legacy exact key, not a longer id that shares the prefix
// text, and not another user's keys. Runs under the database's own collation,
// so on an en_US cluster it also pins the byte-order comparison.
func TestUnresolvedProfileUploadEvidenceQuery_MatchesOnlyTheUsersPrefixes(t *testing.T) {
	ts := setupMediaTest(t)
	userID := ts.createTestUser(t, "evidence-prefix")
	other := ts.createTestUser(t, "evidence-prefix-other")

	for _, key := range []string{
		"avatars/" + userID + "/a",     // counted
		"banners/" + userID + "/b",     // counted
		"avatars/" + userID + "/",      // counted: the bare prefix
		"avatars/" + userID,            // legacy exact key: not counted
		"avatars/" + userID + "-x/c",   // shares the text, other id
		"avatars/" + userID + "0/d",    // the range's exclusive bound
		"avatars/" + userID + ".x",     // punctuation en_US would skip
		"avatars/" + other + "/e",      // another user
		"banners/" + other + "/f",      // another user
		"attachments/" + userID + "/g", // another prefix
	} {
		_, err := ts.db.Exec(`INSERT INTO tier1_erasure_delete_obligations (storage_key) VALUES ($1)`, key)
		require.NoError(t, err, key)
	}

	var count int
	require.NoError(t, ts.db.QueryRow(unresolvedProfileUploadEvidenceQuery,
		userID, maxUnresolvedProfileUploadEvidence,
		"avatars/"+userID+"/", "avatars/"+userID+"0",
		"banners/"+userID+"/", "banners/"+userID+"0",
	).Scan(&count))
	assert.Equal(t, 3, count)
}
