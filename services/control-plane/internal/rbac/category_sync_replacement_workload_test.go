package rbac_test

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const collectionWorkloadOptIn = "CONCORD_RUN_COLLECTION_WORKLOAD"

// TestCategorySyncReplacement_Workload500By100 is intentionally opt-in: it
// replaces 50,000 old child rows with the 50,000-row category projection in
// one real transaction, then measures rollback and proves the old projection
// remains intact. It is workload evidence, not a normal unit-test budget.
func TestCategorySyncReplacement_Workload500By100(t *testing.T) {
	if testing.Short() || os.Getenv(collectionWorkloadOptIn) != "1" {
		t.Skipf("set %s=1 outside -short to run the 500 x 100 category-sync workload", collectionWorkloadOptIn)
	}

	ts, _, _, serverID := setupOwnerAndMember(t)
	categoryID := createTestCategory(t, ts, serverID, "workload-category")

	roleIDs := make([]string, 0, rbac.OverrideTargetLimit)
	for i := 0; i < rbac.OverrideTargetLimit; i++ {
		roleID := ts.CreateTestRole(t, serverID, "workload-role-"+uuid.NewString(), 1, 0)
		roleIDs = append(roleIDs, roleID)
		_, err := ts.DB.Exec(`INSERT INTO category_permission_overrides
			(id, category_id, target_type, target_id, allow, deny)
			VALUES ($1, $2, 'role', $3, $4, 0)`, uuid.NewString(), categoryID, roleID, int64(rbac.PermSendMessages))
		require.NoError(t, err)
	}

	rows, err := ts.DB.Query(`INSERT INTO channels (id, server_id, name, type, group_id, sync_permissions)
		SELECT gen_random_uuid(), $1, 'workload-child-' || n, 'text', $2, TRUE
		FROM generate_series(1, 500) AS n
		RETURNING id`, serverID, categoryID)
	require.NoError(t, err)
	childIDs := make([]string, 0, 500)
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		childIDs = append(childIDs, id)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	require.Len(t, childIDs, 500)

	// Seed a different complete projection so rollback has a meaningful state
	// to restore rather than merely undoing inserts.
	_, err = ts.DB.Exec(`INSERT INTO channel_permission_overrides
		(id, channel_id, target_type, target_id, allow, deny)
		SELECT gen_random_uuid(), child.id, 'role', role.id, $3, 0
		FROM unnest($1::uuid[]) AS child(id)
		CROSS JOIN unnest($2::uuid[]) AS role(id)`,
		pq.Array(childIDs), pq.Array(roleIDs), int64(rbac.PermViewTextChannels))
	require.NoError(t, err)

	ctx := collection.WithEnforcement(context.Background())
	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	// Keep fixture cleanup safe if any assertion below aborts before the explicit
	// rollback; this workload deliberately makes a large uncommitted rewrite.
	t.Cleanup(func() { _ = tx.Rollback() })
	started := time.Now()
	require.NoError(t, rbac.ReplaceCategoryOverridesForChannelsTx(ctx, tx, categoryID, childIDs, rbac.PermSendMessages))
	replacementDuration := time.Since(started)

	var replaced, projected int
	var projectedMin, projectedMax sql.NullInt64
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT COUNT(*),
		MIN(allow), MAX(allow), COUNT(*) FILTER (WHERE allow = $2)
		FROM channel_permission_overrides WHERE channel_id = ANY($1::uuid[])`,
		pq.Array(childIDs), int64(rbac.PermSendMessages),
	).Scan(&replaced, &projectedMin, &projectedMax, &projected))
	require.Equal(t, 50000, replaced)
	require.Equal(t, 50000, projected, "every replacement row carries the category projection")
	require.True(t, projectedMin.Valid)
	require.True(t, projectedMax.Valid)
	assert.Equal(t, int64(rbac.PermSendMessages), projectedMin.Int64)
	assert.Equal(t, int64(rbac.PermSendMessages), projectedMax.Int64)

	rollbackStarted := time.Now()
	require.NoError(t, tx.Rollback())
	rollbackDuration := time.Since(rollbackStarted)
	t.Logf("category sync workload: replacement=%s rollback=%s rows=%d", replacementDuration, rollbackDuration, replaced)

	var restored int
	var minAllow, maxAllow sql.NullInt64
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*), MIN(allow), MAX(allow)
		FROM channel_permission_overrides WHERE channel_id = ANY($1::uuid[])`, pq.Array(childIDs),
	).Scan(&restored, &minAllow, &maxAllow))
	assert.Equal(t, 50000, restored, "rollback restores every old child row")
	require.True(t, minAllow.Valid)
	require.True(t, maxAllow.Valid)
	assert.Equal(t, int64(rbac.PermViewTextChannels), minAllow.Int64)
	assert.Equal(t, int64(rbac.PermViewTextChannels), maxAllow.Int64)
}
