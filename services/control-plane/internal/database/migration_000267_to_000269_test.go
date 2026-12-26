package database_test

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sortUUIDPair(a, b uuid.UUID) (uuid.UUID, uuid.UUID) {
	if strings.Compare(a.String(), b.String()) < 0 {
		return a, b
	}
	return b, a
}

func seedBlockedFriendship(t *testing.T, db *sql.DB, requester, addressee uuid.UUID, createdAt time.Time) uuid.UUID {
	t.Helper()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer migrationRollback(t, tx)

	userA, userB := sortUUIDPair(requester, addressee)
	_, err = tx.Exec(`
		INSERT INTO dm_block_reconciliations (user_a_id, user_b_id, operation_id, remove_a, remove_b)
		VALUES ($1, $2, $3, TRUE, TRUE)
		ON CONFLICT (user_a_id, user_b_id) DO UPDATE
		SET operation_id = EXCLUDED.operation_id,
		    remove_a = EXCLUDED.remove_a,
		    remove_b = EXCLUDED.remove_b
	`, userA, userB, uuid.New())
	require.NoError(t, err)

	var id uuid.UUID
	err = tx.QueryRow(`
		INSERT INTO friendships (requester_id, addressee_id, status, created_at, updated_at)
		VALUES ($1, $2, 'blocked', $3, $3)
		RETURNING id
	`, requester, addressee, createdAt).Scan(&id)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	return id
}

func TestMigration000267To000269_DedupeAndUniqueIndexes(t *testing.T) {
	db, cleanup := setupOwnerDB(t)
	defer cleanup()

	up267 := migrationReadFile(t, "../../migrations/000267_dedupe_friendships_and_personal_threads.up.sql")
	down267 := migrationReadFile(t, "../../migrations/000267_dedupe_friendships_and_personal_threads.down.sql")
	up268 := migrationReadFile(t, "../../migrations/000268_idx_friendships_canonical_pair.up.sql")
	down268 := migrationReadFile(t, "../../migrations/000268_idx_friendships_canonical_pair.down.sql")
	up269 := migrationReadFile(t, "../../migrations/000269_idx_dm_conversations_one_personal_per_user.up.sql")
	down269 := migrationReadFile(t, "../../migrations/000269_idx_dm_conversations_one_personal_per_user.down.sql")

	// Indexes must exist after full migration up.
	var pairIdxExists, personalIdxExists bool
	require.NoError(t, db.QueryRow(`SELECT to_regclass('public.idx_friendships_canonical_pair') IS NOT NULL`).Scan(&pairIdxExists))
	require.NoError(t, db.QueryRow(`SELECT to_regclass('public.idx_dm_conversations_one_personal_per_user') IS NOT NULL`).Scan(&personalIdxExists))
	require.True(t, pairIdxExists, "idx_friendships_canonical_pair must exist")
	require.True(t, personalIdxExists, "idx_dm_conversations_one_personal_per_user must exist")

	// Verify unique indexes reject duplicates.
	u1, u2 := uuid.New(), uuid.New()
	_, err := db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, 'm267_u1', 'm267_u1@example.com', 'h'), ($2, 'm267_u2', 'm267_u2@example.com', 'h')`, u1, u2)
	require.NoError(t, err)

	_, err = db.Exec(`INSERT INTO friendships (requester_id, addressee_id, status) VALUES ($1, $2, 'pending')`, u1, u2)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO friendships (requester_id, addressee_id, status) VALUES ($1, $2, 'pending')`, u2, u1)
	require.Error(t, err)
	var pqErr *pq.Error
	require.True(t, errors.As(err, &pqErr))
	assert.Equal(t, "23505", string(pqErr.Code))
	assert.Equal(t, "idx_friendships_canonical_pair", pqErr.Constraint)

	_, err = db.Exec(`INSERT INTO dm_conversations (id, is_group, is_personal, created_by) VALUES ($1, FALSE, TRUE, $2)`, uuid.New(), u1)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_conversations (id, is_group, is_personal, created_by) VALUES ($1, FALSE, TRUE, $2)`, uuid.New(), u1)
	require.Error(t, err)
	pqErr = nil
	require.True(t, errors.As(err, &pqErr))
	assert.Equal(t, "23505", string(pqErr.Code))
	assert.Equal(t, "idx_dm_conversations_one_personal_per_user", pqErr.Constraint)

	// Multiple non-personal conversations for the same user remain allowed.
	_, err = db.Exec(`INSERT INTO dm_conversations (id, is_group, is_personal, created_by) VALUES ($1, FALSE, FALSE, $2), ($3, FALSE, FALSE, $2)`, uuid.New(), u1, uuid.New())
	require.NoError(t, err)

	// Clean up seeded rows, drop indexes concurrently (outside tx), seed duplicates, and re-run 000267-000269.
	_, err = db.Exec(`DELETE FROM friendships WHERE requester_id IN ($1, $2)`, u1, u2)
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM dm_conversations WHERE created_by = $1`, u1)
	require.NoError(t, err)

	_, err = db.Exec(down269)
	require.NoError(t, err)
	_, err = db.Exec(down268)
	require.NoError(t, err)

	// Seed duplicate personal threads with messages attached to both.
	tOld := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	tNew := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	oldPersonal, newPersonal := uuid.New(), uuid.New()
	_, err = db.Exec(`
		INSERT INTO dm_conversations (id, is_group, is_personal, name, created_by, created_at, updated_at)
		VALUES ($1, FALSE, TRUE, 'Personal Thread', $3, $4, $4),
		       ($2, FALSE, TRUE, 'Personal Thread', $3, $5, $5)
	`, oldPersonal, newPersonal, u1, tOld, tNew)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO dm_messages (id, conversation_id, user_id, content, key_version)
		VALUES ($1, $2, $4, 'old', 1), ($3, $5, $4, 'new', 1)
	`, uuid.New(), oldPersonal, uuid.New(), u1, newPersonal)
	require.NoError(t, err)

	// Seed mirrored friendship pairs covering every precedence rule.
	a, b, c, d, e, f, g, h := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, uid := range []uuid.UUID{a, b, c, d, e, f, g, h} {
		uname := "m267_" + uid.String()[:8]
		_, err = db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, 'h')`, uid, uname, uname+"@example.com")
		require.NoError(t, err)
	}

	// 1. blocked (newer, b->a) beats accepted (older, a->b); blocker direction preserved.
	var abAccepted uuid.UUID
	require.NoError(t, db.QueryRow(`INSERT INTO friendships (requester_id, addressee_id, status, created_at) VALUES ($1, $2, 'accepted', $3) RETURNING id`, a, b, tOld).Scan(&abAccepted))
	baBlocked := seedBlockedFriendship(t, db, b, a, tNew)

	// 2. blocked (newer, d->c) beats pending (older, c->d).
	var cdPending uuid.UUID
	require.NoError(t, db.QueryRow(`INSERT INTO friendships (requester_id, addressee_id, status, created_at) VALUES ($1, $2, 'pending', $3) RETURNING id`, c, d, tOld).Scan(&cdPending))
	dcBlocked := seedBlockedFriendship(t, db, d, c, tNew)

	// 3. accepted (newer, f->e) beats pending (older, e->f).
	var efPending, feAccepted uuid.UUID
	require.NoError(t, db.QueryRow(`INSERT INTO friendships (requester_id, addressee_id, status, created_at) VALUES ($1, $2, 'pending', $3) RETURNING id`, e, f, tOld).Scan(&efPending))
	require.NoError(t, db.QueryRow(`INSERT INTO friendships (requester_id, addressee_id, status, created_at) VALUES ($1, $2, 'accepted', $3) RETURNING id`, f, e, tNew).Scan(&feAccepted))

	// 4. pending vs pending keeps oldest (g->h).
	var ghOld, hgNew uuid.UUID
	require.NoError(t, db.QueryRow(`INSERT INTO friendships (requester_id, addressee_id, status, created_at) VALUES ($1, $2, 'pending', $3) RETURNING id`, g, h, tOld).Scan(&ghOld))
	require.NoError(t, db.QueryRow(`INSERT INTO friendships (requester_id, addressee_id, status, created_at) VALUES ($1, $2, 'pending', $3) RETURNING id`, h, g, tNew).Scan(&hgNew))

	// 5. blocked vs blocked keeps oldest without firing INSERT/UPDATE triggers.
	aBlockedOld := seedBlockedFriendship(t, db, a, c, tOld)
	_ = seedBlockedFriendship(t, db, c, a, tNew)

	// Apply 000267 up, then 000268 up and 000269 up (concurrent indexes outside tx).
	_, err = db.Exec(up267)
	require.NoError(t, err)
	_, err = db.Exec(up268)
	require.NoError(t, err)
	_, err = db.Exec(up269)
	require.NoError(t, err)

	// Personal thread assertions: oldest stays personal, newer cleared but NOT deleted, messages intact.
	var oldIsPersonal, newIsPersonal bool
	require.NoError(t, db.QueryRow(`SELECT is_personal FROM dm_conversations WHERE id = $1`, oldPersonal).Scan(&oldIsPersonal))
	require.NoError(t, db.QueryRow(`SELECT is_personal FROM dm_conversations WHERE id = $1`, newPersonal).Scan(&newIsPersonal))
	assert.True(t, oldIsPersonal)
	assert.False(t, newIsPersonal)

	var msgCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM dm_messages WHERE conversation_id IN ($1, $2)`, oldPersonal, newPersonal).Scan(&msgCount))
	assert.Equal(t, 2, msgCount)

	// Friendship assertions: exact survivor ID and direction.
	assertSurvivor := func(left, right, wantID, wantRequester uuid.UUID, wantStatus string) {
		t.Helper()
		var gotID, gotReq uuid.UUID
		var gotStatus string
		var cnt int
		require.NoError(t, db.QueryRow(`
			SELECT COUNT(*) FROM friendships
			WHERE (requester_id = $1 AND addressee_id = $2)
			   OR (requester_id = $2 AND addressee_id = $1)
		`, left, right).Scan(&cnt))
		assert.Equal(t, 1, cnt)
		require.NoError(t, db.QueryRow(`
			SELECT id, requester_id, status FROM friendships
			WHERE (requester_id = $1 AND addressee_id = $2)
			   OR (requester_id = $2 AND addressee_id = $1)
		`, left, right).Scan(&gotID, &gotReq, &gotStatus))
		assert.Equal(t, wantID, gotID)
		assert.Equal(t, wantRequester, gotReq)
		assert.Equal(t, wantStatus, gotStatus)
	}

	assertSurvivor(a, b, baBlocked, b, "blocked")
	assertSurvivor(c, d, dcBlocked, d, "blocked")
	assertSurvivor(e, f, feAccepted, f, "accepted")
	assertSurvivor(g, h, ghOld, g, "pending")
	assertSurvivor(a, c, aBlockedOld, a, "blocked")

	// Down migration 000267 is an intentional no-op and must succeed.
	_, err = db.Exec(down267)
	require.NoError(t, err)
}
