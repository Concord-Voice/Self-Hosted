//go:build integration

package expiration

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func TestMigration000282_BackfillAuthorGuard(t *testing.T) {
	db := testdb.AdminDB(t)
	upPath := filepath.Join("..", "..", "migrations", "000282_add_dm_expiration_backfill_author.up.sql")
	downPath := filepath.Join("..", "..", "migrations", "000282_add_dm_expiration_backfill_author.down.sql")
	upSQL, err := os.ReadFile(upPath) // #nosec G304 -- fixed relative migration path
	require.NoError(t, err)
	downSQL, err := os.ReadFile(downPath) // #nosec G304 -- fixed relative migration path
	require.NoError(t, err)

	// Re-apply up (idempotent).
	_, err = db.Exec(string(upSQL))
	require.NoError(t, err)

	var userID, convID string
	require.NoError(t, db.QueryRow(
		`INSERT INTO users (username, email, password_hash) VALUES ($1, $2, 'hash') RETURNING id`,
		"mig282-"+uuid.NewString()[:8], uuid.NewString()+"@example.com",
	).Scan(&userID))
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM dm_conversations WHERE id = $1`, convID)
		_, _ = db.Exec(`DELETE FROM users WHERE id = $1`, userID)
	})
	require.NoError(t, db.QueryRow(
		`INSERT INTO dm_conversations (is_group, is_personal, created_by, expiration_backfill_author_id) VALUES (false, false, $1, $1) RETURNING id`,
		userID,
	).Scan(&convID))

	// Guarded down refuses while a row carries expiration_backfill_author_id.
	_, err = db.Exec(string(downSQL))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expiration_backfill_author_id")

	// Clearing the marker allows clean down and re-up.
	_, err = db.Exec(`UPDATE dm_conversations SET expiration_backfill_author_id = NULL WHERE id = $1`, convID)
	require.NoError(t, err)
	_, err = db.Exec(string(downSQL))
	require.NoError(t, err)
	_, err = db.Exec(string(upSQL))
	require.NoError(t, err)
}

func TestStartConversationTransitionScoped_ResumeKeepsAuthorScope(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)

	actor := testdb.CreateUser(t, db).String()
	peer := testdb.CreateUser(t, db).String()
	var convID string
	require.NoError(t, db.QueryRow(
		`INSERT INTO dm_conversations (is_group, is_personal, created_by) VALUES (false, false, $1) RETURNING id`,
		actor,
	).Scan(&convID))
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM dm_conversations WHERE id = $1`, convID)
	})

	insertMsg := func(author string, pinned bool) string {
		var id string
		if pinned {
			require.NoError(t, db.QueryRow(
				`INSERT INTO dm_messages (conversation_id, user_id, content, type, key_version, pinned_at, pinned_by, expires_at)
				 VALUES ($1, $2, 'pin', 'user', 1, NOW(), $2, NOW() + INTERVAL '2 hours') RETURNING id`,
				convID, author,
			).Scan(&id))
			return id
		}
		require.NoError(t, db.QueryRow(
			`INSERT INTO dm_messages (conversation_id, user_id, content, type, key_version)
			 VALUES ($1, $2, 'msg', 'user', 1) RETURNING id`,
			convID, author,
		).Scan(&id))
		return id
	}
	actorMsg := insertMsg(actor, false)
	peerMsg := insertMsg(peer, false)
	peerFuturePin := insertMsg(peer, true)

	svc := NewService(db)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	window := 3600
	keepPins := false
	tr, err := svc.StartConversationTransitionScoped(ctx, tx, convID, Request{
		Mode: "set", WindowSeconds: &window, Retroactive: "apply", IncludePinned: &keepPins,
	}, &actor)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())

	// Stored marker records actor before ResumeConversation runs.
	var storedAuthor sql.NullString
	require.NoError(t, db.QueryRow(`SELECT expiration_backfill_author_id FROM dm_conversations WHERE id = $1`, convID).Scan(&storedAuthor))
	require.True(t, storedAuthor.Valid)
	assert.Equal(t, actor, storedAuthor.String)

	// Peer's future-stamped pin was moved into held_expires_at (I-KEEP).
	var peerPinExp, peerPinHeld sql.NullTime
	require.NoError(t, db.QueryRow(`SELECT expires_at, held_expires_at FROM dm_messages WHERE id = $1`, peerFuturePin).Scan(&peerPinExp, &peerPinHeld))
	assert.False(t, peerPinExp.Valid)
	assert.True(t, peerPinHeld.Valid)

	// ResumeConversation enforces the stored author scope and clears the marker when done.
	policy, err := svc.ResumeConversation(ctx, convID, tr.Current.Revision)
	require.NoError(t, err)
	assert.False(t, policy.BackfillPending)

	var actorExp, peerExp sql.NullTime
	require.NoError(t, db.QueryRow(`SELECT expires_at FROM dm_messages WHERE id = $1`, actorMsg).Scan(&actorExp))
	require.NoError(t, db.QueryRow(`SELECT expires_at FROM dm_messages WHERE id = $1`, peerMsg).Scan(&peerExp))
	assert.True(t, actorExp.Valid, "actor's row is stamped across resume")
	assert.False(t, peerExp.Valid, "peer's row stays unstamped across resume")

	require.NoError(t, db.QueryRow(`SELECT expiration_backfill_author_id FROM dm_conversations WHERE id = $1`, convID).Scan(&storedAuthor))
	assert.False(t, storedAuthor.Valid, "author marker clears once backfill finishes")

	// Switch K -> !K (include_pinned: true, new_only) scoped to actor:
	// peer's held stamp is cleared (I-HELD) without expiring the peer's pin.
	includePins := true
	tx2, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	tr2, err := svc.StartConversationTransitionScoped(ctx, tx2, convID, Request{
		Mode: "set", WindowSeconds: &window, Retroactive: "new_only", IncludePinned: &includePins,
	}, &actor)
	require.NoError(t, err)
	require.NoError(t, tx2.Commit())
	assert.Empty(t, tr2.DuePinnedIDs)

	require.NoError(t, db.QueryRow(`SELECT expires_at, held_expires_at FROM dm_messages WHERE id = $1`, peerFuturePin).Scan(&peerPinExp, &peerPinHeld))
	assert.False(t, peerPinExp.Valid, "peer's pin must not expire on actor's K -> !K transition")
	assert.False(t, peerPinHeld.Valid, "peer's held_expires_at must clear to preserve I-HELD")
}
