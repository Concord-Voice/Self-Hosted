package websocket

import (
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// queueCustomTextErasure marks the sender as the erasure request does: the
// account is disabled and its job row exists until the final delete.
func queueCustomTextErasure(t *testing.T, db *sql.DB, senderID uuid.UUID) {
	t.Helper()
	_, err := db.Exec(`
		UPDATE users SET disabled = TRUE, disabled_reason = 'account_erasure', disabled_at = NOW()
		WHERE id = $1`, senderID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO account_erasure_jobs (user_id) VALUES ($1)`, senderID)
	require.NoError(t, err)
}

// A viewer who joins a shared server after the erasure was queued is not in
// the stored audience, so the erasure clears never reach it. The snapshot
// must not hand it the erased account's Custom Status in the first place.
func TestCustomTextCandidates_ErasureQueuedSenderIsAbsent(t *testing.T) {
	hub, db := setupCustomTextHub(t)
	viewer := insertCTUser(t, db, "cterasurecandviewer")
	sender := insertCTUser(t, db, "cterasurecandsender")
	setCustomText(t, db, sender, 2, "erased soon", "")
	queueCustomTextErasure(t, db, sender)
	shareServer(t, db, sender, sender, viewer)

	candidates, err := hub.customTextCandidates(context.Background(), viewer)

	require.NoError(t, err)
	assert.NotContains(t, candidates, sender)
}

// The final per-sender read refuses on its own, so a sender that was a
// candidate before its erasure was queued is still not delivered.
func TestReadCustomTextSnapshotCandidate_ErasureQueuedSenderIsRefused(t *testing.T) {
	hub, db := setupCustomTextHub(t)
	viewer := insertCTUser(t, db, "cterasurereadviewer")
	sender := insertCTUser(t, db, "cterasurereadsender")
	setCustomText(t, db, sender, 2, "erased soon", "")
	shareServer(t, db, sender, sender, viewer)

	read := func() bool {
		tx, err := db.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		payload, authorized, err := hub.readCustomTextSnapshotCandidate(context.Background(), tx, viewer, sender)
		require.NoError(t, err)
		if authorized {
			require.NotNil(t, payload)
		}
		return authorized
	}
	require.True(t, read(), "positive control: a server peer at the servers tier is authorized")

	queueCustomTextErasure(t, db, sender)

	assert.False(t, read())
}

// End to end: a viewer connecting after the erasure was queued gets no frame.
func TestSendCustomTextSnapshot_ErasureQueuedSenderNotSent(t *testing.T) {
	hub, db := setupCustomTextHub(t)
	viewer := insertCTUser(t, db, "cterasuresnapviewer")
	sender := insertCTUser(t, db, "cterasuresnapsender")
	setCustomText(t, db, sender, 2, "erased soon", "")
	queueCustomTextErasure(t, db, sender)
	shareServer(t, db, sender, sender, viewer)

	viewerClient := connectClient(hub, viewer)
	require.NoError(t, hub.sendCustomTextSnapshot(context.Background(), viewerClient))

	assertNoMessage(t, viewerClient)
}
