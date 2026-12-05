//go:build integration

package dmblock

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// Migration 000213 keeps a group admin's hard mute or hard deafen when the
// block reconciler removes a participant from a group that survives, and a
// later re-add puts it back.
func TestMigration000213_DMBlockReconciliationRetains(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	a, b, survivor := canonicalPair(dbtest.CreateUser(t, db), dbtest.CreateUser(t, db), dbtest.CreateUser(t, db))
	conversation, operation := uuid.New(), uuid.New()
	insertReconcileConversationFixture(t, db, conversation, a, b, survivor, operation)
	_, err := db.Exec(`UPDATE dm_participants SET server_muted = true WHERE conversation_id = $1 AND user_id = $2`, conversation, a)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE dm_participants SET server_muted = true, server_deafened = true WHERE conversation_id = $1 AND user_id = $2`, conversation, b)
	require.NoError(t, err)

	reconciler := New(db, nil)
	require.NoError(t, reconciler.reconcileConversation(context.Background(), conversation.String(),
		claimedObligation{a: a, b: b, removeA: true, removeB: true, operationID: operation}))

	var participants int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM dm_participants WHERE conversation_id = $1`, conversation).Scan(&participants))
	require.Equal(t, 1, participants, "the reconciler removes the blocked pair and keeps the group")

	muted, deafened, found := keptDMSanctionForTest(t, db, conversation, a)
	require.True(t, found, "the reconciler removal must keep the hard mute")
	assert.True(t, muted)
	assert.False(t, deafened)
	muted, deafened, found = keptDMSanctionForTest(t, db, conversation, b)
	require.True(t, found, "the reconciler removal must keep the hard deafen")
	assert.True(t, muted)
	assert.True(t, deafened)
	_, _, found = keptDMSanctionForTest(t, db, conversation, survivor)
	assert.False(t, found, "the unsanctioned survivor keeps no row")

	// The pair is no longer co-members, so a re-add of one of them is allowed.
	_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id, role) VALUES ($1, $2, 'member')`, conversation, a)
	require.NoError(t, err)
	require.NoError(t, db.QueryRow(
		`SELECT server_muted, server_deafened FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`,
		conversation, a).Scan(&muted, &deafened))
	assert.True(t, muted, "the re-added participant must still be hard-muted")
	assert.False(t, deafened)
	_, _, found = keptDMSanctionForTest(t, db, conversation, a)
	assert.False(t, found, "the re-add must consume the kept row")
	_, _, found = keptDMSanctionForTest(t, db, conversation, b)
	assert.True(t, found, "a participant who has not come back keeps the kept row")
}

// noBlobRetirer satisfies the empty-conversation path, which refuses to run
// without an attachment retirer. The fixture has no attachments.
type noBlobRetirer struct{}

func (noBlobRetirer) CaptureConversationBlobsTx(context.Context, *sql.Tx, string) ([]string, []AttachmentBlobRef, error) {
	return nil, nil, nil
}

func (noBlobRetirer) EnqueueBlobDeletes([]AttachmentBlobRef) {}

// When the reconciler removes the last participants it takes the
// empty-conversation path: it deletes the participant rows and then the
// conversation, in one transaction. Retain keeps the removed pair's sanctions
// for that moment, and the conversation delete cascades them away together
// with a kept row from an earlier departure.
func TestMigration000213_DMBlockEmptyConversationLeavesNoDepartedRows(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	a, b, departed := canonicalPair(dbtest.CreateUser(t, db), dbtest.CreateUser(t, db), dbtest.CreateUser(t, db))
	conversation, operation := uuid.New(), uuid.New()
	_, err := db.Exec(`INSERT INTO dm_conversations (id, is_group, is_personal, created_by) VALUES ($1, true, false, $2)`, conversation, a)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id, server_muted, server_deafened)
		VALUES ($1, $2, true, false), ($1, $3, true, true), ($1, $4, true, false)`, conversation, a, b, departed)
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, conversation, departed)
	require.NoError(t, err)
	_, _, found := keptDMSanctionForTest(t, db, conversation, departed)
	require.True(t, found, "precondition: a kept row for the conversation")
	_, err = db.Exec(`INSERT INTO dm_block_reconciliations (user_a_id, user_b_id, operation_id, remove_a, remove_b)
		VALUES ($1, $2, $3, true, true)`, a, b, operation)
	require.NoError(t, err)

	reconciler := New(db, nil)
	reconciler.SetPurgeEngine(noBlobRetirer{})
	require.NoError(t, reconciler.reconcileConversation(context.Background(), conversation.String(),
		claimedObligation{a: a, b: b, removeA: true, removeB: true, operationID: operation}))

	var conversations, kept int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM dm_conversations WHERE id = $1`, conversation).Scan(&conversations))
	require.Zero(t, conversations, "the reconciler deletes the emptied conversation")
	require.NoError(t, db.QueryRow(
		`SELECT count(*) FROM departed_dm_participant_sanctions WHERE conversation_id = $1`, conversation).Scan(&kept))
	assert.Zero(t, kept, "the emptied conversation must leave no kept row")
}

func keptDMSanctionForTest(t *testing.T, db *sql.DB, conversation, user uuid.UUID) (muted, deafened, found bool) {
	t.Helper()
	err := db.QueryRow(
		`SELECT server_muted, server_deafened FROM departed_dm_participant_sanctions WHERE conversation_id = $1 AND user_id = $2`,
		conversation, user).Scan(&muted, &deafened)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, false
	}
	require.NoError(t, err)
	return muted, deafened, true
}
