//go:build integration

package dm_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmblock"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000212 keeps a group admin's hard mute or hard deafen across a gap
// in group membership. These tests drive the real hard-mute, hard-deafen,
// leave, remove and re-add routes, then read the live dm_participants row.
// Without the 000212 triggers the re-added row has both flags false.

func requireDMSanctionWrite(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.True(t, w.Code >= 200 && w.Code < 300, "status %d: %s", w.Code, w.Body.String())
}

// liveDMSanction reads the flags on the live participant row. The row must exist.
func liveDMSanction(t *testing.T, ts *testhelpers.TestServer, convID, userID string) (muted, deafened bool) {
	t.Helper()
	require.NoError(t, ts.DB.QueryRow(
		`SELECT server_muted, server_deafened FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`,
		convID, userID).Scan(&muted, &deafened))
	return muted, deafened
}

// keptDMSanction reads the row 000212 keeps while the user is not a participant.
func keptDMSanction(t *testing.T, ts *testhelpers.TestServer, convID, userID string) (muted, deafened, found bool) {
	t.Helper()
	err := ts.DB.QueryRow(
		`SELECT server_muted, server_deafened FROM departed_dm_participant_sanctions WHERE conversation_id = $1 AND user_id = $2`,
		convID, userID).Scan(&muted, &deafened)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, false
	}
	require.NoError(t, err)
	return muted, deafened, true
}

func requireNotParticipant(t *testing.T, ts *testhelpers.TestServer, convID, userID string) {
	t.Helper()
	var n int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT count(*) FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, convID, userID).Scan(&n))
	require.Zero(t, n, "the participant row must be gone")
}

// deliverRemovalEjections runs the reconciler's voice-ejection drain, so the
// removal's pending ejection no longer holds back a re-add.
func deliverRemovalEjections(t *testing.T, ts *testhelpers.TestServer, convID string) {
	t.Helper()
	reconciler := dmblock.New(ts.DB, nil)
	reconciler.SetVoiceEject(func(context.Context, string, uuid.UUID) error { return nil })
	_, err := reconciler.ReconcileDue(context.Background(), 10)
	require.NoError(t, err)
	var pending int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT count(*) FROM dm_block_voice_ejections WHERE conversation_id = $1`, convID).Scan(&pending))
	require.Zero(t, pending, "every removal ejection must be delivered before the re-add")
}

func readdGroupMember(t *testing.T, ts *testhelpers.TestServer, convID string, admin testhelpers.TestUser, userID string) *httptest.ResponseRecorder {
	t.Helper()
	return ts.DoRequest(http.MethodPost, pathDMConversationsPrefix+convID+pathMembers,
		map[string]interface{}{"user_id": userID}, testhelpers.AuthHeaders(admin.AccessToken))
}

// A hard-muted participant who leaves, and a hard-deafened participant whom the
// admin removes, both get their sanction back when the admin re-adds them.
func TestMigration000212_GroupDMHardMuteSurvivesLeaveAndRemoval(t *testing.T) {
	ts := setupTS(t)
	admin := ts.CreateTestUser(t, "rsdmadmin")
	bystander := ts.CreateTestUser(t, "rsdmbystander")
	leaver := ts.CreateTestUser(t, "rsdmleaver")
	removed := ts.CreateTestUser(t, "rsdmremoved")
	convID := createTestGroup(t, ts, admin, bystander, leaver, removed)
	adminAuth := testhelpers.AuthHeaders(admin.AccessToken)

	requireDMSanctionWrite(t, ts.DoRequest(http.MethodPost,
		pathDMConversationsPrefix+convID+pathVoiceSlash+leaver.ID+pathMute, nil, adminAuth))
	requireDMSanctionWrite(t, ts.DoRequest(http.MethodPost,
		pathDMConversationsPrefix+convID+pathVoiceSlash+removed.ID+pathDeafen, nil, adminAuth))

	w := ts.DoRequest(http.MethodDelete, pathDMConversationsPrefix+convID+pathMembersSlash+leaver.ID, nil,
		testhelpers.AuthHeaders(leaver.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = ts.DoRequest(http.MethodDelete, pathDMConversationsPrefix+convID+pathMembersSlash+removed.ID, nil, adminAuth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	requireNotParticipant(t, ts, convID, leaver.ID)
	requireNotParticipant(t, ts, convID, removed.ID)
	keptMuted, keptDeafened, found := keptDMSanction(t, ts, convID, leaver.ID)
	require.True(t, found, "the self-leave must keep the hard mute")
	assert.True(t, keptMuted)
	assert.False(t, keptDeafened)
	keptMuted, keptDeafened, found = keptDMSanction(t, ts, convID, removed.ID)
	require.True(t, found, "the admin removal must keep the hard deafen")
	assert.True(t, keptMuted)
	assert.True(t, keptDeafened)

	deliverRemovalEjections(t, ts, convID)
	for _, userID := range []string{leaver.ID, removed.ID} {
		w = readdGroupMember(t, ts, convID, admin, userID)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}

	muted, deafened := liveDMSanction(t, ts, convID, leaver.ID)
	assert.True(t, muted, "the re-added participant must still be hard-muted")
	assert.False(t, deafened, "a mute must not become a deafen")
	muted, deafened = liveDMSanction(t, ts, convID, removed.ID)
	assert.True(t, muted, "a hard deafen implies a mute after the re-add")
	assert.True(t, deafened, "the re-added participant must still be hard-deafened")
	muted, deafened = liveDMSanction(t, ts, convID, bystander.ID)
	assert.False(t, muted, "an unsanctioned participant stays unmuted")
	assert.False(t, deafened)

	var kept int
	require.NoError(t, ts.DB.QueryRow(
		`SELECT count(*) FROM departed_dm_participant_sanctions WHERE conversation_id = $1`, convID).Scan(&kept))
	assert.Zero(t, kept, "each re-add must consume its kept row")
}

// A re-add that a block forbids leaves the kept sanction in place for a later
// re-add. The handler refuses it before any INSERT (403), and a raw INSERT that
// skips the handler is refused by 000146's database guard (23514), which rolls
// back the whole statement, restore's DELETE included. The trigger name order
// that runs the guard first is pinned by TestMigration000212_UpDownUp.
func TestMigration000212_BlockedReAddKeepsSanction(t *testing.T) {
	ts := setupTS(t)
	admin := ts.CreateTestUser(t, "rsdmblkadmin")
	blocker := ts.CreateTestUser(t, "rsdmblkblocker")
	leaver := ts.CreateTestUser(t, "rsdmblkleaver")
	convID := createTestGroup(t, ts, admin, blocker, leaver)

	requireDMSanctionWrite(t, ts.DoRequest(http.MethodPost,
		pathDMConversationsPrefix+convID+pathVoiceSlash+leaver.ID+pathMute, nil, testhelpers.AuthHeaders(admin.AccessToken)))
	w := ts.DoRequest(http.MethodDelete, pathDMConversationsPrefix+convID+pathMembersSlash+leaver.ID, nil,
		testhelpers.AuthHeaders(leaver.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	deliverRemovalEjections(t, ts, convID)

	tx, err := ts.DB.Begin()
	require.NoError(t, err)
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			t.Errorf("rollback block setup: %v", rbErr)
		}
	}()
	require.NoError(t, dmblock.RecordBlockTx(context.Background(), tx, blocker.ID, leaver.ID, uuid.NewString()))
	// The blocked friendship is what 000146's guard reads. It must be written in
	// the transaction that records the reconciliation evidence.
	_, err = tx.Exec(`INSERT INTO friendships (requester_id, addressee_id, status) VALUES ($1, $2, 'blocked')`,
		blocker.ID, leaver.ID)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())

	w = readdGroupMember(t, ts, convID, admin, leaver.ID)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	requireNotParticipant(t, ts, convID, leaver.ID)
	keptMuted, _, found := keptDMSanction(t, ts, convID, leaver.ID)
	require.True(t, found, "a refused re-add must not consume the kept row")
	assert.True(t, keptMuted)

	_, err = ts.DB.Exec(`INSERT INTO dm_participants (conversation_id, user_id, role) VALUES ($1, $2, 'member')`,
		convID, leaver.ID)
	var pqErr *pq.Error
	require.ErrorAs(t, err, &pqErr, "the database guard must refuse a blocked participant")
	assert.Equal(t, pq.ErrorCode("23514"), pqErr.Code)
	requireNotParticipant(t, ts, convID, leaver.ID)
	keptMuted, _, found = keptDMSanction(t, ts, convID, leaver.ID)
	require.True(t, found, "a refused raw INSERT must not consume the kept row")
	assert.True(t, keptMuted)
}
