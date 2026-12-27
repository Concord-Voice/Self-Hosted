package erasurehistory_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func resolveHistoryContexts(t *testing.T, db *sql.DB, subject uuid.UUID) erasurehistory.Snapshot {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, tx.Rollback()) })
	snapshot, err := erasurehistory.ResolveContexts(context.Background(), tx, subject)
	require.NoError(t, err)
	return snapshot
}

func contextByID(t *testing.T, snapshot erasurehistory.Snapshot, id uuid.UUID) erasurehistory.Context {
	t.Helper()
	for _, item := range snapshot.Contexts {
		if item.ID == id {
			return item
		}
	}
	t.Fatalf("context %s absent from snapshot", id)
	return erasurehistory.Context{}
}

func insertHistoryDM(t *testing.T, db *sql.DB, creator uuid.UUID, group, personal bool, members ...uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.New()
	_, err := db.Exec(`INSERT INTO dm_conversations (id, is_group, is_personal, created_by) VALUES ($1, $2, $3, $4)`, id, group, personal, creator)
	require.NoError(t, err)
	for _, member := range members {
		_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`, id, member)
		require.NoError(t, err)
	}
	return id
}

func TestResolveContexts_OwnedServerRequiresCompletedTransfer(t *testing.T) {
	for _, tc := range []struct {
		name            string
		pendingTransfer bool
		completed       bool
		wantBlocker     string
	}{
		{name: "populated owner needs transfer", wantBlocker: "transfer-required"},
		{name: "pending transfer is not completion", pendingTransfer: true, wantBlocker: "transfer-pending"},
		{name: "actual completed ownership transfer survives", completed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := dbtest.SetupTestDB(t)
			subject := dbtest.CreateUser(t, db)
			peer := dbtest.CreateUser(t, db)
			serverID := uuid.New()
			_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'history context', $2)`, serverID, subject)
			require.NoError(t, err)
			_, err = db.Exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2), ($1, $3)`, serverID, subject, peer)
			require.NoError(t, err)
			if tc.pendingTransfer {
				_, err = db.Exec(`INSERT INTO ownership_transfers (server_id, from_user_id, to_user_id, status, expires_at) VALUES ($1, $2, $3, 'pending', NOW() + INTERVAL '1 hour')`, serverID, subject, peer)
				require.NoError(t, err)
			}
			if tc.completed {
				_, err = db.Exec(`UPDATE servers SET owner_id = $2 WHERE id = $1`, serverID, peer)
				require.NoError(t, err)
			}

			snapshot := resolveHistoryContexts(t, db, subject)
			item := contextByID(t, snapshot, serverID)
			if tc.completed {
				assert.Equal(t, "survive", item.Effect)
				assert.NotContains(t, snapshot.Blockers, "transfer-required")
				return
			}
			assert.Equal(t, "transfer", item.Effect)
			assert.Contains(t, snapshot.Blockers, tc.wantBlocker)
		})
	}
}

func TestResolveContexts_DMSurvivorsAndPrivateRetirementAreScoped(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	subject := dbtest.CreateUser(t, db)
	peer := dbtest.CreateUser(t, db)
	other := dbtest.CreateUser(t, db)

	privateID := insertHistoryDM(t, db, subject, false, true, subject)
	oneToOneID := insertHistoryDM(t, db, subject, false, false, subject, peer)
	groupID := insertHistoryDM(t, db, subject, true, false, subject, peer, other)

	snapshot := resolveHistoryContexts(t, db, subject)
	private := contextByID(t, snapshot, privateID)
	assert.Equal(t, "retire", private.Effect)
	assert.True(t, private.Personal)
	assert.Equal(t, []uuid.UUID{subject}, private.Members)

	oneToOne := contextByID(t, snapshot, oneToOneID)
	assert.Equal(t, "survive", oneToOne.Effect)
	assert.False(t, oneToOne.Personal)
	assert.True(t, oneToOne.ThirdPartyState)

	group := contextByID(t, snapshot, groupID)
	assert.Equal(t, "survive", group.Effect)
	assert.True(t, group.Group)
	assert.ElementsMatch(t, []uuid.UUID{subject, peer, other}, group.Members)
	for i := 1; i < len(group.Members); i++ {
		assert.LessOrEqual(t, group.Members[i-1].String(), group.Members[i].String(), "member snapshots are canonical")
	}
}

func TestResolveContexts_SelectsLinkedVoiceWithChannelHistory(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	subject := dbtest.CreateUser(t, db)
	owner := dbtest.CreateUser(t, db)
	serverID := uuid.New()
	chatID := uuid.New()
	voiceID := uuid.New()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'linked history', $2)`, serverID, owner)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2), ($1, $3)`, serverID, owner, subject)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'voice', 'voice')`, voiceID, serverID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id) VALUES ($1, $2, 'chat', 'text', $3)`, chatID, serverID, voiceID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO messages (channel_id, user_id, content, key_version) VALUES ($1, $2, 'subject history', 1)`, chatID, subject)
	require.NoError(t, err)

	snapshot := resolveHistoryContexts(t, db, subject)
	chat := contextByID(t, snapshot, chatID)
	voice := contextByID(t, snapshot, voiceID)
	assert.Equal(t, "channel", chat.Kind)
	assert.Equal(t, voiceID, chat.LinkedVoiceChannelID)
	assert.Equal(t, "survive", voice.Effect)
	assert.ElementsMatch(t, []uuid.UUID{owner, subject}, voice.Members)
}
