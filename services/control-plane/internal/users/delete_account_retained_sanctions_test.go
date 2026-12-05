//go:build integration

package users

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000213 keeps a departed member's server mute or deafen in
// departed_server_member_sanctions and departed_dm_participant_sanctions.
// Account erasure reaches flagged membership rows only through cascades. The
// 000213 retain triggers must skip those cascades, or the kept-row insert fails
// its own foreign key and aborts the erasure.

func sanctionSeedServer(t *testing.T, db *sql.DB, owner uuid.UUID) uuid.UUID {
	t.Helper()
	serverID := uuid.New()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'retained-sanctions', $2)`, serverID, owner)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2)`, serverID, owner)
	require.NoError(t, err)
	return serverID
}

func sanctionSeedMutedMember(t *testing.T, db *sql.DB, serverID, userID uuid.UUID) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO server_members (server_id, user_id, server_muted, server_deafened) VALUES ($1, $2, true, true)`, serverID, userID)
	require.NoError(t, err)
}

func sanctionSeedKeptMember(t *testing.T, db *sql.DB, serverID, userID uuid.UUID) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO departed_server_member_sanctions (server_id, user_id, server_muted, server_deafened) VALUES ($1, $2, true, false)`, serverID, userID)
	require.NoError(t, err)
}

// sanctionSeedGroup creates a group DM that creator made. The muted user joins
// with a hard mute on its live participant row, and the others join unmuted.
func sanctionSeedGroup(t *testing.T, db *sql.DB, creator uuid.UUID, muted uuid.UUID, others ...uuid.UUID) uuid.UUID {
	t.Helper()
	conversationID := uuid.New()
	_, err := db.Exec(`INSERT INTO dm_conversations (id, is_group, is_personal, created_by) VALUES ($1, TRUE, FALSE, $2)`, conversationID, creator)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id, role) VALUES ($1, $2, 'admin')`, conversationID, creator)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id, server_muted) VALUES ($1, $2, true)`, conversationID, muted)
	require.NoError(t, err)
	for _, other := range others {
		_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`, conversationID, other)
		require.NoError(t, err)
	}
	return conversationID
}

func sanctionSeedKeptParticipant(t *testing.T, db *sql.DB, conversationID, userID uuid.UUID) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO departed_dm_participant_sanctions (conversation_id, user_id, server_muted, server_deafened) VALUES ($1, $2, true, true)`, conversationID, userID)
	require.NoError(t, err)
}

func sanctionCount(t *testing.T, db *sql.DB, query string, arg uuid.UUID) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(query, arg).Scan(&n))
	return n
}

// Erasing a muted member, with live and kept sanctions in servers and groups
// it does not own, succeeds and leaves no kept row for that user.
func TestMigration000213_ErasureOfMutedMemberSucceeds(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased, other := testdb.CreateUser(t, db), testdb.CreateUser(t, db), testdb.CreateUser(t, db)

	liveServer := sanctionSeedServer(t, db, owner)
	sanctionSeedMutedMember(t, db, liveServer, erased)
	keptServer := sanctionSeedServer(t, db, owner)
	sanctionSeedKeptMember(t, db, keptServer, erased)
	liveGroup := sanctionSeedGroup(t, db, owner, erased, other)
	keptGroup := sanctionSeedGroup(t, db, owner, other)
	sanctionSeedKeptParticipant(t, db, keptGroup, erased)

	service := NewAccountService(db, logger.New("test"))
	require.NoError(t, service.DeleteAccountForTest(
		testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String()))

	assert.Zero(t, countUsers(t, db, erased))
	assert.Zero(t, sanctionCount(t, db, `SELECT count(*) FROM departed_server_member_sanctions WHERE user_id = $1`, erased),
		"erasure must leave no kept server sanction for the erased user")
	assert.Zero(t, sanctionCount(t, db, `SELECT count(*) FROM departed_dm_participant_sanctions WHERE user_id = $1`, erased),
		"erasure must leave no kept group sanction for the erased user")
	assert.Equal(t, 1, countConversation(t, db, liveGroup), "a group the erased user did not create survives")
	assert.Equal(t, 1, sanctionCount(t, db, `SELECT count(*) FROM servers WHERE id = $1`, liveServer),
		"a server the erased user did not own survives")
	muted, _ := sanctionParticipantFlags(t, db, keptGroup, other)
	assert.True(t, muted, "another participant's live sanction is untouched")
}

// Erasing an owner deletes its servers and the groups it created. Their muted
// members and kept rows go with them, the erasure succeeds and the other
// users survive.
func TestMigration000213_ErasureOfOwnerCascadesMutedOtherMember(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, muted, departed := testdb.CreateUser(t, db), testdb.CreateUser(t, db), testdb.CreateUser(t, db)

	serverID := sanctionSeedServer(t, db, owner)
	sanctionSeedMutedMember(t, db, serverID, muted)
	sanctionSeedKeptMember(t, db, serverID, departed)
	groupID := sanctionSeedGroup(t, db, owner, muted)
	sanctionSeedKeptParticipant(t, db, groupID, departed)

	service := NewAccountService(db, logger.New("test"))
	require.NoError(t, service.DeleteAccountForTest(
		testdb.ActorContext(context.Background(), t, db, owner.String()), owner.String()))

	assert.Zero(t, countUsers(t, db, owner))
	assert.Equal(t, 1, countUsers(t, db, muted), "a muted member of the owner's server survives")
	assert.Equal(t, 1, countUsers(t, db, departed), "a departed member of the owner's server survives")
	assert.Zero(t, sanctionCount(t, db, `SELECT count(*) FROM servers WHERE id = $1`, serverID))
	assert.Zero(t, countConversation(t, db, groupID))
	assert.Zero(t, sanctionCount(t, db, `SELECT count(*) FROM departed_server_member_sanctions WHERE server_id = $1`, serverID),
		"the owner's server keeps no sanction rows after erasure")
	assert.Zero(t, sanctionCount(t, db, `SELECT count(*) FROM departed_dm_participant_sanctions WHERE conversation_id = $1`, groupID),
		"the owner's group keeps no sanction rows after erasure")
	assert.Zero(t, sanctionCount(t, db, `SELECT count(*) FROM departed_server_member_sanctions WHERE user_id = $1`, muted),
		"the cascade must not keep the surviving member's server mute")
	assert.Zero(t, sanctionCount(t, db, `SELECT count(*) FROM departed_dm_participant_sanctions WHERE user_id = $1`, muted),
		"the cascade must not keep the surviving member's group mute")
}

func sanctionParticipantFlags(t *testing.T, db *sql.DB, conversationID, userID uuid.UUID) (muted, deafened bool) {
	t.Helper()
	require.NoError(t, db.QueryRow(
		`SELECT server_muted, server_deafened FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`,
		conversationID, userID).Scan(&muted, &deafened))
	return muted, deafened
}
