package users_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurehistory"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func countHistoryRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(query, args...).Scan(&n))
	return n
}

func historyDMFixture(t *testing.T, db *sql.DB, creator uuid.UUID, members ...uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.New()
	_, err := db.Exec(`INSERT INTO dm_conversations (id,is_group,name,created_by) VALUES ($1,$2,'history fixture',$3)`, id, len(members) > 2, creator)
	require.NoError(t, err)
	for i, member := range members {
		role := "member"
		if member == creator {
			role = "admin"
		}
		_, err = db.Exec(`INSERT INTO dm_participants (conversation_id,user_id,role) VALUES ($1,$2,$3)`, id, member, role)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO dm_channel_keys (conversation_id,user_id,wrapped_key,key_version) VALUES ($1,$2,'fixture-key',1)`, id, member)
		require.NoError(t, err)
		if i == 0 {
			_, err = db.Exec(`INSERT INTO dm_voice_participants (conversation_id,user_id) VALUES ($1,$2)`, id, member)
			require.NoError(t, err)
			_, err = db.Exec(`INSERT INTO dm_pending_key_requests (conversation_id,user_id) VALUES ($1,$2)`, id, member)
			require.NoError(t, err)
		}
	}
	return id
}
func transitionHistoryDM(t *testing.T, db *sql.DB, subject, id uuid.UUID, members []uuid.UUID, epoch int64) error {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	err = users.TransitionHistoryDM(context.Background(), tx, uuid.New(), subject, erasurehistory.Context{Kind: "dm", ID: id, Effect: "survive", Revision: "snapshot", Epoch: epoch, CreatorID: subject, Members: members})
	if err != nil {
		return err
	}
	require.NoError(t, tx.Commit())
	return nil
}

func TestTransitionHistoryDM_CreatorOneToOneBecomesReadOnlyWithoutReplacement(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	creator := dbtest.CreateUser(t, db)
	peer := dbtest.CreateUser(t, db)
	id := historyDMFixture(t, db, creator, creator, peer)
	require.NoError(t, transitionHistoryDM(t, db, creator, id, []uuid.UUID{peer, creator}, 1))
	var createdBy sql.NullString
	var departed, readOnly bool
	require.NoError(t, db.QueryRow(`SELECT created_by::text,creator_departed,history_read_only FROM dm_conversations WHERE id=$1`, id).Scan(&createdBy, &departed, &readOnly))
	assert.False(t, createdBy.Valid)
	assert.True(t, departed)
	assert.True(t, readOnly)
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, id, creator))
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, id, peer))
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_voice_participants WHERE conversation_id=$1 AND user_id=$2`, id, creator))
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_pending_key_requests WHERE conversation_id=$1 AND user_id=$2`, id, creator))
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_channel_keys WHERE conversation_id=$1 AND user_id=$2`, id, creator))
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_key_revocations WHERE conversation_id=$1 AND revoked_epoch=1 AND successor_epoch=2 AND reason='account_erased' AND revoked_by IS NULL`, id))
}

func TestTransitionHistoryDM_CreatorGroupKeepsRolesAndDoesNotPromote(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	creator := dbtest.CreateUser(t, db)
	member := dbtest.CreateUser(t, db)
	admin := dbtest.CreateUser(t, db)
	id := historyDMFixture(t, db, creator, creator, member, admin)
	_, err := db.Exec(`UPDATE dm_participants SET role='admin' WHERE conversation_id=$1 AND user_id=$2`, id, admin)
	require.NoError(t, err)
	require.NoError(t, transitionHistoryDM(t, db, creator, id, []uuid.UUID{creator, member, admin}, 1))
	var createdBy sql.NullString
	var departed, readOnly bool
	require.NoError(t, db.QueryRow(`SELECT created_by::text,creator_departed,history_read_only FROM dm_conversations WHERE id=$1`, id).Scan(&createdBy, &departed, &readOnly))
	assert.False(t, createdBy.Valid)
	assert.True(t, departed)
	assert.False(t, readOnly)
	var memberRole, adminRole string
	require.NoError(t, db.QueryRow(`SELECT role FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, id, member).Scan(&memberRole))
	require.NoError(t, db.QueryRow(`SELECT role FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, id, admin).Scan(&adminRole))
	assert.Equal(t, "member", memberRole)
	assert.Equal(t, "admin", adminRole)
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_key_revocations WHERE conversation_id=$1`, id))
}

func TestTransitionHistoryDM_StaleMembershipOrEpochHasNoEffects(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stale func(*testing.T, *sql.DB, uuid.UUID, uuid.UUID, uuid.UUID)
	}{
		{"membership changed", func(t *testing.T, db *sql.DB, id, _, newcomer uuid.UUID) {
			_, err := db.Exec(`INSERT INTO dm_participants (conversation_id,user_id) VALUES ($1,$2)`, id, newcomer)
			require.NoError(t, err)
		}},
		{"creator changed", func(t *testing.T, db *sql.DB, id, peer, _ uuid.UUID) {
			_, err := db.Exec(`UPDATE dm_conversations SET created_by=$2 WHERE id=$1`, id, peer)
			require.NoError(t, err)
		}},
		{"epoch advanced", func(t *testing.T, db *sql.DB, id, peer, _ uuid.UUID) {
			_, err := db.Exec(`INSERT INTO dm_channel_keys (conversation_id,user_id,wrapped_key,key_version) VALUES ($1,$2,'new key',2)`, id, peer)
			require.NoError(t, err)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := dbtest.SetupTestDB(t)
			creator := dbtest.CreateUser(t, db)
			peer := dbtest.CreateUser(t, db)
			newcomer := dbtest.CreateUser(t, db)
			id := historyDMFixture(t, db, creator, creator, peer)
			tc.stale(t, db, id, peer, newcomer)
			require.ErrorIs(t, transitionHistoryDM(t, db, creator, id, []uuid.UUID{creator, peer}, 1), erasurehistory.ErrConflict)
			assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, id, creator))
			assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_key_revocations WHERE conversation_id=$1`, id))
			var departed, readOnly bool
			require.NoError(t, db.QueryRow(`SELECT creator_departed,history_read_only FROM dm_conversations WHERE id=$1`, id).Scan(&departed, &readOnly))
			assert.False(t, departed)
			assert.False(t, readOnly)
		})
	}
}

func TestTransitionHistoryDM_CreatorlessGroupAllowsSecondDeparture(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	creator := dbtest.CreateUser(t, db)
	first := dbtest.CreateUser(t, db)
	second := dbtest.CreateUser(t, db)
	id := historyDMFixture(t, db, creator, creator, first, second)
	require.NoError(t, transitionHistoryDM(t, db, creator, id, []uuid.UUID{creator, first, second}, 1))

	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	snapshot, err := erasurehistory.ResolveContexts(t.Context(), tx, first)
	require.NoError(t, err)
	require.Empty(t, snapshot.Blockers)
	require.Len(t, snapshot.Contexts, 1)
	item := snapshot.Contexts[0]
	require.Equal(t, id, item.ID)
	require.Equal(t, uuid.Nil, item.CreatorID)
	require.ElementsMatch(t, []uuid.UUID{first, second}, item.Members)
	err = users.TransitionHistoryDM(t.Context(), tx, uuid.New(), first, item)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, id, first))
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, id, second))
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_key_revocations WHERE conversation_id=$1`, id))
	var readOnly bool
	require.NoError(t, db.QueryRow(`SELECT history_read_only FROM dm_conversations WHERE id=$1`, id).Scan(&readOnly))
	assert.True(t, readOnly)
}

func TestTransitionHistoryDM_CreatorlessGroupRejectsUnmintedSuccessorEpoch(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	creator := dbtest.CreateUser(t, db)
	first := dbtest.CreateUser(t, db)
	second := dbtest.CreateUser(t, db)
	id := historyDMFixture(t, db, creator, creator, first, second)
	require.NoError(t, transitionHistoryDM(t, db, creator, id, []uuid.UUID{creator, first, second}, 1))

	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	err = users.TransitionHistoryDM(context.Background(), tx, uuid.New(), first, erasurehistory.Context{
		Kind: "dm", ID: id, Effect: "survive", Revision: "snapshot", Epoch: 2,
		CreatorID: uuid.Nil, Members: []uuid.UUID{first, second},
	})
	require.ErrorIs(t, err, erasurehistory.ErrConflict)
	require.NoError(t, tx.Rollback())
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, id, first))
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, id, second))
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_key_revocations WHERE conversation_id=$1`, id))
}

// TestTransitionHistoryDM_FullCreatorGroupPreservesEverySurvivor
// exercises a group at the participant limit. Erasure removes only the creator: it must not promote a member,
// eject surviving callers, or discard their current key grants.
func TestTransitionHistoryDM_FullCreatorGroupPreservesEverySurvivor(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	creator := dbtest.CreateUser(t, db)
	members := make([]uuid.UUID, dmlimits.MaxGroupParticipants-1)
	all := make([]uuid.UUID, 0, dmlimits.MaxGroupParticipants)
	all = append(all, creator)
	for i := range members {
		members[i] = dbtest.CreateUser(t, db)
		all = append(all, members[i])
	}
	conversationID := historyDMFixture(t, db, creator, all...)
	for _, member := range members {
		_, err := db.Exec(`INSERT INTO dm_voice_participants (conversation_id,user_id) VALUES ($1,$2)`, conversationID, member)
		require.NoError(t, err)
	}

	require.NoError(t, transitionHistoryDM(t, db, creator, conversationID, all, 1))

	var createdBy sql.NullString
	var departed, readOnly bool
	require.NoError(t, db.QueryRow(`SELECT created_by::text,creator_departed,history_read_only FROM dm_conversations WHERE id=$1`, conversationID).
		Scan(&createdBy, &departed, &readOnly))
	assert.False(t, createdBy.Valid, "a creator departure must not select a successor")
	assert.True(t, departed)
	assert.False(t, readOnly, "a full surviving group remains writable")

	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, conversationID, creator))
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_voice_participants WHERE conversation_id=$1 AND user_id=$2`, conversationID, creator))
	assert.Zero(t, countHistoryRows(t, db, `SELECT count(*) FROM dm_channel_keys WHERE conversation_id=$1 AND user_id=$2`, conversationID, creator))
	for _, member := range members {
		assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, conversationID, member))
		assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_voice_participants WHERE conversation_id=$1 AND user_id=$2`, conversationID, member))
		assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_channel_keys WHERE conversation_id=$1 AND user_id=$2 AND key_version=1`, conversationID, member))
		var role string
		require.NoError(t, db.QueryRow(`SELECT role FROM dm_participants WHERE conversation_id=$1 AND user_id=$2`, conversationID, member).Scan(&role))
		assert.Equal(t, "member", role, "erasure must not promote a surviving group member")
	}
	assert.Equal(t, len(members), countHistoryRows(t, db, `SELECT count(*) FROM dm_participants WHERE conversation_id=$1`, conversationID))
	assert.Equal(t, len(members), countHistoryRows(t, db, `SELECT count(*) FROM dm_voice_participants WHERE conversation_id=$1`, conversationID))
	assert.Equal(t, len(members), countHistoryRows(t, db, `SELECT count(*) FROM dm_channel_keys WHERE conversation_id=$1`, conversationID))
	assert.Equal(t, 1, countHistoryRows(t, db, `SELECT count(*) FROM dm_key_revocations WHERE conversation_id=$1 AND revoked_epoch=1 AND successor_epoch=2 AND reason='account_erased' AND revoked_by IS NULL`, conversationID))
}
