//go:build integration

package dm

import (
	"context"
	"database/sql"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// Migration 000212 keeps a group admin's hard mute or deafen when a
// participant row is deleted, except when the conversation goes too. These
// tests run the real teardown code with a sanctioned live participant and a
// kept row from an earlier departure, and require the teardown to succeed and
// leave no departed_dm_participant_sanctions row behind.

// seedRetainedDMSanctions adds a hard-muted and hard-deafened live participant
// and a participant who left while hard-muted, so the conversation already has
// one kept row.
func seedRetainedDMSanctions(t *testing.T, db *sql.DB, convID string) {
	t.Helper()
	ctx := context.Background()
	live, departed := dbtest.CreateUser(t, db), dbtest.CreateUser(t, db)
	_, err := db.ExecContext(ctx, `INSERT INTO dm_participants (conversation_id, user_id, server_muted, server_deafened, hidden_at)
		VALUES ($1, $2, true, true, clock_timestamp()), ($1, $3, true, false, clock_timestamp())`, convID, live, departed)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, convID, departed)
	require.NoError(t, err)
	require.Equal(t, 1, countDepartedDMSanctions(t, db, convID), "precondition: one kept row for the conversation")
}

func countDepartedDMSanctions(t *testing.T, db *sql.DB, convID string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRowContext(context.Background(),
		`SELECT count(*) FROM departed_dm_participant_sanctions WHERE conversation_id = $1`, convID).Scan(&n))
	return n
}

// DeleteGroup deletes the participants and then the conversation in one
// transaction: retain keeps the live participant's flags, and the conversation
// delete cascades them away with the earlier kept row.
func TestMigration000212_DeleteGroupDataLeavesNoDepartedRows(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	convID, _ := seedGroupCallWithParticipants(t, db, 0)
	seedRetainedDMSanctions(t, db, convID)
	handler, _ := newDMHandlerWithRail(t, db, convID)
	creator := groupCreatorID(t, db, convID)

	require.NoError(t, handler.deleteGroupData(actorCtx(context.Background(), t, db, creator), convID, creator, ""))
	require.Zero(t, countRows(t, db, `SELECT count(*) FROM dm_conversations WHERE id = $1`, convID))
	require.Zero(t, countDepartedDMSanctions(t, db, convID), "the group delete must leave no kept row")
}

// The retirement sweeper deletes the conversation itself, so the cascade
// reaches each participant row with the conversation already gone and retain
// keeps nothing.
func TestMigration000212_RetirementSweeperLeavesNoDepartedRows(t *testing.T) {
	db, _ := dbtest.SetupTestDB(t)
	convID := seedHiddenEmptyConversation(t, db, false, true, 1)
	seedRetainedDMSanctions(t, db, convID)

	result, err := newRetirementSweeperForTest(t, db, newRetirementRail(t, db), logger.NewWithWriter(io.Discard)).
		RunPass(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, result.Retired)
	require.Zero(t, countRows(t, db, `SELECT count(*) FROM dm_conversations WHERE id = $1`, convID))
	require.Zero(t, countDepartedDMSanctions(t, db, convID), "the retirement must leave no kept row")
}
