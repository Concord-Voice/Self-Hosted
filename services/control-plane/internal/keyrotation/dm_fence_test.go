package keyrotation_test

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
)

type dmFenceRow struct {
	revoked, successor int
	reason             string
	revokedBy          sql.NullString
}

func fenceSeedUser(t *testing.T, db *sql.DB) string {
	t.Helper()
	id := uuid.New().String()
	short := id[:8]
	_, err := db.Exec(`INSERT INTO users (id, email, username, password_hash, age_verified, email_verified)
		VALUES ($1, $2, $3, $4, true, true)`,
		id, fmt.Sprintf("fence-%s@test.concord.chat", short), "fence"+short, krTestPasswordHash)
	require.NoError(t, err)
	return id
}

// fenceSeedConversation creates a group created by the first participant,
// with every participant holding a wrap at each listed epoch.
func fenceSeedConversation(t *testing.T, db *sql.DB, participants []string, epochs ...int) string {
	t.Helper()
	convID := uuid.New().String()
	_, err := db.Exec(`INSERT INTO dm_conversations (id, created_by, is_group) VALUES ($1, $2, true)`, convID, participants[0])
	require.NoError(t, err)
	for _, p := range participants {
		_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`, convID, p)
		require.NoError(t, err)
		for _, e := range epochs {
			_, err = db.Exec(`INSERT INTO dm_channel_keys (conversation_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'wrapped', $3)`, convID, p, e)
			require.NoError(t, err)
		}
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DELETE FROM dm_conversations WHERE id = $1`, convID); err != nil {
			t.Errorf("cleanup conversation: %v", err)
		}
	})
	return convID
}

func fenceRows(t *testing.T, db *sql.DB, convID string) []dmFenceRow {
	t.Helper()
	rows, err := db.Query(`SELECT revoked_epoch, successor_epoch, reason, revoked_by::text
		FROM dm_key_revocations WHERE conversation_id = $1 ORDER BY revoked_epoch`, convID)
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var out []dmFenceRow
	for rows.Next() {
		var r dmFenceRow
		require.NoError(t, rows.Scan(&r.revoked, &r.successor, &r.reason, &r.revokedBy))
		out = append(out, r)
	}
	require.NoError(t, rows.Err())
	return out
}

func removeParticipant(t *testing.T, db *sql.DB, convID, userID string) {
	t.Helper()
	_, err := db.Exec(`DELETE FROM dm_participants WHERE conversation_id = $1 AND user_id = $2`, convID, userID)
	require.NoError(t, err)
}

func recordFence(t *testing.T, db *sql.DB, convID string, departing []string, reason, actor string) (int, int) {
	t.Helper()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	revoked, successor, err := keyrotation.RecordDMFenceTx(ctx, tx, convID, departing, reason, actor)
	if err != nil {
		require.NoError(t, tx.Rollback())
		require.NoError(t, err)
	}
	require.NoError(t, tx.Commit())
	return revoked, successor
}

func TestRecordDMFence_WritesSuccessorRow(t *testing.T) {
	db := krSetupDB(t)
	owner, member := fenceSeedUser(t, db), fenceSeedUser(t, db)
	conv := fenceSeedConversation(t, db, []string{owner, member}, 1, 2)
	removeParticipant(t, db, conv, member)

	revoked, successor := recordFence(t, db, conv, []string{member}, "member_removed", owner)
	require.Equal(t, 2, revoked)
	require.Equal(t, 3, successor)
	rows := fenceRows(t, db, conv)
	require.Len(t, rows, 1)
	require.Equal(t, dmFenceRow{revoked: 2, successor: 3, reason: "member_removed",
		revokedBy: sql.NullString{String: owner, Valid: true}}, rows[0])
}

func TestRecordDMFence_NoEpochNoRow(t *testing.T) {
	db := krSetupDB(t)
	owner, member := fenceSeedUser(t, db), fenceSeedUser(t, db)
	conv := fenceSeedConversation(t, db, []string{owner, member})

	revoked, successor := recordFence(t, db, conv, []string{member}, "member_removed", owner)
	require.Zero(t, revoked)
	require.Zero(t, successor)
	require.Empty(t, fenceRows(t, db, conv))
}

func TestRecordDMFence_NoRemainingParticipantNoRow(t *testing.T) {
	db := krSetupDB(t)
	owner := fenceSeedUser(t, db)
	conv := fenceSeedConversation(t, db, []string{owner}, 1)
	removeParticipant(t, db, conv, owner)

	revoked, successor := recordFence(t, db, conv, []string{owner}, "member_left", owner)
	require.Zero(t, revoked)
	require.Zero(t, successor)
	require.Empty(t, fenceRows(t, db, conv))
}

func TestRecordDMFence_NilDepartingFencesWhenParticipantsRemain(t *testing.T) {
	db := krSetupDB(t)
	owner, member := fenceSeedUser(t, db), fenceSeedUser(t, db)
	conv := fenceSeedConversation(t, db, []string{owner, member}, 1)

	revoked, successor := recordFence(t, db, conv, nil, "user_blocked", "")
	require.Equal(t, 1, revoked)
	require.Equal(t, 2, successor)
	require.Len(t, fenceRows(t, db, conv), 1)
}

func TestRecordDMFence_SecondDepartureKeepsFirstRow(t *testing.T) {
	db := krSetupDB(t)
	owner, a, b := fenceSeedUser(t, db), fenceSeedUser(t, db), fenceSeedUser(t, db)
	conv := fenceSeedConversation(t, db, []string{owner, a, b}, 1)

	removeParticipant(t, db, conv, a)
	recordFence(t, db, conv, []string{a}, "member_left", a)
	removeParticipant(t, db, conv, b)
	revoked, successor := recordFence(t, db, conv, []string{b}, "member_removed", owner)
	require.Equal(t, 1, revoked)
	require.Equal(t, 2, successor)

	rows := fenceRows(t, db, conv)
	require.Len(t, rows, 1)
	require.Equal(t, "member_left", rows[0].reason)
}

func TestRecordDMFence_SystemActorWritesNullRevokedBy(t *testing.T) {
	db := krSetupDB(t)
	owner, member := fenceSeedUser(t, db), fenceSeedUser(t, db)
	conv := fenceSeedConversation(t, db, []string{owner, member}, 1)

	recordFence(t, db, conv, nil, "user_blocked", "")
	rows := fenceRows(t, db, conv)
	require.Len(t, rows, 1)
	require.False(t, rows[0].revokedBy.Valid)
}

func TestRecordDMFence_RollbackLeavesNoRow(t *testing.T) {
	db := krSetupDB(t)
	owner, member := fenceSeedUser(t, db), fenceSeedUser(t, db)
	conv := fenceSeedConversation(t, db, []string{owner, member}, 1)

	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	revoked, _, err := keyrotation.RecordDMFenceTx(ctx, tx, conv, []string{member}, "member_removed", owner)
	require.NoError(t, err)
	require.Equal(t, 1, revoked)
	require.NoError(t, tx.Rollback())
	require.Empty(t, fenceRows(t, db, conv))
}

func TestRecordDMFence_DepartingUsersDoNotCountAsRemaining(t *testing.T) {
	db := krSetupDB(t)

	t.Run("only the departing user remains", func(t *testing.T) {
		peer, leaving := fenceSeedUser(t, db), fenceSeedUser(t, db)
		conv := fenceSeedConversation(t, db, []string{peer, leaving}, 1)
		removeParticipant(t, db, conv, peer)

		revoked, successor := recordFence(t, db, conv, []string{leaving}, "account_erased", "")
		require.Zero(t, revoked)
		require.Zero(t, successor)
		require.Empty(t, fenceRows(t, db, conv))
	})

	t.Run("another participant remains", func(t *testing.T) {
		peer, leaving := fenceSeedUser(t, db), fenceSeedUser(t, db)
		conv := fenceSeedConversation(t, db, []string{peer, leaving}, 1)

		revoked, successor := recordFence(t, db, conv, []string{leaving}, "account_erased", "")
		require.Equal(t, 1, revoked)
		require.Equal(t, 2, successor)
		require.Len(t, fenceRows(t, db, conv), 1)
	})
}

// TestRecordDMFence_ReportsEachStatementFailure: each statement names its
// failure, and the caller gets the error with no epochs.
func TestRecordDMFence_ReportsEachStatementFailure(t *testing.T) {
	db := krSetupDB(t)
	owner, member := fenceSeedUser(t, db), fenceSeedUser(t, db)
	conv := fenceSeedConversation(t, db, []string{owner, member}, 1)
	cases := []struct {
		name    string
		prepare func(*testing.T, *sql.Tx)
		want    string
	}{
		{"epoch read", krRenameTable("dm_channel_keys"), "record dm fence: read epoch"},
		{"participant read", krRenameTable("dm_participants"), "record dm fence: read participants"},
		{"ledger insert", krFailOn("dm_key_revocations", "INSERT"), "record dm fence: insert"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			tx, err := db.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			tc.prepare(t, tx)
			revoked, successor, err := keyrotation.RecordDMFenceTx(ctx, tx, conv, []string{member}, "member_removed", owner)
			require.ErrorContains(t, err, tc.want)
			require.Zero(t, revoked)
			require.Zero(t, successor)
		})
	}
	require.Empty(t, fenceRows(t, db, conv))
}
