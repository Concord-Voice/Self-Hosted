//go:build integration

package users

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// erasureLockRaceJoin bounds each wait on a goroutine or transaction in the
// race below. It is a failure bound, never a sequencing step: every step waits
// on the database state it needs.
const erasureLockRaceJoin = 30 * time.Second

// TestDeleteAccount_IncompleteVoiceChat_NoDeadlockWithChatFence pins the
// account-erasure half of the one channel lock order (#467, D16, §6.12). The
// erased member created an incomplete voice channel V and its chat C, and C's
// id sorts first. A fenced writer holds V and then locks C, the one later
// channel lock D16 allows. The erasure must lock V before C, so it waits on
// the writer instead of holding C: both finish and neither sees 40P01. With
// the erasure's lock in plain id order, it holds C and waits on V while the
// writer waits on C, and PostgreSQL aborts one of them with 40P01.
func TestDeleteAccount_IncompleteVoiceChat_NoDeadlockWithChatFence(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner := testdb.CreateUser(t, db)
	member := testdb.CreateUser(t, db)
	chatID, voiceID := chatSortsFirstIDs()
	seedIncompleteVoiceChat(t, db, owner, member, voiceID, chatID)

	race := &erasureLockRace{}
	t.Cleanup(func() { race.teardown(t) })
	race.holdChannel(t, voiceID)
	race.startErasure(t, NewAccountService(db, logger.New("test")), db, member)

	// The erasure waits on the writer's voice row, at its channel lock.
	testdb.WaitForRowLockWaiter(t, db, race.blockerTxID)
	race.requireErasureWaitsOnChannels(t, db)

	chatErr := race.lockChannel(t, chatID)
	assert.False(t, isDeadlock(chatErr), "the writer's chat lock was aborted with 40P01: %v", chatErr)
	require.NoError(t, chatErr, "the writer must lock the chat while the erasure waits on the voice channel")
	race.commitBlocker(t)

	erasureErr := race.joinErasure(t)
	assert.False(t, isDeadlock(erasureErr), "the erasure was aborted with 40P01: %v", erasureErr)
	require.NoError(t, erasureErr)

	var remaining int
	require.NoError(t, db.QueryRow(
		`SELECT COUNT(*) FROM channels WHERE id = ANY($1::uuid[])`,
		pq.Array([]string{voiceID.String(), chatID.String()}),
	).Scan(&remaining))
	assert.Zero(t, remaining, "the erasure must delete the incomplete voice channel and its chat")
	var users int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM users WHERE id = $1`, member).Scan(&users))
	assert.Zero(t, users, "the erasure must delete the member")
}

// TestDeleteAccount_IncompleteChats_LockParentsBeforeChats pins the second half
// of the erasure's lock order (#467, D16, §6.12, fix 1). The erased member has
// two chats C1 and C2 (C1 sorts first), each with an incomplete distribution
// of its own, while the voice channels V1 and V2 they link to are complete, so
// the erasure deletes only the chats. A fenced writer holds V1 and C2, then
// locks C1. The erasure must lock the parents V1 and V2 even though it does
// not delete them: it then waits on V1 holding nothing, the writer takes C1,
// and both finish. Without the parent clause the erasure locks C1, waits on
// C2 and the writer waits on C1: PostgreSQL aborts one with 40P01.
func TestDeleteAccount_IncompleteChats_LockParentsBeforeChats(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner := testdb.CreateUser(t, db)
	member := testdb.CreateUser(t, db)
	chat1, chat2 := chatSortsFirstIDs()
	voice1, voice2 := uuid.New(), uuid.New()
	seedIncompleteChatsOfCompleteVoice(t, db, owner, member, [2]uuid.UUID{voice1, voice2}, [2]uuid.UUID{chat1, chat2})

	race := &erasureLockRace{}
	t.Cleanup(func() { race.teardown(t) })
	race.holdChannel(t, voice1)
	require.NoError(t, race.lockChannel(t, chat2))
	race.startErasure(t, NewAccountService(db, logger.New("test")), db, member)

	// The erasure waits on the writer's voice row, at its channel lock.
	testdb.WaitForRowLockWaiter(t, db, race.blockerTxID)
	race.requireErasureWaitsOnChannels(t, db)

	chatErr := race.lockChannel(t, chat1)
	assert.False(t, isDeadlock(chatErr), "the writer's chat lock was aborted with 40P01: %v", chatErr)
	require.NoError(t, chatErr, "the writer must lock the first chat while the erasure waits on the voice channel")
	race.commitBlocker(t)

	erasureErr := race.joinErasure(t)
	assert.False(t, isDeadlock(erasureErr), "the erasure was aborted with 40P01: %v", erasureErr)
	require.NoError(t, erasureErr)

	remaining := func(ids ...uuid.UUID) int {
		var n int
		require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM channels WHERE id = ANY($1::uuid[])`,
			pq.Array([]string{ids[0].String(), ids[1].String()})).Scan(&n))
		return n
	}
	assert.Zero(t, remaining(chat1, chat2), "the erasure must delete both incomplete chats")
	assert.Equal(t, 2, remaining(voice1, voice2), "the complete voice channels must remain")
}

// seedIncompleteChatsOfCompleteVoice creates a server of owner with member in
// it, two complete voice channels, and a chat linked to each. member's initial
// key distribution is unfinished for the chats only.
func seedIncompleteChatsOfCompleteVoice(t *testing.T, db *sql.DB, owner, member uuid.UUID, voices, chats [2]uuid.UUID) {
	t.Helper()
	serverID := uuid.New()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'erasure-lock-parents', $2)`, serverID, owner)
	require.NoError(t, err)
	// The member holds the incomplete channels but is not a server member: a
	// member of a server it does not own is fenced first, and the fence would
	// take the channel lock this test pins to the final transaction.
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2)`, serverID, owner)
	require.NoError(t, err)
	for i := range voices {
		_, err = db.Exec(`
			INSERT INTO channels (id, server_id, name, type)
			VALUES ($1, $2, 'complete-voice', 'voice')`, voices[i], serverID)
		require.NoError(t, err)
		_, err = db.Exec(`
			INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id)
			VALUES ($1, $2, 'incomplete-chat', 'text', $3)`, chats[i], serverID, voices[i])
		require.NoError(t, err)
	}
	_, err = db.Exec(`
		INSERT INTO channel_initial_key_distributions (channel_id, creator_id)
		VALUES ($1, $3), ($2, $3)`, chats[0], chats[1], member)
	require.NoError(t, err)
}

// chatSortsFirstIDs returns two fresh ids, the first sorting before the
// second in PostgreSQL's uuid order (byte order).
func chatSortsFirstIDs() (chatID, voiceID uuid.UUID) {
	first, second := uuid.New(), uuid.New()
	if bytes.Compare(first[:], second[:]) > 0 {
		first, second = second, first
	}
	return first, second
}

// seedIncompleteVoiceChat creates a server of owner with member in it, and
// member's incomplete voice channel voiceID with its chat chatID, both with an
// initial key distribution member never finished.
//
// The chat is inserted first, in replica mode so its link to the voice row
// that does not exist yet is not checked. The chat is then first in physical
// order as well as in id order, so every scan of the pair meets it first.
func seedIncompleteVoiceChat(t *testing.T, db *sql.DB, owner, member, voiceID, chatID uuid.UUID) {
	t.Helper()
	require.Less(t, chatID.String(), voiceID.String(), "the chat's id must sort first")
	serverID := uuid.New()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'erasure-lock-order', $2)`, serverID, owner)
	require.NoError(t, err)
	// The member holds the incomplete channels but is not a server member: a
	// member of a server it does not own is fenced first, and the fence would
	// take the channel lock this test pins to the final transaction.
	_, err = db.Exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2)`, serverID, owner)
	require.NoError(t, err)
	_, err = testdb.ExecReplica(testdb.AdminDB(t), `
		INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id)
		VALUES ($1, $2, 'incomplete-chat', 'text', $3)`, chatID, serverID, voiceID)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO channels (id, server_id, name, type)
		VALUES ($1, $2, 'incomplete-voice', 'voice')`, voiceID, serverID)
	require.NoError(t, err)
	_, err = db.Exec(`
		INSERT INTO channel_initial_key_distributions (channel_id, creator_id)
		VALUES ($1, $3), ($2, $3)`, voiceID, chatID, member)
	require.NoError(t, err)
}

// erasureLockRace is a writer transaction holding channel rows on its own pool
// and an account erasure running against it. teardown releases and joins both
// in the order .claude/rules/domains/tests.md asks.
type erasureLockRace struct {
	blockerDB     *sql.DB
	blocker       *sql.Tx
	blockerCtx    context.Context
	cancelBlocker context.CancelFunc
	blockerPID    int
	blockerTxID   int64
	blockerEnded  bool

	erasureDone   chan error
	cancelErasure context.CancelFunc
	erasureJoined bool
}

// holdChannel opens the writer's transaction and locks channelID FOR UPDATE.
func (r *erasureLockRace) holdChannel(t *testing.T, channelID uuid.UUID) {
	t.Helper()
	blockerDB, err := sql.Open("postgres", testdb.DatabaseURL())
	require.NoError(t, err)
	blockerDB.SetMaxOpenConns(1)
	r.blockerDB = blockerDB
	r.blockerCtx, r.cancelBlocker = context.WithCancel(context.Background())
	r.blocker, err = blockerDB.BeginTx(r.blockerCtx, nil)
	require.NoError(t, err)
	require.NoError(t, r.blocker.QueryRowContext(r.blockerCtx,
		`SELECT pg_backend_pid(), txid_current()`).Scan(&r.blockerPID, &r.blockerTxID))
	require.NoError(t, r.lockChannel(t, channelID))
}

// lockChannel locks one more channel row in the writer's transaction, under a
// lock timeout so a wait the fix should prevent fails instead of hanging.
func (r *erasureLockRace) lockChannel(t *testing.T, channelID uuid.UUID) error {
	t.Helper()
	if _, err := r.blocker.ExecContext(r.blockerCtx, `SET LOCAL lock_timeout = '5s'`); err != nil {
		return err
	}
	var locked uuid.UUID
	return r.blocker.QueryRowContext(r.blockerCtx,
		`SELECT id FROM channels WHERE id = $1 FOR UPDATE`, channelID).Scan(&locked)
}

func (r *erasureLockRace) commitBlocker(t *testing.T) {
	t.Helper()
	r.blockerEnded = true
	require.NoError(t, r.blocker.Commit())
}

// startErasure runs the member's account erasure in a goroutine.
func (r *erasureLockRace) startErasure(t *testing.T, service *AccountService, db *sql.DB, member uuid.UUID) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r.cancelErasure = cancel
	actor := testdb.ActorContext(ctx, t, db, member.String())
	r.erasureDone = make(chan error, 1)
	go func() { r.erasureDone <- service.DeleteAccountForTest(actor, member.String()) }()
}

// requireErasureWaitsOnChannels checks, once, that the backend waiting on the
// writer is at a statement over the erasure's incomplete channel set, not at
// some earlier statement that happens to touch the voice row.
func (r *erasureLockRace) requireErasureWaitsOnChannels(t *testing.T, db *sql.DB) {
	t.Helper()
	var queries []string
	rows, err := db.Query(`
		SELECT query FROM pg_stat_activity
		WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))`, r.blockerPID)
	require.NoError(t, err)
	for rows.Next() {
		var query string
		if err := rows.Scan(&query); err != nil {
			require.NoError(t, errors.Join(err, rows.Close()))
		}
		queries = append(queries, query)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	require.Len(t, queries, 1, "exactly the erasure must wait on the writer")
	assert.Contains(t, queries[0], "FROM channels WHERE id = ANY($1::uuid[])",
		"the erasure must wait at its incomplete channel lock")
}

// joinErasure waits, bounded, for the erasure's result.
func (r *erasureLockRace) joinErasure(t *testing.T) error {
	t.Helper()
	select {
	case err := <-r.erasureDone:
		r.erasureJoined = true
		return err
	case <-time.After(erasureLockRaceJoin):
		t.Fatal("account erasure did not finish after the writer committed")
		return nil
	}
}

// teardown rolls the writer back, which unblocks the erasure, and checks that
// rollback before canceling the writer's context. It then joins the erasure,
// bounded, and cancels it only if the join times out, then joins it again.
func (r *erasureLockRace) teardown(t *testing.T) {
	if r.blocker != nil && !r.blockerEnded {
		if err := r.blocker.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Errorf("roll back the writer transaction: %v", err)
		}
	}
	if r.cancelBlocker != nil {
		r.cancelBlocker()
	}
	if r.erasureDone != nil && !r.erasureJoined {
		select {
		case err := <-r.erasureDone:
			t.Logf("account erasure returned during teardown: %v", err)
		case <-time.After(erasureLockRaceJoin):
			r.cancelErasure()
			select {
			case err := <-r.erasureDone:
				t.Logf("account erasure returned after cancellation: %v", err)
			case <-time.After(erasureLockRaceJoin):
				t.Error("account erasure goroutine did not return after cancellation")
			}
		}
	}
	if r.cancelErasure != nil {
		r.cancelErasure()
	}
	if r.blockerDB != nil {
		if err := r.blockerDB.Close(); err != nil {
			t.Errorf("close the writer pool: %v", err)
		}
	}
}

// isDeadlock reports whether err carries SQLSTATE 40P01.
func isDeadlock(err error) bool {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return pqErr.Code == "40P01"
	}
	return err != nil && strings.Contains(err.Error(), "(40P01)")
}
