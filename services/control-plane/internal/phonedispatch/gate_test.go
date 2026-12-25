package phonedispatch_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestGateDrainsOnlyMatchingPermitsBeforeReopen(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	rev, err := phonedispatch.OpenRevision(ctx, tx)
	require.NoError(t, err)
	first, second := uuid.NewString(), uuid.NewString()
	require.NoError(t, phonedispatch.Admit(ctx, tx, rev, first))
	require.NoError(t, phonedispatch.Admit(ctx, tx, rev, second))
	require.NoError(t, tx.Commit())

	type result struct {
		state phonedispatch.State
		err   error
	}
	done := make(chan result, 1)
	go func() {
		s, err := phonedispatch.Close(ctx, db)
		done <- result{s, err}
	}()
	// Close must commit before waiting, so another replica can observe it.
	require.Eventually(t, func() bool {
		s, err := phonedispatch.Status(ctx, db)
		return err == nil && !s.Open && s.Revision == rev+1 && s.Pending == 2
	}, 3*time.Second, 10*time.Millisecond)
	require.NoError(t, phonedispatch.Finish(ctx, db, first, rev))
	require.NoError(t, phonedispatch.Finish(ctx, db, first, rev))
	require.NoError(t, phonedispatch.Finish(ctx, db, second, rev+1))
	state, err := phonedispatch.Status(ctx, db)
	require.NoError(t, err)
	require.EqualValues(t, 1, state.Pending)
	_, err = phonedispatch.Reopen(ctx, db, state.Revision)
	require.Error(t, err)
	select {
	case <-done:
		t.Fatal("closure completed while a permit was outstanding")
	default:
	}
	require.NoError(t, phonedispatch.Finish(ctx, db, second, rev))
	closed := <-done
	require.NoError(t, closed.err)
	require.Equal(t, phonedispatch.State{Revision: rev + 1}, closed.state)
	again, err := phonedispatch.Close(ctx, db)
	require.NoError(t, err)
	require.Equal(t, closed.state, again)
	_, err = phonedispatch.Reopen(ctx, db, rev)
	require.Error(t, err)
	open, err := phonedispatch.Reopen(ctx, db, closed.state.Revision)
	require.NoError(t, err)
	require.Equal(t, phonedispatch.State{Revision: rev + 2, Open: true}, open)
}

func TestGateRolledBackAdmissionAndCanceledControl(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	rev, err := phonedispatch.OpenRevision(ctx, tx)
	require.NoError(t, err)
	require.NoError(t, phonedispatch.Admit(ctx, tx, rev, uuid.NewString()))
	require.NoError(t, tx.Rollback())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = phonedispatch.Close(canceled, db)
	require.Error(t, err)
	closed, err := phonedispatch.Close(ctx, db)
	require.NoError(t, err)
	require.Zero(t, closed.Pending)
	_, err = phonedispatch.Reopen(canceled, db, closed.Revision)
	require.Error(t, err)
	check, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = check.Rollback() }()
	_, err = phonedispatch.OpenRevision(ctx, check)
	require.ErrorIs(t, err, sql.ErrNoRows)
	require.ErrorIs(t, phonedispatch.Admit(ctx, check, rev, uuid.NewString()), sql.ErrNoRows)
}

func TestGateCloseNotCommittedAndResolve(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()
	ctx := t.Context()

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err := phonedispatch.Close(canceled, db)
	require.ErrorIs(t, err, phonedispatch.ErrCloseNotCommitted)

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	rev, err := phonedispatch.OpenRevision(ctx, tx)
	require.NoError(t, err)
	stuck, young := uuid.NewString(), uuid.NewString()
	require.NoError(t, phonedispatch.Admit(ctx, tx, rev, stuck))
	require.NoError(t, phonedispatch.Admit(ctx, tx, rev, young))
	require.NoError(t, tx.Commit())

	// Resolve refuses while admission is open.
	_, _, err = phonedispatch.Resolve(ctx, db, rev)
	require.ErrorIs(t, err, phonedispatch.ErrGateChanged)

	// Close commits, then times out waiting on both permits.
	short, stop := context.WithTimeout(ctx, time.Second)
	_, err = phonedispatch.Close(short, db)
	stop()
	// The driver may report the deadline as its own canceled-query error.
	require.Error(t, err)
	require.ErrorIs(t, short.Err(), context.DeadlineExceeded)
	require.NotErrorIs(t, err, phonedispatch.ErrCloseNotCommitted)

	_, err = db.ExecContext(ctx, `UPDATE phone_mfa_dispatch_permits
 SET created_at = clock_timestamp() - interval '2 minutes' WHERE dispatch_id = $1`, stuck)
	require.NoError(t, err)

	// A wrong revision changes nothing.
	_, _, err = phonedispatch.Resolve(ctx, db, rev)
	require.ErrorIs(t, err, phonedispatch.ErrGateChanged)

	state, resolved, err := phonedispatch.Resolve(ctx, db, rev+1)
	require.NoError(t, err)
	require.Len(t, resolved, 1)
	require.Equal(t, stuck, resolved[0].DispatchID)
	require.Equal(t, rev, resolved[0].Revision)
	require.Equal(t, phonedispatch.State{Revision: rev + 1, Pending: 1}, state)

	// The young permit blocks reopen until its sender finishes.
	_, err = phonedispatch.Reopen(ctx, db, rev+1)
	require.ErrorIs(t, err, phonedispatch.ErrGateChanged)
	require.NoError(t, phonedispatch.Finish(ctx, db, young, rev))
	_, err = phonedispatch.Reopen(ctx, db, rev+1)
	require.NoError(t, err)
}

// Resolve removes nothing and reports the error when any of its statements fails.
func TestGateResolveFailsClosedOnDatabaseErrors(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()
	ctx := t.Context()
	closed, err := phonedispatch.Close(ctx, db)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO phone_mfa_dispatch_permits(dispatch_id, revision, created_at)
 VALUES ($1, $2, clock_timestamp() - interval '5 minutes')`, uuid.NewString(), closed.Revision-1)
	require.NoError(t, err)

	hook, wrapped := stmthook.Open(t)
	for _, fragment := range []string{
		"FROM phone_mfa_dispatch_gate",
		"DELETE FROM phone_mfa_dispatch_permits",
		"SELECT count(*) FROM phone_mfa_dispatch_permits",
	} {
		hook.Arm([]string{fragment}, nil, stmthook.ErrInjected)
		_, resolved, err := phonedispatch.Resolve(ctx, wrapped, closed.Revision)
		require.ErrorIs(t, err, stmthook.ErrInjected, fragment)
		require.Empty(t, resolved, fragment)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, _, err = phonedispatch.Resolve(canceled, db, closed.Revision)
	require.ErrorIs(t, err, context.Canceled)

	state, resolved, err := phonedispatch.Resolve(ctx, db, closed.Revision)
	require.NoError(t, err)
	require.Len(t, resolved, 1, "every failed attempt rolled back")
	require.Zero(t, state.Pending)
}
