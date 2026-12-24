package enroll

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
)

// outboxRead is the sweep's read as startup builds it from ReadFinalTx: the
// row's stored body, state and answer, in tx and with no lock. The enroll
// package may not import the outbox, so the test reads the table itself.
func outboxRead(ctx context.Context, tx *sql.Tx, accountID, requestID string) ([]byte, string, []byte, error) {
	var (
		body, outcome []byte
		state         string
	)
	err := tx.QueryRowContext(ctx, `SELECT body, state, outcome FROM authority_outbox
		WHERE account_id = $1 AND request_id = $2`, accountID, requestID).Scan(&body, &state, &outcome)
	return body, state, outcome, err
}

// signals records the sweep's signals.
type signals struct {
	mu  sync.Mutex
	got []string
}

func (s *signals) on(requestID, signal string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, requestID+" "+signal)
}

// unreadEnroller is an Enroller on a Live that has read no trust, so every
// committed answer it receives is inconclusive.
func (f *fixture) unreadEnroller(t *testing.T) *Enroller {
	t.Helper()
	unread, err := authorityclient.NewLive(f.c.cfg)
	require.NoError(t, err)
	return f.enrollerOn(t, unread)
}

// unverified signs a's enroll_new and records the authority's committed
// answer through unread's receipt: the binding is pending with receipt
// unverified.
func (f *fixture) unverified(t *testing.T, unread *Enroller, a *account) {
	t.Helper()
	body := f.sign(t, a)
	f.receipt(t, unread, a, body, "committed", f.committed(t, body))
	require.Equal(t, "unverified", bindingOf(t, f.db, a.user).receipt)
}

func TestSweepReverifiesAnInconclusiveReceipt(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	f.unverified(t, f.unreadEnroller(t), a)

	var s signals
	require.NoError(t, f.e.Sweep(t.Context(), outboxRead, s.on))
	b := bindingOf(t, f.db, a.user)
	assert.Equal(t, string(keystatus.Active), b.status, "the Live that read the trust verifies it")
	assert.Equal(t, "verified", b.receipt)
	assert.True(t, b.activated)
	assert.Empty(t, s.got)

	// Control: an active binding is no longer due.
	calls := 0
	require.NoError(t, f.e.Sweep(t.Context(), func(context.Context, *sql.Tx, string, string) ([]byte, string, []byte, error) {
		calls++
		return nil, "", nil, errors.New("not due")
	}, s.on))
	assert.Zero(t, calls)
}

func TestSweepSkipsARowStillPending(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	f.unverified(t, f.unreadEnroller(t), a)
	before := bindingOf(t, f.db, a.user)

	var s signals
	calls := 0
	require.NoError(t, f.e.Sweep(t.Context(), func(context.Context, *sql.Tx, string, string) ([]byte, string, []byte, error) {
		calls++
		return nil, "pending", nil, nil
	}, s.on))
	assert.Equal(t, 1, calls)
	assert.Equal(t, before, bindingOf(t, f.db, a.user), "the binding and its updated_at are unchanged")
	assert.Empty(t, s.got)
	assert.NotContains(t, f.logs.String(), classSweep)
}

// Review Focus 5: with the trust still unavailable, an inconclusive
// re-verify writes updated_at, so a 17th binding is reached by the second
// sweep instead of the same 16 being retried forever.
func TestSweepRotatesPastTheBatch(t *testing.T) {
	f := newFixture(t)
	unread := f.unreadEnroller(t)
	accounts := make([]*account, sweepBatch+1)
	before := map[string]time.Time{}
	for i := range accounts {
		accounts[i] = f.newAccount(t, "")
		f.unverified(t, unread, accounts[i])
		before[accounts[i].user] = bindingOf(t, f.db, accounts[i].user).updatedAt
	}
	var s signals
	for range 2 {
		require.NoError(t, unread.Sweep(t.Context(), outboxRead, s.on))
	}
	for i, a := range accounts {
		b := bindingOf(t, f.db, a.user)
		assert.Equal(t, "unverified", b.receipt)
		assert.True(t, b.updatedAt.After(before[a.user]), "binding %d was re-verified", i)
	}
	assert.Empty(t, s.got)
}

func TestSweepDatabaseErrorLogsAndContinues(t *testing.T) {
	f := newFixture(t)
	unread := f.unreadEnroller(t)
	first, second := f.newAccount(t, ""), f.newAccount(t, "")
	f.unverified(t, unread, first)
	f.unverified(t, unread, second)

	var s signals
	require.NoError(t, f.e.Sweep(t.Context(), func(ctx context.Context, tx *sql.Tx, account, request string) ([]byte, string, []byte, error) {
		if account == first.user {
			return nil, "", nil, errors.New("the outbox read failed")
		}
		return outboxRead(ctx, tx, account, request)
	}, s.on))
	assert.Equal(t, "unverified", bindingOf(t, f.db, first.user).receipt, "the failed row is left for the next sweep")
	assert.Equal(t, string(keystatus.Active), bindingOf(t, f.db, second.user).status, "the next row is still applied")
	logs := f.logs.String()
	assert.Equal(t, 1, strings.Count(logs, `"class":"`+classSweep+`"`))
	assert.Contains(t, logs, `"request_id":"`+first.requestID()+`"`)
	assert.NotContains(t, logs, "the outbox read failed", "no error text is logged")
	assert.NotContains(t, logs, first.user, "no account id is logged")
}

// A row that always fails is moved to the back of the batch: with the first
// 16 rows' stored bodies unreadable, the first sweep's batch is those 16 and
// the second sweep reaches the 17th.
func TestSweepMovesAFailedRowBack(t *testing.T) {
	f := newFixture(t)
	unread := f.unreadEnroller(t)
	accounts := make([]*account, sweepBatch+1)
	failing := map[string]bool{}
	for i := range accounts {
		accounts[i] = f.newAccount(t, "")
		f.unverified(t, unread, accounts[i])
		failing[accounts[i].user] = i < sweepBatch
	}
	read := func(ctx context.Context, tx *sql.Tx, account, request string) ([]byte, string, []byte, error) {
		if failing[account] {
			return []byte("not a stored enroll_new"), "committed", nil, nil
		}
		return outboxRead(ctx, tx, account, request)
	}
	last := accounts[sweepBatch]
	var s signals
	require.NoError(t, f.e.Sweep(t.Context(), read, s.on))
	require.Equal(t, "unverified", bindingOf(t, f.db, last.user).receipt, "the first batch was the 16 failing rows")
	require.NoError(t, f.e.Sweep(t.Context(), read, s.on))
	assert.Equal(t, string(keystatus.Active), bindingOf(t, f.db, last.user).status, "the second sweep reached the 17th")
	for _, a := range accounts[:sweepBatch] {
		assert.Equal(t, "unverified", bindingOf(t, f.db, a.user).receipt, "a failed row is left unverified")
	}
	assert.NotContains(t, f.logs.String(), classSweepTouch)
}

// A row that another transaction holds costs a sweep touchTimeout, not the
// other transaction's lifetime.
func TestTouchDoesNotWaitOutARowLock(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	f.unverified(t, f.unreadEnroller(t), a)
	b := bindingOf(t, f.db, a.user)
	tx, err := f.db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	_, err = tx.Exec(`SELECT 1 FROM account_key_bindings WHERE user_id = $1 FOR UPDATE`, a.user)
	require.NoError(t, err)

	done := make(chan struct{})
	go func() { f.e.touch(t.Context(), sweepTouchSQL, [2]string{a.user, b.requestID.String}); close(done) }()
	select {
	case <-done:
	case <-time.After(lockDeadline):
		t.Fatal("touch waited out the row lock")
	}
	assert.Contains(t, f.logs.String(), classSweepTouch)
}

// A sweep whose re-verify blocks the binding raises that block's signal,
// once, after its transaction committed: the credential epoch moved since
// the submit.
func TestSweepRaisesTheSignalOfABlock(t *testing.T) {
	f := newFixture(t)
	a := f.newAccount(t, "")
	f.unverified(t, f.unreadEnroller(t), a)
	f.moveEpoch(t, a.user)

	var s signals
	require.NoError(t, f.e.Sweep(t.Context(), outboxRead, s.on))
	requireBlocked(t, f.db, a.user, reasonCredentialMoved, receiptVerified)
	assert.Equal(t, []string{a.requestID() + " " + authorityclient.SignalBindingBlocked}, s.got)
}

// A batch read that fails is returned, not logged per row.
func TestSweepReturnsAFailedBatchRead(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var s signals
	require.Error(t, f.e.Sweep(ctx, outboxRead, s.on))
	assert.NotContains(t, f.logs.String(), classSweep)
}
