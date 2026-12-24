package outbox

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"math"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

// outboxDB is the runtime-role pool on the migrated test database, so every
// statement runs under the table's column grants. The table is emptied
// before and after the test through the owner pool: the runtime role cannot
// delete, and the shared truncation does not list this table.
func outboxDB(t *testing.T) *sql.DB {
	t.Helper()
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL must explicitly select an isolated database")
	}
	db, _ := testdb.SetupTestDB(t)
	admin := testdb.AdminDB(t)
	_, err := admin.Exec(`TRUNCATE authority_outbox`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec(`TRUNCATE authority_outbox`)
		assert.NoError(t, err)
	})
	return db
}

func digestOf(t *testing.T) []byte {
	t.Helper()
	d := make([]byte, IntentDigestLen)
	_, err := rand.Read(d)
	require.NoError(t, err)
	return d
}

func pendingRow(t *testing.T, ep send.Endpoint, ln send.Lane) Row {
	t.Helper()
	body := make([]byte, 300)
	_, err := rand.Read(body)
	require.NoError(t, err)
	return Row{Key: newKey(), Endpoint: ep, Lane: ln, Op: "rotate_keys", Body: body, IntentDigest: digestOf(t)}
}

// insert stores r in its own transaction.
func insert(t *testing.T, db *sql.DB, r Row) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, InsertTx(t.Context(), tx, r))
	require.NoError(t, tx.Commit())
}

// A second writer of a key that has no row yet waits for the first: it must
// see the first writer's row, never sign and insert a second time.
func TestASecondWriterOfANewKeyWaitsAndSeesTheFirstRow(t *testing.T) {
	db := outboxDB(t)
	r := pendingRow(t, send.EndpointTransactions, send.LaneMain)

	first, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = first.Rollback() }()
	got, err := ClaimForWriteTx(t.Context(), first, r.Key)
	require.NoError(t, err)
	require.Nil(t, got)

	type result struct {
		row *Row
		err error
	}
	second := make(chan result, 1)
	go func() {
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			second <- result{err: err}
			return
		}
		defer func() { _ = tx.Rollback() }()
		row, err := ClaimForWriteTx(t.Context(), tx, r.Key)
		second <- result{row, err}
	}()

	select {
	case res := <-second:
		t.Fatalf("the second writer did not wait for the first: %+v", res)
	case <-time.After(300 * time.Millisecond):
	}
	require.NoError(t, InsertTx(t.Context(), first, r))
	require.NoError(t, first.Commit())

	select {
	case res := <-second:
		require.NoError(t, res.err)
		require.NotNil(t, res.row, "the second writer sees the first writer's row")
		assert.Equal(t, r.Body, res.row.Body)
		assert.NoError(t, CheckExisting(res.row, r.IntentDigest))
	case <-time.After(10 * time.Second):
		t.Fatal("the second writer never returned")
	}
}

// read returns key's row without holding its lock.
func read(t *testing.T, db *sql.DB, key Key) *Row {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { assert.NoError(t, tx.Rollback()) }()
	r, err := ClaimForWriteTx(t.Context(), tx, key)
	require.NoError(t, err)
	return r
}

// clock is a settable now.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

func (c *clock) advance(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

func (c *clock) set(t time.Time) { c.mu.Lock(); defer c.mu.Unlock(); c.t = t }

// events records the hooks' calls.
type events struct {
	mu       sync.Mutex
	security []State
	errs     []string
	retries  []string // the class of each OpSend report
}

func (e *events) onSecurity(_ Key, s State) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.security = append(e.security, s)
}

func (e *events) onError(op string, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.errs = append(e.errs, op)
	var r *RetryError
	if errors.As(err, &r) {
		e.retries = append(e.retries, r.Class)
	}
}

func (e *events) securityEvents() []State {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]State(nil), e.security...)
}

// testWorker is a Worker over db with a fixed clock (the database's now, so
// fresh rows are due), the largest jitter draw, and p.
func testWorker(t *testing.T, db *sql.DB, p Poster) (*Worker, *clock, *events) {
	t.Helper()
	return testWorkerWith(t, db, p, Receipts{})
}

// testWorkerWith is testWorker with receipts.
func testWorkerWith(t *testing.T, db *sql.DB, p Poster, receipts Receipts) (*Worker, *clock, *events) {
	t.Helper()
	ev := &events{}
	w, err := NewWorker(db, p, ev.onSecurity, ev.onError, receipts)
	require.NoError(t, err)
	var dbNow time.Time
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT NOW()`).Scan(&dbNow))
	c := &clock{t: dbNow.Add(time.Second)}
	w.now = c.now
	w.randN = func(n int64) int64 { return n - 1 }
	return w, c, ev
}

// answer is a Poster that returns one fixed answer and counts its calls,
// checking that it was given the stored bytes under a deadline.
type answer struct {
	t      *testing.T
	status int
	body   []byte
	err    error
	calls  atomic.Int32
}

func (a *answer) Post(ctx context.Context, _ send.Lane, _ send.Endpoint, _ []byte) (int, []byte, error) {
	a.calls.Add(1)
	if _, ok := ctx.Deadline(); !ok {
		a.t.Error("Post ran without a per-request deadline")
	}
	return a.status, a.body, a.err
}

func TestInsertAndClaimForWriteAreIdempotent(t *testing.T) {
	db := outboxDB(t)
	r := pendingRow(t, send.EndpointDeviceTransactions, send.LaneRegistration)

	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	got, err := ClaimForWriteTx(t.Context(), tx, r.Key)
	require.NoError(t, err)
	assert.Nil(t, got, "an absent key is nil")
	require.NoError(t, InsertTx(t.Context(), tx, r))
	require.NoError(t, tx.Commit())

	// The same key again: the stored row comes back, byte for byte, and its
	// lock is held for the rest of the transaction.
	tx, err = db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	got, err = ClaimForWriteTx(t.Context(), tx, r.Key)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, r.Key, got.Key)
	assert.Equal(t, send.EndpointDeviceTransactions, got.Endpoint)
	assert.Equal(t, send.LaneRegistration, got.Lane)
	assert.Equal(t, r.Op, got.Op)
	assert.Equal(t, r.Body, got.Body)
	assert.Equal(t, r.IntentDigest, got.IntentDigest)
	assert.Equal(t, StatePending, got.State)
	assert.Nil(t, got.Outcome)
	assert.Zero(t, got.Attempts)
	assert.True(t, got.ClaimedUntil.IsZero())
	assert.True(t, got.ResolvedAt.IsZero())
	assert.Empty(t, got.LastErrorClass)
	assert.False(t, got.CreatedAt.IsZero())

	assert.NoError(t, CheckExisting(got, r.IntentDigest), "the same intent returns the stored row")
	assert.ErrorIs(t, CheckExisting(got, digestOf(t)), ErrDigestMismatch, "another intent is refused")

	other, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = other.ExecContext(t.Context(), `SELECT 1 FROM authority_outbox
		WHERE account_id = $1 AND request_id = $2 FOR UPDATE NOWAIT`, r.AccountID, r.RequestID)
	var pqErr *pq.Error
	require.ErrorAs(t, err, &pqErr, "ClaimForWriteTx must hold the row lock")
	assert.EqualValues(t, "55P03", pqErr.Code)
	require.NoError(t, other.Rollback())
	require.NoError(t, tx.Rollback())

	// A second insert of the key is ErrExists, whatever its bytes.
	again := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	again.Key = r.Key
	tx, err = db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	assert.ErrorIs(t, InsertTx(t.Context(), tx, again), ErrExists)
	require.NoError(t, tx.Rollback())
	assert.Equal(t, r.Body, read(t, db, r.Key).Body)
}

func TestTwoWorkersNeverClaimTheSameRow(t *testing.T) {
	db := outboxDB(t)
	const rows = 24
	for range rows {
		insert(t, db, pendingRow(t, send.EndpointTransactions, send.LaneMain))
	}
	w1, c, _ := testWorker(t, db, fakePoster(nil))
	w2, _, _ := testWorker(t, db, fakePoster(nil))
	w2.now = c.now

	var (
		mu      sync.Mutex
		claimed = map[Key]int{}
		wg      sync.WaitGroup
	)
	for _, w := range []*Worker{w1, w2, w1, w2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Bounded, so a claim that hands out a leased row fails here
			// instead of looping forever.
			for range rows + 1 {
				cl, err := w.claimDue(context.Background())
				if !assert.NoError(t, err) || cl == nil {
					return
				}
				mu.Lock()
				claimed[cl.key]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	assert.Len(t, claimed, rows, "every row was claimed")
	for k, n := range claimed {
		assert.Equal(t, 1, n, "row %v was claimed %d times", k, n)
	}
}

func TestAClaimSkipsARowAnotherClaimHolds(t *testing.T) {
	db := outboxDB(t)
	r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	insert(t, db, r)
	w, _, _ := testWorker(t, db, fakePoster(nil))

	holder, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = holder.ExecContext(t.Context(), `SELECT 1 FROM authority_outbox
		WHERE account_id = $1 AND request_id = $2 FOR UPDATE`, r.AccountID, r.RequestID)
	require.NoError(t, err)

	// SKIP LOCKED: the claim passes over the held row at once instead of
	// waiting for it.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cl, err := w.claimDue(ctx)
	require.NoError(t, err)
	assert.Nil(t, cl)
	require.NoError(t, holder.Rollback())

	cl, err = w.claimDue(t.Context())
	require.NoError(t, err)
	require.NotNil(t, cl)
	assert.Equal(t, r.Key, cl.key)
}

func TestAnExpiredLeaseMakesTheRowClaimableAgain(t *testing.T) {
	db := outboxDB(t)
	r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	insert(t, db, r)
	w, c, _ := testWorker(t, db, fakePoster(nil))
	t0 := c.now()

	cl, err := w.claimDue(t.Context())
	require.NoError(t, err)
	require.NotNil(t, cl)
	assert.Equal(t, 1, cl.attempts)
	assert.Equal(t, r.Body, cl.body)
	got := read(t, db, r.Key)
	assert.WithinDuration(t, t0.Add(leaseDuration), got.ClaimedUntil, time.Millisecond)

	for _, d := range []time.Duration{0, leaseDuration - time.Second} {
		c.set(t0.Add(d))
		cl, err = w.claimDue(t.Context())
		require.NoError(t, err)
		assert.Nil(t, cl, "the lease holds at +%v", d)
	}
	c.set(t0.Add(leaseDuration))
	cl, err = w.claimDue(t.Context())
	require.NoError(t, err)
	require.NotNil(t, cl, "the lease has run out")
	assert.Equal(t, 2, cl.attempts)
}

// The runtime role may write attempts, so a row at the column's maximum must
// not overflow the claim: the failed statement would leave that row first in
// line at every poll and stop the worker for every row behind it.
func TestAClaimAtTheMaximumAttemptsCountDoesNotOverflow(t *testing.T) {
	db := outboxDB(t)
	stuck := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	insert(t, db, stuck)
	_, err := db.ExecContext(t.Context(), `UPDATE authority_outbox
		SET attempts = 2147483647, next_attempt_at = '-infinity'
		WHERE account_id = $1 AND request_id = $2`, stuck.AccountID, stuck.RequestID)
	require.NoError(t, err)
	w, _, ev := testWorker(t, db, fakePoster(nil))

	// Mutation: drop the LEAST in claimDue, and this fails with 22003.
	cl, err := w.claimDue(t.Context())
	require.NoError(t, err)
	require.NotNil(t, cl)
	assert.Equal(t, stuck.Key, cl.key)
	assert.Equal(t, math.MaxInt32, cl.attempts, "the count saturates")

	// Mutation: drop the LEAST in claimKey.
	_, err = db.ExecContext(t.Context(), `UPDATE authority_outbox SET claimed_until = NULL
		WHERE account_id = $1 AND request_id = $2`, stuck.AccountID, stuck.RequestID)
	require.NoError(t, err)
	cl, err = w.claimKey(t.Context(), stuck.Key)
	require.NoError(t, err)
	require.NotNil(t, cl)
	assert.Equal(t, math.MaxInt32, cl.attempts)
	assert.Empty(t, ev.errs)

	// The row behind it is still claimed while the first one holds its lease.
	next := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	insert(t, db, next)
	cl, err = w.claimDue(t.Context())
	require.NoError(t, err)
	require.NotNil(t, cl)
	assert.Equal(t, next.Key, cl.key)
}

func TestEachOutcomeIsRecordedOnce(t *testing.T) {
	db := outboxDB(t)
	for _, s := range []State{StateCommitted, StateRefused, StateRejected, StateConflict} {
		t.Run(string(s), func(t *testing.T) {
			r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
			insert(t, db, r)
			first := Outcome{State: s, Body: []byte("first " + string(s))}
			record := func(o Outcome) bool {
				tx, err := db.BeginTx(t.Context(), nil)
				require.NoError(t, err)
				applied, err := RecordOutcomeTx(t.Context(), tx, r.Key, o)
				require.NoError(t, err)
				require.NoError(t, tx.Commit())
				return applied
			}
			assert.True(t, record(first))
			assert.False(t, record(Outcome{State: StateCommitted, Body: []byte("second")}), "a resolved row keeps its outcome")

			got := read(t, db, r.Key)
			assert.Equal(t, s, got.State)
			assert.Equal(t, first.Body, got.Outcome)
			assert.False(t, got.ResolvedAt.IsZero())
			assert.True(t, got.ClaimedUntil.IsZero())
		})
	}
	t.Run("an absent row", func(t *testing.T) {
		tx, err := db.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer func() { assert.NoError(t, tx.Rollback()) }()
		applied, err := RecordOutcomeTx(t.Context(), tx, newKey(), Outcome{State: StateCommitted, Body: []byte{1}})
		require.NoError(t, err)
		assert.False(t, applied)
	})
}

// A sender whose lease ran out records its retry after a newer claim: the
// attempts guard leaves the newer claim's lease and schedule alone.
func TestALateRetryRecordCannotRescheduleANewerClaim(t *testing.T) {
	db := outboxDB(t)
	r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	insert(t, db, r)
	w, c, _ := testWorker(t, db, fakePoster(nil))
	t0 := c.now()

	stale, err := w.claimDue(t.Context())
	require.NoError(t, err)
	require.NotNil(t, stale)
	c.set(t0.Add(leaseDuration))
	fresh, err := w.claimDue(t.Context())
	require.NoError(t, err)
	require.NotNil(t, fresh)
	require.Equal(t, stale.attempts+1, fresh.attempts)
	before := read(t, db, r.Key)

	require.NoError(t, w.settle(t.Context(), *stale, verdict{state: StatePending, class: classTimeout}))
	after := read(t, db, r.Key)
	assert.Equal(t, before.NextAttemptAt, after.NextAttemptAt)
	assert.Equal(t, before.ClaimedUntil, after.ClaimedUntil)
	assert.Equal(t, before.LastErrorClass, after.LastErrorClass)

	// Positive control: the same record under the current claim applies.
	require.NoError(t, w.settle(t.Context(), *fresh, verdict{state: StatePending, class: classTimeout}))
	got := read(t, db, r.Key)
	assert.Equal(t, classTimeout, got.LastErrorClass)
	assert.True(t, got.ClaimedUntil.IsZero(), "the current claim's record releases the lease")
}

func TestA503KeepsTheRowPendingWithBackoff(t *testing.T) {
	db := outboxDB(t)
	r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	insert(t, db, r)
	p := &answer{t: t, status: http.StatusServiceUnavailable, body: envelope(t, ac.ErrorBusy)}
	w, c, ev := testWorker(t, db, p)
	t0 := c.now()

	worked, err := w.step(t.Context())
	require.NoError(t, err)
	require.True(t, worked)
	got := read(t, db, r.Key)
	assert.Equal(t, StatePending, got.State)
	assert.Nil(t, got.Outcome)
	assert.Equal(t, 1, got.Attempts)
	assert.Equal(t, classUnavailable, got.LastErrorClass)
	assert.True(t, got.ClaimedUntil.IsZero(), "the lease is released")
	assert.WithinDuration(t, t0.Add(time.Second), got.NextAttemptAt, time.Millisecond, "the first ceiling is one second")

	// Not due yet: nothing is sent.
	worked, err = w.step(t.Context())
	require.NoError(t, err)
	assert.False(t, worked)
	assert.Equal(t, int32(1), p.calls.Load())

	c.advance(time.Second)
	worked, err = w.step(t.Context())
	require.NoError(t, err)
	require.True(t, worked)
	got = read(t, db, r.Key)
	assert.Equal(t, 2, got.Attempts)
	assert.WithinDuration(t, c.now().Add(2*time.Second), got.NextAttemptAt, time.Millisecond, "the ceiling doubles")
	assert.Empty(t, ev.securityEvents())
	// Each retry reaches the error hook with its class, so a client that
	// delivers nothing is visible. Mutation: drop the report, and this is empty.
	assert.Equal(t, []string{OpSend, OpSend}, ev.errs)
	assert.Equal(t, []string{classUnavailable, classUnavailable}, ev.retries)
}

// The per-request deadline reaches the send, and its expiry keeps the row
// pending as a timeout.
func TestASendPastItsDeadlineStaysPending(t *testing.T) {
	db := outboxDB(t)
	r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	insert(t, db, r)
	w, _, _ := testWorker(t, db, fakePoster(func(ctx context.Context, _ send.Lane, _ send.Endpoint, _ []byte) (int, []byte, error) {
		<-ctx.Done()
		return 0, nil, ctx.Err()
	}))
	w.timeout = 50 * time.Millisecond

	worked, err := w.step(t.Context())
	require.NoError(t, err)
	require.True(t, worked)
	got := read(t, db, r.Key)
	assert.Equal(t, StatePending, got.State)
	assert.Equal(t, classTimeout, got.LastErrorClass)
}

func TestRejectedAndConflictAreSecurityEventsAndNeverRetried(t *testing.T) {
	db := outboxDB(t)
	for _, c := range []struct {
		state  State
		status int
		code   ac.ErrorCode
	}{
		{StateRejected, http.StatusBadRequest, ac.ErrorBadSignature},
		{StateConflict, http.StatusConflict, ac.ErrorRequestConflict},
	} {
		t.Run(string(c.state), func(t *testing.T) {
			r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
			insert(t, db, r)
			body := envelope(t, c.code)
			p := &answer{t: t, status: c.status, body: body}
			w, clk, ev := testWorker(t, db, p)

			worked, err := w.step(t.Context())
			require.NoError(t, err)
			require.True(t, worked)
			got := read(t, db, r.Key)
			assert.Equal(t, c.state, got.State)
			assert.Equal(t, body, got.Outcome)
			assert.Equal(t, []State{c.state}, ev.securityEvents())

			clk.advance(time.Hour)
			worked, err = w.step(t.Context())
			require.NoError(t, err)
			assert.False(t, worked, "a resolved row is never claimed again")
			assert.Equal(t, int32(1), p.calls.Load())
			assert.Len(t, ev.securityEvents(), 1)
		})
	}
}

func TestDeliverReturnsTheRecordedOutcome(t *testing.T) {
	db := outboxDB(t)
	t.Run("committed, then the stored row without a send", func(t *testing.T) {
		r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
		insert(t, db, r)
		body := committedBody(t, r.Key)
		p := &answer{t: t, status: http.StatusOK, body: body}
		w, _, _ := testWorker(t, db, p)

		o, err := w.Deliver(t.Context(), r.Key)
		require.NoError(t, err)
		assert.Equal(t, Outcome{State: StateCommitted, Body: body}, o)
		got := read(t, db, r.Key)
		assert.Equal(t, StateCommitted, got.State)
		assert.Equal(t, body, got.Outcome)

		o, err = w.Deliver(t.Context(), r.Key)
		require.NoError(t, err)
		assert.Equal(t, Outcome{State: StateCommitted, Body: body}, o)
		assert.Equal(t, int32(1), p.calls.Load())
	})
	t.Run("the outcome another sender recorded first", func(t *testing.T) {
		r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
		insert(t, db, r)
		refused := refusedBody(t, r.RequestID)
		w, _, _ := testWorker(t, db, fakePoster(func(ctx context.Context, _ send.Lane, _ send.Endpoint, _ []byte) (int, []byte, error) {
			tx, err := db.BeginTx(ctx, nil)
			require.NoError(t, err)
			applied, err := RecordOutcomeTx(ctx, tx, r.Key, Outcome{State: StateRefused, Body: refused})
			require.NoError(t, err)
			require.True(t, applied)
			require.NoError(t, tx.Commit())
			return http.StatusOK, committedBody(t, r.Key), nil
		}))
		o, err := w.Deliver(t.Context(), r.Key)
		require.NoError(t, err)
		assert.Equal(t, Outcome{State: StateRefused, Body: refused}, o, "Deliver returns what is recorded, not what it heard")
	})
	t.Run("a stored outcome that does not match its row is refused", func(t *testing.T) {
		other := pendingRow(t, send.EndpointTransactions, send.LaneMain)
		for name, o := range map[string]Outcome{
			"another key's committed answer": {State: StateCommitted, Body: committedBody(t, other.Key)},
			"junk as committed":              {State: StateCommitted, Body: []byte(`{"x":1}`)},
			"a refusal as rejected":          {State: StateRejected, Body: refusedBody(t, other.RequestID)},
		} {
			t.Run(name, func(t *testing.T) {
				r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
				insert(t, db, r)
				// The role that records outcomes can write any final state.
				tx, err := db.BeginTx(t.Context(), nil)
				require.NoError(t, err)
				applied, err := RecordOutcomeTx(t.Context(), tx, r.Key, o)
				require.NoError(t, err)
				require.True(t, applied)
				require.NoError(t, tx.Commit())
				p := &answer{t: t, status: http.StatusOK, body: committedBody(t, r.Key)}
				w, _, _ := testWorker(t, db, p)
				_, err = w.Deliver(t.Context(), r.Key)
				require.ErrorIs(t, err, ErrUnverifiedOutcome)
				assert.Zero(t, p.calls.Load(), "a resolved row is not sent again")
			})
		}
	})
	t.Run("a 503 is ErrPending", func(t *testing.T) {
		r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
		insert(t, db, r)
		w, _, _ := testWorker(t, db, &answer{t: t, status: http.StatusServiceUnavailable, body: envelope(t, ac.ErrorStore)})
		_, err := w.Deliver(t.Context(), r.Key)
		assert.ErrorIs(t, err, ErrPending)
		got := read(t, db, r.Key)
		assert.Equal(t, StatePending, got.State)
		assert.Equal(t, 1, got.Attempts)
		assert.Equal(t, classUnavailable, got.LastErrorClass)
	})
	t.Run("a security event", func(t *testing.T) {
		r := pendingRow(t, send.EndpointDeviceTransactions, send.LaneMain)
		insert(t, db, r)
		body := envelope(t, ac.ErrorRequestConflict)
		w, _, ev := testWorker(t, db, &answer{t: t, status: http.StatusConflict, body: body})
		o, err := w.Deliver(t.Context(), r.Key)
		require.NoError(t, err)
		assert.Equal(t, Outcome{State: StateConflict, Body: body}, o)
		assert.Equal(t, []State{StateConflict}, ev.securityEvents())
	})
	t.Run("an absent row", func(t *testing.T) {
		p := &answer{t: t, status: http.StatusOK, body: committedBody(t, newKey())}
		w, _, _ := testWorker(t, db, p)
		_, err := w.Deliver(t.Context(), newKey())
		assert.ErrorIs(t, err, ErrNotFound)
		assert.Zero(t, p.calls.Load())
	})
}

func TestRunSendsDueRowsUntilCancelled(t *testing.T) {
	db := outboxDB(t)
	r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	insert(t, db, r)
	body := committedBody(t, r.Key)
	var sent []byte
	w, _, ev := testWorker(t, db, fakePoster(func(_ context.Context, ln send.Lane, ep send.Endpoint, b []byte) (int, []byte, error) {
		assert.Equal(t, send.LaneMain, ln)
		assert.Equal(t, send.EndpointTransactions, ep)
		sent = append([]byte(nil), b...)
		return http.StatusOK, body, nil
	}))

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	require.Eventually(t, func() bool {
		var state string
		err := db.QueryRow(`SELECT state FROM authority_outbox WHERE account_id = $1 AND request_id = $2`,
			r.AccountID, r.RequestID).Scan(&state)
		return err == nil && state == string(StateCommitted)
	}, 10*time.Second, 20*time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
	assert.Equal(t, r.Body, sent, "the stored bytes are sent exactly")
	assert.Empty(t, ev.errs)
}

// A database failure reaches the error hook with its operation, never only a
// silent retry.
func TestADatabaseFailureReachesTheErrorHook(t *testing.T) {
	db := outboxDB(t)
	t.Run("the due claim", func(t *testing.T) {
		w, _, ev := testWorker(t, db, fakePoster(nil))
		w.db = closedDB(t)
		worked, err := w.step(t.Context())
		assert.False(t, worked)
		require.Error(t, err)
		assert.Equal(t, []string{OpClaim}, ev.errs)
	})
	t.Run("Deliver's claim", func(t *testing.T) {
		r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
		insert(t, db, r)
		w, _, ev := testWorker(t, db, fakePoster(nil))
		w.db = closedDB(t)
		_, err := w.Deliver(t.Context(), r.Key)
		require.Error(t, err)
		assert.Equal(t, []string{OpClaim}, ev.errs)
	})
	// The database goes away while the answer is in flight: the record
	// fails, reaches the hook as a record failure, and Deliver returns it.
	for name, tc := range map[string]struct {
		answer func(Key) (int, []byte)
		errs   []string
	}{
		"a retry record": {func(Key) (int, []byte) { return http.StatusServiceUnavailable, nil }, []string{OpSend, OpRecord}},
		"a final record": {func(k Key) (int, []byte) { return http.StatusOK, committedBody(t, k) }, []string{OpRecord}},
	} {
		answer := tc.answer
		t.Run(name, func(t *testing.T) {
			r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
			insert(t, db, r)
			closed := closedDB(t)
			var w *Worker
			w, _, ev := testWorker(t, db, fakePoster(func(context.Context, send.Lane, send.Endpoint, []byte) (int, []byte, error) {
				w.db = closed
				status, body := answer(r.Key)
				return status, body, nil
			}))
			_, err := w.Deliver(t.Context(), r.Key)
			require.Error(t, err)
			assert.Equal(t, tc.errs, ev.errs)
			got := read(t, db, r.Key)
			assert.Equal(t, StatePending, got.State, "nothing was recorded")
		})
	}
}

// A shutdown during the send records nothing and reports no database
// failure: the lease runs out and the row is sent again.
func TestAShutdownDuringTheSendRecordsNothing(t *testing.T) {
	db := outboxDB(t)
	// A send the shutdown cut short is not a retry to report, whether the
	// answer arrived or the send failed with the cancelled context.
	// Mutation: drop the ctx.Err() check, and the failed send reports OpSend.
	for name, answer := range map[string]func(Key) (int, []byte, error){
		"the answer arrived": func(k Key) (int, []byte, error) { return http.StatusOK, committedBody(t, k), nil },
		"the send failed":    func(Key) (int, []byte, error) { return 0, nil, context.Canceled },
	} {
		t.Run(name, func(t *testing.T) {
			r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
			insert(t, db, r)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			w, _, ev := testWorker(t, db, fakePoster(func(context.Context, send.Lane, send.Endpoint, []byte) (int, []byte, error) {
				cancel()
				return answer(r.Key)
			}))
			_, err := w.Deliver(ctx, r.Key)
			require.ErrorIs(t, err, context.Canceled)
			assert.Empty(t, ev.errs)
			got := read(t, db, r.Key)
			assert.Equal(t, StatePending, got.State)
			assert.Equal(t, 1, got.Attempts)
			assert.False(t, got.ClaimedUntil.IsZero(), "the lease stands until it runs out")
		})
	}
}

// closedDB is a pool on the test database that is already closed, so every
// statement on it fails at once.
func closedDB(t *testing.T) *sql.DB {
	t.Helper()
	closed, err := sql.Open("postgres", testdb.DatabaseURL())
	require.NoError(t, err)
	require.NoError(t, closed.Close())
	return closed
}

// A resolved row is final in the schema: the runtime role's column grants
// would allow an update of its state, outcome or timing, and the table's
// trigger refuses every one, while a pending row beside it still moves.
func TestAResolvedRowRefusesEveryUpdate(t *testing.T) {
	db := outboxDB(t)
	resolved := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	insert(t, db, resolved)
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	applied, err := RecordOutcomeTx(t.Context(), tx, resolved.Key, Outcome{State: StateRefused, Body: []byte("refused")})
	require.NoError(t, err)
	require.True(t, applied)
	require.NoError(t, tx.Commit())
	still := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	insert(t, db, still)

	const where = ` WHERE account_id = $1 AND request_id = $2`
	for name, stmt := range map[string]string{
		"rewrite the outcome": `UPDATE authority_outbox SET outcome = '\x6f74686572'::bytea` + where,
		"change the state":    `UPDATE authority_outbox SET state = 'committed'` + where,
		"reopen the row":      `UPDATE authority_outbox SET state = 'pending', outcome = NULL, resolved_at = NULL` + where,
		"touch the attempts":  `UPDATE authority_outbox SET attempts = attempts + 1` + where,
		"take a lease":        `UPDATE authority_outbox SET claimed_until = NOW()` + where,
		"set a class":         `UPDATE authority_outbox SET last_error_class = 'timeout'` + where,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := db.ExecContext(t.Context(), stmt, resolved.AccountID, resolved.RequestID)
			var pqErr *pq.Error
			require.ErrorAs(t, err, &pqErr, "the update of a resolved row must fail")
			assert.EqualValues(t, "55000", pqErr.Code)
		})
	}
	got := read(t, db, resolved.Key)
	assert.Equal(t, StateRefused, got.State)
	assert.Equal(t, []byte("refused"), got.Outcome)
	assert.Zero(t, got.Attempts)

	// The trigger refuses only a resolved row: the same role still updates a
	// pending one.
	res, err := db.ExecContext(t.Context(), `UPDATE authority_outbox SET last_error_class = 'timeout'
		WHERE account_id = $1 AND request_id = $2`, still.AccountID, still.RequestID)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}

// The runtime role inserts only the request columns: a row that names its
// own state, outcome or timing is refused, so no row starts resolved.
func TestTheRuntimeRoleCannotInsertARowWithItsState(t *testing.T) {
	db := outboxDB(t)
	r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	const (
		into   = `INSERT INTO authority_outbox (account_id, request_id, endpoint, lane, op, body, intent_digest`
		values = `) VALUES ($1, $2, 'transactions', 'main', $3, $4, $5`
	)
	for name, stmt := range map[string]string{
		"a state":        into + `, state` + values + `, 'pending')`,
		"a resolved row": into + `, state, outcome, resolved_at` + values + `, 'committed', '\x01'::bytea, NOW())`,
		"an attempt":     into + `, attempts` + values + `, 0)`,
		"a due time":     into + `, next_attempt_at` + values + `, NOW())`,
		"a creation":     into + `, created_at` + values + `, NOW())`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := db.ExecContext(t.Context(), stmt, r.AccountID, r.RequestID, r.Op, r.Body, r.IntentDigest)
			var pqErr *pq.Error
			require.ErrorAs(t, err, &pqErr, "the insert must fail")
			assert.EqualValues(t, "42501", pqErr.Code, "insufficient_privilege")
		})
	}
	assert.Nil(t, read(t, db, r.Key), "nothing was stored")
}

// ClaimForWriteTx refuses a transaction above READ COMMITTED before it takes
// the key's lock: the transaction's snapshot could predate the lock wait.
func TestClaimForWriteRefusesAnyIsolationButReadCommitted(t *testing.T) {
	db := outboxDB(t)
	r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	for _, level := range []sql.IsolationLevel{sql.LevelRepeatableRead, sql.LevelSerializable} {
		t.Run(level.String(), func(t *testing.T) {
			tx, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: level})
			require.NoError(t, err)
			defer func() { assert.NoError(t, tx.Rollback()) }()
			got, err := ClaimForWriteTx(t.Context(), tx, r.Key)
			require.ErrorIs(t, err, ErrIsolation)
			assert.Nil(t, got)

			// The refusal came before the lock: another transaction takes it
			// at once.
			other, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
			require.NoError(t, err)
			defer func() { assert.NoError(t, other.Rollback()) }()
			var locked bool
			require.NoError(t, other.QueryRowContext(t.Context(),
				`SELECT pg_try_advisory_xact_lock(hashtextextended('authority_outbox:' || $1::text || '/' || $2::text, 0))`,
				r.AccountID, r.RequestID).Scan(&locked))
			assert.True(t, locked, "the refused claim holds no lock on the key")
		})
	}
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { assert.NoError(t, tx.Rollback()) }()
	got, err := ClaimForWriteTx(t.Context(), tx, r.Key)
	require.NoError(t, err, "READ COMMITTED is accepted")
	assert.Nil(t, got)

	// The accepted claim holds the key's lock, under the prefixed text.
	other, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	defer func() { assert.NoError(t, other.Rollback()) }()
	var locked bool
	require.NoError(t, other.QueryRowContext(t.Context(),
		`SELECT pg_try_advisory_xact_lock(hashtextextended('authority_outbox:' || $1::text || '/' || $2::text, 0))`,
		r.AccountID, r.RequestID).Scan(&locked))
	assert.False(t, locked, "the claim holds the prefixed advisory lock")
}
