package outbox

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
)

// receiptOp is the op the fake receipt is registered for.
const receiptOp = "enroll_new"

// fakeReceipt records each call with the row's state as its transaction sees
// it, so a test can tell the order of Prepare, the record and Apply.
type fakeReceipt struct {
	key     Key
	proceed bool
	signal  string
	// failPrepare and failApply fail that many calls before succeeding.
	failPrepare, failApply int

	mu    sync.Mutex
	calls []string
	got   []receiptCall
}

// receiptCall is what one Apply was given.
type receiptCall struct {
	body    []byte
	state   string
	outcome []byte
}

var errReceipt = errors.New("the receipt failed")

func (f *fakeReceipt) rowState(ctx context.Context, tx *sql.Tx) string {
	var s string
	if err := tx.QueryRowContext(ctx, `SELECT state FROM authority_outbox WHERE account_id = $1 AND request_id = $2`,
		f.key.AccountID, f.key.RequestID).Scan(&s); err != nil {
		return "error: " + err.Error()
	}
	return s
}

func (f *fakeReceipt) Prepare(ctx context.Context, tx *sql.Tx, _ []byte) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "prepare:"+f.rowState(ctx, tx))
	if f.failPrepare > 0 {
		f.failPrepare--
		return false, errReceipt
	}
	return f.proceed, nil
}

func (f *fakeReceipt) Apply(ctx context.Context, tx *sql.Tx, body []byte, state string, outcome []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "apply:"+f.rowState(ctx, tx))
	f.got = append(f.got, receiptCall{body: body, state: state, outcome: outcome})
	if f.failApply > 0 {
		f.failApply--
		return "", errReceipt
	}
	return f.signal, nil
}

func (f *fakeReceipt) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// signals records OnSignal's calls.
type signals struct {
	mu  sync.Mutex
	got []string
}

func (s *signals) on(k Key, sig string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, k.RequestID.String()+"/"+sig)
}

func (s *signals) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

// receiptWorker is testWorker with f as receiptOp's receipt.
func receiptWorker(t *testing.T, db *sql.DB, p Poster, f *fakeReceipt) (*Worker, *clock, *events, *signals) {
	t.Helper()
	sig := &signals{}
	w, c, ev := testWorkerWith(t, db, p, Receipts{ByOp: map[string]Receipt{receiptOp: f}, OnSignal: sig.on})
	return w, c, ev, sig
}

// receiptRow stores a pending receiptOp row and returns it.
func receiptRow(t *testing.T, db *sql.DB) Row {
	t.Helper()
	r := pendingRow(t, send.EndpointTransactions, send.LaneRegistration)
	r.Op = receiptOp
	insert(t, db, r)
	return r
}

func stateOf(t *testing.T, db *sql.DB, key Key) State {
	t.Helper()
	var s string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT state FROM authority_outbox
		WHERE account_id = $1 AND request_id = $2`, key.AccountID, key.RequestID).Scan(&s))
	return State(s)
}

// Prepare runs before the record and sees the row pending; Apply runs after
// it, in the same transaction, and sees the row committed. Apply gets the
// stored bytes, the state and the answer.
func TestReceiptRunsAroundTheRecord(t *testing.T) {
	db := outboxDB(t)
	r := receiptRow(t, db)
	body := committedBody(t, r.Key)
	f := &fakeReceipt{key: r.Key, proceed: true}
	w, _, ev, _ := receiptWorker(t, db, &answer{t: t, status: http.StatusOK, body: body}, f)

	o, err := w.Deliver(t.Context(), r.Key)
	require.NoError(t, err)
	assert.Equal(t, StateCommitted, o.State)
	assert.Equal(t, []string{"prepare:pending", "apply:committed"}, f.seen())
	require.Len(t, f.got, 1)
	assert.Equal(t, receiptCall{body: r.Body, state: string(StateCommitted), outcome: body}, f.got[0])
	assert.Empty(t, ev.errs)
}

// An Apply error rolls the record back: the row stays pending, the error
// reaches the hook, and the next pass sends it again.
func TestReceiptApplyErrorRollsBackTheRecord(t *testing.T) {
	db := outboxDB(t)
	r := receiptRow(t, db)
	p := &answer{t: t, status: http.StatusOK, body: committedBody(t, r.Key)}
	f := &fakeReceipt{key: r.Key, proceed: true, failApply: 1}
	w, c, ev, _ := receiptWorker(t, db, p, f)

	worked, err := w.step(t.Context())
	assert.True(t, worked)
	require.ErrorIs(t, err, errReceipt)
	assert.Equal(t, StatePending, stateOf(t, db, r.Key), "the record rolled back with the receipt")
	assert.Equal(t, []string{OpRecord}, ev.errs)

	c.advance(leaseDuration + time.Second)
	worked, err = w.step(t.Context())
	assert.True(t, worked)
	require.NoError(t, err)
	assert.Equal(t, int32(2), p.calls.Load(), "the row was sent again")
	assert.Equal(t, StateCommitted, stateOf(t, db, r.Key))
	assert.Equal(t, []string{"prepare:pending", "apply:committed", "prepare:pending", "apply:committed"}, f.seen())
}

// A Prepare error rolls the record back too, before anything is recorded.
func TestReceiptPrepareErrorRollsBackTheRecord(t *testing.T) {
	db := outboxDB(t)
	r := receiptRow(t, db)
	f := &fakeReceipt{key: r.Key, proceed: true, failPrepare: 1}
	w, _, _, _ := receiptWorker(t, db, &answer{t: t, status: http.StatusOK, body: committedBody(t, r.Key)}, f)

	_, err := w.Deliver(t.Context(), r.Key)
	require.ErrorIs(t, err, errReceipt)
	assert.Equal(t, StatePending, stateOf(t, db, r.Key))
	assert.Equal(t, []string{"prepare:pending"}, f.seen())
}

func TestReceiptPrepareFalseSkipsApply(t *testing.T) {
	db := outboxDB(t)
	r := receiptRow(t, db)
	f := &fakeReceipt{key: r.Key, proceed: false, signal: "never"}
	w, _, _, sig := receiptWorker(t, db, &answer{t: t, status: http.StatusOK, body: committedBody(t, r.Key)}, f)

	o, err := w.Deliver(t.Context(), r.Key)
	require.NoError(t, err)
	assert.Equal(t, StateCommitted, o.State, "the record still applies")
	assert.Equal(t, []string{"prepare:pending"}, f.seen())
	assert.Empty(t, sig.all())
}

// A row already resolved runs no receipt: a second Deliver sends nothing and
// calls neither method, and a late record of it (a sender whose lease ran
// out) applies nothing, so Apply never runs twice.
func TestReceiptNotRunWhenAlreadyRecorded(t *testing.T) {
	db := outboxDB(t)
	r := receiptRow(t, db)
	body := committedBody(t, r.Key)
	p := &answer{t: t, status: http.StatusOK, body: body}
	f := &fakeReceipt{key: r.Key, proceed: true, signal: "sig"}
	w, _, _, sig := receiptWorker(t, db, p, f)

	_, err := w.Deliver(t.Context(), r.Key)
	require.NoError(t, err)
	require.Equal(t, []string{"prepare:pending", "apply:committed"}, f.seen())

	_, err = w.Deliver(t.Context(), r.Key)
	require.NoError(t, err)
	assert.Equal(t, int32(1), p.calls.Load(), "a resolved row is not sent")
	assert.Equal(t, []string{"prepare:pending", "apply:committed"}, f.seen(), "neither method ran")

	applied, err := w.recordFinal(t.Context(), r.Key, Outcome{State: StateCommitted, Body: body})
	require.NoError(t, err)
	assert.False(t, applied)
	assert.Len(t, f.got, 1, "Apply ran once")
	assert.Len(t, sig.all(), 1, "the signal was raised once")
}

func TestReceiptReachedByDeliverAndRun(t *testing.T) {
	db := outboxDB(t)
	viaDeliver, viaRun := receiptRow(t, db), receiptRow(t, db)
	byBody := map[string][]byte{string(viaDeliver.Body): committedBody(t, viaDeliver.Key),
		string(viaRun.Body): committedBody(t, viaRun.Key)}
	f := &fakeReceipt{key: viaDeliver.Key, proceed: true}
	w, _, _, _ := receiptWorker(t, db, fakePoster(func(_ context.Context, _ send.Lane, _ send.Endpoint, b []byte) (int, []byte, error) {
		return http.StatusOK, byBody[string(b)], nil
	}), f)

	_, err := w.Deliver(t.Context(), viaDeliver.Key)
	require.NoError(t, err)
	require.Len(t, f.got, 1, "Deliver reached the receipt")

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	require.Eventually(t, func() bool { return stateOf(t, db, viaRun.Key) == StateCommitted },
		10*time.Second, 20*time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	require.Len(t, f.got, 2, "Run reached the receipt")
	assert.Equal(t, viaRun.Body, f.got[1].body)
}

// A non-empty signal reaches OnSignal with the key, once, after Apply; an
// empty one reaches nothing.
func TestReceiptSignalAfterApply(t *testing.T) {
	db := outboxDB(t)
	for _, signal := range []string{"authority_signal", ""} {
		t.Run("signal "+signal, func(t *testing.T) {
			r := receiptRow(t, db)
			f := &fakeReceipt{key: r.Key, proceed: true, signal: signal}
			w, _, _, sig := receiptWorker(t, db, &answer{t: t, status: http.StatusOK, body: committedBody(t, r.Key)}, f)

			_, err := w.Deliver(t.Context(), r.Key)
			require.NoError(t, err)
			if signal == "" {
				assert.Empty(t, sig.all())
				return
			}
			assert.Equal(t, []string{r.RequestID.String() + "/" + signal}, sig.all())
		})
	}
}

func TestRowsWithoutAReceiptRecordAsBefore(t *testing.T) {
	db := outboxDB(t)
	r := pendingRow(t, send.EndpointTransactions, send.LaneMain)
	insert(t, db, r)
	f := &fakeReceipt{key: r.Key, proceed: true}
	w, _, ev, sig := receiptWorker(t, db, &answer{t: t, status: http.StatusOK, body: committedBody(t, r.Key)}, f)

	o, err := w.Deliver(t.Context(), r.Key)
	require.NoError(t, err)
	assert.Equal(t, StateCommitted, o.State)
	assert.Empty(t, f.seen(), "an op with no receipt never reaches one")
	assert.Empty(t, sig.all())
	assert.Empty(t, ev.errs)
}

// readFinal runs ReadFinalTx in its own transaction.
func readFinal(t *testing.T, db *sql.DB, key Key) (string, []byte, Outcome, error) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { assert.NoError(t, tx.Rollback()) }()
	return ReadFinalTx(t.Context(), tx, key)
}

// record stores o on key's row in its own transaction.
func record(t *testing.T, db *sql.DB, key Key, o Outcome) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	applied, err := RecordOutcomeTx(t.Context(), tx, key, o)
	require.NoError(t, err)
	require.True(t, applied)
	require.NoError(t, tx.Commit())
}

func TestReadFinalTx(t *testing.T) {
	db := outboxDB(t)
	t.Run("pending", func(t *testing.T) {
		r := receiptRow(t, db)
		_, _, _, err := readFinal(t, db, r.Key)
		require.ErrorIs(t, err, ErrPending)
	})
	t.Run("absent", func(t *testing.T) {
		_, _, _, err := readFinal(t, db, newKey())
		require.ErrorIs(t, err, ErrNotFound)
	})
	t.Run("committed", func(t *testing.T) {
		r := receiptRow(t, db)
		committed := committedBody(t, r.Key)
		record(t, db, r.Key, Outcome{State: StateCommitted, Body: committed})
		op, body, o, err := readFinal(t, db, r.Key)
		require.NoError(t, err)
		assert.Equal(t, receiptOp, op)
		assert.Equal(t, r.Body, body)
		assert.Equal(t, Outcome{State: StateCommitted, Body: committed}, o)
	})
	t.Run("an outcome that names another request", func(t *testing.T) {
		r := receiptRow(t, db)
		record(t, db, r.Key, Outcome{State: StateCommitted, Body: committedBody(t, newKey())})
		_, _, _, err := readFinal(t, db, r.Key)
		require.ErrorIs(t, err, ErrUnverifiedOutcome)
	})
}

// ReadFinalTx takes no lock: it returns while another transaction holds the
// row FOR UPDATE.
func TestReadFinalTxTakesNoLock(t *testing.T) {
	db := outboxDB(t)
	r := receiptRow(t, db)
	record(t, db, r.Key, Outcome{State: StateCommitted, Body: committedBody(t, r.Key)})

	holder, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	held, err := ClaimForWriteTx(t.Context(), holder, r.Key)
	require.NoError(t, err)
	require.NotNil(t, held)

	done := make(chan error, 1)
	go func() {
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			done <- err
			return
		}
		_, _, _, err = ReadFinalTx(t.Context(), tx, r.Key)
		done <- errors.Join(err, tx.Rollback())
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
		require.NoError(t, holder.Rollback())
	case <-time.After(time.Second):
		require.NoError(t, holder.Rollback())
		select {
		case err := <-done:
			t.Logf("the read returned once the lock was released: %v", err)
		case <-time.After(10 * time.Second):
		}
		t.Fatal("ReadFinalTx waited on the row lock")
	}
}
