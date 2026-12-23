package outbox

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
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
	// onApply, when set, runs at the end of each Apply.
	onApply func()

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
	if f.onApply != nil {
		f.onApply()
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

// A commit that certainly rolled back raises no signal and no security
// event. The context ends after Apply and before COMMIT, so database/sql
// rolls the transaction back and Commit answers its error: the row stays
// pending and is sent again.
func TestCertainRollbackRaisesNoSignalOrEvent(t *testing.T) {
	db := outboxDB(t)
	for _, tc := range []struct {
		name   string
		status int
		body   func(t *testing.T, key Key) []byte
	}{
		{"committed", http.StatusOK, committedBody},
		{"rejected", http.StatusBadRequest, func(t *testing.T, _ Key) []byte { return envelope(t, ac.ErrorBadSignature) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := receiptRow(t, db)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := &fakeReceipt{key: r.Key, proceed: true, signal: "authority_signal", onApply: cancel}
			w, _, ev, sig := receiptWorker(t, db, &answer{t: t, status: tc.status, body: tc.body(t, r.Key)}, f)

			_, err := w.Deliver(ctx, r.Key)
			require.Error(t, err)
			assert.True(t, rolledBack(err), "the commit certainly rolled back: %v", err)
			assert.Len(t, f.got, 1, "Apply ran")
			assert.Empty(t, sig.all(), "no signal for a record that rolled back")
			ev.mu.Lock()
			assert.Empty(t, ev.security, "no security event for a record that rolled back")
			ev.mu.Unlock()
			assert.Equal(t, StatePending, stateOf(t, db, r.Key))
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

// The tests below pin the rule of migration 000260's transition trigger that
// the receipt relies on: a pending key binding leaves the bound set for
// 'unenrolled' only once its own enroll_new outbox row holds a final refused
// or rejected outcome, which the receipt records before it demotes. They live
// here because no Go source outside this client names the outbox table; the
// rest of 000260's tests are in internal/database.

const transitionMessage = "account_key_binding_transition"

// pendingBinding stores, as the owner, a user whose binding was walked from
// the unenrolled marker to pending under a fresh request id, and returns the
// user and the request id. The user is deleted at cleanup; the binding goes
// with it, and outboxDB empties the outbox.
func pendingBinding(t *testing.T, owner *sql.DB) (user, request uuid.UUID) {
	t.Helper()
	user, request = testdb.CreateUser(t, owner), uuid.New()
	t.Cleanup(func() {
		_, err := owner.Exec(`DELETE FROM users WHERE id = $1`, user)
		assert.NoError(t, err)
	})
	_, err := owner.ExecContext(t.Context(), `INSERT INTO account_key_bindings (user_id, status, registered_at)
		VALUES ($1, 'unenrolled', NOW())`, user)
	require.NoError(t, err)
	d := make([]byte, 48)
	_, err = owner.ExecContext(t.Context(), `UPDATE account_key_bindings SET status = 'pending', realm_id = $2,
		request_id = $3, intent_digest = $4, root_digest = $4, ek_binding_digest = $4, key_version = 1,
		credential_epoch_digest = $4, updated_at = NOW() WHERE user_id = $1`, user, uuid.New(), request, d)
	require.NoError(t, err)
	return user, request
}

// seedOutcome writes user's outbox row for request in state, with an outcome
// unless the row is pending. It runs as the owner: the runtime cannot insert
// a resolved row.
func seedOutcome(t *testing.T, owner *sql.DB, user, request uuid.UUID, op, state string) {
	t.Helper()
	_, err := owner.ExecContext(t.Context(), `INSERT INTO authority_outbox
		(account_id, request_id, endpoint, lane, op, body, intent_digest, state, outcome, resolved_at)
		VALUES ($1, $2, 'transactions', 'registration', $3, '\x01'::bytea, $4, $5::text,
		        CASE WHEN $5::text = 'pending' THEN NULL ELSE '\x02'::bytea END,
		        CASE WHEN $5::text = 'pending' THEN NULL ELSE NOW() END)`,
		user, request, op, make([]byte, 48), state)
	require.NoError(t, err)
}

// demoteSQL moves a binding to unenrolled and clears its request fields, as
// the receipt does for a refused or rejected answer.
const demoteSQL = `UPDATE account_key_bindings
	SET status = 'unenrolled', realm_id = NULL, request_id = NULL, intent_digest = NULL, root_digest = NULL,
	    ek_binding_digest = NULL, key_version = NULL, credential_epoch_digest = NULL, receipt = 'none',
	    blocked_reason = NULL, activated_at = NULL, updated_at = NOW()
	WHERE user_id = $1`

// requireTransition asserts err is the transition trigger's refusal, whose
// message is fixed and carries nothing of the row.
func requireTransition(t *testing.T, err error) {
	t.Helper()
	var pqErr *pq.Error
	require.ErrorAs(t, err, &pqErr)
	assert.Equal(t, "23001", string(pqErr.Code))
	assert.Equal(t, transitionMessage, pqErr.Message)
	assert.Empty(t, pqErr.Detail)
	assert.Empty(t, pqErr.Hint)
}

func bindingStatus(t *testing.T, db *sql.DB, user uuid.UUID) (status string, request uuid.NullUUID) {
	t.Helper()
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT status, request_id FROM account_key_bindings
		WHERE user_id = $1`, user).Scan(&status, &request))
	return status, request
}

// The runtime role runs every demote, so only the trigger can refuse it.
func TestBindingDemoteNeedsAFinalRefusal(t *testing.T) {
	runtime := outboxDB(t)
	owner := testdb.AdminDB(t)

	type outboxRow struct {
		otherRequest bool
		op, state    string
	}
	cases := []struct {
		name   string
		outbox *outboxRow
		allow  bool
	}{
		{"no outbox row", nil, false},
		{"outbox row still pending", &outboxRow{op: "enroll_new", state: "pending"}, false},
		{"outcome committed", &outboxRow{op: "enroll_new", state: "committed"}, false},
		{"outcome conflict", &outboxRow{op: "enroll_new", state: "conflict"}, false},
		{"refusal of another request", &outboxRow{otherRequest: true, op: "enroll_new", state: "refused"}, false},
		{"refusal of another op", &outboxRow{op: "rotate_ek", state: "refused"}, false},
		{"outcome refused", &outboxRow{op: "enroll_new", state: "refused"}, true},
		{"outcome rejected", &outboxRow{op: "enroll_new", state: "rejected"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user, request := pendingBinding(t, owner)
			if tc.outbox != nil {
				if tc.outbox.otherRequest {
					request = uuid.New()
				}
				seedOutcome(t, owner, user, request, tc.outbox.op, tc.outbox.state)
			}

			_, err := runtime.ExecContext(t.Context(), demoteSQL, user)
			status, _ := bindingStatus(t, owner, user)
			if tc.allow {
				require.NoError(t, err)
				assert.Equal(t, "unenrolled", status)
				return
			}
			requireTransition(t, err)
			assert.Equal(t, "pending", status)
		})
	}
}

// The order the receipt uses: RecordOutcomeTx, then the demote, in one
// transaction. The trigger's plain read sees the transaction's own record;
// the demote before the record is refused.
func TestBindingDemoteSeesTheOutcomeRecordedInTheSameTransaction(t *testing.T) {
	runtime := outboxDB(t)
	owner := testdb.AdminDB(t)
	for _, recordFirst := range []bool{true, false} {
		name := "demote before the record"
		if recordFirst {
			name = "record, then demote"
		}
		t.Run(name, func(t *testing.T) {
			user, request := pendingBinding(t, owner)
			key := Key{AccountID: user, RequestID: request}
			r := pendingRow(t, send.EndpointTransactions, send.LaneRegistration)
			r.Key, r.Op = key, receiptOp
			insert(t, runtime, r)

			tx, err := runtime.BeginTx(t.Context(), nil)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback() }()
			if !recordFirst {
				_, err = tx.ExecContext(t.Context(), demoteSQL, user)
				requireTransition(t, err)
				return
			}
			applied, err := RecordOutcomeTx(t.Context(), tx, key, Outcome{State: StateRefused, Body: refusedBody(t, request)})
			require.NoError(t, err)
			require.True(t, applied)
			_, err = tx.ExecContext(t.Context(), demoteSQL, user)
			require.NoError(t, err)
			require.NoError(t, tx.Commit())
			status, _ := bindingStatus(t, owner, user)
			assert.Equal(t, "unenrolled", status)
		})
	}
}

// The runtime cannot repoint a pending binding's request_id at an older
// request the authority refused, and so cannot use that refusal to demote.
func TestBindingRequestCannotBeRepointedAtARefusal(t *testing.T) {
	runtime := outboxDB(t)
	owner := testdb.AdminDB(t)
	user, request := pendingBinding(t, owner)
	older := uuid.New()
	seedOutcome(t, owner, user, older, "enroll_new", "refused")

	_, err := runtime.ExecContext(t.Context(), `UPDATE account_key_bindings SET request_id = $2, updated_at = NOW()
		WHERE user_id = $1`, user, older)
	requireTransition(t, err)
	_, err = runtime.ExecContext(t.Context(), demoteSQL, user)
	requireTransition(t, err)

	status, got := bindingStatus(t, owner, user)
	assert.Equal(t, "pending", status)
	assert.Equal(t, uuid.NullUUID{UUID: request, Valid: true}, got)
}

// The EK challenge changes only on a row that was unenrolled (decision 25):
// a demote cannot carry one in, even with the refusal that admits the demote.
func TestBindingDemoteCannotSetAChallenge(t *testing.T) {
	runtime := outboxDB(t)
	owner := testdb.AdminDB(t)
	user, request := pendingBinding(t, owner)
	seedOutcome(t, owner, user, request, "enroll_new", "refused")
	withChallenge := strings.Replace(demoteSQL, "updated_at = NOW()",
		"updated_at = NOW(), challenge_digest = $2, challenge_expires_at = NOW() + interval '5 minutes'", 1)
	require.NotEqual(t, demoteSQL, withChallenge)

	_, err := runtime.ExecContext(t.Context(), withChallenge, user, make([]byte, 48))
	requireTransition(t, err)
	status, _ := bindingStatus(t, owner, user)
	assert.Equal(t, "pending", status)

	_, err = runtime.ExecContext(t.Context(), demoteSQL, user)
	require.NoError(t, err, "control: the demote without a challenge")
}
