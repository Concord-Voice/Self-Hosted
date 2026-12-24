package outbox

import (
	"context"
	crand "crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// requestTimeout is the deadline on one send, the whole leader walk
// included. It covers send.WalkTimeout, so a node that accepts a connection
// and never answers costs one attempt and the walk still reaches every other
// node, plus room for the wait on a lane slot.
const requestTimeout = send.WalkTimeout + 2*time.Second

const (
	// leaseDuration is how long a claim keeps other senders off a row. It
	// covers one send at requestTimeout and the record after it at
	// recordTimeout.
	leaseDuration = 60 * time.Second
	// recordTimeout bounds the record of one answer, so a record that waits
	// on a pool connection or a row lock cannot stall Run's loop.
	recordTimeout = 10 * time.Second
	// claimTimeout bounds the claim statement. SKIP LOCKED passes over row
	// locks, but not a wait on a table lock or a pool connection.
	claimTimeout = 10 * time.Second
	// backoffBase and backoffCap bound a pending row's retry delay: the
	// ceiling doubles from backoffBase with each attempt up to backoffCap,
	// and the delay is drawn uniformly from zero to the ceiling.
	backoffBase = time.Second
	backoffCap  = 60 * time.Second
	// idlePoll is Run's wait when no row is due or the database failed.
	idlePoll = time.Second
)

// The classes a row that stays pending records in last_error_class: short
// fixed names, never an error's text.
const (
	classTimeout          = "timeout"
	classNotLeader        = "not_leader"
	classUnreachable      = "unreachable"
	classResponseTooLarge = "response_too_large"
	classTransport        = "transport"
	classUnavailable      = "unavailable"
	classMalformed        = "malformed_response"
	classMismatched       = "mismatched_response"
	classUnexpectedStatus = "unexpected_status"
)

// The operations OnError names.
const (
	OpClaim  = "claim"
	OpRecord = "record"
	OpSend   = "send"
)

// RetryError is what onError receives with OpSend: a send whose answer left
// the row pending. Class is one of the worker's fixed error classes, the value
// stored in last_error_class, and never text from the answer or the error.
type RetryError struct{ Class string }

func (e *RetryError) Error() string { return "outbox: send left the row pending: " + e.Class }

// Poster sends stored bytes to the authority. *send.Client is the one
// implementation; tests use a fake.
type Poster interface {
	Post(ctx context.Context, ln send.Lane, ep send.Endpoint, body []byte) (status int, respBody []byte, err error)
}

var _ Poster = (*send.Client)(nil)

// Worker sends pending rows and records their outcomes. Any number of
// Workers, in one process or many, may run on the same table: a claim skips
// rows another holds, and a record changes only a row still pending.
type Worker struct {
	db              *sql.DB
	poster          Poster
	onSecurityEvent func(Key, State)
	onError         func(op string, err error)
	receipts        Receipts

	now     func() time.Time
	randN   func(n int64) int64 // uniform in [0, n)
	timeout time.Duration
}

// NewWorker builds a Worker. onSecurityEvent is called at least once for each
// row this Worker resolves as rejected or conflict, after the record: when
// the record's commit result is unknown the event is raised anyway, and a
// commit that did not land sends and reports the row again. A process that
// stops after the commit and before the hook runs raises no event; the row
// keeps the refusal. onError is called with OpClaim or OpRecord for each
// database failure, and with OpSend and a *RetryError for each send that
// leaves the row pending. Neither may be nil, so neither kind of event can be
// dropped. receipts runs an op's Receipt in the record transaction of each of
// its rows; a non-empty ByOp needs OnSignal and no nil Receipt.
func NewWorker(db *sql.DB, p Poster, onSecurityEvent func(Key, State), onError func(op string, err error),
	receipts Receipts) (*Worker, error) {
	if db == nil || p == nil || onSecurityEvent == nil || onError == nil {
		return nil, errors.New("outbox: NewWorker needs a database, a poster and both hooks")
	}
	if err := receipts.check(); err != nil {
		return nil, err
	}
	return &Worker{
		db: db, poster: p, onSecurityEvent: onSecurityEvent, onError: onError, receipts: receipts,
		now:     time.Now,
		randN:   cryptoInt64N,
		timeout: requestTimeout,
	}, nil
}

// Run sends due rows one at a time until ctx is done. It waits idlePoll when
// no row is due or the database fails. Package startup runs it.
func (w *Worker) Run(ctx context.Context) {
	for ctx.Err() == nil {
		worked, err := w.step(ctx)
		if worked && err == nil {
			continue
		}
		t := time.NewTimer(idlePoll)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
	}
}

// step claims one due row, sends it and records the answer. It reports
// whether a row was claimed. A database failure goes to onError and is
// returned.
func (w *Worker) step(ctx context.Context) (bool, error) {
	c, err := w.claimDue(ctx)
	if err != nil {
		if ctx.Err() == nil {
			w.onError(OpClaim, err)
		}
		return false, err
	}
	if c == nil {
		return false, nil
	}
	return true, w.attemptAndSettle(ctx, *c)
}

// Deliver sends key's row now, whatever its backoff or lease, and returns
// the outcome recorded for it, read back after the record. A row already
// resolved is returned without a send. A row the attempt left pending is
// ErrPending; an absent row is ErrNotFound.
//
// A send that overlaps a Worker's send of the same row is harmless: the bytes
// are identical, the authority deduplicates on the key, and only the first
// record applies.
func (w *Worker) Deliver(ctx context.Context, key Key) (Outcome, error) {
	c, err := w.claimKey(ctx, key)
	if err != nil {
		return Outcome{}, err
	}
	if c != nil {
		if err := w.attemptAndSettle(ctx, *c); err != nil {
			return Outcome{}, err
		}
	}
	return w.recorded(ctx, key)
}

// claim is a claimed row: what a send needs and the attempt count the claim
// set, which a retry record is guarded on.
type claim struct {
	key      Key
	endpoint send.Endpoint
	lane     send.Lane
	body     []byte
	attempts int
}

// claimDue leases the earliest due pending row that no other sender holds,
// or returns nil. It is one statement, so its transaction is as short as it
// can be; SKIP LOCKED passes over a row another claim is taking, and
// claimTimeout bounds the waits it does not cover. The count saturates at the
// column's maximum: an overflow would fail the statement on the same row at
// every poll and stop the worker for every row. presencehook's pooled-lock
// guard pins this function's exact source: change it only with that guard.
func (w *Worker) claimDue(ctx context.Context) (*claim, error) {
	cctx, cancel := context.WithTimeout(ctx, claimTimeout)
	defer cancel()
	now := w.now()
	return scanClaim(w.db.QueryRowContext(cctx, `UPDATE authority_outbox o
		SET claimed_until = $2, attempts = LEAST(o.attempts, 2147483646) + 1
		FROM (SELECT account_id, request_id FROM authority_outbox
			WHERE state = 'pending' AND next_attempt_at <= $1
			AND (claimed_until IS NULL OR claimed_until <= $1)
			ORDER BY next_attempt_at LIMIT 1
			FOR UPDATE SKIP LOCKED) due
		WHERE o.account_id = due.account_id AND o.request_id = due.request_id
		RETURNING o.account_id, o.request_id, o.endpoint, o.lane, o.body, o.attempts`,
		now, now.Add(leaseDuration)))
}

// claimKey leases key's row if it is pending, or returns nil.
func (w *Worker) claimKey(ctx context.Context, key Key) (*claim, error) {
	cctx, cancel := context.WithTimeout(ctx, claimTimeout)
	defer cancel()
	c, err := scanClaim(w.db.QueryRowContext(cctx, `UPDATE authority_outbox
		SET claimed_until = $3, attempts = LEAST(attempts, 2147483646) + 1
		WHERE account_id = $1 AND request_id = $2 AND state = 'pending'
		RETURNING account_id, request_id, endpoint, lane, body, attempts`,
		key.AccountID, key.RequestID, w.now().Add(leaseDuration)))
	if err != nil && ctx.Err() == nil {
		w.onError(OpClaim, err)
	}
	return c, err
}

func scanClaim(row *sql.Row) (*claim, error) {
	var (
		c              claim
		endpoint, lane string
	)
	err := row.Scan(&c.key.AccountID, &c.key.RequestID, &endpoint, &lane, &c.body, &c.attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("outbox: claim row: %w", err)
	}
	if c.endpoint, err = parseEndpoint(endpoint); err != nil {
		return nil, err
	}
	if c.lane, err = parseLane(lane); err != nil {
		return nil, err
	}
	return &c, nil
}

// attemptAndSettle sends c's stored bytes outside any transaction, under
// the per-request deadline, and records the answer. The record runs under a
// context derived from ctx, so when ctx itself ended the record fails and
// nothing is recorded: the lease runs out and the row is sent again.
func (w *Worker) attemptAndSettle(ctx context.Context, c claim) error {
	sctx, cancel := context.WithTimeout(ctx, w.timeout)
	status, body, err := w.poster.Post(sctx, c.lane, c.endpoint, c.body)
	cancel()
	v := classify(c.key, c.endpoint, status, body, err)
	// A retry is reported, so a client that can deliver nothing (a wrong URL,
	// a pin that does not match) is visible. A send cut off by shutdown is not
	// a failure, as on the claim and the record.
	if v.state == StatePending && ctx.Err() == nil {
		w.onError(OpSend, &RetryError{Class: v.class})
	}
	rctx, rcancel := context.WithTimeout(ctx, recordTimeout)
	defer rcancel()
	if err := w.settle(rctx, c, v); err != nil {
		// A shutdown mid-record is not a database failure, as on the claim.
		if ctx.Err() == nil {
			w.onError(OpRecord, err)
		}
		return err
	}
	return nil
}

// settle records v on c's row. A final verdict goes through RecordOutcomeTx;
// a retry sets the next attempt and the class, guarded on the row still being
// pending under this claim's attempt, so a sender whose lease ran out cannot
// reschedule a newer claim.
func (w *Worker) settle(ctx context.Context, c claim, v verdict) error {
	if v.state.Final() {
		applied, err := w.recordFinal(ctx, c.key, Outcome{State: v.state, Body: v.body})
		// An update that applied raises the event even when the commit
		// reported an error: the commit may have landed, and a duplicate
		// event is better than a lost one. recordFinal reports a commit that
		// certainly rolled back as not applied.
		if applied && (v.state == StateRejected || v.state == StateConflict) {
			w.onSecurityEvent(c.key, v.state)
		}
		return err
	}
	next := w.now().Add(backoff(c.attempts, w.randN))
	_, err := w.db.ExecContext(ctx, `UPDATE authority_outbox
		SET next_attempt_at = $3, claimed_until = NULL, last_error_class = $4
		WHERE account_id = $1 AND request_id = $2 AND state = 'pending' AND attempts = $5`,
		c.key.AccountID, c.key.RequestID, next, v.class, c.attempts)
	if err != nil {
		return fmt.Errorf("outbox: record retry: %w", err)
	}
	return nil
}

// recordFinal is RecordOutcomeTx in its own short transaction, with the
// receipt of the row's op around it: Prepare, the record, then Apply when the
// record applied and Prepare returned proceed. An error from either method
// rolls the whole transaction back, so the row stays pending and is sent
// again. A non-empty signal goes to OnSignal once the record applied, even
// when the commit result is unknown; a commit that certainly rolled back
// (rolledBack) raises no signal and reports the record as not applied, so
// settle raises no security event for it either. A row whose op has no
// receipt records as RecordOutcomeTx alone.
func (w *Worker) recordFinal(ctx context.Context, key Key, o Outcome) (applied bool, err error) {
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("outbox: begin record: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("outbox: roll back record: %w", rbErr))
		}
	}()
	rc, op, body, err := w.receiptFor(ctx, tx, key)
	if err != nil {
		return false, err
	}
	proceed := false
	if rc != nil {
		if proceed, err = rc.Prepare(ctx, tx, body); err != nil {
			return false, fmt.Errorf("outbox: prepare the %s receipt: %w", op, err)
		}
	}
	applied, err = RecordOutcomeTx(ctx, tx, key, o)
	if err != nil {
		return false, err
	}
	var signal string
	if applied && proceed {
		if signal, err = rc.Apply(ctx, tx, body, string(o.State), o.Body); err != nil {
			return false, fmt.Errorf("outbox: apply the %s receipt: %w", op, err)
		}
	}
	commitErr := tx.Commit()
	if commitErr != nil && rolledBack(commitErr) {
		return false, fmt.Errorf("outbox: commit record: %w", commitErr)
	}
	if signal != "" {
		w.receipts.OnSignal(key, signal)
	}
	if commitErr != nil {
		return applied, fmt.Errorf("outbox: commit record: %w", commitErr)
	}
	return applied, nil
}

// rolledBack reports whether a commit error means the transaction certainly
// did not commit: database/sql answers ErrTxDone for a transaction its
// context already rolled back, and the context's error when that context
// ended before COMMIT was sent. Any other commit error is ambiguous.
func rolledBack(err error) bool {
	return errors.Is(err, sql.ErrTxDone) || errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

// recorded reads key's row: its outcome when resolved, ErrPending while
// pending, ErrNotFound when absent.
func (w *Worker) recorded(ctx context.Context, key Key) (Outcome, error) {
	rctx, cancel := context.WithTimeout(ctx, recordTimeout)
	defer cancel()
	var (
		state, endpoint string
		body            []byte
	)
	err := w.db.QueryRowContext(rctx, `SELECT state, endpoint, outcome FROM authority_outbox
		WHERE account_id = $1 AND request_id = $2`, key.AccountID, key.RequestID).Scan(&state, &endpoint, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return Outcome{}, ErrNotFound
	}
	if err != nil {
		return Outcome{}, fmt.Errorf("outbox: read outcome: %w", err)
	}
	return storedOutcome(key, state, endpoint, body)
}

// ErrUnverifiedOutcome is a resolved row whose stored outcome is not one
// the worker could have recorded for it: the bytes do not decode as that
// state's answer, or name another key. The database role that records
// outcomes can write any final state, so a stored outcome is checked again
// before it is returned. The check binds the bytes to the row's key and
// state; it does not verify the authority's signature, which a consumer that
// acts on a committed answer must do.
var ErrUnverifiedOutcome = errors.New("outbox: the stored outcome does not match its row")

// storedOutcomeHolds reports whether body is an answer classify would have
// recorded as s for key on ep.
func storedOutcomeHolds(key Key, ep send.Endpoint, s State, body []byte) bool {
	status := map[State]int{
		StateCommitted: http.StatusOK,
		StateRefused:   http.StatusOK,
		StateRejected:  http.StatusBadRequest,
		StateConflict:  http.StatusConflict,
	}[s]
	return status != 0 && classify(key, ep, status, body, nil).state == s
}

// verdict is one answer, classified: a final state with the response bytes,
// or StatePending with the class to record.
type verdict struct {
	state State
	body  []byte
	class string
}

// classify maps one send's answer to a verdict. Only the authority's
// documented answers are final, each checked against its layout: 200
// `committed` on either endpoint or `device-committed` on the device
// endpoint, whose result names this row's account and request, or a
// `refused` that names this request; 400 with an `error` envelope; and 409
// with the request_conflict envelope. Everything else stays pending: 503, a
// timeout, a lost connection, an unexpected status, a body that does not
// hold its status's layout, and an answer for another request. The pinned
// authority's answers are deterministic for identical bytes, so an
// unreadable one is retried rather than guessed at.
func classify(key Key, ep send.Endpoint, status int, body []byte, err error) verdict {
	if err != nil {
		return pending(errorClass(err))
	}
	final := func(s State) verdict { return verdict{state: s, body: body} }
	switch status {
	case http.StatusOK:
		if account, request, ok := committedFor(ep, body); ok {
			if account != key.AccountID.String() || request != key.RequestID.String() {
				return pending(classMismatched)
			}
			return final(StateCommitted)
		}
		if r, derr := ac.DecodeRefused(body); derr == nil {
			if r.RequestID != key.RequestID.String() {
				return pending(classMismatched)
			}
			return final(StateRefused)
		}
		return pending(classMalformed)
	case http.StatusBadRequest:
		if _, derr := ac.DecodeErrorEnvelope(body); derr == nil {
			return final(StateRejected)
		}
		return pending(classMalformed)
	case http.StatusConflict:
		if e, derr := ac.DecodeErrorEnvelope(body); derr == nil && e.Code == string(ac.ErrorRequestConflict) {
			return final(StateConflict)
		}
		return pending(classMalformed)
	case http.StatusServiceUnavailable:
		return pending(classUnavailable)
	}
	return pending(classUnexpectedStatus)
}

func pending(class string) verdict { return verdict{state: StatePending, class: class} }

// committedFor reports whether body is a 200 commit for ep, and returns the
// account and request ids its result names: a `committed` on either endpoint
// names them in its result, a `device-committed` on the device endpoint in
// its bundle's device result. The ids are the contract's canonical lowercase
// form, as uuid.UUID's String writes them. A commit whose nested result does
// not decode is not one.
func committedFor(ep send.Endpoint, body []byte) (account, request string, ok bool) {
	if c, err := ac.DecodeCommitted(body); err == nil {
		r, err := ac.DecodeResult(c.Result)
		return r.AccountID, r.RequestID, err == nil
	}
	if ep != send.EndpointDeviceTransactions {
		return "", "", false
	}
	dc, err := ac.DecodeDeviceCommitted(body)
	if err != nil {
		return "", "", false
	}
	b, err := ac.DecodeDeviceBundle(dc.DeviceBundle)
	if err != nil {
		return "", "", false
	}
	r, err := ac.DecodeDeviceResult(b.DeviceResult)
	return r.AccountID, r.RequestID, err == nil
}

// errorClass names a failed send. A walk that found every node a standby is
// not_leader; one that reached no node is unreachable.
func errorClass(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return classTimeout
	case errors.Is(err, send.ErrResponseTooLarge):
		return classResponseTooLarge
	case errors.Is(err, send.ErrNotLeader):
		return classNotLeader
	case errors.Is(err, send.ErrNoAuthority):
		return classUnreachable
	}
	return classTransport
}

// backoff is the delay before the next attempt after attempts sends: full
// jitter, uniform in [0, ceiling], where the ceiling is backoffBase doubled
// for each attempt after the first, capped at backoffCap.
func backoff(attempts int, randN func(n int64) int64) time.Duration {
	ceiling := backoffBase
	for i := 1; i < attempts && ceiling < backoffCap; i++ {
		ceiling *= 2
	}
	ceiling = min(ceiling, backoffCap)
	return time.Duration(randN(int64(ceiling) + 1))
}

// cryptoInt64N is uniform in [0, n). The jitter needs no secrecy; crypto/rand
// keeps math/rand out of the package. crypto/rand.Reader does not fail on the
// supported platforms; if it ever did, the longest delay is the safe answer.
func cryptoInt64N(n int64) int64 {
	v, err := crand.Int(crand.Reader, big.NewInt(n))
	if err != nil {
		return n - 1
	}
	return v.Int64()
}
