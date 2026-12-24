package outbox

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Receipt is an op's receipt: the control plane's own state that a final
// answer for one of the op's rows moves. The Worker runs it inside the
// transaction that records the answer, in two phases. Prepare runs before
// RecordOutcomeTx and takes the locks the receipt needs ahead of the outbox
// row; Apply runs after it, only when the record applied and Prepare returned
// proceed, and returns a signal for Receipts.OnSignal ("" for none). An error
// from either rolls the record back, so the row stays pending and is sent
// again; the authority replays the same answer.
//
// body is the row's stored request bytes, state the recorded State and
// outcome the authority's answer bytes. The methods use only standard types,
// so a receipt satisfies the interface without importing this package.
type Receipt interface {
	Prepare(ctx context.Context, tx *sql.Tx, body []byte) (proceed bool, err error)
	Apply(ctx context.Context, tx *sql.Tx, body []byte, state string, outcome []byte) (signal string, err error)
}

// Receipts is the Worker's receipt hook. ByOp maps an op to its receipt; a row
// whose op has none records as it would without the hook. OnSignal receives
// each non-empty signal an Apply returns, once the record applied, even when
// the commit result is unknown, as the security-event hook does.
type Receipts struct {
	ByOp     map[string]Receipt
	OnSignal func(Key, string)
}

// check refuses a receipt with no value and receipts with no signal hook.
func (r Receipts) check() error {
	if len(r.ByOp) == 0 {
		return nil
	}
	if r.OnSignal == nil {
		return errors.New("outbox: receipts need a signal hook")
	}
	for op, rc := range r.ByOp {
		if rc == nil {
			return fmt.Errorf("outbox: the receipt for %s is nil", op)
		}
	}
	return nil
}

// ReadFinalTx reads key's row in tx with one plain SELECT, which takes no
// lock: its op, its stored request bytes and its recorded outcome. A pending
// row is ErrPending, an absent one ErrNotFound, and a stored outcome that is
// not one the worker could have recorded for the row is ErrUnverifiedOutcome.
// The re-verify sweep reads with it after it locks the users row.
func ReadFinalTx(ctx context.Context, tx *sql.Tx, key Key) (op string, body []byte, o Outcome, err error) {
	var (
		state, endpoint string
		outcome         []byte
	)
	err = tx.QueryRowContext(ctx, `SELECT op, body, state, endpoint, outcome FROM authority_outbox
		WHERE account_id = $1 AND request_id = $2`, key.AccountID, key.RequestID).Scan(&op, &body, &state, &endpoint, &outcome)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, Outcome{}, ErrNotFound
	}
	if err != nil {
		return "", nil, Outcome{}, fmt.Errorf("outbox: read final: %w", err)
	}
	o, err = storedOutcome(key, state, endpoint, outcome)
	if err != nil {
		return "", nil, Outcome{}, err
	}
	return op, body, o, nil
}

// storedOutcome is a row's stored state and outcome as an Outcome: ErrPending
// while pending, and ErrUnverifiedOutcome for an outcome that does not hold
// for the row.
func storedOutcome(key Key, state, endpoint string, body []byte) (Outcome, error) {
	s := State(state)
	switch {
	case s == StatePending:
		return Outcome{}, ErrPending
	case !s.Final() || len(body) == 0:
		return Outcome{}, errors.New("outbox: a stored row has an unknown state")
	}
	ep, err := parseEndpoint(endpoint)
	if err != nil {
		return Outcome{}, fmt.Errorf("outbox: read outcome: %w", err)
	}
	if !storedOutcomeHolds(key, ep, s, body) {
		return Outcome{}, ErrUnverifiedOutcome
	}
	return Outcome{State: s, Body: body}, nil
}

// receiptFor reads the op and the stored bytes of key's row with a plain
// SELECT when any op has a receipt, and returns the op's receipt, or nil when
// it has none. An absent row has none, and its record changes nothing.
func (w *Worker) receiptFor(ctx context.Context, tx *sql.Tx, key Key) (rc Receipt, op string, body []byte, err error) {
	if len(w.receipts.ByOp) == 0 {
		return nil, "", nil, nil
	}
	err = tx.QueryRowContext(ctx, `SELECT op, body FROM authority_outbox WHERE account_id = $1 AND request_id = $2`,
		key.AccountID, key.RequestID).Scan(&op, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil, nil
	}
	if err != nil {
		return nil, "", nil, fmt.Errorf("outbox: read the row for its receipt: %w", err)
	}
	return w.receipts.ByOp[op], op, body, nil
}
