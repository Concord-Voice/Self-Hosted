package enroll

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
)

// sweepBatch is how many bindings one run of either sweep takes (spec § 5.4,
// monitor spec § 5.1).
const sweepBatch = 16

// touchTimeout bounds touch, whose update may wait for another transaction's
// row lock.
const touchTimeout = 3 * time.Second

// classSweep is the log class of a sweep step that failed, and
// classSweepTouch that of a failed row that could not be moved back.
const (
	classSweep      = "enroll_sweep"
	classSweepTouch = "enroll_sweep_touch"
)

// sweepDueSQL is the sweep's batch: the oldest bindings whose committed
// answer could not be verified yet. Each re-verify that stays inconclusive
// writes updated_at, so a batch that stays unverified moves to the back.
const sweepDueSQL = `SELECT user_id, request_id FROM account_key_bindings
	WHERE status = 'pending' AND receipt = 'unverified'
	ORDER BY updated_at LIMIT $1`

// sweepTouchSQL moves a binding whose re-verify failed to the back of the
// batch, so a row that always fails cannot hold its place in every batch.
const sweepTouchSQL = `UPDATE account_key_bindings SET updated_at = NOW()
	WHERE user_id = $1 AND request_id = $2 AND status = 'pending' AND receipt = 'unverified'`

// The superseded sweep's batch and touch are literals of their own: a receipt
// parameter in sweepDueSQL could stop its partial index from being used.
const (
	supersededDueSQL = `SELECT user_id, request_id FROM account_key_bindings
	WHERE status = 'pending' AND receipt = 'superseded'
	ORDER BY updated_at LIMIT $1`
	supersededTouchSQL = `UPDATE account_key_bindings SET updated_at = NOW()
	WHERE user_id = $1 AND request_id = $2 AND status = 'pending' AND receipt = 'superseded'`
)

// applyFunc is a sweep's step under the users lock, with Apply's signature.
type applyFunc func(ctx context.Context, tx *sql.Tx, body []byte, state string, outcome []byte) (string, error)

// Sweep re-verifies the oldest pending bindings whose committed answer was
// inconclusive (spec § 5.4), one transaction each: it bounds the lock waits
// at 3 s, locks the users row FOR SHARE, reads the stored body and answer
// through read, which takes no lock, and runs the receipt's Apply when the
// answer is final. read reports a row still pending as the state
// "pending". A signal is passed to onSignal unless its transaction
// certainly rolled back.
// A failed row is logged by class, moved to the back of the batch on the
// pool and left for a later sweep; only a failed batch read or
// ctx's end is returned.
func (e *Enroller) Sweep(ctx context.Context,
	read func(ctx context.Context, tx *sql.Tx, accountID, requestID string) (body []byte, state string, outcome []byte, err error),
	onSignal func(requestID, signal string)) error {
	due, err := e.sweepDue(ctx, sweepDueSQL)
	if err != nil {
		return err
	}
	for _, d := range due {
		if err := e.sweepRow(ctx, read, e.Apply, onSignal, sweepTouchSQL, d); err != nil {
			return err
		}
	}
	return nil
}

// SweepSuperseded clears the oldest pending bindings whose committed answer a
// delegation renewal overtook (monitor spec § 5.1). For each it reads the
// account's signed status through cover, with no transaction open, and then
// runs applyCovered in Sweep's transaction and lock order. A failed cover
// moves its binding to the back of the batch. One that failed because no node
// answered, or with a 503, also ends the run: the other accounts would likely
// fail too, and if only this one does, the next run starts after it. The
// caller's cover reports its own failures. Signals, failed rows and the
// returned error are Sweep's.
func (e *Enroller) SweepSuperseded(ctx context.Context,
	cover func(ctx context.Context, accountID string) (status []byte, err error),
	read func(ctx context.Context, tx *sql.Tx, accountID, requestID string) (body []byte, state string, outcome []byte, err error),
	onSignal func(requestID, signal string)) error {
	due, err := e.sweepDue(ctx, supersededDueSQL)
	if err != nil {
		return err
	}
	for _, d := range due {
		status, err := cover(ctx, d[0])
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			e.touch(ctx, supersededTouchSQL, d)
			if authorityDown(err) {
				return nil
			}
			continue
		}
		apply := func(ctx context.Context, tx *sql.Tx, body []byte, state string, outcome []byte) (string, error) {
			return e.applyCovered(ctx, tx, body, state, outcome, status)
		}
		if err := e.sweepRow(ctx, read, apply, onSignal, supersededTouchSQL, d); err != nil {
			return err
		}
	}
	return nil
}

// authorityDown reports a cover's error that is likely the authority's and not
// one account's: no node answered, or the answer was a 503.
func authorityDown(err error) bool {
	var answered *send.StatusError
	return errors.Is(err, send.ErrNoAuthority) ||
		(errors.As(err, &answered) && answered.Status == http.StatusServiceUnavailable)
}

// sweepRow runs one due row d through sweepOne and passes its signal on. A
// failed row is logged and moved back; only ctx's end is returned. The signal
// goes first: once its commit landed, no later sweep raises it again.
func (e *Enroller) sweepRow(ctx context.Context,
	read func(ctx context.Context, tx *sql.Tx, accountID, requestID string) ([]byte, string, []byte, error),
	apply applyFunc, onSignal func(requestID, signal string), touchSQL string, d [2]string) error {
	signal, err := e.sweepOne(ctx, read, apply, d[0], d[1])
	if signal != "" {
		onSignal(d[1], signal)
	}
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		e.log.Error("account authority enrollment sweep failed", "request_id", d[1], "class", classSweep)
		e.touch(ctx, touchSQL, d)
	}
	return nil
}

// touch moves d to the back of its batch, on the pool.
func (e *Enroller) touch(ctx context.Context, touchSQL string, d [2]string) {
	bounded, cancel := context.WithTimeout(ctx, touchTimeout)
	defer cancel()
	if _, err := e.db.ExecContext(bounded, touchSQL, d[0], d[1]); err != nil && ctx.Err() == nil {
		e.log.Error("account authority enrollment sweep could not move a failed row back",
			"request_id", d[1], "class", classSweepTouch)
	}
}

// sweepDue reads dueSQL's batch: the account and request id of each binding
// due.
func (e *Enroller) sweepDue(ctx context.Context, dueSQL string) (due [][2]string, err error) {
	rows, err := e.db.QueryContext(ctx, dueSQL, sweepBatch)
	if err != nil {
		return nil, fmt.Errorf("enroll: read the sweep's batch: %w", err)
	}
	defer func() {
		if cErr := rows.Close(); cErr != nil {
			err = errors.Join(err, fmt.Errorf("enroll: close the sweep's batch: %w", cErr))
		}
	}()
	for rows.Next() {
		var d [2]string
		if err := rows.Scan(&d[0], &d[1]); err != nil {
			return nil, fmt.Errorf("enroll: scan the sweep's batch: %w", err)
		}
		due = append(due, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("enroll: read the sweep's batch: %w", err)
	}
	return due, nil
}

// sweepOne runs apply on one binding in its own transaction and returns the
// signal it raised, or "". A commit whose result is unknown returns the signal
// with its error: a repeated event is better than a lost one.
func (e *Enroller) sweepOne(ctx context.Context,
	read func(ctx context.Context, tx *sql.Tx, accountID, requestID string) ([]byte, string, []byte, error),
	apply applyFunc, account, request string) (signal string, err error) {
	tx, err := e.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", fmt.Errorf("enroll: begin the sweep: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("enroll: roll back the sweep: %w", rbErr))
		}
	}()
	if _, err := tx.ExecContext(ctx, lockTimeoutSQL); err != nil {
		return "", fmt.Errorf("enroll: bound the sweep's lock waits: %w", err)
	}
	var one int
	switch err := tx.QueryRowContext(ctx, receiptUserSQL, account).Scan(&one); {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil // erased: the binding went with the users row
	case err != nil:
		return "", fmt.Errorf("enroll: lock the account: %w", err)
	}
	body, state, outcome, err := read(ctx, tx, account, request)
	if err != nil {
		return "", fmt.Errorf("enroll: read the stored answer: %w", err)
	}
	if state == statePending {
		return "", nil
	}
	if signal, err = apply(ctx, tx, body, state, outcome); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		if errors.Is(err, sql.ErrTxDone) || ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			signal = "" // certainly rolled back, as the outbox worker's rolledBack
		}
		return signal, fmt.Errorf("enroll: commit the sweep: %w", err)
	}
	return signal, nil
}
