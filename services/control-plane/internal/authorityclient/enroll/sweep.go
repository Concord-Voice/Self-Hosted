package enroll

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// sweepBatch is how many bindings one sweep re-verifies (spec § 5.4).
const sweepBatch = 16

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

// Sweep re-verifies the oldest pending bindings whose committed answer was
// inconclusive (spec § 5.4), one transaction each: it bounds the lock waits
// at 3 s, locks the users row FOR SHARE, reads the stored body and answer
// through read, which takes no lock, and runs the receipt's Apply when the
// answer is final. read reports a row still pending as the state
// "pending". A signal is passed to onSignal once its transaction committed.
// A failed row is logged by class, moved to the back of the batch on the
// pool and left for a later sweep; only a failed batch read is returned.
func (e *Enroller) Sweep(ctx context.Context,
	read func(ctx context.Context, tx *sql.Tx, accountID, requestID string) (body []byte, state string, outcome []byte, err error),
	onSignal func(requestID, signal string)) error {
	due, err := e.sweepDue(ctx)
	if err != nil {
		return err
	}
	for _, d := range due {
		signal, err := e.sweepOne(ctx, read, d[0], d[1])
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			e.log.Error("account authority enrollment sweep failed", "request_id", d[1], "class", classSweep)
			if _, err := e.db.ExecContext(ctx, sweepTouchSQL, d[0], d[1]); err != nil && ctx.Err() == nil {
				e.log.Error("account authority enrollment sweep could not move a failed row back",
					"request_id", d[1], "class", classSweepTouch)
			}
			continue
		}
		if signal != "" {
			onSignal(d[1], signal)
		}
	}
	return nil
}

// sweepDue reads the batch: the account and request id of each binding due.
func (e *Enroller) sweepDue(ctx context.Context) (due [][2]string, err error) {
	rows, err := e.db.QueryContext(ctx, sweepDueSQL, sweepBatch)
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

// sweepOne re-verifies one binding in its own transaction and returns the
// signal Apply raised, or "".
func (e *Enroller) sweepOne(ctx context.Context,
	read func(ctx context.Context, tx *sql.Tx, accountID, requestID string) ([]byte, string, []byte, error),
	account, request string) (signal string, err error) {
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
	if signal, err = e.applyTx(ctx, tx, body, state, outcome); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("enroll: commit the sweep: %w", err)
	}
	return signal, nil
}
