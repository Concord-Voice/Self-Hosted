package mfa

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// PhoneRekeyFailure records an enabled phone factor whose contact ciphertext
// could not be opened. It intentionally identifies only the opaque factor ID.
type PhoneRekeyFailure struct {
	FactorID      string
	SealedVersion int
	Err           error
}

// PhoneRekeyResult summarizes a pass over enabled, verified phone factors.
// SchemaAvailable is false only on a database predating phone-MFA migration
// 000217; this lets the established mfa-rekey command remain usable during a
// rolling schema upgrade.
type PhoneRekeyResult struct {
	SchemaAvailable bool
	Scanned         int
	Rekeyed         int
	Skipped         int
	// CandidatePending counts unexpired enrollment/replacement ciphertext still
	// sealed under a non-active key. Candidates are deliberately not rewrapped:
	// their approval must complete with the same key material that created them.
	CandidatePending int
	Pending          int
	Failed           []PhoneRekeyFailure
}

// RekeyPhoneFactors re-seals verified, enabled phone factors to the active MFA
// key version. Pending enrollment payloads are short-lived operation artifacts
// and are not rewrapped; they remain an explicit old-key dependency until they
// complete or expire. Every durable-factor row uses a CAS on the old ciphertext
// and sealing version, so withdrawal or replacement wins rather than being
// overwritten by a stale rekey worker.
func RekeyPhoneFactors(ctx context.Context, db *sql.DB, ring *Keyring, batchSize int, dryRun bool) (PhoneRekeyResult, error) {
	var result PhoneRekeyResult
	if db == nil || ring == nil {
		return result, fmt.Errorf("rekey phone factors: database and keyring are required")
	}
	available, err := phoneMFARekeySchemaAvailable(ctx, db)
	if err != nil {
		return result, err
	}
	if !available {
		return result, nil
	}
	result.SchemaAvailable = true
	if batchSize < 1 {
		batchSize = 100
	}
	active := ring.ActiveVersion()
	if dryRun {
		return dryRunPhoneFactorRekey(ctx, db, active, result)
	}

	cursor := ""
	for {
		batch, fetchErr := fetchPendingPhoneFactorBatch(ctx, db, active, cursor, batchSize)
		if fetchErr != nil {
			return result, fetchErr
		}
		if len(batch) == 0 {
			counts, countErr := countPendingPhoneRekeyRowsLocked(ctx, db, active)
			if countErr != nil {
				return result, fmt.Errorf("verify phone rekey convergence: %w", countErr)
			}
			result.CandidatePending = counts.candidates
			result.Pending = counts.total()
			return result, nil
		}
		if err := applyPhoneRekeyBatch(ctx, db, ring, batch, &result); err != nil {
			return result, err
		}
		cursor = batch[len(batch)-1].factorID
	}
}

func applyPhoneRekeyBatch(ctx context.Context, db *sql.DB, ring *Keyring, batch []pendingPhoneFactorRow, result *PhoneRekeyResult) error {
	for _, row := range batch {
		result.Scanned++
		outcome, err := rekeyPhoneFactorRow(ctx, db, ring, row)
		if err != nil {
			var rowFailure *phoneRekeyFailureError
			if errors.As(err, &rowFailure) {
				result.Failed = append(result.Failed, rowFailure.failure)
				continue
			}
			return err
		}
		switch outcome {
		case rekeyDone:
			result.Rekeyed++
		case rekeySkipped:
			result.Skipped++
		}
	}
	return nil
}

func dryRunPhoneFactorRekey(ctx context.Context, db *sql.DB, active int, result PhoneRekeyResult) (PhoneRekeyResult, error) {
	counts, err := countPendingPhoneRekeyRowsQuery(ctx, db, active)
	if err != nil {
		return result, err
	}
	result.Scanned = counts.factors
	result.CandidatePending = counts.candidates
	result.Pending = counts.total()
	return result, nil
}

func phoneMFARekeySchemaAvailable(ctx context.Context, db *sql.DB) (bool, error) {
	var available bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('user_mfa_phone_factors') IS NOT NULL`).Scan(&available); err != nil {
		return false, fmt.Errorf("check phone MFA rekey schema: %w", err)
	}
	return available, nil
}

const phoneRekeyPendingCountSQL = `SELECT
	(SELECT COUNT(*) FROM user_mfa_phone_factors WHERE enabled AND encryption_key_version <> $1),
	(SELECT COUNT(*) FROM phone_mfa_operations
		WHERE purpose = 'enrollment' AND phone_ciphertext IS NOT NULL
			AND encryption_key_version <> $1 AND expires_at > clock_timestamp()
			AND state IN ('issuing', 'pending', 'send_unknown', 'approved'))`

type phoneRekeyPendingCounts struct {
	factors    int
	candidates int
}

func (c phoneRekeyPendingCounts) total() int { return c.factors + c.candidates }

func countPendingPhoneRekeyRowsQuery(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, active int) (phoneRekeyPendingCounts, error) {
	var counts phoneRekeyPendingCounts
	if err := q.QueryRowContext(ctx, phoneRekeyPendingCountSQL, active).Scan(&counts.factors, &counts.candidates); err != nil {
		return phoneRekeyPendingCounts{}, fmt.Errorf("count pending phone rekey dependencies: %w", err)
	}
	return counts, nil
}

func countPendingPhoneRekeyRowsLocked(ctx context.Context, db *sql.DB, active int) (_ phoneRekeyPendingCounts, err error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return phoneRekeyPendingCounts{}, fmt.Errorf("begin phone rekey convergence check: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("rollback phone rekey convergence check: %w", rollbackErr))
		}
	}()
	if _, err = tx.ExecContext(ctx, `SET LOCAL lock_timeout = '15s'`); err != nil {
		return phoneRekeyPendingCounts{}, fmt.Errorf("set phone rekey convergence lock timeout: %w", err)
	}
	// Enrollment completion locks its operation before changing the durable
	// factor. Keep that order while taking table locks so the final snapshot
	// cannot race activation or deadlock behind it.
	if _, err = tx.ExecContext(ctx, `LOCK TABLE phone_mfa_operations IN SHARE MODE`); err != nil {
		return phoneRekeyPendingCounts{}, fmt.Errorf("lock phone operations for convergence check: %w", err)
	}
	if _, err = tx.ExecContext(ctx, `LOCK TABLE user_mfa_phone_factors IN SHARE MODE`); err != nil {
		return phoneRekeyPendingCounts{}, fmt.Errorf("lock phone factors for convergence check: %w", err)
	}
	counts, err := countPendingPhoneRekeyRowsQuery(ctx, tx, active)
	if err != nil {
		return phoneRekeyPendingCounts{}, err
	}
	if err = tx.Commit(); err != nil {
		return phoneRekeyPendingCounts{}, fmt.Errorf("commit phone rekey convergence check: %w", err)
	}
	return counts, nil
}

type pendingPhoneFactorRow struct {
	factorID string
	userID   string
	enc      []byte
	nonce    []byte
	version  int
}

func fetchPendingPhoneFactorBatch(ctx context.Context, db *sql.DB, active int, cursor string, batchSize int) (batch []pendingPhoneFactorRow, err error) {
	var rows *sql.Rows
	if cursor == "" {
		rows, err = db.QueryContext(ctx, `
			SELECT factor_id::text, user_id::text, phone_ciphertext, phone_nonce, encryption_key_version
			FROM user_mfa_phone_factors
			WHERE enabled AND encryption_key_version <> $1
			ORDER BY factor_id
			LIMIT $2`, active, batchSize)
	} else {
		rows, err = db.QueryContext(ctx, `
			SELECT factor_id::text, user_id::text, phone_ciphertext, phone_nonce, encryption_key_version
			FROM user_mfa_phone_factors
			WHERE enabled AND encryption_key_version <> $1 AND factor_id > $3::uuid
			ORDER BY factor_id
			LIMIT $2`, active, batchSize, cursor)
	}
	if err != nil {
		return nil, fmt.Errorf("select pending phone factors: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			batch = nil
			err = errors.Join(err, fmt.Errorf("close pending phone factors: %w", closeErr))
		}
	}()
	batch = make([]pendingPhoneFactorRow, 0, batchSize)
	for rows.Next() {
		var row pendingPhoneFactorRow
		if err = rows.Scan(&row.factorID, &row.userID, &row.enc, &row.nonce, &row.version); err != nil {
			return nil, fmt.Errorf("scan pending phone factor: %w", err)
		}
		batch = append(batch, row)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending phone factors: %w", err)
	}
	return batch, nil
}

type phoneRekeyFailureError struct{ failure PhoneRekeyFailure }

func (e *phoneRekeyFailureError) Error() string { return e.failure.Err.Error() }
func (e *phoneRekeyFailureError) Unwrap() error { return e.failure.Err }

func rekeyPhoneFactorRow(ctx context.Context, db *sql.DB, ring *Keyring, row pendingPhoneFactorRow) (rekeyOutcome, error) {
	phone, err := ring.openPhone(row.userID, row.factorID, false, row.enc, row.nonce, row.version)
	if err != nil {
		return rekeyFailedRow, &phoneRekeyFailureError{failure: PhoneRekeyFailure{FactorID: row.factorID, SealedVersion: row.version, Err: err}}
	}
	enc, nonce, version, err := ring.sealPhone(row.userID, row.factorID, false, phone)
	if err != nil {
		return rekeyFailedRow, &phoneRekeyFailureError{failure: PhoneRekeyFailure{FactorID: row.factorID, SealedVersion: row.version, Err: err}}
	}
	written, err := resealPhoneFactorRowTx(ctx, db, row, enc, nonce, version)
	if err != nil {
		return rekeyAborted, fmt.Errorf("reseal phone factor %s (key_version %d): %w", row.factorID, row.version, err)
	}
	if written == 0 {
		return rekeySkipped, nil
	}
	return rekeyDone, nil
}

func resealPhoneFactorRowTx(ctx context.Context, db *sql.DB, row pendingPhoneFactorRow, enc, nonce []byte, version int) (_ int64, err error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, fmt.Errorf("begin phone factor transaction: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("rollback phone factor transaction: %w", rollbackErr))
		}
	}()
	result, err := tx.ExecContext(ctx, `
		UPDATE user_mfa_phone_factors
		SET phone_ciphertext = $1, phone_nonce = $2, encryption_key_version = $3, updated_at = clock_timestamp()
		WHERE factor_id = $4::uuid AND enabled AND encryption_key_version = $5
		  AND phone_ciphertext = $6 AND phone_nonce = $7`, enc, nonce, version, row.factorID, row.version, row.enc, row.nonce)
	if err != nil {
		return 0, fmt.Errorf("update phone factor: %w", err)
	}
	written, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count rekeyed phone factor: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit phone factor transaction: %w", err)
	}
	return written, nil
}
