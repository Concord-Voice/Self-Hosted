package mfa

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// PhoneRekeyFailure records an enabled phone factor or a consent record whose
// contact ciphertext could not be opened. Exactly one opaque ID is set.
type PhoneRekeyFailure struct {
	FactorID      string
	ConsentID     string
	SealedVersion int
	Err           error
}

// PhoneRekeyResult summarizes a pass over enabled, verified phone factors and
// the sealed numbers of consent records.
// SchemaAvailable is false only on databases predating the phone schema.
// The mfa-rekey command remains usable during a rolling schema upgrade.
type PhoneRekeyResult struct {
	SchemaAvailable bool
	Scanned         int // dry-run: factors pending; live: factors and records examined
	Rekeyed         int
	Skipped         int
	// CandidatePending counts unexpired enrollment/replacement ciphertext still
	// sealed under a non-active key. Candidates are deliberately not rewrapped:
	// their approval must complete with the same key material that created them.
	CandidatePending int
	// ConsentPending counts consent records still sealed under a non-active key.
	// They outlive the factor and the account, so a retired key would lose them.
	ConsentPending int
	// SnapshotPending is RekeyResult.SnapshotPending for the phone columns.
	SnapshotPending int
	Pending         int
	Failed          []PhoneRekeyFailure
}

// RekeyPhoneFactors re-seals verified, enabled phone factors and every sealed
// consent record to the active MFA key version. Pending enrollment payloads are short-lived operation artifacts
// and are not rewrapped; they remain an explicit old-key dependency until they
// complete or expire. Every re-sealed row uses a CAS on the old ciphertext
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
	consentAvailable, err := phoneConsentRekeySchemaAvailable(ctx, db)
	if err != nil {
		return result, err
	}
	if batchSize < 1 {
		batchSize = 100
	}
	active := ring.ActiveVersion()
	if dryRun {
		return dryRunPhoneFactorRekey(ctx, db, active, consentAvailable, result)
	}

	// Factors first: a record written while this runs is sealed by a server
	// that is already on the active key.
	targets := []phoneRekeyTarget{phoneFactorRekeyTarget}
	if consentAvailable {
		targets = append(targets, phoneConsentRekeyTarget)
	}
	for _, target := range targets {
		if err := rekeyPhoneTarget(ctx, db, ring, target, batchSize, &result); err != nil {
			return result, err
		}
	}
	counts, err := countPendingPhoneRekeyRowsLocked(ctx, db, active)
	if err != nil {
		return result, fmt.Errorf("verify phone rekey convergence: %w", err)
	}
	err = inPhoneRekeyCheck(ctx, db, func(tx *sql.Tx) (err error) {
		result.SnapshotPending, err = countSnapshotsOnOldKey(ctx, tx, phoneSnapshotCountQueries, active, true)
		return err
	})
	if err != nil {
		return result, fmt.Errorf("verify phone rekey convergence: %w", err)
	}
	result.CandidatePending = counts.candidates
	result.ConsentPending = counts.consents
	result.Pending = counts.total()
	return result, nil
}

// phoneRekeyTarget is one table that holds a durable sealed number.
type phoneRekeyTarget struct {
	name string
	// selectSQL takes the active version, the batch size and the keyset cursor.
	selectSQL string
	// updateSQL is the compare-and-set on the old ciphertext and version.
	updateSQL string
	open      func(*Keyring, pendingPhoneRow) (string, error)
	seal      func(*Keyring, pendingPhoneRow, string) ([]byte, []byte, int, error)
	failure   func(pendingPhoneRow, error) PhoneRekeyFailure
}

var phoneFactorRekeyTarget = phoneRekeyTarget{
	name: "phone factor",
	selectSQL: `SELECT factor_id::text, user_id::text, phone_ciphertext, phone_nonce, encryption_key_version
		FROM user_mfa_phone_factors
		WHERE enabled AND encryption_key_version <> $1 AND ($3 = '' OR factor_id > NULLIF($3, '')::uuid)
		ORDER BY factor_id
		LIMIT $2`,
	updateSQL: `UPDATE user_mfa_phone_factors
		SET phone_ciphertext = $1, phone_nonce = $2, encryption_key_version = $3, updated_at = clock_timestamp()
		WHERE factor_id = $4::uuid AND enabled AND encryption_key_version = $5
		  AND phone_ciphertext = $6 AND phone_nonce = $7`,
	open: func(ring *Keyring, row pendingPhoneRow) (string, error) {
		return ring.openPhone(row.userID, row.id, false, row.enc, row.nonce, row.version)
	},
	seal: func(ring *Keyring, row pendingPhoneRow, number string) ([]byte, []byte, int, error) {
		return ring.sealPhone(row.userID, row.id, false, number)
	},
	failure: func(row pendingPhoneRow, err error) PhoneRekeyFailure {
		return PhoneRekeyFailure{FactorID: row.id, SealedVersion: row.version, Err: err}
	},
}

var phoneConsentRekeyTarget = phoneRekeyTarget{
	name: "phone consent record",
	selectSQL: `SELECT consent_id::text, '', phone_ciphertext, phone_nonce, encryption_key_version
		FROM phone_mfa_consent_events
		WHERE encryption_key_version <> $1 AND ($3 = '' OR consent_id > NULLIF($3, '')::uuid)
		ORDER BY consent_id
		LIMIT $2`,
	updateSQL: `UPDATE phone_mfa_consent_events
		SET phone_ciphertext = $1, phone_nonce = $2, encryption_key_version = $3
		WHERE consent_id = $4::uuid AND encryption_key_version = $5
		  AND phone_ciphertext = $6 AND phone_nonce = $7`,
	open: func(ring *Keyring, row pendingPhoneRow) (string, error) {
		return ring.openConsentPhone(row.id, row.enc, row.nonce, row.version)
	},
	seal: func(ring *Keyring, row pendingPhoneRow, number string) ([]byte, []byte, int, error) {
		return ring.sealConsentPhone(row.id, number)
	},
	failure: func(row pendingPhoneRow, err error) PhoneRekeyFailure {
		return PhoneRekeyFailure{ConsentID: row.id, SealedVersion: row.version, Err: err}
	},
}

func rekeyPhoneTarget(ctx context.Context, db *sql.DB, ring *Keyring, target phoneRekeyTarget, batchSize int, result *PhoneRekeyResult) error {
	cursor := ""
	for {
		batch, err := fetchPendingPhoneBatch(ctx, db, target, ring.ActiveVersion(), cursor, batchSize)
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		if err := applyPhoneRekeyBatch(ctx, db, ring, target, batch, result); err != nil {
			return err
		}
		cursor = batch[len(batch)-1].id
	}
}

func applyPhoneRekeyBatch(ctx context.Context, db *sql.DB, ring *Keyring, target phoneRekeyTarget, batch []pendingPhoneRow, result *PhoneRekeyResult) error {
	for _, row := range batch {
		result.Scanned++
		outcome, err := rekeyPhoneRow(ctx, db, ring, target, row)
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

func dryRunPhoneFactorRekey(ctx context.Context, db *sql.DB, active int, consentAvailable bool, result PhoneRekeyResult) (PhoneRekeyResult, error) {
	var counts phoneRekeyPendingCounts
	if err := counts.readFactors(ctx, db, active); err != nil {
		return result, err
	}
	if consentAvailable {
		if err := counts.readConsents(ctx, db, active); err != nil {
			return result, err
		}
	}
	snapshots, err := countSnapshotsOnOldKey(ctx, db, phoneSnapshotCountQueries, active, false)
	if err != nil {
		return result, err
	}
	result.SnapshotPending = snapshots
	result.Scanned = counts.factors
	result.CandidatePending = counts.candidates
	result.ConsentPending = counts.consents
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

// phoneConsentRekeySchemaAvailable reports whether consent records can hold a
// sealed number, so the command keeps working before that migration.
func phoneConsentRekeySchemaAvailable(ctx context.Context, q phoneRekeyQuerier) (bool, error) {
	var available bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_attribute
		WHERE attrelid = to_regclass('phone_mfa_consent_events') AND attname = 'phone_ciphertext'
			AND NOT attisdropped)`).Scan(&available); err != nil {
		return false, fmt.Errorf("check phone consent rekey schema: %w", err)
	}
	return available, nil
}

const phoneConsentRekeyPendingCountSQL = `SELECT COUNT(*) FROM phone_mfa_consent_events WHERE encryption_key_version <> $1`

const phoneRekeyPendingCountSQL = `SELECT
	(SELECT COUNT(*) FROM user_mfa_phone_factors WHERE enabled AND encryption_key_version <> $1),
	(SELECT COUNT(*) FROM phone_mfa_operations
		WHERE purpose = 'enrollment' AND phone_ciphertext IS NOT NULL
			AND encryption_key_version <> $1 AND expires_at > clock_timestamp()
			AND state IN ('issuing', 'pending', 'send_unknown', 'approved'))`

type phoneRekeyPendingCounts struct {
	factors    int
	candidates int
	consents   int
}

func (c phoneRekeyPendingCounts) total() int { return c.factors + c.candidates + c.consents }

type phoneRekeyQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (c *phoneRekeyPendingCounts) readFactors(ctx context.Context, q phoneRekeyQuerier, active int) error {
	if err := q.QueryRowContext(ctx, phoneRekeyPendingCountSQL, active).Scan(&c.factors, &c.candidates); err != nil {
		return fmt.Errorf("count pending phone rekey dependencies: %w", err)
	}
	return nil
}

func (c *phoneRekeyPendingCounts) readConsents(ctx context.Context, q phoneRekeyQuerier, active int) error {
	if err := q.QueryRowContext(ctx, phoneConsentRekeyPendingCountSQL, active).Scan(&c.consents); err != nil {
		return fmt.Errorf("count pending phone consent records: %w", err)
	}
	return nil
}

func countPendingPhoneRekeyRowsLocked(ctx context.Context, db *sql.DB, active int) (phoneRekeyPendingCounts, error) {
	var counts phoneRekeyPendingCounts
	// Enrollment completion locks its operation before changing the durable
	// factor. Keep that order while taking table locks so the final snapshot
	// cannot race activation or deadlock behind it.
	err := inPhoneRekeyCheck(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `LOCK TABLE phone_mfa_operations IN SHARE MODE`); err != nil {
			return fmt.Errorf("lock phone operations for convergence check: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `LOCK TABLE user_mfa_phone_factors IN SHARE MODE`); err != nil {
			return fmt.Errorf("lock phone factors for convergence check: %w", err)
		}
		return counts.readFactors(ctx, tx, active)
	})
	if err != nil {
		return phoneRekeyPendingCounts{}, err
	}
	// Consent records get their own transaction. A retry writes one and then
	// updates its operation, so holding the operation lock here would deadlock.
	err = inPhoneRekeyCheck(ctx, db, func(tx *sql.Tx) error {
		available, err := phoneConsentRekeySchemaAvailable(ctx, tx)
		if err != nil || !available {
			return err
		}
		if _, err := tx.ExecContext(ctx, `LOCK TABLE phone_mfa_consent_events IN SHARE MODE`); err != nil {
			return fmt.Errorf("lock phone consent records for convergence check: %w", err)
		}
		return counts.readConsents(ctx, tx, active)
	})
	if err != nil {
		return phoneRekeyPendingCounts{}, err
	}
	return counts, nil
}

func inPhoneRekeyCheck(ctx context.Context, db *sql.DB, check func(*sql.Tx) error) (err error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin phone rekey convergence check: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("rollback phone rekey convergence check: %w", rollbackErr))
		}
	}()
	// The three checks take five table locks and this limit applies to each, so
	// all waits fit in the 3 s settle limit of a send. A queued table lock then
	// cannot stop a refused send from deleting its consent record.
	if _, err = tx.ExecContext(ctx, `SET LOCAL lock_timeout = '600ms'`); err != nil {
		return fmt.Errorf("set phone rekey convergence lock timeout: %w", err)
	}
	if err = check(tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit phone rekey convergence check: %w", err)
	}
	return nil
}

type pendingPhoneRow struct {
	id      string
	userID  string // empty for a consent record, which is not bound to an account
	enc     []byte
	nonce   []byte
	version int
}

func fetchPendingPhoneBatch(ctx context.Context, db *sql.DB, target phoneRekeyTarget, active int, cursor string, batchSize int) (batch []pendingPhoneRow, err error) {
	rows, err := db.QueryContext(ctx, target.selectSQL, active, batchSize, cursor)
	if err != nil {
		return nil, fmt.Errorf("select pending %ss: %w", target.name, err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			batch = nil
			err = errors.Join(err, fmt.Errorf("close pending %ss: %w", target.name, closeErr))
		}
	}()
	batch = make([]pendingPhoneRow, 0, batchSize)
	for rows.Next() {
		var row pendingPhoneRow
		if err = rows.Scan(&row.id, &row.userID, &row.enc, &row.nonce, &row.version); err != nil {
			return nil, fmt.Errorf("scan pending %s: %w", target.name, err)
		}
		batch = append(batch, row)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending %ss: %w", target.name, err)
	}
	return batch, nil
}

type phoneRekeyFailureError struct{ failure PhoneRekeyFailure }

func (e *phoneRekeyFailureError) Error() string { return e.failure.Err.Error() }
func (e *phoneRekeyFailureError) Unwrap() error { return e.failure.Err }

func rekeyPhoneRow(ctx context.Context, db *sql.DB, ring *Keyring, target phoneRekeyTarget, row pendingPhoneRow) (rekeyOutcome, error) {
	number, err := target.open(ring, row)
	if err != nil {
		return rekeyFailedRow, &phoneRekeyFailureError{failure: target.failure(row, err)}
	}
	enc, nonce, version, err := target.seal(ring, row, number)
	if err != nil {
		return rekeyFailedRow, &phoneRekeyFailureError{failure: target.failure(row, err)}
	}
	// One statement is one transaction, so a crash leaves only whole rows.
	result, err := db.ExecContext(ctx, target.updateSQL, enc, nonce, version, row.id, row.version, row.enc, row.nonce)
	if err != nil {
		return rekeyAborted, fmt.Errorf("reseal %s %s (key_version %d): %w", target.name, row.id, row.version, err)
	}
	written, err := result.RowsAffected()
	if err != nil {
		return rekeyAborted, fmt.Errorf("count resealed %s %s: %w", target.name, row.id, err)
	}
	if written == 0 {
		return rekeySkipped, nil
	}
	return rekeyDone, nil
}
