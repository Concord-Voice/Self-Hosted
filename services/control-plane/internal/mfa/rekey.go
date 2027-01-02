package mfa

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// RekeyFailure records a row the backfill could not re-seal. The row is left
// untouched: restoring its sealing key recovers it, unless the row itself is
// damaged, in which case no key does.
type RekeyFailure struct {
	UserID        string
	SealedVersion int
	Err           error
}

// RekeyResult summarizes one Rekey pass.
type RekeyResult struct {
	Scanned int            // dry-run: rows pending; live: rows examined
	Rekeyed int            // rows re-sealed to the active version
	Skipped int            // rows skipped by the CAS guard (concurrently changed)
	Pending int            // completed live pass: rows still not sealed under the active version, Failed rows included
	Failed  []RekeyFailure // rows that could not be decrypted (left untouched)
	// SnapshotPending counts live account recovery snapshots that still need a
	// non-active key (unexpired outside StateInRecovery, or unconsumed snapshots
	// retained while an account is in StateInRecovery). It is not part of
	// Pending: a re-run cannot clear it until those snapshots expire or
	// recovery completes.
	SnapshotPending int
}

// Rekey re-encrypts every user_mfa_totp row not sealed under ring's active
// version (#2307). Operational properties the rotation runbook depends on:
//   - one transaction per row: a crash mid-run leaves a decryptable mixed
//     state (the retired key is still in the ring) and a re-run converges;
//   - each row's transaction sets concord.credential_rewrap='mfa-rekey'
//     (transaction-local), so migration 000189's material trigger treats the
//     rewrap as no change of material (#3680 H1); no other code may set it.
//     A rewrap the trigger nonetheless treats as material is rolled back and
//     aborts the run, so the fallback is never silent;
//   - CAS tail (key_version + prior ciphertext + material_version) protects a
//     concurrent re-enrollment or confirmation; a final pending count
//     distinguishes an active-version rewrite from a row that still needs the
//     retired key, so callers cannot mistake the latter for convergence. The
//     count takes a SHARE lock, so it waits for writes already in flight; a
//     write that starts after it is the runbook's job (move every server to
//     the new active version before the final run);
//   - an aborted run still returns the partial result, the failed rows
//     included;
//   - keyset pagination on user_id advances past failed rows, so an
//     undecryptable row cannot loop the scan;
//   - dryRun reports the pending count and mutates nothing.
func Rekey(ctx context.Context, db *sql.DB, ring *Keyring, batchSize int, dryRun bool) (RekeyResult, error) {
	var res RekeyResult
	if batchSize < 1 {
		batchSize = 100
	}
	active := ring.ActiveVersion()

	if dryRun {
		return rekeyDryRun(ctx, db, active)
	}

	// Keyset pagination on the native uuid PK. An empty cursor is the first page
	// (no cursor predicate), so no uuid value, the nil uuid included, is skipped.
	// Comparing/ordering by user_id (not user_id::text) lets the primary-key
	// index satisfy both the filter and the sort.
	cursor := ""
	for {
		batch, err := fetchPendingBatch(ctx, db, active, cursor, batchSize)
		if err != nil {
			return res, err
		}
		if len(batch) == 0 {
			res.Pending, res.SnapshotPending, err = countPendingRowsLocked(ctx, db, active)
			if err != nil {
				return res, fmt.Errorf("verify rekey convergence: %w", err)
			}
			return res, nil
		}
		cursor, err = applyBatch(ctx, db, ring, batch, &res)
		if err != nil {
			return res, err
		}
	}
}

func rekeyDryRun(ctx context.Context, db *sql.DB, active int) (res RekeyResult, err error) {
	if res.Scanned, err = countPendingRows(ctx, db, active); err != nil {
		return res, err
	}
	res.SnapshotPending, err = countSnapshotsOnOldKey(ctx, db, totpSnapshotCountQueries, active, false)
	return res, err
}

// countPendingRows returns the number of seeds that still require a non-active
// key. A live Rekey pass repeats this count after pagination, because a CAS loss
// can leave a concurrently confirmed row behind the cursor without changing
// its key_version.
func countPendingRows(ctx context.Context, db *sql.DB, active int) (int, error) {
	var pending int
	if err := db.QueryRowContext(ctx, countPendingSQL, active).Scan(&pending); err != nil {
		return 0, fmt.Errorf("count pending rows: %w", err)
	}
	return pending, nil
}

const countPendingSQL = `SELECT COUNT(*) FROM user_mfa_totp WHERE key_version <> $1`

type snapshotCountQueries struct {
	withContainment string
	legacy          string
}

var (
	totpSnapshotCountQueries = snapshotCountQueries{
		withContainment: `SELECT COUNT(*)
			FROM account_recovery_snapshots s
			LEFT JOIN account_recovery_states ars ON ars.user_id = s.user_id
			WHERE s.consumed_at IS NULL
			  AND (
				s.expires_at > clock_timestamp()
				OR (
					ars.state = 'in_recovery'
					AND (s.expires_at > ars.recovery_started_at OR s.id = ars.containment_snapshot_id)
				)
			  )
			  AND s.totp_key_version <> $1`,
		legacy: `SELECT COUNT(*)
			FROM account_recovery_snapshots s
			LEFT JOIN account_recovery_states ars ON ars.user_id = s.user_id
			WHERE s.consumed_at IS NULL
			  AND (
				s.expires_at > clock_timestamp()
				OR (
					ars.state = 'in_recovery'
					AND s.expires_at > ars.recovery_started_at
				)
			  )
			  AND s.totp_key_version <> $1`,
	}
	phoneSnapshotCountQueries = snapshotCountQueries{
		withContainment: `SELECT COUNT(*)
			FROM account_recovery_snapshots s
			LEFT JOIN account_recovery_states ars ON ars.user_id = s.user_id
			WHERE s.consumed_at IS NULL
			  AND (
				s.expires_at > clock_timestamp()
				OR (
					ars.state = 'in_recovery'
					AND (s.expires_at > ars.recovery_started_at OR s.id = ars.containment_snapshot_id)
				)
			  )
			  AND s.phone_encryption_key_version <> $1`,
		legacy: `SELECT COUNT(*)
			FROM account_recovery_snapshots s
			LEFT JOIN account_recovery_states ars ON ars.user_id = s.user_id
			WHERE s.consumed_at IS NULL
			  AND (
				s.expires_at > clock_timestamp()
				OR (
					ars.state = 'in_recovery'
					AND s.expires_at > ars.recovery_started_at
				)
			  )
			  AND s.phone_encryption_key_version <> $1`,
	}
)

// countSnapshotsOnOldKey counts the live account recovery snapshots whose copy
// of a factor still needs a non-active key. They are never re-sealed: unconsumed
// snapshots normally expire within 7 days, or remain live while the account is
// in in_recovery until recovery completes. With lock it locks
// account_recovery_states before account_recovery_snapshots in SHARE mode to
// wait for writes in flight, so q must be a transaction. A database older than
// the snapshots table has none; a database predating containment_snapshot_id
// uses the legacy predicate.
func countSnapshotsOnOldKey(ctx context.Context, q rekeyQuerier, queries snapshotCountQueries, active int, lock bool) (int, error) {
	var available bool
	if err := q.QueryRowContext(ctx, `SELECT to_regclass('account_recovery_snapshots') IS NOT NULL`).Scan(&available); err != nil {
		return 0, fmt.Errorf("check recovery snapshot schema: %w", err)
	}
	if !available {
		return 0, nil
	}
	var hasContainment bool
	if err := q.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM pg_catalog.pg_attribute
			WHERE attrelid = to_regclass('account_recovery_states')
			  AND attname = 'containment_snapshot_id'
			  AND NOT attisdropped
		)`).Scan(&hasContainment); err != nil {
		return 0, fmt.Errorf("check recovery state schema: %w", err)
	}
	if lock {
		if _, err := q.ExecContext(ctx, `LOCK TABLE account_recovery_states IN SHARE MODE`); err != nil {
			return 0, fmt.Errorf("lock recovery states for convergence check: %w", err)
		}
		if _, err := q.ExecContext(ctx, `LOCK TABLE account_recovery_snapshots IN SHARE MODE`); err != nil {
			return 0, fmt.Errorf("lock recovery snapshots for convergence check: %w", err)
		}
	}
	countSQL := queries.legacy
	if hasContainment {
		countSQL = queries.withContainment
	}
	var pending int
	if err := q.QueryRowContext(ctx, countSQL, active).Scan(&pending); err != nil {
		return 0, fmt.Errorf("count pending recovery snapshots: %w", err)
	}
	return pending, nil
}

type rekeyQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// countPendingRowsLocked is the live run's final count. The SHARE lock waits for
// every in-flight write to user_mfa_totp to commit, so a write that read the old
// key before the count cannot land after it unseen. It blocks writes only for
// the count itself.
func countPendingRowsLocked(ctx context.Context, db *sql.DB, active int) (_, _ int, err error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, 0, fmt.Errorf("begin convergence check: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("rollback convergence check: %w", rbErr))
		}
	}()
	// The timeout bounds the wait for in-flight writes, so a stuck writer
	// fails the check instead of hanging the run.
	if _, err = tx.ExecContext(ctx, `SET LOCAL lock_timeout = '15s'`); err != nil {
		return 0, 0, fmt.Errorf("set convergence lock timeout: %w", err)
	}
	if _, err = tx.ExecContext(ctx, `LOCK TABLE user_mfa_totp IN SHARE MODE`); err != nil {
		return 0, 0, fmt.Errorf("lock for convergence check: %w", err)
	}
	var pending int
	if err = tx.QueryRowContext(ctx, countPendingSQL, active).Scan(&pending); err != nil {
		return 0, 0, fmt.Errorf("count pending rows: %w", err)
	}
	snapshots, err := countSnapshotsOnOldKey(ctx, tx, totpSnapshotCountQueries, active, true)
	if err != nil {
		return 0, 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("commit convergence check: %w", err)
	}
	return pending, snapshots, nil
}

// rekeyOutcome classifies what happened to a single row. The zero value is
// rekeyAborted, so an outcome left unset never counts as a re-sealed row.
type rekeyOutcome int

const (
	rekeyAborted   rekeyOutcome = iota // infrastructure failure; only ever paired with a non-nil error
	rekeyDone                          // re-sealed to the active version
	rekeySkipped                       // CAS guard matched 0 rows (row changed concurrently; may still need the retired key)
	rekeyFailedRow                     // could not decrypt/re-seal; left untouched
)

// applyBatch re-keys every row in batch, tallying into res, and returns the last
// examined row's userID as the next keyset cursor. It advances the cursor for
// EVERY row (including failed ones) so the scan cannot loop on an undecryptable
// row. A returned error is an infrastructure failure that aborts the whole run.
func applyBatch(ctx context.Context, db *sql.DB, ring *Keyring, batch []pendingRow, res *RekeyResult) (string, error) {
	cursor := ""
	for _, r := range batch {
		cursor = r.userID
		res.Scanned++
		outcome, failure, err := rekeyRow(ctx, db, ring, r)
		if err != nil {
			return cursor, err
		}
		switch outcome {
		case rekeyDone:
			res.Rekeyed++
		case rekeySkipped:
			res.Skipped++
		case rekeyFailedRow:
			res.Failed = append(res.Failed, *failure)
		}
	}
	return cursor, nil
}

// rekeyRow re-seals one pending row to ring's active version. A decrypt/re-seal
// failure returns rekeyFailedRow + a *RekeyFailure and leaves the row untouched
// (nil error — the run continues). A non-nil error is an infrastructure failure
// that aborts the run; it names the row and comes with rekeyAborted.
func rekeyRow(ctx context.Context, db *sql.DB, ring *Keyring, r pendingRow) (rekeyOutcome, *RekeyFailure, error) {
	plain, err := ring.Open(r.enc, r.nonce, r.version)
	if err != nil {
		// nolint:nilerr // err is not swallowed — it is relocated into
		// RekeyFailure.Err (which the caller reports); a per-row decrypt failure
		// must not abort the whole backfill.
		return rekeyFailedRow, &RekeyFailure{UserID: r.userID, SealedVersion: r.version, Err: err}, nil
	}
	newEnc, newNonce, newVer, err := ring.Seal(plain)
	if err != nil {
		// nolint:nilerr // see above — per-row re-seal failure, reported not aborted.
		return rekeyFailedRow, &RekeyFailure{UserID: r.userID, SealedVersion: r.version, Err: err}, nil
	}

	n, err := resealRowTx(ctx, db, r, newEnc, newNonce, newVer)
	if err != nil {
		return rekeyAborted, nil, fmt.Errorf("reseal user %s (key_version %d): %w", r.userID, r.version, err)
	}
	if n == 0 {
		// A skip is not proof the row moved to the active version: a confirmation
		// keeps key_version. Rekey's final pending count decides convergence.
		return rekeySkipped, nil, nil
	}
	return rekeyDone, nil, nil
}

// rewrapFlag and rewrapValue name the transaction-local setting migration
// 000189's material trigger reads to exempt a rewrap of the same secret. The
// value written is rewrapValue + ":" + pg_current_xact_id(): from migration
// 000191 the trigger accepts only that form, for its own transaction, so a flag
// a writer leaves at session level (is_local = false) does not exempt a later
// transaction's write.
const (
	rewrapFlag  = "concord.credential_rewrap"
	rewrapValue = "mfa-rekey"
)

// resealRowTx writes one re-sealed row in its own transaction under the rewrap
// flag and returns the rows written (0 = the CAS lost to a concurrent write).
// The flag is set with is_local = true, so it ends with the transaction and
// cannot exempt a later statement on the same pooled connection.
//
// The CAS pins the material_version read with the batch, so when it matches,
// the trigger's OLD.material_version is that value, and a different value from
// RETURNING means the trigger did not apply the rewrap exemption and drew a new
// version (its fail-closed fallback). That is an error, returned before Commit,
// so the row is rolled back and the run aborts rather than silently re-stamping
// a credential as newly enrolled.
//
// The deferred rollback discards any transaction that did not commit (a failed
// statement, a later error, a cancelled context) and joins its own failure into
// the returned error. A Commit error is returned, but it does not prove the row
// was not written; a re-run converges either way, because a row already
// re-sealed is no longer pending.
func resealRowTx(ctx context.Context, db *sql.DB, r pendingRow, enc, nonce []byte, ver int) (_ int64, err error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, fmt.Errorf("begin row transaction: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("rollback row transaction: %w", rbErr))
		}
	}()
	if _, err = tx.ExecContext(ctx, `SELECT set_config($1, $2::text || ':' || pg_current_xact_id()::text, true)`, rewrapFlag, rewrapValue); err != nil {
		return 0, fmt.Errorf("set rewrap flag: %w", err)
	}
	var written int64
	err = tx.QueryRowContext(ctx, `
		UPDATE user_mfa_totp
		   SET totp_secret_enc = $1, totp_secret_nonce = $2, key_version = $3, updated_at = NOW()
		 WHERE user_id = $4 AND key_version = $5 AND totp_secret_enc = $6 AND material_version = $7
		RETURNING material_version`,
		enc, nonce, ver, r.userID, r.version, r.enc, r.materialVersion).Scan(&written)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil // the CAS lost: a concurrent write changed the row
	}
	if err != nil {
		return 0, fmt.Errorf("update row: %w", err)
	}
	if written != r.materialVersion {
		return 0, fmt.Errorf("rewrap exemption not applied for user %s: material_version changed", r.userID)
	}
	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit row transaction: %w", err)
	}
	return 1, nil
}

// pendingRow is one user_mfa_totp row awaiting re-encryption.
type pendingRow struct {
	userID          string
	enc             []byte
	nonce           []byte
	version         int   // key_version: the sealing key
	materialVersion int64 // migration 000189's material_version, pinned by the CAS
}

// fetchPendingBatch pages through rows not sealed under the active version,
// keyset-ordered by user_id so the caller's cursor advances past rows it
// could not process. A failure to close the result set is returned like any
// other read error, with no batch.
func fetchPendingBatch(ctx context.Context, db *sql.DB, active int, cursor string, batchSize int) (batch []pendingRow, err error) {
	var rows *sql.Rows
	if cursor == "" { // first page: no cursor predicate
		rows, err = db.QueryContext(ctx, `
		SELECT user_id, totp_secret_enc, totp_secret_nonce, key_version, material_version
		  FROM user_mfa_totp
		 WHERE key_version <> $1
		 ORDER BY user_id
		 LIMIT $2`, active, batchSize)
	} else {
		rows, err = db.QueryContext(ctx, `
		SELECT user_id, totp_secret_enc, totp_secret_nonce, key_version, material_version
		  FROM user_mfa_totp
		 WHERE key_version <> $1 AND user_id > $3::uuid
		 ORDER BY user_id
		 LIMIT $2`, active, batchSize, cursor)
	}
	if err != nil {
		return nil, fmt.Errorf("select pending rows: %w", err)
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			batch = nil
			err = errors.Join(err, fmt.Errorf("close pending rows: %w", cerr))
		}
	}()

	batch = make([]pendingRow, 0, batchSize)
	for rows.Next() {
		var r pendingRow
		if err = rows.Scan(&r.userID, &r.enc, &r.nonce, &r.version, &r.materialVersion); err != nil {
			return nil, fmt.Errorf("scan pending row: %w", err)
		}
		batch = append(batch, r)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending rows: %w", err)
	}
	return batch, nil
}
