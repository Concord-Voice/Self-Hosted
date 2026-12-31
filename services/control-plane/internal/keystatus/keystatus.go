// Package keystatus is the control plane's side of an account's key binding
// with the account authority (migration 000260, account_key_bindings): the
// status vocabulary, the SQL fragment the key reads join, the registration
// marker, and the checks the key writers make. The authority side lives in
// internal/authorityclient.
//
// The package imports only the standard library, so internal/users, members,
// auth and oauth can use it while internal/api still reaches nothing under
// internal/authorityclient.
package keystatus

import (
	"context"
	"crypto/sha512"
	"database/sql"
	"errors"
	"fmt"
)

// Status is a binding's status as the key reads report it.
type Status string

// The statuses. Missing is a read-only value for a recipient with no key.
// Suspended is reserved and never written.
const (
	Missing    Status = "missing"
	Unenrolled Status = "unenrolled"
	Pending    Status = "pending"
	Active     Status = "active"
	Blocked    Status = "blocked"
	Superseded Status = "superseded"
	Suspended  Status = "suspended"
)

// Bound reports whether the key is bound: a pending, active or blocked
// binding fences the public_keys row and refuses a key replacement.
func (s Status) Bound() bool {
	switch s {
	case Pending, Active, Blocked:
		return true
	default:
		return false
	}
}

// Select is the status column a key read selects, joined as
// LEFT JOIN account_key_bindings b ON b.user_id = pk.user_id. No row reads
// unenrolled. The reads take no lock on the binding.
const Select = "COALESCE(b.status, 'unenrolled')"

// ErrPending is the refusal of a credential upgrade while an enrollment is
// pending: its evidence covers the credential epoch that the upgrade replaces.
var ErrPending = errors.New("keystatus: a key enrollment is pending")

// ErrBound is the refusal of a key change while the key is bound.
var ErrBound = errors.New("keystatus: the key is bound to an authority enrollment")

const (
	markRegisteredSQL = `INSERT INTO account_key_bindings (user_id, status, registered_at)
		VALUES ($1, 'unenrolled', NOW())`
	// statusSQL is the pool read, and statusForShareSQL the locked read.
	statusSQL         = `SELECT status FROM account_key_bindings WHERE user_id = $1`
	statusForShareSQL = `SELECT status FROM account_key_bindings WHERE user_id = $1 FOR SHARE`

	supersedeLockSQL = `SELECT status, request_id FROM account_key_bindings WHERE user_id = $1 FOR UPDATE`
	// A superseded row keeps its request fields. Only a blocked row may carry
	// a blocked_reason, so the reason goes.
	supersedeSQL = `UPDATE account_key_bindings
		SET status = 'superseded', blocked_reason = NULL, updated_at = NOW()
		WHERE user_id = $1`
)

// EpochDigest is the credential-epoch digest the signed evidence carries: the
// empty slice for a NULL or empty epoch, else SHA-384 of the epoch text.
func EpochDigest(epoch sql.NullString) []byte {
	if !epoch.Valid || epoch.String == "" {
		return []byte{}
	}
	digest := sha512.Sum384([]byte(epoch.String))
	return digest[:]
}

// MarkRegisteredTx writes the registration marker for a new account in the
// sign-up transaction, after its public_keys row.
func MarkRegisteredTx(ctx context.Context, tx *sql.Tx, userID string) error {
	if _, err := tx.ExecContext(ctx, markRegisteredSQL, userID); err != nil {
		return fmt.Errorf("keystatus: write the registration marker: %w", err)
	}
	return nil
}

// RefuseIfBoundTx reads the binding FOR SHARE in tx and returns ErrBound when
// the key is bound. Any other error is a failed read, not a refusal.
func RefuseIfBoundTx(ctx context.Context, tx *sql.Tx, userID string) error {
	return refuseIfBound(tx.QueryRowContext(ctx, statusForShareSQL, userID))
}

// RefuseIfBound is RefuseIfBoundTx on the pool, with no lock. It suits a
// pre-check that only refuses; the transaction must check again.
func RefuseIfBound(ctx context.Context, db *sql.DB, userID string) error {
	return refuseIfBound(db.QueryRowContext(ctx, statusSQL, userID))
}

// RefuseIfPendingTx reads the binding FOR SHARE in tx and returns ErrPending
// while an enrollment is pending.
func RefuseIfPendingTx(ctx context.Context, tx *sql.Tx, userID string) error {
	var status Status
	err := tx.QueryRowContext(ctx, statusForShareSQL, userID).Scan(&status)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("keystatus: read the binding: %w", err)
	case status == Pending:
		return ErrPending
	default:
		return nil
	}
}

func refuseIfBound(row *sql.Row) error {
	var status Status
	err := row.Scan(&status)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("keystatus: read the binding: %w", err)
	case status.Bound():
		return ErrBound
	default:
		return nil
	}
}

// SupersedeTx locks the binding FOR UPDATE and moves a bound binding to
// superseded, keeping its request fields. It returns the binding's request id
// and true when it superseded one, and "" and false otherwise.
func SupersedeTx(ctx context.Context, tx *sql.Tx, userID string) (requestID string, superseded bool, err error) {
	var status Status
	var request sql.NullString
	err = tx.QueryRowContext(ctx, supersedeLockSQL, userID).Scan(&status, &request)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("keystatus: lock the binding: %w", err)
	}
	if !status.Bound() {
		return "", false, nil
	}
	if _, err := tx.ExecContext(ctx, supersedeSQL, userID); err != nil {
		return "", false, fmt.Errorf("keystatus: supersede the binding: %w", err)
	}
	return request.String, true, nil
}

// StatusOf reads the binding's status on the pool. No row is Unenrolled.
func StatusOf(ctx context.Context, db *sql.DB, userID string) (Status, error) {
	var status Status
	err := db.QueryRowContext(ctx, statusSQL, userID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return Unenrolled, nil
	}
	if err != nil {
		return "", fmt.Errorf("keystatus: read the binding status: %w", err)
	}
	return status, nil
}
