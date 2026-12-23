package txsign

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
)

// The enroll_new refusals, each a fixed answer of the enrollment route.
var (
	// ErrEnrollShape is an enroll_new that is not a submit on the
	// registration lane carrying a readable EK binding and a device intent.
	ErrEnrollShape = errors.New("txsign: enroll_new needs a submit on the registration lane with an EK binding and a device intent")
	// ErrEnrollNotEligible is an account with no binding row, or one without
	// the registration marker: only an account marked at sign-up may claim
	// the registration factor.
	ErrEnrollNotEligible = errors.New("txsign: the account is not eligible to enroll")
	// ErrEnrollPending is an account whose binding is already pending.
	ErrEnrollPending = errors.New("txsign: the account's enrollment is pending")
	// ErrAlreadyEnrolled is an account whose binding is active, blocked,
	// superseded or suspended.
	ErrAlreadyEnrolled = errors.New("txsign: the account is already enrolled")
	// ErrEnrollKeyMismatch is an EK binding that names another account or
	// realm, another generation or algorithm, is not the one the intent
	// digests, or carries a key other than the account's public_keys row.
	ErrEnrollKeyMismatch = errors.New("txsign: the EK binding does not match the account's key")
)

const (
	// enrollLockSQL locks the binding after the users row (GuardTx) and the
	// outbox key (ClaimForWriteTx), the order of the design's § 6.
	enrollLockSQL = `SELECT status, registered_at IS NOT NULL FROM account_key_bindings
		WHERE user_id = $1 FOR UPDATE`
	enrollKeySQL = `SELECT public_key, key_version FROM public_keys WHERE user_id = $1 FOR SHARE`
	// enrollUserSQL reads the users row GuardTx already holds FOR SHARE.
	enrollUserSQL = `SELECT mfa_enabled, password_login_disabled, credential_epoch FROM users WHERE id = $1`
	// enrollPendingSQL moves the locked unenrolled binding to pending with
	// the request fields. The status guard is the lock's second line.
	enrollPendingSQL = `UPDATE account_key_bindings
		SET status = 'pending', realm_id = $2, request_id = $3, intent_digest = $4, root_digest = $5,
		    ek_binding_digest = $6, key_version = $7, credential_epoch_digest = $8,
		    receipt = 'none', updated_at = NOW()
		WHERE user_id = $1 AND status = 'unenrolled'`
)

// enrollNew is enroll_new's precondition. In order: the request's shape; the
// binding, locked FOR UPDATE, which must carry the marker and be unenrolled;
// the EK binding's fields; and its key against the public_keys row, read FOR
// SHARE. It then sets the evidence of decision 19 from the users row and moves
// the binding to pending in tx, so a failed signature or insert rolls the
// move back with it.
func enrollNew(ctx context.Context, tx *sql.Tx, req *Request) error {
	if req.Submit == nil || req.Lane != send.LaneRegistration ||
		len(req.Submit.EKBinding) == 0 || len(req.Submit.DeviceIntent) == 0 {
		return ErrEnrollShape
	}
	in, err := ac.DecodeIntent(req.Submit.Intent)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEnrollShape, err)
	}
	ekb, err := ac.DecodeEKBinding(req.Submit.EKBinding)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEnrollShape, err)
	}

	var (
		status     keystatus.Status
		registered bool
	)
	err = tx.QueryRowContext(ctx, enrollLockSQL, req.UserID).Scan(&status, &registered)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrEnrollNotEligible
	case err != nil:
		return fmt.Errorf("txsign: lock the key binding: %w", err)
	case !registered:
		return ErrEnrollNotEligible
	}
	switch status {
	case keystatus.Unenrolled:
	case keystatus.Pending:
		return ErrEnrollPending
	case keystatus.Active, keystatus.Blocked, keystatus.Superseded, keystatus.Suspended:
		return ErrAlreadyEnrolled
	default:
		return errors.New("txsign: the key binding has an unknown status")
	}

	if !sameAccount(ekb.AccountID, req.UserID) || ekb.RealmID != in.RealmID || ekb.EKGeneration != 1 ||
		ekb.EKAlg != ac.EKAlgRSAOAEP4096 || !bytes.Equal(ac.Digest(req.Submit.EKBinding), in.EKBindingDigest) {
		return ErrEnrollKeyMismatch
	}
	var (
		key        []byte
		keyVersion int64
	)
	err = tx.QueryRowContext(ctx, enrollKeySQL, req.UserID).Scan(&key, &keyVersion)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrEnrollKeyMismatch
	case err != nil:
		return fmt.Errorf("txsign: read the public key: %w", err)
	case !bytes.Equal(key, ekb.EKPublicKey):
		return ErrEnrollKeyMismatch
	}

	var (
		mfa, passwordLoginDisabled bool
		epoch                      sql.NullString
	)
	if err := tx.QueryRowContext(ctx, enrollUserSQL, req.UserID).Scan(&mfa, &passwordLoginDisabled, &epoch); err != nil {
		return fmt.Errorf("txsign: read the account: %w", err)
	}
	epochDigest := keystatus.EpochDigest(epoch)
	req.Evidence = ac.CPEvidence{
		Factors:               []string{ac.FactorRegistration},
		MFAEnrolled:           u01(mfa),
		PasswordLogin:         u01(!passwordLoginDisabled),
		RecoveryWindowClear:   0,
		OperatorAssisted:      0,
		CredentialEpochDigest: epochDigest,
	}

	res, err := tx.ExecContext(ctx, enrollPendingSQL, req.UserID, in.RealmID, in.RequestID,
		ac.Digest(req.Submit.Intent), ac.KeyDigest(in.CandidateRoot), in.EKBindingDigest, keyVersion, epochDigest)
	if err != nil {
		return fmt.Errorf("txsign: write the pending binding: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("txsign: write the pending binding: %w", err)
	}
	if n != 1 {
		return errors.New("txsign: the locked binding was not unenrolled")
	}
	return nil
}

func u01(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}
