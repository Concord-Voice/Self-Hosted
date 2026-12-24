package txsign

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/subtle"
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
	// ErrEnrollNotEligible is an account with no binding row, one without
	// the registration marker, or one whose key is no longer the sign-up key
	// (decision 26): only an account marked at sign-up may claim the
	// registration factor, and only for the key it signed up with.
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
	// ErrEnrollChallenge is a submit whose challenge response does not answer
	// the binding's EK challenge (decision 25): no challenge is stored, it
	// has expired, or SHA-384 of the response is not its digest.
	ErrEnrollChallenge = errors.New("txsign: the EK challenge was not answered")
)

// ChallengeLen is the length of the EK challenge's nonce, and so of a
// submit's challenge response.
const ChallengeLen = 32

// SignUpKeyVersion is the public_keys.key_version both sign-up paths write.
// ReplaceMyKeys and RecoveryResetAccount move it, and an account whose key
// moved before it enrolled is not eligible (decision 26).
const SignUpKeyVersion = 1

// SignUpWindow is how long after sign-up an account may claim the
// registration factor, as a SQL interval (decision 27): the factor is a fresh
// sign-up, so an unenrolled binding whose registered_at is this long ago or
// longer is not eligible. Both routes compare it in SQL under the binding's
// lock.
const SignUpWindow = "7 days"

const (
	// enrollLockSQL locks the binding after the users row (GuardTx) and the
	// outbox key (ClaimForWriteTx), the order of the design's § 6. It reads
	// whether the sign-up is inside SignUpWindow ($2) and the EK challenge
	// with it; an expiry of NULL reads as not unexpired.
	enrollLockSQL = `SELECT status, registered_at IS NOT NULL,
		COALESCE(registered_at > NOW() - $2::interval, FALSE), challenge_digest,
		COALESCE(challenge_expires_at > NOW(), FALSE)
		FROM account_key_bindings WHERE user_id = $1 FOR UPDATE`
	enrollKeySQL = `SELECT public_key, key_version FROM public_keys WHERE user_id = $1 FOR SHARE`
	// enrollRequestIDSQL asks whether the request id is an account's id. It
	// takes no lock: an account id is drawn at random by the server, so none
	// created later can be one a client chose.
	enrollRequestIDSQL = `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)`
	// enrollUserSQL and enrollEpochSQL read the users row GuardTx already
	// holds FOR SHARE, so both read the row as it stands. The epoch is read in
	// its own statement, apart from the login flags.
	enrollUserSQL  = `SELECT mfa_enabled, password_login_disabled FROM users WHERE id = $1`
	enrollEpochSQL = `SELECT credential_epoch FROM users WHERE id = $1`
	// enrollPendingSQL moves the locked unenrolled binding to pending with
	// the request fields, and clears the EK challenge so it is used once. The
	// status guard is the lock's second line.
	enrollPendingSQL = `UPDATE account_key_bindings
		SET status = 'pending', realm_id = $2, request_id = $3, intent_digest = $4, root_digest = $5,
		    ek_binding_digest = $6, key_version = $7, credential_epoch_digest = $8,
		    receipt = 'none', challenge_digest = NULL, challenge_expires_at = NULL, updated_at = NOW()
		WHERE user_id = $1 AND status = 'unenrolled'`
)

// enrollNew is enroll_new's precondition. In order: the request's shape; the
// binding, locked FOR UPDATE, which must carry the marker and be unenrolled;
// the EK challenge stored on it, which the request must answer; the EK
// binding's fields; and its key against the public_keys row, read FOR SHARE,
// which must still be the sign-up key (SignUpKeyVersion).
// It then sets the evidence of decision 19 from the users row and moves the
// binding to pending in tx, so a failed signature or insert rolls the move
// back with it.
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
	// The client chooses the request id, and it becomes the outbox key, the
	// events' evidence reference and a log value: one that names an account
	// would put an account id in each (spec § 8).
	var namesAccount bool
	if err := tx.QueryRowContext(ctx, enrollRequestIDSQL, in.RequestID).Scan(&namesAccount); err != nil {
		return fmt.Errorf("txsign: check the request id: %w", err)
	}
	if namesAccount {
		return fmt.Errorf("%w: the request id names an account", ErrEnrollShape)
	}

	lock, err := lockEnrollable(ctx, tx, req.UserID)
	if err != nil {
		return err
	}
	if !lock.answeredBy(req.ChallengeResponse) {
		return ErrEnrollChallenge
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
	case keyVersion != SignUpKeyVersion:
		return ErrEnrollNotEligible
	case !bytes.Equal(key, ekb.EKPublicKey):
		return ErrEnrollKeyMismatch
	}

	var mfa, passwordLoginDisabled bool
	if err := tx.QueryRowContext(ctx, enrollUserSQL, req.UserID).Scan(&mfa, &passwordLoginDisabled); err != nil {
		return fmt.Errorf("txsign: read the account: %w", err)
	}
	var epoch sql.NullString
	if err := tx.QueryRowContext(ctx, enrollEpochSQL, req.UserID).Scan(&epoch); err != nil {
		return fmt.Errorf("txsign: read the credential epoch: %w", err)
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

// enrollLock is what the locking read returns of an enrollable binding: its
// EK challenge digest (nil when none is stored) and whether it is unexpired.
type enrollLock struct {
	challengeDigest []byte
	unexpired       bool
}

// lockEnrollable locks userID's binding FOR UPDATE and refuses one that has
// no row or no marker (ErrEnrollNotEligible), is pending (ErrEnrollPending),
// is past unenrolled (ErrAlreadyEnrolled), or is unenrolled with its sign-up
// outside SignUpWindow (ErrEnrollNotEligible).
func lockEnrollable(ctx context.Context, tx *sql.Tx, userID string) (enrollLock, error) {
	var (
		lock              enrollLock
		status            keystatus.Status
		registered, fresh bool
	)
	err := tx.QueryRowContext(ctx, enrollLockSQL, userID, SignUpWindow).Scan(&status, &registered, &fresh,
		&lock.challengeDigest, &lock.unexpired)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return enrollLock{}, ErrEnrollNotEligible
	case err != nil:
		return enrollLock{}, fmt.Errorf("txsign: lock the key binding: %w", err)
	case !registered:
		return enrollLock{}, ErrEnrollNotEligible
	}
	switch status {
	case keystatus.Unenrolled:
		if !fresh {
			return enrollLock{}, ErrEnrollNotEligible
		}
		return lock, nil
	case keystatus.Pending:
		return enrollLock{}, ErrEnrollPending
	case keystatus.Active, keystatus.Blocked, keystatus.Superseded, keystatus.Suspended:
		return enrollLock{}, ErrAlreadyEnrolled
	default:
		return enrollLock{}, errors.New("txsign: the key binding has an unknown status")
	}
}

// answeredBy reports whether response answers the locked binding's EK
// challenge: one is stored and unexpired, and SHA-384 of the response equals
// its digest. The digests are compared in constant time.
func (l enrollLock) answeredBy(response []byte) bool {
	if l.challengeDigest == nil || !l.unexpired || len(response) != ChallengeLen {
		return false
	}
	d := sha512.Sum384(response)
	return subtle.ConstantTimeCompare(d[:], l.challengeDigest) == 1
}

func u01(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}
