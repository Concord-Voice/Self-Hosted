package enroll

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
)

// The receipt's log classes (spec § 8). A line carries the request id and
// the class, never an account id, a key or a digest.
const (
	classReceiptVerified   = "enroll_receipt_verified"
	classReceiptUnverified = "enroll_receipt_unverified"
	classReceiptSuperseded = "enroll_receipt_superseded"
	classReceiptOrphan     = "enroll_receipt_orphan"
	classReceiptStale      = "enroll_receipt_stale"
	classCoverInconclusive = "enroll_cover_inconclusive"
)

// The recorded outbox states a receipt acts on.
const (
	stateCommitted = "committed"
	stateRefused   = "refused"
	stateRejected  = "rejected"
	stateConflict  = "conflict"
)

// The binding's receipt values and blocked reasons (migration 000260).
const (
	receiptNone       = "none"
	receiptUnverified = "unverified"
	receiptSuperseded = "superseded"
	receiptVerified   = "verified"
	receiptRefused    = "refused"

	reasonCredentialMoved = "credential_moved" // #nosec G101 -- a blocked-reason label, not a credential
	reasonKeyMoved        = "key_moved"
	reasonReceiptMismatch = "receipt_mismatch"
	reasonRequestConflict = "request_conflict"
)

const (
	lockTimeoutSQL = `SET LOCAL lock_timeout = '3s'`
	// receiptUserSQL takes the users lock first, the order of spec § 6.
	receiptUserSQL = `SELECT 1 FROM users WHERE id = $1 FOR SHARE`
	// receiptBindingSQL locks the binding after the users row and the outbox
	// row the worker's record updated.
	receiptBindingSQL = `SELECT status, receipt, realm_id, request_id, intent_digest, ek_binding_digest,
		key_version, credential_epoch_digest
		FROM account_key_bindings WHERE user_id = $1 FOR UPDATE`
	receiptKeySQL = `SELECT key_version FROM public_keys WHERE user_id = $1 FOR SHARE`
	// receiptEpochSQL reads the users row the caller already holds FOR SHARE.
	receiptEpochSQL = `SELECT credential_epoch FROM users WHERE id = $1`

	// Each write names the pending binding of the request it acts on: the
	// lock already holds that binding, and the guard is its second line.
	receiptMarkSQL = `UPDATE account_key_bindings SET receipt = $3, updated_at = NOW()
		WHERE user_id = $1 AND request_id = $2 AND status = 'pending'`
	receiptActivateSQL = `UPDATE account_key_bindings
		SET status = 'active', receipt = 'verified', activated_at = NOW(), updated_at = NOW()
		WHERE user_id = $1 AND request_id = $2 AND status = 'pending'`
	receiptBlockSQL = `UPDATE account_key_bindings
		SET status = 'blocked', blocked_reason = $3, receipt = $4, updated_at = NOW()
		WHERE user_id = $1 AND request_id = $2 AND status = 'pending'`
	// receiptUnenrollSQL returns a refused or rejected binding to unenrolled
	// with its request fields cleared and its marker kept. The transition
	// guard admits it only once the outbox row holds that state, which the
	// record wrote earlier in this transaction.
	receiptUnenrollSQL = `UPDATE account_key_bindings
		SET status = 'unenrolled', realm_id = NULL, request_id = NULL, intent_digest = NULL,
		    root_digest = NULL, ek_binding_digest = NULL, key_version = NULL,
		    credential_epoch_digest = NULL, receipt = 'none', blocked_reason = NULL, updated_at = NOW()
		WHERE user_id = $1 AND request_id = $2 AND status = 'pending'`
)

// errStored is a stored request that is not a readable enroll_new. TxSign
// stored it, so this is a corrupt row: the receipt fails, and the record
// rolls back with it.
var errStored = errors.New("enroll: the stored request is not a readable enroll_new")

// stored is the parts of a stored enroll_new the receipt reads.
type stored struct {
	sub              ac.Submit
	in               ac.Intent
	account, request uuid.UUID
}

func decodeStored(body []byte) (stored, error) {
	var s stored
	var err error
	if s.sub, err = ac.DecodeSubmit(body); err != nil {
		return stored{}, fmt.Errorf("%w: %w", errStored, err)
	}
	if s.in, err = ac.DecodeIntent(s.sub.Intent); err != nil {
		return stored{}, fmt.Errorf("%w: %w", errStored, err)
	}
	if s.in.Op != ac.OpEnrollNew {
		return stored{}, errStored
	}
	if s.account, err = uuid.Parse(s.in.AccountID); err != nil {
		return stored{}, errStored
	}
	if s.request, err = uuid.Parse(s.in.RequestID); err != nil {
		return stored{}, errStored
	}
	return s, nil
}

// bound is the locked binding: what the control plane recorded at submit.
type bound struct {
	user                          string
	status                        keystatus.Status
	receipt                       string
	realmID, requestID            string
	intentDigest, ekBindingDigest []byte
	keyVersion                    int64
	epochDigest                   []byte
}

// Prepare is the receipt's first phase, before the worker records the
// answer: it bounds the transaction's lock waits at 3 s and locks the
// account's users row FOR SHARE. An account with no users row was erased: the
// receipt logs the orphan and returns false, and the record goes ahead alone.
func (e *Enroller) Prepare(ctx context.Context, tx *sql.Tx, body []byte) (bool, error) {
	if _, err := tx.ExecContext(ctx, lockTimeoutSQL); err != nil {
		return false, fmt.Errorf("enroll: bound the receipt's lock waits: %w", err)
	}
	s, err := decodeStored(body)
	if err != nil {
		return false, err
	}
	var one int
	err = tx.QueryRowContext(ctx, receiptUserSQL, s.account).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		e.log.Info("account authority enrollment receipt for an erased account",
			"request_id", s.request.String(), "class", classReceiptOrphan)
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("enroll: lock the account: %w", err)
	}
	return true, nil
}

// Apply is the receipt's second phase, for the worker's record (after the
// record applied) and the sweep alike: it moves the account's binding as the
// authority's answer requires (spec § 5.3) and returns the signal to raise,
// or "". The caller holds the account's users row FOR SHARE. It does nothing
// unless the binding is pending under the stored request with receipt none
// or unverified.
func (e *Enroller) Apply(ctx context.Context, tx *sql.Tx, body []byte, state string, outcome []byte) (string, error) {
	s, err := decodeStored(body)
	if err != nil {
		return "", err
	}
	b, ours, err := lockBinding(ctx, tx, s, receiptNone, receiptUnverified)
	if err != nil {
		return "", err
	}
	if !ours {
		e.log.Info("account authority enrollment receipt found its binding no longer pending under it",
			"request_id", s.request.String(), "class", classReceiptStale)
		return "", nil
	}
	switch state {
	case stateCommitted:
		return e.committedTx(ctx, tx, s, b, outcome)
	case stateRefused, stateRejected:
		return "", writeOne(ctx, tx, receiptUnenrollSQL, b.user, b.requestID)
	case stateConflict:
		return "", writeOne(ctx, tx, receiptBlockSQL, b.user, b.requestID, reasonRequestConflict, receiptNone)
	default:
		return "", errors.New("enroll: a receipt for a state that is not final")
	}
}

// applyCovered is Apply for a binding whose receipt is superseded, with
// status, the account's signed status read before tx began. A verified status
// opens the checks every activation passes. Any other verdict leaves the
// binding pending and moves it to the back of the batch: a status can open a
// superseded receipt, never block it. It does nothing unless the binding is
// still pending under the stored request with receipt superseded.
func (e *Enroller) applyCovered(ctx context.Context, tx *sql.Tx, body []byte, state string, outcome, status []byte) (string, error) {
	s, err := decodeStored(body)
	if err != nil {
		return "", err
	}
	b, ours, err := lockBinding(ctx, tx, s, receiptSuperseded)
	if err != nil {
		return "", err
	}
	if !ours {
		e.log.Info("account authority enrollment sweep found its binding no longer superseded under it",
			"request_id", s.request.String(), "class", classReceiptStale)
		return "", nil
	}
	if state != stateCommitted {
		return "", errors.New("enroll: a superseded receipt whose stored answer is not committed")
	}
	c, err := ac.CheckCommitted(outcome)
	if err != nil {
		return "", fmt.Errorf("enroll: read the stored answer: %w", err)
	}
	signal := ""
	verdict, reason := e.live.VerifyCovered(bundleOf(s.sub, c), s.in.RealmID, s.in.AccountID, status)
	switch verdict {
	case authorityclient.VerdictVerified:
		return e.activateTx(ctx, tx, s, b, c)
	case authorityclient.VerdictForked:
		signal = authorityclient.SignalHeadRollback
	default:
		e.log.Warn("account authority status does not cover the superseded enrollment",
			"request_id", s.request.String(), "class", classCoverInconclusive, "reason", string(reason))
	}
	return signal, writeOne(ctx, tx, receiptMarkSQL, b.user, b.requestID, receiptSuperseded)
}

// lockBinding locks s's binding FOR UPDATE and reports whether it is the
// caller's: pending under s's request, with one of receipts.
func lockBinding(ctx context.Context, tx *sql.Tx, s stored, receipts ...string) (bound, bool, error) {
	var (
		b              bound
		realm, request sql.NullString
		keyVersion     sql.NullInt64
	)
	err := tx.QueryRowContext(ctx, receiptBindingSQL, s.account).Scan(&b.status, &b.receipt, &realm, &request,
		&b.intentDigest, &b.ekBindingDigest, &keyVersion, &b.epochDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return bound{}, false, nil
	}
	if err != nil {
		return bound{}, false, fmt.Errorf("enroll: lock the key binding: %w", err)
	}
	if b.status != keystatus.Pending || !slices.Contains(receipts, b.receipt) ||
		!sameUUID(request.String, s.request.String()) {
		return bound{}, false, nil
	}
	b.user, b.realmID, b.requestID, b.keyVersion = s.account.String(), realm.String, request.String, keyVersion.Int64
	return b, true, nil
}

// committedTx acts on a committed answer, in the order of decision 15: the
// verdict, then activateTx's checks.
func (e *Enroller) committedTx(ctx context.Context, tx *sql.Tx, s stored, b bound, outcome []byte) (string, error) {
	c, err := ac.CheckCommitted(outcome)
	if err != nil {
		return refuseTx(ctx, tx, b)
	}
	switch e.live.VerifyPublished(bundleOf(s.sub, c), s.in.RealmID, s.in.AccountID) {
	case authorityclient.VerdictVerified:
	case authorityclient.VerdictInconclusive:
		if err := writeOne(ctx, tx, receiptMarkSQL, b.user, b.requestID, receiptUnverified); err != nil {
			return "", err
		}
		e.log.Warn("account authority enrollment receipt could not be verified yet",
			"request_id", s.request.String(), "class", classReceiptUnverified)
		return "", nil
	case authorityclient.VerdictSuperseded:
		if err := writeOne(ctx, tx, receiptMarkSQL, b.user, b.requestID, receiptSuperseded); err != nil {
			return "", err
		}
		e.log.Warn("account authority enrollment receipt names a superseded delegation",
			"request_id", s.request.String(), "class", classReceiptSuperseded)
		return "", nil
	default:
		return refuseTx(ctx, tx, b)
	}
	return e.activateTx(ctx, tx, s, b, c)
}

// activateTx is the rest of decision 15 for an answer whose verdict is
// verified, and the only path to active: the fields, then, under the locks,
// the key version and the credential epoch the binding recorded at submit.
func (e *Enroller) activateTx(ctx context.Context, tx *sql.Tx, s stored, b bound, c ac.Committed) (string, error) {
	if !verifiedFieldsHold(b, s, c) {
		return refuseTx(ctx, tx, b)
	}
	var keyVersion int64
	err := tx.QueryRowContext(ctx, receiptKeySQL, b.user).Scan(&keyVersion)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return blockTx(ctx, tx, b, reasonKeyMoved, authorityclient.SignalReceiptRefused)
	case err != nil:
		return "", fmt.Errorf("enroll: read the public key version: %w", err)
	case keyVersion != b.keyVersion:
		return blockTx(ctx, tx, b, reasonKeyMoved, authorityclient.SignalReceiptRefused)
	}
	var epoch sql.NullString
	if err := tx.QueryRowContext(ctx, receiptEpochSQL, b.user).Scan(&epoch); err != nil {
		return "", fmt.Errorf("enroll: read the credential epoch: %w", err)
	}
	if !bytes.Equal(keystatus.EpochDigest(epoch), b.epochDigest) {
		return blockTx(ctx, tx, b, reasonCredentialMoved, authorityclient.SignalBindingBlocked)
	}

	if err := writeOne(ctx, tx, receiptActivateSQL, b.user, b.requestID); err != nil {
		return "", err
	}
	e.log.Info("account authority enrollment activated", "request_id", s.request.String(), "class", classReceiptVerified)
	return "", nil
}

// refuseTx blocks a binding whose answer does not verify or names another
// field: receipt refused.
func refuseTx(ctx context.Context, tx *sql.Tx, b bound) (string, error) {
	if err := writeOne(ctx, tx, receiptBlockSQL, b.user, b.requestID, reasonReceiptMismatch, receiptRefused); err != nil {
		return "", err
	}
	return authorityclient.SignalReceiptRefused, nil
}

// blockTx blocks a binding whose verified answer no longer matches the
// account: receipt verified.
func blockTx(ctx context.Context, tx *sql.Tx, b bound, reason, signal string) (string, error) {
	if err := writeOne(ctx, tx, receiptBlockSQL, b.user, b.requestID, reason, receiptVerified); err != nil {
		return "", err
	}
	return signal, nil
}

// writeOne runs stmt in tx and requires it to write exactly the one locked
// binding.
func writeOne(ctx context.Context, tx *sql.Tx, stmt string, args ...any) error {
	res, err := tx.ExecContext(ctx, stmt, args...)
	if err != nil {
		return fmt.Errorf("enroll: write the key binding: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("enroll: write the key binding: %w", err)
	}
	if n != 1 {
		return errors.New("enroll: the locked key binding did not take the write")
	}
	return nil
}

// bundleOf is the published bundle of a stored submit and its committed
// answer (spec § 7): the submit's positions 3-15, the result and its
// signature, and no held status.
func bundleOf(s ac.Submit, c ac.Committed) ac.Bundle {
	return ac.Bundle{Intent: s.Intent, SigCandidate: s.SigCandidate, SigCurrentRoot: s.SigCurrentRoot,
		SigOperator: s.SigOperator, SigRecovery: s.SigRecovery, LegacyPopSig: s.LegacyPopSig,
		LegacySPKI: s.LegacySPKI, EKBinding: s.EKBinding, EKBindingSig: s.EKBindingSig,
		RecoveryBind: s.RecoveryBind, RecoveryBindSig: s.RecoveryBindSig, CPAuthz: s.CPAuthz,
		CPAuthzSig: s.CPAuthzSig, Result: c.Result, ResultSig: c.ResultSig}
}

// verifiedFieldsHold decodes a verified answer's result and device result
// and checks them with fieldsHold. A part that does not decode is a
// mismatch.
func verifiedFieldsHold(b bound, s stored, c ac.Committed) bool {
	res, err := ac.DecodeResult(c.Result)
	if err != nil {
		return false
	}
	dres, err := ac.DecodeDeviceResult(c.DeviceResult)
	if err != nil {
		return false
	}
	return fieldsHold(b, s.sub, s.in, res, dres)
}

// fieldsHold is decision 15's checks of a verified answer against the
// binding b, the stored submit sub and its intent in.
func fieldsHold(b bound, sub ac.Submit, in ac.Intent, res ac.Result, dres ac.DeviceResult) bool {
	return resultHolds(b, sub, in, res) && deviceResultHolds(b, sub, dres)
}

// resultHolds: the result names enroll_new, seq 1 and state active for the
// binding's realm, account and request; its intent and EK-binding digests are
// the binding's, and the stored EK binding has generation 1; its active root
// is the intent's candidate root.
func resultHolds(b bound, sub ac.Submit, in ac.Intent, res ac.Result) bool {
	ekb, err := ac.DecodeEKBinding(sub.EKBinding)
	if err != nil || ekb.EKGeneration != 1 {
		return false
	}
	return sameUUID(res.RealmID, b.realmID) && sameUUID(res.AccountID, b.user) && sameUUID(res.RequestID, b.requestID) &&
		res.Op == ac.OpEnrollNew && res.Seq == 1 && res.State == ac.StateActive &&
		len(b.intentDigest) > 0 && bytes.Equal(res.IntentDigest, b.intentDigest) &&
		len(b.ekBindingDigest) > 0 && bytes.Equal(res.EKBindingDigest, b.ekBindingDigest) &&
		len(in.CandidateRoot) > 0 && bytes.Equal(res.ActiveRoot, in.CandidateRoot)
}

// deviceResultHolds: the device result names the binding's realm, account
// and request, op enroll_new, the stored device intent's digest and
// chain_seq 1. Its signature is not checked (decision 23).
func deviceResultHolds(b bound, sub ac.Submit, dres ac.DeviceResult) bool {
	return sameUUID(dres.RealmID, b.realmID) && sameUUID(dres.AccountID, b.user) &&
		sameUUID(dres.RequestID, b.requestID) && dres.Op == ac.OpEnrollNew &&
		len(sub.DeviceIntent) > 0 && bytes.Equal(dres.DeviceIntentDigest, ac.Digest(sub.DeviceIntent)) &&
		dres.ChainSeq == 1
}

// sameUUID reports whether a and b parse as the same UUID, so a case or
// format difference cannot pass or fail a check.
func sameUUID(a, b string) bool {
	x, errA := uuid.Parse(a)
	y, errB := uuid.Parse(b)
	return errA == nil && errB == nil && x == y
}
