// Package txsign signs an authenticated request to the account authority
// inside the handler's database transaction and stores it in the outbox in
// the same transaction, so the authority never receives bytes that are not
// already stored.
//
// TxSign checks, in order: the signing fence, asked of Live.Signing for each
// request and never kept; the request's shape and realm; the refusals that
// hold for every operation (only actor user; never evidence that claims an
// operator's assistance; never `recover`; never a cancel that carries a
// recovery-key signature, which only the recovery relay may forward); that
// the operation is enabled here; the credential-epoch guard;
// the outbox, where a stored request with the same intent is returned as it
// is and one with another intent is refused (ErrRequestConflict); then the
// operation's own preconditions. Only then does it sign and store.
//
// A precondition may narrow req.Evidence and write its op's own state. It
// writes in the caller's transaction, so a signature or an insert that fails
// after it rolls that state back with the rest.
//
// enroll_new is enabled (enroll_new.go). Each later step adds its operation
// to the preconditions table together with its checks; every other request
// is refused with ErrOpNotEnabled.
package txsign

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/outbox"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/internal/authz"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/internal/cak"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
)

var (
	// ErrBody is a request that does not carry exactly one readable,
	// unsigned body.
	ErrBody = errors.New("txsign: the request needs exactly one unsigned body with an intent")
	// ErrRealm is an intent for another realm.
	ErrRealm = errors.New("txsign: the intent names another realm")
	// ErrAccount is an intent for an account other than the session's user:
	// the account id is the control plane's user id, and a session signs only
	// its own account's requests.
	ErrAccount = errors.New("txsign: the intent names another account than the session's user")
	// ErrActor is any actor but user: an operator signs only through the
	// operator entry point, and a restore is never signed.
	ErrActor = errors.New("txsign: only actor user may be signed here")
	// ErrOperatorAssisted is evidence with operator_assisted set: only the
	// operator entry point signs an operator's assistance.
	ErrOperatorAssisted = errors.New("txsign: operator-assisted evidence is signed only by the operator entry point")
	// ErrRecover is the recover op, which only the recovery relay forwards.
	ErrRecover = errors.New("txsign: recover is signed only by the recovery relay")
	// ErrRecoveryCancel is a cancel carrying a recovery-key signature, which
	// only the recovery relay forwards.
	ErrRecoveryCancel = errors.New("txsign: a recovery-key cancel is signed only by the recovery relay")
	// ErrOpNotEnabled is an operation with no entry in the preconditions
	// table.
	ErrOpNotEnabled = errors.New("txsign: the operation is not enabled")
	// ErrTooLarge is a signed request over its route's cap.
	ErrTooLarge = errors.New("txsign: the signed request is over its route's cap")
	// ErrRequestConflict is a request id already stored for another intent.
	// It wraps outbox.ErrDigestMismatch.
	ErrRequestConflict = errors.New("txsign: the request id is stored for another intent")
	// ErrCAK is a CAK that cannot be read at the key step, for any reason
	// but a closed signing fence, which wraps authorityclient.ErrSigningFenced
	// instead.
	ErrCAK = errors.New("txsign: the CAK cannot be read")
)

// Request is one authenticated request, before signing.
type Request struct {
	// Live is the client's view of the authority. TxSign asks it for the
	// Config to sign under, which names the realm and the CAK.
	Live *authorityclient.Live
	// UserID and TokenEpoch are the session's user and its credential-epoch
	// claim ("" when absent), for the credential-epoch guard.
	UserID, TokenEpoch string
	// Actor is cp-authz #7; only ac.ActorUser is signed.
	Actor string
	// Lane is the outbox lane the row is sent on.
	Lane send.Lane
	// AssertedAt is cp-authz #8.
	AssertedAt time.Time
	// Evidence is the cp-evidence the operation's preconditions admit. Its
	// request id and salt are always set by TxSign.
	Evidence ac.CPEvidence
	// ChallengeResponse is enroll_new's proof of possession of the EK: the
	// ChallengeLen bytes the client decrypted from its challenge. Only the
	// enroll_new precondition reads it, and it is never signed or stored.
	ChallengeResponse []byte
	// Exactly one of Submit and DeviceSubmit is set, with an intent (or a
	// device intent) and no cp_authz, cp_authz_sig or cp_evidence.
	Submit       *ac.Submit
	DeviceSubmit *ac.DeviceSubmit
}

// precondition is one operation's own checks, run inside the transaction
// after the credential-epoch guard and the outbox claim. It may narrow
// req.Evidence and write its op's own state in tx.
type precondition func(ctx context.Context, tx *sql.Tx, req *Request) error

// preconditions is the table of enabled operations.
var preconditions = map[string]precondition{
	ac.OpEnrollNew: enrollNew,
}

// keyFor is the CAK of cfg; tests replace it.
var keyFor = func(cfg *authorityclient.Config) (authz.Signer, error) {
	k, err := cak.ForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return k, nil
}

// parsed is what TxSign reads from the request's body.
type parsed struct {
	realm, account, requestID, op string
	digest                        []byte
	endpoint                      send.Endpoint
	recoverySig                   bool
}

func parse(req *Request) (parsed, error) {
	switch {
	case (req.Submit == nil) == (req.DeviceSubmit == nil):
		return parsed{}, ErrBody
	case req.Submit != nil:
		s := req.Submit
		if len(s.CPAuthz)+len(s.CPAuthzSig)+len(s.CPEvidence) > 0 {
			return parsed{}, ErrBody
		}
		in, err := ac.DecodeIntent(s.Intent)
		if err != nil {
			return parsed{}, fmt.Errorf("%w: %w", ErrBody, err)
		}
		return parsed{realm: in.RealmID, account: in.AccountID, requestID: in.RequestID, op: in.Op,
			digest: ac.Digest(s.Intent), endpoint: send.EndpointTransactions,
			recoverySig: len(s.SigRecovery) > 0}, nil
	default:
		d := req.DeviceSubmit
		if len(d.CPAuthz)+len(d.CPAuthzSig)+len(d.CPEvidence) > 0 {
			return parsed{}, ErrBody
		}
		in, err := ac.DecodeDeviceIntent(d.DeviceIntent)
		if err != nil {
			return parsed{}, fmt.Errorf("%w: %w", ErrBody, err)
		}
		return parsed{realm: in.RealmID, account: in.AccountID, requestID: in.RequestID, op: in.Op,
			digest: ac.Digest(d.DeviceIntent), endpoint: send.EndpointDeviceTransactions,
			recoverySig: len(d.SigRecovery)+len(d.SigRecoveryPrior) > 0}, nil
	}
}

// refuseAlways is the refusals that hold for every operation.
func refuseAlways(req *Request, p parsed) error {
	switch {
	case req.Actor != ac.ActorUser:
		return ErrActor
	case req.Evidence.OperatorAssisted != 0:
		return ErrOperatorAssisted
	case p.op == ac.OpRecover:
		return ErrRecover
	case p.recoverySig && (p.op == ac.OpCancelPending || p.op == ac.OpCancelRecoveryBind):
		return ErrRecoveryCancel
	}
	return nil
}

// TxSign signs req inside tx and stores it as a pending outbox row, which it
// returns. A request already stored with the same intent digest returns the
// stored row without signing again; one stored with another digest is
// outbox.ErrDigestMismatch. tx must be READ COMMITTED, or the outbox claim
// refuses it with outbox.ErrIsolation before anything is signed. Any error
// leaves nothing written by TxSign, and the caller must roll tx back. While
// signing is fenced the error wraps authorityclient.ErrSigningFenced.
func TxSign(ctx context.Context, tx *sql.Tx, req Request) (outbox.Row, error) {
	if req.Live == nil {
		return outbox.Row{}, cak.ErrNoConfig
	}
	cfg, err := req.Live.Signing(req.AssertedAt)
	if err != nil {
		return outbox.Row{}, fmt.Errorf("txsign: %w", err)
	}
	p, err := parse(&req)
	if err != nil {
		return outbox.Row{}, err
	}
	if p.realm != cfg.RealmID {
		return outbox.Row{}, ErrRealm
	}
	if !sameAccount(p.account, req.UserID) {
		return outbox.Row{}, ErrAccount
	}
	if err := refuseAlways(&req, p); err != nil {
		return outbox.Row{}, err
	}
	pre, ok := preconditions[p.op]
	if !ok {
		return outbox.Row{}, fmt.Errorf("%w: %s", ErrOpNotEnabled, p.op)
	}
	if err := credepoch.GuardTx(ctx, tx, req.UserID, req.TokenEpoch); err != nil {
		return outbox.Row{}, fmt.Errorf("txsign: %w", err)
	}
	key, err := outboxKey(p)
	if err != nil {
		return outbox.Row{}, err
	}
	stored, err := outbox.ClaimForWriteTx(ctx, tx, key)
	if err != nil {
		return outbox.Row{}, fmt.Errorf("txsign: %w", err)
	}
	if err := outbox.CheckExisting(stored, p.digest); err != nil {
		return outbox.Row{}, fmt.Errorf("%w: %w", ErrRequestConflict, err)
	}
	if stored != nil {
		return *stored, nil
	}
	if err := pre(ctx, tx, &req); err != nil {
		return outbox.Row{}, fmt.Errorf("txsign: %s: %w", p.op, err)
	}
	body, err := signBody(&req, cfg, p)
	if err != nil {
		return outbox.Row{}, err
	}
	row := outbox.Row{Key: key, Endpoint: p.endpoint, Lane: req.Lane, Op: p.op, Body: body, IntentDigest: p.digest}
	if err := outbox.InsertTx(ctx, tx, row); err != nil {
		return outbox.Row{}, fmt.Errorf("txsign: %w", err)
	}
	inserted, err := outbox.ClaimForWriteTx(ctx, tx, key)
	if err != nil {
		return outbox.Row{}, fmt.Errorf("txsign: %w", err)
	}
	if inserted == nil {
		return outbox.Row{}, errors.New("txsign: the inserted row is missing")
	}
	return *inserted, nil
}

func outboxKey(p parsed) (outbox.Key, error) {
	account, err := uuid.Parse(p.account)
	if err != nil {
		return outbox.Key{}, fmt.Errorf("%w: account id", ErrBody)
	}
	request, err := uuid.Parse(p.requestID)
	if err != nil {
		return outbox.Key{}, fmt.Errorf("%w: request id", ErrBody)
	}
	return outbox.Key{AccountID: account, RequestID: request}, nil
}

// signBody signs the authorization with the CAK cfg names and returns the
// body with it filled in. A CAK that cannot be read, or a CAK on disk other
// than that one, asks the poll to run at once and read the CAK again; the
// error wraps ErrCAK. A fence that closed since Signing wraps
// authorityclient.ErrSigningFenced and asks nothing: the poll already knows.
func signBody(req *Request, cfg *authorityclient.Config, p parsed) ([]byte, error) {
	// Checked again here, after the op's precondition: a precondition may
	// narrow the evidence but must never make it operator-assisted.
	if req.Evidence.OperatorAssisted != 0 {
		return nil, ErrOperatorAssisted
	}
	k, err := keyFor(cfg)
	if err != nil {
		if errors.Is(err, authorityclient.ErrSigningFenced) {
			return nil, fmt.Errorf("txsign: %w", err)
		}
		if !errors.Is(err, cak.ErrNotIssued) {
			req.Live.Nudge()
		}
		return nil, fmt.Errorf("%w: %w", ErrCAK, err)
	}
	s, err := authz.Sign(k, authz.Input{
		RealmID: p.realm, AccountID: p.account, RequestID: p.requestID,
		IntentDigest: p.digest, AssertedAt: req.AssertedAt, Evidence: req.Evidence,
	})
	if err != nil {
		return nil, fmt.Errorf("txsign: %w", err)
	}
	var body []byte
	if req.Submit != nil {
		b := *req.Submit
		b.CPAuthz, b.CPAuthzSig, b.CPEvidence = s.CPAuthz, s.CPAuthzSig, s.CPEvidence
		body = b.Encode()
	} else {
		b := *req.DeviceSubmit
		b.CPAuthz, b.CPAuthzSig, b.CPEvidence = s.CPAuthz, s.CPAuthzSig, s.CPEvidence
		body = b.Encode()
	}
	if body == nil {
		return nil, fmt.Errorf("%w: the signed body does not encode", ErrBody)
	}
	if len(body) > send.RequestCapFor(p.endpoint) {
		return nil, ErrTooLarge
	}
	return body, nil
}

// sameAccount reports whether the intent's account is the session's user,
// compared as parsed UUIDs so a case or format difference cannot pass.
func sameAccount(account, userID string) bool {
	a, errA := uuid.Parse(account)
	u, errU := uuid.Parse(userID)
	return errA == nil && errU == nil && a == u
}
