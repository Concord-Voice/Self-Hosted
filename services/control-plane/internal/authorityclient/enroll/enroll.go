// Package enroll is the control plane's side of enroll_new beyond the
// signature: the route backend that signs and stores a client-built
// enroll_new, the receipt that verifies the authority's answer before it
// marks the account's key binding active, the sweep that verifies an
// inconclusive receipt again (design:
// docs/superpowers/specs/2026-12-22-authority-enroll-new-design.md), and the
// sweep that clears a receipt a delegation renewal overtook (design:
// docs/superpowers/specs/2026-12-24-authority-monitor-design.md, part A).
//
// The package reaches the outbox only through the worker's receipt hook,
// whose methods use standard types, so it never imports the outbox package.
// internal/api reaches it only through the users package's interface.
package enroll

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/txsign"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
)

// The route's answer codes (spec § 5.2).
const (
	codeNotEligible     = "authority_enroll_not_eligible"
	codePending         = "authority_enroll_pending"
	codeAlreadyEnrolled = "authority_already_enrolled"
	codeRequestConflict = "authority_request_conflict"
	codeKeyMismatch     = "authority_enroll_key_mismatch"
	codeChallengeFailed = "authority_enroll_challenge_failed"
	codeUnavailable     = "authority_unavailable"
	codeBusy            = "authority_busy"
)

// The route's answer messages. 401 is the users package's unauthorized
// answer, and 413 its body-cap answer.
const (
	msgInvalid         = "Invalid enrollment request"
	msgTooLarge        = "Request body too large"
	msgUnauthorized    = "Unauthorized"
	msgNotEligible     = "This account is not eligible to enroll its key"
	msgPending         = "This account's key enrollment is pending"
	msgAlreadyEnrolled = "This account's key is already enrolled"
	msgRequestConflict = "This request id is already used by another enrollment"
	msgKeyMismatch     = "The enrollment's key does not match the account's key"
	msgChallenge       = "The enrollment did not answer its key challenge"
	msgUnavailable     = "The account authority is unavailable"
	msgBusy            = "The account authority is busy, try again"
	msgFailed          = "Failed to enroll the key"
)

const (
	// classSubmitted is the info line of a committed submit; classSubmitFailed
	// the error line of a 500, which carries the class only, as does
	// classChallengeFailed for the challenge route.
	classSubmitted       = "enroll_submitted"
	classSubmitFailed    = "enroll_submit_failed"
	classChallengeFailed = "enroll_challenge_failed"
	// classDeliverFailed is the warn line of a Deliver that failed for
	// another reason than its bound, and classStatusReadFailed that of a
	// status read after the commit; both carry the request id only, and the
	// route still answers 202.
	classDeliverFailed    = "enroll_deliver_failed"
	classStatusReadFailed = "enroll_status_read_failed"
	// deliverBound is how long the route waits for the authority's answer.
	deliverBound = 5 * time.Second
	// statePending is Deliver's answer while the row is pending.
	statePending = "pending"
	// sqlstateLockTimeout is lock_not_available, the 3 s bound's error.
	sqlstateLockTimeout = "55P03"
)

// Runtime is what the package needs of the running authority client: the
// Live to sign and verify under, the logger, and the worker's Deliver for one
// row. Deliver returns the row's recorded state, or "pending" with a nil
// error while the row is pending.
type Runtime interface {
	Live() *authorityclient.Live
	Logger() *slog.Logger
	Deliver(ctx context.Context, accountID, requestID string) (state string, err error)
}

// Enroller is the route backend, the receipt and the sweeps over one
// Runtime and the control plane's database.
type Enroller struct {
	rt   Runtime
	live *authorityclient.Live
	log  *slog.Logger
	db   *sql.DB
}

// New is an Enroller over rt and db. It refuses a nil input, and a Runtime
// with no Live or no logger.
func New(rt Runtime, db *sql.DB) (*Enroller, error) {
	if rt == nil || db == nil {
		return nil, errors.New("enroll: New needs a runtime and a database")
	}
	live, log := rt.Live(), rt.Logger()
	if live == nil || log == nil {
		return nil, errors.New("enroll: the runtime has no Live or no logger")
	}
	return &Enroller{rt: rt, live: live, log: log, db: db}, nil
}

// request is the route's body: the client's half of an enroll_new submit
// and the decrypted EK challenge, each field standard base64.
type request struct {
	Intent            []byte `json:"intent"`
	SigCandidate      []byte `json:"sig_candidate"`
	EKBinding         []byte `json:"ek_binding"`
	EKBindingSig      []byte `json:"ek_binding_sig"`
	DeviceIntent      []byte `json:"device_intent"`
	SigNewDevice      []byte `json:"sig_new_device"`
	ChallengeResponse []byte `json:"challenge_response"`
}

// decodeRequest reads the body as exactly one request object with no
// unknown field, and returns its submit and challenge response when the
// intent decodes as an enroll_new and the response has txsign.ChallengeLen
// bytes: the route signs no other operation. It reads no account from the
// body; TxSign refuses an intent for another account than the session's.
func decodeRequest(body []byte) (*ac.Submit, []byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var r request
	if err := dec.Decode(&r); err != nil {
		return nil, nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, nil, false
	}
	if len(r.ChallengeResponse) != txsign.ChallengeLen {
		return nil, nil, false
	}
	in, err := ac.DecodeIntent(r.Intent)
	if err != nil || in.Op != ac.OpEnrollNew {
		return nil, nil, false
	}
	return &ac.Submit{Intent: r.Intent, SigCandidate: r.SigCandidate, EKBinding: r.EKBinding,
		EKBindingSig: r.EKBindingSig, DeviceIntent: r.DeviceIntent, SigNewDevice: r.SigNewDevice}, r.ChallengeResponse, true
}

// Enroll is the route backend of POST /api/v1/users/me/keys/enrollment for
// the session's user userID and its credential-epoch claim tokenEpoch (""
// when absent). It signs and stores the body's enroll_new in one
// transaction, then waits up to 5 s for the authority's answer: 202 with
// key_status pending while the row is pending, the wait fails or the status
// cannot be read, else 200 with the status the receipt wrote. It returns the status and the JSON
// body, which never echoes the input.
func (e *Enroller) Enroll(ctx context.Context, userID, tokenEpoch string, body []byte) (int, map[string]string) {
	sub, response, ok := decodeRequest(body)
	if !ok {
		return http.StatusBadRequest, map[string]string{"error": msgInvalid}
	}
	account, requestID, err := e.submit(ctx, userID, tokenEpoch, sub, response)
	if err != nil {
		return e.answer(err)
	}
	e.log.Info("account authority enrollment submitted", "request_id", requestID, "class", classSubmitted)

	pending := map[string]string{"request_id": requestID, "key_status": string(keystatus.Pending)}
	dctx, cancel := context.WithTimeout(ctx, deliverBound)
	state, err := e.rt.Deliver(dctx, account, requestID)
	cancel()
	if err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		e.log.Warn("account authority enrollment delivery failed", "request_id", requestID, "class", classDeliverFailed)
	}
	if err != nil || state == statePending {
		return http.StatusAccepted, pending
	}
	// The submit committed, so a failed read answers as a pending row does.
	status, err := keystatus.StatusOf(ctx, e.db, account)
	if err != nil {
		e.log.Warn("account authority enrollment status read failed", "request_id", requestID, "class", classStatusReadFailed)
		return http.StatusAccepted, pending
	}
	return http.StatusOK, map[string]string{"request_id": requestID, "key_status": string(status)}
}

// submit runs TxSign in one READ COMMITTED transaction whose first statement
// bounds its lock waits at 3 s, and commits only when TxSign stored the row.
// It returns the stored row's account and request ids.
func (e *Enroller) submit(ctx context.Context, userID, tokenEpoch string, sub *ac.Submit,
	response []byte) (account, requestID string, err error) {
	tx, err := e.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", "", fmt.Errorf("enroll: begin the submit: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("enroll: roll back the submit: %w", rbErr))
		}
	}()
	if _, err := tx.ExecContext(ctx, lockTimeoutSQL); err != nil {
		return "", "", fmt.Errorf("enroll: bound the submit's lock waits: %w", err)
	}
	// The login-family fence before anything is written: the writer barrier,
	// users FOR SHARE and the session's family FOR SHARE, so a revoked or
	// logged-out session stores nothing. TxSign's GuardTx then re-reads the
	// users row this transaction already holds in the same mode.
	if err := credepoch.GuardFamilyTx(ctx, tx, userID, tokenEpoch); err != nil {
		return "", "", fmt.Errorf("enroll: guard the submit: %w", err)
	}
	row, err := txsign.TxSign(ctx, tx, txsign.Request{Live: e.live, UserID: userID, TokenEpoch: tokenEpoch,
		Actor: ac.ActorUser, Lane: send.LaneRegistration, AssertedAt: time.Now(), Submit: sub,
		ChallengeResponse: response})
	if err != nil {
		return "", "", err
	}
	if err := tx.Commit(); err != nil {
		return "", "", fmt.Errorf("enroll: commit the submit: %w", err)
	}
	return row.AccountID.String(), row.RequestID.String(), nil
}

const (
	// challengeLabelPrefix is the OAEP label of a challenge before the
	// account id.
	challengeLabelPrefix = "concord-enroll-challenge-v1:"
	// challengeLockSQL locks the binding after the users row, as the
	// enroll_new precondition does, and reads whether the sign-up is inside
	// txsign.SignUpWindow ($2) under the lock.
	challengeLockSQL = `SELECT status, registered_at IS NOT NULL,
		COALESCE(registered_at > NOW() - $2::interval, FALSE) FROM account_key_bindings
		WHERE user_id = $1 FOR UPDATE`
	// challengeKeySQL reads the key the challenge is encrypted to and its
	// version. It takes no lock: the submit compares its EK binding with this
	// row again.
	challengeKeySQL = `SELECT public_key, key_version FROM public_keys WHERE user_id = $1`
	// challengeStoreSQL stores the nonce's digest on the locked unenrolled
	// binding, replacing any earlier challenge.
	challengeStoreSQL = `UPDATE account_key_bindings
		SET challenge_digest = $2, challenge_expires_at = NOW() + interval '5 minutes', updated_at = NOW()
		WHERE user_id = $1 AND status = 'unenrolled'`
)

// challengeLabel is the OAEP label of accountID's challenge, which binds the
// ciphertext to the account.
func challengeLabel(accountID string) []byte { return []byte(challengeLabelPrefix + accountID) }

// Challenge is the route backend of POST
// /api/v1/users/me/keys/enrollment/challenge for the session's user userID
// (decision 25). For an account that may enroll, as enroll_new's
// precondition decides it, it draws a 32-byte nonce, stores its SHA-384 for
// five minutes in place of any earlier challenge, and answers 200 with the
// nonce encrypted to the account's public_keys key under RSA-OAEP with
// SHA-256, labelled with the account id. Only the holder of the EK private key
// can answer it in the submit's challenge_response. tokenEpoch is the
// session's credential-epoch claim ("" when absent), checked as the submit
// checks it.
func (e *Enroller) Challenge(ctx context.Context, userID, tokenEpoch string) (int, map[string]string) {
	ct, err := e.challenge(ctx, userID, tokenEpoch)
	if err != nil {
		status, body := answerFor(err)
		if status == http.StatusInternalServerError {
			e.log.Error("account authority enrollment challenge failed", "class", classChallengeFailed)
		}
		return status, body
	}
	return http.StatusOK, map[string]string{"alg": ac.EKAlgRSAOAEP4096, "ciphertext": base64.StdEncoding.EncodeToString(ct)}
}

// challenge runs Challenge's one READ COMMITTED transaction: users FOR SHARE
// through credepoch.GuardFamilyTx, then the binding FOR UPDATE, then the key read and the store. The
// encryption runs before the commit, so a failure stores nothing.
func (e *Enroller) challenge(ctx context.Context, userID, tokenEpoch string) (ct []byte, err error) {
	account, err := uuid.Parse(userID)
	if err != nil {
		return nil, txsign.ErrEnrollNotEligible
	}
	tx, err := e.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, fmt.Errorf("enroll: begin the challenge: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("enroll: roll back the challenge: %w", rbErr))
		}
	}()
	if _, err := tx.ExecContext(ctx, lockTimeoutSQL); err != nil {
		return nil, fmt.Errorf("enroll: bound the challenge's lock waits: %w", err)
	}
	// The login-family fence takes the users row FOR SHARE first, the order
	// of the design's § 6, as the submit's does, and refuses a session minted
	// under an earlier epoch or whose family was revoked before anything is
	// written.
	switch err := credepoch.GuardFamilyTx(ctx, tx, account.String(), tokenEpoch); {
	case errors.Is(err, sql.ErrNoRows):
		return nil, txsign.ErrEnrollNotEligible
	case err != nil:
		return nil, fmt.Errorf("enroll: guard the challenge: %w", err)
	}
	if err := lockEnrollable(ctx, tx, account); err != nil {
		return nil, err
	}
	var (
		key     []byte
		version int64
	)
	switch err := tx.QueryRowContext(ctx, challengeKeySQL, account).Scan(&key, &version); {
	case errors.Is(err, sql.ErrNoRows):
		return nil, txsign.ErrEnrollKeyMismatch
	case err != nil:
		return nil, fmt.Errorf("enroll: read the public key: %w", err)
	case version != txsign.SignUpKeyVersion:
		// A key replaced or reset since sign-up (decision 26).
		return nil, txsign.ErrEnrollNotEligible
	}
	// The parser the precondition's EK binding check uses (ek-binding's
	// rsa-oaep-4096-sha256 key), so a key it would refuse gets no challenge.
	pub, err := ac.ValidateEKSPKI(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", txsign.ErrEnrollKeyMismatch, err)
	}
	nonce := make([]byte, txsign.ChallengeLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("enroll: draw the challenge: %w", err)
	}
	ct, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, nonce, challengeLabel(account.String()))
	if err != nil {
		return nil, fmt.Errorf("enroll: encrypt the challenge: %w", err)
	}
	digest := sha512.Sum384(nonce)
	res, err := tx.ExecContext(ctx, challengeStoreSQL, account, digest[:])
	if err != nil {
		return nil, fmt.Errorf("enroll: store the challenge: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, errors.Join(errors.New("enroll: the locked binding took no challenge"), err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("enroll: commit the challenge: %w", err)
	}
	return ct, nil
}

// lockEnrollable locks account's binding FOR UPDATE and refuses, with the
// enroll_new precondition's errors, an account that precondition refuses
// before the challenge check: no row or no marker, pending, past unenrolled,
// or unenrolled with its sign-up outside txsign.SignUpWindow. The sign tree
// exports only its entry points, so the read is repeated here;
// TestChallengeRefusesIneligible and TestStaleSignUpIsNotEligible pin that
// both agree.
func lockEnrollable(ctx context.Context, tx *sql.Tx, account uuid.UUID) error {
	var (
		status            keystatus.Status
		registered, fresh bool
	)
	switch err := tx.QueryRowContext(ctx, challengeLockSQL, account, txsign.SignUpWindow).Scan(&status, &registered, &fresh); {
	case errors.Is(err, sql.ErrNoRows):
		return txsign.ErrEnrollNotEligible
	case err != nil:
		return fmt.Errorf("enroll: lock the key binding: %w", err)
	case !registered:
		return txsign.ErrEnrollNotEligible
	}
	switch status {
	case keystatus.Unenrolled:
		if !fresh {
			return txsign.ErrEnrollNotEligible
		}
		return nil
	case keystatus.Pending:
		return txsign.ErrEnrollPending
	case keystatus.Active, keystatus.Blocked, keystatus.Superseded, keystatus.Suspended:
		return txsign.ErrAlreadyEnrolled
	default:
		return errors.New("enroll: the key binding has an unknown status")
	}
}

// answer is answerFor, with a 500 logged by its class alone.
func (e *Enroller) answer(err error) (int, map[string]string) {
	status, body := answerFor(err)
	if status == http.StatusInternalServerError {
		e.log.Error("account authority enrollment failed", "class", classSubmitFailed)
	}
	return status, body
}

// answerFor maps a submit's error to the route's answer.
func answerFor(err error) (int, map[string]string) {
	var pqErr *pq.Error
	switch {
	case errors.Is(err, authorityclient.ErrSigningFenced), errors.Is(err, txsign.ErrCAK):
		return http.StatusServiceUnavailable, coded(msgUnavailable, codeUnavailable)
	case errors.As(err, &pqErr) && string(pqErr.Code) == sqlstateLockTimeout:
		return http.StatusServiceUnavailable, coded(msgBusy, codeBusy)
	case errors.Is(err, credepoch.ErrEpochMismatch), errors.Is(err, credepoch.ErrBlocked):
		return http.StatusUnauthorized, map[string]string{"error": msgUnauthorized}
	case errors.Is(err, txsign.ErrEnrollNotEligible):
		return http.StatusForbidden, coded(msgNotEligible, codeNotEligible)
	case errors.Is(err, txsign.ErrEnrollPending):
		return http.StatusConflict, coded(msgPending, codePending)
	case errors.Is(err, txsign.ErrAlreadyEnrolled):
		return http.StatusConflict, coded(msgAlreadyEnrolled, codeAlreadyEnrolled)
	case errors.Is(err, txsign.ErrRequestConflict):
		return http.StatusConflict, coded(msgRequestConflict, codeRequestConflict)
	case errors.Is(err, txsign.ErrEnrollKeyMismatch):
		return http.StatusUnprocessableEntity, coded(msgKeyMismatch, codeKeyMismatch)
	case errors.Is(err, txsign.ErrEnrollChallenge):
		return http.StatusForbidden, coded(msgChallenge, codeChallengeFailed)
	case errors.Is(err, txsign.ErrTooLarge):
		return http.StatusRequestEntityTooLarge, map[string]string{"error": msgTooLarge}
	case errors.Is(err, txsign.ErrBody), errors.Is(err, txsign.ErrRealm), errors.Is(err, txsign.ErrAccount),
		errors.Is(err, txsign.ErrEnrollShape):
		return http.StatusBadRequest, map[string]string{"error": msgInvalid}
	default:
		return http.StatusInternalServerError, map[string]string{"error": msgFailed}
	}
}

func coded(msg, code string) map[string]string { return map[string]string{"error": msg, "code": code} }
