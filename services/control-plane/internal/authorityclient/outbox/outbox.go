// Package outbox stores each signed request to the account authority before
// it is sent, and delivers it from the stored bytes, so every retry is
// byte-identical and the authority never receives bytes that are not already
// stored. A relayed cancel is the one exception: package startup stores it
// after its first send, so that a database that is down cannot stop it, and the
// worker then repeats the same bytes.
//
// A row is written inside the handler's transaction: ClaimForWriteTx locks
// the key, CheckExisting compares a stored row's intent digest with the new
// one, and InsertTx stores a new pending row. The Worker sends pending rows
// outside any transaction and records the answer in a short transaction that
// changes only a row still pending, so each row is resolved exactly once.
// Deliver sends one row at once and returns only an outcome that is already
// recorded. A relayed cancel has no handler transaction: package startup
// inserts it in one of its own.
//
// A row is never given up on: an unavailable authority, a timeout or a lost
// connection leaves it pending with a jittered backoff, and the authority's
// replay lookup and expiry refusal make every row converge. A 400 or a 409 is
// final and is reported as a security event; it is never retried.
//
// The runtime database role may not delete a row or change its key, its
// request bytes or its intent digest, nor insert a row in any state but
// pending, and the schema refuses every update of a resolved row; this
// package needs no such change.
// cmd/server runs one Worker through package startup. Only sign/txsign, for the
// operations it enables, and startup, for a relayed cancel, write rows. An op's
// Receipt runs in the record transaction of each of its rows (receipts.go).
//
// A row names the main lane or the registration lane. The cancel relay's two
// lanes have no stored name, so no row can use up their connections.
package outbox

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
)

// State is a row's state column.
type State string

// The states. Pending is the only state a row leaves; the other four are
// final.
const (
	StatePending   State = "pending"
	StateCommitted State = "committed" // 200 `committed` or `device-committed`
	StateRefused   State = "refused"   // 200 `refused`
	StateRejected  State = "rejected"  // 400: a security event
	StateConflict  State = "conflict"  // 409 request_conflict: a security event
)

// Final reports whether s is one of the four resolved states.
func (s State) Final() bool {
	switch s {
	case StateCommitted, StateRefused, StateRejected, StateConflict:
		return true
	}
	return false
}

// IntentDigestLen is the length of an intent digest, a SHA-384.
const IntentDigestLen = 48

var (
	// ErrDigestMismatch is a request id already stored for a different
	// intent. The caller refuses locally; nothing is signed or sent.
	ErrDigestMismatch = errors.New("outbox: the request id is stored for a different intent")
	// ErrExists is an insert whose key is already stored.
	ErrExists = errors.New("outbox: the request id is already stored")
	// ErrNotFound is a key with no stored row.
	ErrNotFound = errors.New("outbox: no row for the request id")
	// ErrPending is a Deliver whose attempt left the row pending.
	ErrPending = errors.New("outbox: the request is still pending")
	// ErrIsolation is a ClaimForWriteTx in a transaction that is not READ
	// COMMITTED.
	ErrIsolation = errors.New("outbox: the write transaction must be READ COMMITTED")

	errInvalidRow     = errors.New("outbox: invalid row")
	errInvalidOutcome = errors.New("outbox: invalid outcome")
)

// Key is a row's primary key, the authority's deduplication key.
type Key struct {
	AccountID uuid.UUID
	RequestID uuid.UUID
}

// Row is one authority_outbox row. Outcome is nil, and ResolvedAt zero, while
// the row is pending; ClaimedUntil is zero when no lease is held, and
// LastErrorClass is empty until a send fails.
type Row struct {
	Key
	Endpoint       send.Endpoint
	Lane           send.Lane
	Op             string
	Body           []byte
	IntentDigest   []byte
	State          State
	Outcome        []byte
	Attempts       int
	NextAttemptAt  time.Time
	ClaimedUntil   time.Time
	LastErrorClass string
	CreatedAt      time.Time
	ResolvedAt     time.Time
}

// Outcome is a recorded answer: a final state and the authority's response
// bytes, exactly as received.
type Outcome struct {
	State State
	Body  []byte
}

// The stored names of the endpoints and lanes.
const (
	endpointTransactions       = "transactions"
	endpointDeviceTransactions = "device-transactions"
	laneMain                   = "main"
	laneRegistration           = "registration"
)

func endpointName(ep send.Endpoint) (string, bool) {
	switch ep {
	case send.EndpointTransactions:
		return endpointTransactions, true
	case send.EndpointDeviceTransactions:
		return endpointDeviceTransactions, true
	}
	return "", false
}

func parseEndpoint(s string) (send.Endpoint, error) {
	switch s {
	case endpointTransactions:
		return send.EndpointTransactions, nil
	case endpointDeviceTransactions:
		return send.EndpointDeviceTransactions, nil
	}
	return "", errors.New("outbox: a stored row names an unknown endpoint")
}

func laneName(ln send.Lane) (string, bool) {
	switch ln {
	case send.LaneMain:
		return laneMain, true
	case send.LaneRegistration:
		return laneRegistration, true
	}
	return "", false
}

func parseLane(s string) (send.Lane, error) {
	switch s {
	case laneMain:
		return send.LaneMain, nil
	case laneRegistration:
		return send.LaneRegistration, nil
	}
	return 0, errors.New("outbox: a stored row names an unknown lane")
}

// ClaimForWriteTx locks key for the rest of tx and returns its row, or nil
// when no row is stored. A caller about to sign runs it first: a stored row
// with the same intent digest (CheckExisting) is returned as it is, without
// signing again.
//
// The lock covers a key that has no row yet: a transaction-scoped advisory
// lock on the key's hash comes first, so a second writer of the same new key
// waits until the first commits or rolls back, then sees its row instead of
// signing a second time. The hashed text starts with "authority_outbox:", so
// the lock shares no key with another feature's advisory locks; two keys
// whose hashes collide only wait for each other.
//
// tx must be READ COMMITTED; any other level is ErrIsolation, before the
// lock. The read after the lock wait must see the row the first writer
// committed during it. READ COMMITTED takes a snapshot per statement, so it
// does. REPEATABLE READ and SERIALIZABLE take the snapshot at the
// transaction's first statement, which can come before the wait, and the
// first writer's row would stay hidden: the second writer would sign again.
func ClaimForWriteTx(ctx context.Context, tx *sql.Tx, key Key) (*Row, error) {
	var level string
	if err := tx.QueryRowContext(ctx, `SHOW transaction_isolation`).Scan(&level); err != nil {
		return nil, fmt.Errorf("outbox: read isolation: %w", err)
	}
	if level != "read committed" {
		return nil, ErrIsolation
	}
	if _, err := tx.ExecContext(ctx,
		`SELECT pg_advisory_xact_lock(hashtextextended('authority_outbox:' || $1::text || '/' || $2::text, 0))`,
		key.AccountID, key.RequestID); err != nil {
		return nil, fmt.Errorf("outbox: lock key: %w", err)
	}
	var (
		r                     Row
		endpoint, lane, state string
		claimed, resolved     sql.NullTime
		lastClass             sql.NullString
	)
	err := tx.QueryRowContext(ctx, `SELECT account_id, request_id, endpoint, lane, op, body, intent_digest,
		state, outcome, attempts, next_attempt_at, claimed_until, last_error_class, created_at, resolved_at
		FROM authority_outbox WHERE account_id = $1 AND request_id = $2 FOR UPDATE`, key.AccountID, key.RequestID).Scan(
		&r.AccountID, &r.RequestID, &endpoint, &lane, &r.Op, &r.Body, &r.IntentDigest, &state, &r.Outcome,
		&r.Attempts, &r.NextAttemptAt, &claimed, &lastClass, &r.CreatedAt, &resolved)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("outbox: lock row: %w", err)
	}
	if r.Endpoint, err = parseEndpoint(endpoint); err != nil {
		return nil, err
	}
	if r.Lane, err = parseLane(lane); err != nil {
		return nil, err
	}
	r.State = State(state)
	if r.State != StatePending && !r.State.Final() {
		return nil, errors.New("outbox: a stored row has an unknown state")
	}
	r.ClaimedUntil, r.ResolvedAt, r.LastErrorClass = claimed.Time, resolved.Time, lastClass.String
	return &r, nil
}

// CheckExisting compares a stored row's intent digest with digest: nil for
// the same intent (or no row), ErrDigestMismatch for another.
func CheckExisting(row *Row, digest []byte) error {
	if row == nil || bytes.Equal(row.IntentDigest, digest) {
		return nil
	}
	return ErrDigestMismatch
}

// InsertTx stores r as a new pending row, due at once, in tx. Only r's key,
// endpoint, lane, op, body and intent digest are written; the body is stored
// byte for byte. A key already stored is ErrExists.
func InsertTx(ctx context.Context, tx *sql.Tx, r Row) error {
	endpoint, okEndpoint := endpointName(r.Endpoint)
	lane, okLane := laneName(r.Lane)
	switch {
	case r.AccountID == uuid.Nil || r.RequestID == uuid.Nil:
		return fmt.Errorf("%w: the key is incomplete", errInvalidRow)
	case !okEndpoint:
		return fmt.Errorf("%w: unknown endpoint", errInvalidRow)
	case !okLane:
		return fmt.Errorf("%w: unknown lane", errInvalidRow)
	case len(r.Body) == 0 || len(r.Body) > send.RequestCapFor(r.Endpoint):
		return fmt.Errorf("%w: the body is empty or over its endpoint's request cap", errInvalidRow)
	case len(r.IntentDigest) != IntentDigestLen:
		return fmt.Errorf("%w: the intent digest is not %d bytes", errInvalidRow, IntentDigestLen)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO authority_outbox
		(account_id, request_id, endpoint, lane, op, body, intent_digest)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		r.AccountID, r.RequestID, endpoint, lane, r.Op, r.Body, r.IntentDigest)
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" {
		return ErrExists
	}
	if err != nil {
		return fmt.Errorf("outbox: insert row: %w", err)
	}
	return nil
}

// RecordOutcomeTx records o on key's row in tx if the row is still pending,
// and reports whether it did. A row already resolved keeps its outcome, so a
// second record, or a late one from another sender, changes nothing.
func RecordOutcomeTx(ctx context.Context, tx *sql.Tx, key Key, o Outcome) (bool, error) {
	if !o.State.Final() {
		return false, fmt.Errorf("%w: not a final state", errInvalidOutcome)
	}
	if len(o.Body) == 0 || len(o.Body) > send.ResponseCap {
		return false, fmt.Errorf("%w: the response is empty or over the response cap", errInvalidOutcome)
	}
	res, err := tx.ExecContext(ctx, `UPDATE authority_outbox
		SET state = $3, outcome = $4, resolved_at = NOW(), claimed_until = NULL
		WHERE account_id = $1 AND request_id = $2 AND state = 'pending'`,
		key.AccountID, key.RequestID, string(o.State), o.Body)
	if err != nil {
		return false, fmt.Errorf("outbox: record outcome: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("outbox: record outcome: %w", err)
	}
	return n == 1, nil
}
