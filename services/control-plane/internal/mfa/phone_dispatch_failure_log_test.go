package mfa

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phonedispatch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lockedBuffer collects slog output written from any goroutine.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureDefaultLog(t *testing.T) *lockedBuffer {
	t.Helper()
	out := &lockedBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(out, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return out
}

func admitTestPermit(t *testing.T, db *sql.DB) phoneDispatch {
	t.Helper()
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	rev, err := phonedispatch.OpenRevision(ctx, tx)
	require.NoError(t, err)
	d := phoneDispatch{nonce: uuid.NewString(), revision: rev}
	require.NoError(t, phonedispatch.Admit(ctx, tx, rev, d.nonce))
	require.NoError(t, tx.Commit())
	return d
}

func permitCount(t *testing.T, db *sql.DB, id string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM phone_mfa_dispatch_permits WHERE dispatch_id=$1`, id).Scan(&n))
	return n
}

func TestFinishPermitRetriesOneFailure(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()
	logged := captureDefaultLog(t)
	d := admitTestPermit(t, db)
	hook, wrapped := stmthook.Open(t)
	hook.Arm([]string{"MERGE INTO phone_mfa_dispatch_permits"}, nil, stmthook.ErrInjected)

	var evidence [][]byte
	p := &PhoneOperations{db: wrapped, writeEvidence: evidenceCollector(&evidence)}
	require.NoError(t, p.finishPermit(t.Context(), d))
	assert.Zero(t, permitCount(t, db, d.nonce))
	assert.NotContains(t, logged.String(), "phone_dispatch_permit_finish")
	assert.Empty(t, evidence, "a successful retry leaves no terminal-failure proof")
}

func TestFinishPermitLogsWhatResolveNeeds(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	defer cleanup()
	logged := captureDefaultLog(t)
	d := admitTestPermit(t, db)
	closed, err := sql.Open("postgres", "postgres://invalid.invalid/test")
	require.NoError(t, err)
	require.NoError(t, closed.Close())

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var evidence [][]byte
	p := &PhoneOperations{db: closed, writeEvidence: func(name string, line []byte) error {
		assert.Equal(t, "phone-dispatch.jsonl", name)
		return evidenceCollector(&evidence)(name, line)
	}}
	finishErr := p.finishPermit(ctx, d)
	require.Error(t, finishErr)
	assert.Equal(t, 1, permitCount(t, db, d.nonce), "the permit stays: the gate fails closed")
	line := logged.String()
	assert.Contains(t, line, "failure_class=phone_dispatch_permit_finish")
	assert.NotContains(t, line, d.nonce)
	assert.NotContains(t, line, "dispatch_id=")
	assert.NotContains(t, line, "revision=")
	assert.NotContains(t, line, finishErr.Error(), "the runbook needs the dispatch coordinates, never the raw database error")
	assert.NotContains(t, line, "error=")
	require.Len(t, evidence, 1)
	assert.NotContains(t, string(evidence[0]), finishErr.Error())
	var proof phoneDispatchEvidence
	require.NoError(t, json.Unmarshal(evidence[0], &proof))
	assert.Equal(t, d.nonce, proof.DispatchID)
	assert.Equal(t, d.revision, proof.Revision)
	assert.Equal(t, "phone_dispatch_permit_finish", proof.FailureClass)
}

func TestPhoneGateErrorQuietOnClosedGate(t *testing.T) {
	logged := captureDefaultLog(t)
	require.Equal(t, ErrPhoneMFAUnavailable, phoneGateError(sql.ErrNoRows, "phone_dispatch_admit"))
	assert.Empty(t, logged.String())

	boom := errors.New("connection reset")
	err := phoneGateError(boom, "phone_dispatch_admit")
	require.ErrorIs(t, err, ErrPhoneMFAUnavailable)
	require.ErrorIs(t, err, boom)
	assert.Contains(t, logged.String(), "failure_class=phone_dispatch_admit")
	assert.NotContains(t, logged.String(), boom.Error())
	assert.NotContains(t, logged.String(), "error=")
}

func TestPhonePolicyCheckLogsAdapterErrorsOnly(t *testing.T) {
	logged := captureDefaultLog(t)
	refuse := PhonePolicy{Required: true, Allow: func(context.Context, *sql.Tx, PhonePolicyRequest) (bool, error) { return false, nil }}
	require.Equal(t, ErrPhoneMFAUnavailable, refuse.check(t.Context(), nil, PhonePolicyRequest{Phase: PhonePolicyDispatch}))
	assert.Empty(t, logged.String(), "a policy refusal is not an error")

	boom := errors.New("policy store down")
	failing := PhonePolicy{Required: true, Allow: func(context.Context, *sql.Tx, PhonePolicyRequest) (bool, error) { return true, boom }}
	err := failing.check(t.Context(), nil, PhonePolicyRequest{Phase: PhonePolicyDispatch})
	require.ErrorIs(t, err, ErrPhoneMFAUnavailable)
	require.ErrorIs(t, err, boom)
	assert.False(t, failing.allows(t.Context(), nil, PhonePolicyRequest{}), "an adapter error refuses even with allowed=true")
	assert.Contains(t, logged.String(), "failure_class=phone_policy_adapter")
	assert.Contains(t, logged.String(), "phase=dispatch")
	assert.NotContains(t, logged.String(), boom.Error())
	assert.NotContains(t, err.Error(), boom.Error())

	require.ErrorIs(t, PhonePolicy{Required: true}.check(t.Context(), nil, PhonePolicyRequest{}), ErrPhoneMFAUnavailable)
	require.NoError(t, PhonePolicy{}.check(t.Context(), nil, PhonePolicyRequest{}))
}
