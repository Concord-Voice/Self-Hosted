package rbac_test

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLogTxRowCommitsWithTransaction(t *testing.T) {
	audit, ts := setupAudit(t)
	ctx := context.Background()
	owner := ts.CreateTestUser(t, "logtxcommit")
	serverID := ts.CreateTestServer(t, owner.ID, "LogTx Commit")

	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	receipt, err := audit.LogTx(ctx, tx, serverID, &owner.ID, "member_timed_out", "member", &owner.ID, map[string]interface{}{
		"duration_seconds": 600,
	})
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	receipt.Confirm(ctx)

	entries, err := audit.GetAuditLog(ctx, serverID, 10, 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "member_timed_out", entries[0].Action)
}

func TestLogTxRowRollsBackWithTransaction(t *testing.T) {
	audit, ts := setupAudit(t)
	ctx := context.Background()
	owner := ts.CreateTestUser(t, "logtxrb")
	serverID := ts.CreateTestServer(t, owner.ID, "LogTx Rollback")

	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = audit.LogTx(ctx, tx, serverID, &owner.ID, "member_timed_out", "member", &owner.ID, nil)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())

	entries, err := audit.GetAuditLog(ctx, serverID, 10, 0)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestLogTxNilWriterAndNilTx(t *testing.T) {
	audit, _ := setupAudit(t)
	ctx := context.Background()

	var nilWriter *rbac.AuditWriter
	_, err := nilWriter.LogTx(ctx, nil, "srv", nil, "act", "member", nil, nil)
	assert.ErrorIs(t, err, rbac.ErrNilAuditWriter)

	_, err = audit.LogTx(ctx, nil, "srv", nil, "act", "member", nil, nil)
	assert.ErrorIs(t, err, rbac.ErrNilAuditTx)
}

func TestLogTxDoesNotEmitCommittedUntilConfirm(t *testing.T) {
	audit, ts := setupAudit(t)
	recorder := &securityEventRecorder{}
	audit.SetSecurityEvents(recorder)
	ctx := context.Background()
	owner := ts.CreateTestUser(t, "logtxconfirm")
	serverID := ts.CreateTestServer(t, owner.ID, "LogTx Confirm")

	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	receipt, err := audit.LogTx(ctx, tx, serverID, &owner.ID, "member_server_muted", "member", &owner.ID, nil)
	require.NoError(t, err)
	assert.Empty(t, recorder.events, "LogTx must not emit ReasonAuditCommitted before commit")

	require.NoError(t, tx.Commit())
	assert.Empty(t, recorder.events, "Confirm owns ReasonAuditCommitted emission")

	var zero rbac.AuditReceipt
	zero.Confirm(ctx)
	assert.Empty(t, recorder.events, "zero receipt must be inert")

	receipt.Confirm(ctx)
	require.Len(t, recorder.events, 1)
	assert.Equal(t, securityevent.ReasonAuditCommitted, recorder.events[0].ReasonCode)
}

func TestLogTxStripsNULAtEveryDepth(t *testing.T) {
	audit, ts := setupAudit(t)
	ctx := context.Background()
	owner := ts.CreateTestUser(t, "logtxnul")
	serverID := ts.CreateTestServer(t, owner.ID, "LogTx NUL")

	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = audit.LogTx(ctx, tx, serverID, &owner.ID, "member_timed_out", "member", &owner.ID, map[string]interface{}{
		"reason":           "a\x00b",
		"nested":           map[string]interface{}{"k\x00": "v\x00"},
		"list":             []interface{}{"x\x00"},
		"duration_seconds": 600,
	})
	require.NoError(t, err)
	require.NoError(t, tx.Commit())

	var raw string
	require.NoError(t, ts.DB.QueryRowContext(ctx,
		`SELECT metadata::text FROM audit_log WHERE server_id = $1`, serverID,
	).Scan(&raw))
	assert.JSONEq(t, `{"reason":"ab","nested":{"k":"v"},"list":["x"],"duration_seconds":600}`, raw)
}

func TestLogTxFailedInsertAbortsTransaction(t *testing.T) {
	audit, ts := setupAudit(t)
	recorder := &securityEventRecorder{}
	audit.SetSecurityEvents(recorder)
	ctx := context.Background()
	owner := ts.CreateTestUser(t, "logtxfail")
	serverID := ts.CreateTestServer(t, owner.ID, "LogTx Fail")

	testhelpers.FailAuditInserts(t, testdb.AdminDB(t), "x_fail")

	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = audit.LogTx(ctx, tx, serverID, &owner.ID, "x_fail", "member", &owner.ID, nil)
	require.Error(t, err)
	require.Len(t, recorder.events, 1)
	assert.Equal(t, securityevent.ReasonAuditWriteFailed, recorder.events[0].ReasonCode)

	commitErr := tx.Commit()
	assert.ErrorIs(t, commitErr, pq.ErrInFailedTransaction)
}
