package main

import (
	"bytes"
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/sessions"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRetentionPassReportsProgressAndOverdueWorkWithoutIdentifiers(t *testing.T) {
	db, _ := loginFamilyCleanupStores(t)
	pass := &retentionPass{name: "revoked session signals", sweep: sessions.SweepRevokedSignals, overdue: sessions.OverdueRevokedSignals}
	userID, id := testdb.CreateUser(t, db).String(), uuid.NewString()
	_, err := db.Exec(`INSERT INTO refresh_tokens (id, user_id, token_hash, device_name, ip_address, user_agent, expires_at, revoked_at)
		VALUES ($1::uuid, $2, $1::text, 'private-device', '192.0.2.44', 'private-agent', now(), now() - interval '31 days')`, id, userID)
	require.NoError(t, err)

	run := func(ctx context.Context) string {
		var logs bytes.Buffer
		pass.run(ctx, db, logger.NewWithWriter(&logs))
		return logs.String()
	}
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = tx.Exec(`SELECT 1 FROM refresh_tokens WHERE id = $1 FOR UPDATE`, id)
	require.NoError(t, err)
	held := run(t.Context())
	require.NoError(t, tx.Rollback())
	assert.Contains(t, held, "overdue=1")
	assert.Contains(t, held, "last_success_unix=0")
	for _, private := range []string{id, userID, "private-device", "private-agent", "192.0.2"} {
		assert.NotContains(t, held, private)
	}

	assert.Contains(t, run(t.Context()), "removed data at its limit")
	assert.NotZero(t, pass.lastSuccess.Load())
	assert.Empty(t, run(t.Context()), "a pass with nothing to do stays quiet")

	ended, cancel := context.WithCancel(t.Context())
	cancel()
	assert.Contains(t, run(ended), "past its limit or unchecked")
}
