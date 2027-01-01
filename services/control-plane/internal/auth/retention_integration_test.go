package auth_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func TestSpentProofs_EndAfterTheirDeadline(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.Exec(query, args...)
		require.NoError(t, err)
	}
	owner, contact := uuid.New(), uuid.New()
	for i, id := range []uuid.UUID{owner, contact} {
		name := []string{"proof-owner", "proof-contact"}[i]
		exec(`INSERT INTO users (id, username, email, password_hash, age_verified)
			VALUES ($1, $2, $3, 'synthetic', TRUE)`, id, name, name+"@example.test")
	}
	var circle uuid.UUID
	require.NoError(t, db.QueryRow(`INSERT INTO recovery_circles (user_id, threshold_k, total_shares_n)
		VALUES ($1, 2, 2) RETURNING id`, owner).Scan(&circle))

	// Each proof ended the given time ago. A negative time is still to come.
	seed := func(ended string) {
		exec(`INSERT INTO recovery_requests (user_id, protocol_version, server_origin, account_binding, requester_nonce,
				ephemeral_public_key, recovery_token_jti_hash, status, responder_public_key, responder_nonce,
				transcript_hash, offered_at, encrypted_payload, created_at, expires_at)
			SELECT $1, 2, 'https://example.test', b, b, k, b, 'approved', k, b, b, now(), '\x02'::bytea || b,
				now() - $2::interval - interval '15 minutes', now() - $2::interval
			FROM (SELECT decode(repeat('ab', 32), 'hex') AS b, decode('04' || repeat('ab', 96), 'hex') AS k) v`, owner, ended)
		exec(`WITH request AS (
				INSERT INTO recovery_circle_requests (circle_id, user_id, recovery_token_jti, ephemeral_public_key,
					status, shares_received, created_at, expires_at)
				VALUES ($1, $2, 'synthetic', '\x00', 'complete', 1, now() - interval '3 days', now() - $4::interval) RETURNING id)
			INSERT INTO recovery_circle_responses (request_id, contact_id, encrypted_share)
			SELECT id, $3, '\x01' FROM request`, circle, owner, contact, ended)
		exec(`INSERT INTO local_recovery_tokens (user_id, token_hash, credential_epoch, issued_by, created_at, expires_at)
			VALUES ($1, sha256($2::text::bytea), '', 'cli', now() - interval '3 days', now() - $2::text::interval)`, owner, ended)
	}
	seed("2 hours")
	seed("30 minutes")
	seed("-10 minutes")

	count, oldest, err := auth.OverdueProofs(t.Context(), db)
	require.NoError(t, err)
	assert.EqualValues(t, 3, count)
	assert.InDelta(t, time.Hour.Seconds(), oldest.Seconds(), 60)

	changed, err := auth.SweepSpentProofs(t.Context(), db)
	require.NoError(t, err)
	assert.EqualValues(t, 3, changed)
	for _, table := range []string{"recovery_requests", "recovery_circle_requests", "recovery_circle_responses", "local_recovery_tokens"} {
		var left int
		require.NoError(t, db.QueryRow(`SELECT count(*) FROM `+table).Scan(&left))
		assert.Equal(t, 2, left, "%s keeps what is live or has just ended", table)
	}
	var circles int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM recovery_circles`).Scan(&circles))
	assert.Equal(t, 1, circles, "the recovery relationship stays")
	count, _, err = auth.OverdueProofs(t.Context(), db)
	require.NoError(t, err)
	assert.Zero(t, count)

	// The database function takes 1,000 tokens a call. One pass takes them all.
	exec(`INSERT INTO local_recovery_tokens (user_id, token_hash, credential_epoch, issued_by, created_at, expires_at)
		SELECT $1, sha256(('backlog' || n)::bytea), '', 'cli', now() - interval '3 days', now() - interval '2 hours'
		FROM generate_series(1, 1001) n`, owner)
	changed, err = auth.SweepSpentProofs(t.Context(), db)
	require.NoError(t, err)
	assert.EqualValues(t, 1001, changed)

	_, err = db.Exec(`DELETE FROM local_recovery_tokens`)
	require.Error(t, err, "the runtime still cannot choose which operator tokens go")
}
