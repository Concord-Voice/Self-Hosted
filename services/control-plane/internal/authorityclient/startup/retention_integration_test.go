package startup

import (
	"bytes"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/outbox"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func TestAnsweredRequestsEndAfterThirtyDays(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	admin := testdb.AdminDB(t)
	digest := bytes.Repeat([]byte{7}, 48)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := admin.Exec(query, args...)
		require.NoError(t, err)
	}
	exec(`TRUNCATE authority_outbox`)
	t.Cleanup(func() { exec(`TRUNCATE authority_outbox`) })
	// store keeps a row that was made and, unless pending, answered so long ago.
	store := func(state outbox.State, created, resolved string) outbox.Key {
		t.Helper()
		key := outbox.Key{AccountID: uuid.New(), RequestID: uuid.New()}
		exec(`INSERT INTO authority_outbox (account_id, request_id, endpoint, lane, op, body, intent_digest, created_at)
			VALUES ($1, $2, 'transactions', 'main', 'rotate_keys', '\x01', $3, now() - $4::interval)`,
			key.AccountID, key.RequestID, digest, created)
		if state != outbox.StatePending {
			exec(`UPDATE authority_outbox SET resolved_at = now() - $2::interval, state = $3, outcome = '\x01'
				WHERE request_id = $1`, key.RequestID, resolved, string(state))
		}
		return key
	}
	stored := func(key outbox.Key) (found bool) {
		t.Helper()
		require.NoError(t, admin.QueryRow(`SELECT EXISTS (SELECT 1 FROM authority_outbox WHERE request_id = $1)`,
			key.RequestID).Scan(&found))
		return found
	}
	old := store(outbox.StateCommitted, "31 days", "31 days")
	refused := store(outbox.StateRefused, "40 days", "31 days")
	recent := store(outbox.StateCommitted, "40 days", "29 days")
	forged := store(outbox.StateCommitted, "1 hour", "31 days")
	waiting := store(outbox.StatePending, "32 days", "")
	enrolling := store(outbox.StateCommitted, "33 days", "33 days")
	exec(`INSERT INTO users (id, username, email, password_hash, age_verified)
		VALUES ($1, 'outbox-enrolling', 'outbox-enrolling@example.test', 'synthetic', TRUE)`, enrolling.AccountID)
	exec(`INSERT INTO account_key_bindings (user_id, status) VALUES ($1, 'unenrolled')`, enrolling.AccountID)
	exec(`UPDATE account_key_bindings SET status = 'pending', request_id = $2, realm_id = $3, intent_digest = $4,
			root_digest = $4, ek_binding_digest = $4, key_version = 1, credential_epoch_digest = '', receipt = 'unverified'
		WHERE user_id = $1`, enrolling.AccountID, enrolling.RequestID, uuid.New(), digest)

	// More than one batch.
	exec(`INSERT INTO authority_outbox (account_id, request_id, endpoint, lane, op, body, intent_digest, created_at)
		SELECT gen_random_uuid(), gen_random_uuid(), 'transactions', 'main', 'rotate_keys', '\x01', $1, now() - interval '31 days'
		FROM generate_series(1, $2)`, digest, answeredBatch)
	exec(`UPDATE authority_outbox SET resolved_at = created_at, state = 'committed', outcome = '\x01'
		WHERE op = 'rotate_keys' AND state = 'pending' AND request_id <> $1`, waiting.RequestID)

	count, oldest, err := OverdueRequests(t.Context(), db)
	require.NoError(t, err)
	require.EqualValues(t, answeredBatch+4, count)
	require.InDelta(t, (3 * 24 * time.Hour).Hours(), oldest.Hours(), 1)

	changed, err := SweepAnswered(t.Context(), db)
	require.NoError(t, err)
	require.EqualValues(t, answeredBatch+2, changed)
	for _, key := range []outbox.Key{old, refused} {
		require.False(t, stored(key))
	}
	for _, key := range []outbox.Key{recent, forged, waiting, enrolling} {
		require.True(t, stored(key))
	}

	exec(`UPDATE account_key_bindings SET status = 'active', receipt = 'verified', activated_at = now() WHERE user_id = $1`, enrolling.AccountID)
	changed, err = SweepAnswered(t.Context(), db)
	require.NoError(t, err)
	require.EqualValues(t, 1, changed, "the answer ends once its enrollment is done")
	count, _, err = OverdueRequests(t.Context(), db)
	require.NoError(t, err)
	require.EqualValues(t, 1, count, "a request without an answer stays and is reported")

	_, err = db.Exec(`DELETE FROM authority_outbox`)
	require.Error(t, err, "the runtime still cannot choose which requests go")

	broken, err := sql.Open("postgres", testdb.DatabaseURL())
	require.NoError(t, err)
	require.NoError(t, broken.Close())
	_, err = SweepAnswered(t.Context(), broken)
	require.Error(t, err)
	_, _, err = OverdueRequests(t.Context(), broken)
	require.Error(t, err)
}
