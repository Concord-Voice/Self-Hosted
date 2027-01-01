package channels_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/channels"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func TestDepartedKeyRequestsEnd(t *testing.T) {
	db, cleanup := testhelpers.SetupTestDB(t)
	defer cleanup()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.Exec(query, args...)
		require.NoError(t, err)
	}
	member, departed := uuid.New(), uuid.New()
	server, channel, dm := uuid.New(), uuid.New(), uuid.New()
	for id, name := range map[uuid.UUID]string{member: "key-member", departed: "key-departed"} {
		exec(`INSERT INTO users (id, username, email, password_hash, age_verified)
			VALUES ($1, $2, $3, 'synthetic', TRUE)`, id, name, name+"@example.test")
	}
	exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'synthetic', $2)`, server, member)
	exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, server, member)
	exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'synthetic', 'text')`, channel, server)
	exec(`INSERT INTO dm_conversations (id, is_group, created_by) VALUES ($1, TRUE, $2)`, dm, member)
	exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`, dm, member)
	exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'opaque', 1)`, channel, member)
	seed := func(user uuid.UUID, age string) {
		exec(`INSERT INTO pending_key_requests (channel_id, user_id, created_at) VALUES ($1, $2, now() - $3::interval)`, channel, user, age)
		exec(`INSERT INTO dm_pending_key_requests (conversation_id, user_id, created_at) VALUES ($1, $2, now() - $3::interval)`, dm, user, age)
	}
	seed(member, "90 days")
	seed(departed, "10 minutes")
	changed, err := channels.SweepDepartedKeyRequests(t.Context(), db)
	require.NoError(t, err)
	require.Zero(t, changed, "a join that is still running keeps its request")

	exec(`UPDATE pending_key_requests SET created_at = now() - interval '3 hours' WHERE user_id = $1`, departed)
	exec(`UPDATE dm_pending_key_requests SET created_at = now() - interval '2 hours' WHERE user_id = $1`, departed)
	count, oldest, err := channels.OverdueDepartedKeyRequests(t.Context(), db)
	require.NoError(t, err)
	require.EqualValues(t, 2, count)
	require.InDelta(t, 120, oldest.Minutes(), 1)
	require.Greater(t, oldest, time.Hour)

	changed, err = channels.SweepDepartedKeyRequests(t.Context(), db)
	require.NoError(t, err)
	require.EqualValues(t, 2, changed)
	count, _, err = channels.OverdueDepartedKeyRequests(t.Context(), db)
	require.NoError(t, err)
	require.Zero(t, count)
	var open, keys int
	require.NoError(t, db.QueryRow(`SELECT (SELECT count(*) FROM pending_key_requests) + (SELECT count(*) FROM dm_pending_key_requests),
		(SELECT count(*) FROM channel_keys)`).Scan(&open, &keys))
	require.Equal(t, 2, open, "a member's open request stays, however old")
	require.Equal(t, 1, keys, "no wrapped key is touched")

	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = channels.SweepDepartedKeyRequests(stopped, db)
	require.ErrorIs(t, err, context.Canceled)
	_, _, err = channels.OverdueDepartedKeyRequests(stopped, db)
	require.ErrorIs(t, err, context.Canceled)
}
