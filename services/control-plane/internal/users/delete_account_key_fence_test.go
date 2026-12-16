package users

import (
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// newFencedAccountService is an erasure service wired with the same RBAC
// authority coordinator member removal uses.
func newFencedAccountService(t *testing.T, db *sql.DB) *AccountService {
	t.Helper()
	log := logger.New("test")
	redisClient := redistest.Client(t)
	cache := rbac.NewPermissionCache(redisClient)
	authority := rbac.NewHandler(db, log, redisClient, websocket.NewHub(db, redisClient), rbac.NewResolver(db, cache, log), cache, nil)
	service := NewAccountService(db, log)
	service.SetChannelKeyFencer(authority)
	return service
}

// seedKeyedServer creates a server owned by owner with every member joined
// and channelCount text channels, each at epoch 1 for every member. It
// returns the server and its channels.
func seedKeyedServer(t *testing.T, db *sql.DB, owner uuid.UUID, members []uuid.UUID, channelCount int) (uuid.UUID, []uuid.UUID) {
	t.Helper()
	serverID := uuid.New()
	_, err := db.Exec(`INSERT INTO servers (id, name, owner_id) VALUES ($1, 'erasure-key-fence', $2)`, serverID, owner)
	require.NoError(t, err)
	everyone := append([]uuid.UUID{owner}, members...)
	for _, u := range everyone {
		_, err = db.Exec(`INSERT INTO server_members (server_id, user_id) VALUES ($1, $2)`, serverID, u)
		require.NoError(t, err)
	}
	channels := make([]uuid.UUID, channelCount)
	for i := range channels {
		channels[i] = uuid.New()
		_, err = db.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, $3, 'text')`,
			channels[i], serverID, "fenced-"+channels[i].String()[:8])
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version)
			SELECT $1, u, 'wrapped', 1 FROM unnest($2::uuid[]) AS u`, channels[i], uuidArray(everyone))
		require.NoError(t, err)
	}
	return serverID, channels
}

func uuidArray(ids []uuid.UUID) string {
	out := "{"
	for i, id := range ids {
		if i > 0 {
			out += ","
		}
		out += id.String()
	}
	return out + "}"
}

func channelRevocations(t *testing.T, db *sql.DB, channelID uuid.UUID) (revoked, successor int, found bool) {
	t.Helper()
	err := db.QueryRow(`SELECT revoked_epoch, successor_epoch FROM key_revocations WHERE channel_id = $1`, channelID).
		Scan(&revoked, &successor)
	if err == sql.ErrNoRows {
		return 0, 0, false
	}
	require.NoError(t, err)
	return revoked, successor, true
}

func serverRevocationCount(t *testing.T, db *sql.DB, serverID uuid.UUID) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM key_revocations kr JOIN channels c ON c.id = kr.channel_id
		WHERE c.server_id = $1`, serverID).Scan(&n))
	return n
}

func membershipExists(t *testing.T, db *sql.DB, serverID, userID uuid.UUID) bool {
	t.Helper()
	var exists bool
	require.NoError(t, db.QueryRow(`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		serverID, userID).Scan(&exists))
	return exists
}

func eraseForTest(t *testing.T, db *sql.DB, service *AccountService, userID uuid.UUID) error {
	t.Helper()
	return service.DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, userID.String()), userID.String())
}

func TestEraseFencesNonOwnedServerChannels(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	serverID, channels := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 2)

	require.NoError(t, eraseForTest(t, db, newFencedAccountService(t, db), erased))

	require.Equal(t, 0, countUsers(t, db, erased))
	for _, channelID := range channels {
		revoked, successor, found := channelRevocations(t, db, channelID)
		require.True(t, found, "every channel of a non-owned server is fenced")
		assert.Equal(t, 1, revoked)
		assert.Equal(t, 2, successor)
	}
	assert.Equal(t, len(channels), serverRevocationCount(t, db, serverID))
	assert.True(t, membershipExists(t, db, serverID, owner))
}

func TestEraseDoesNotFenceOwnedServers(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased, member := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	serverID, _ := seedKeyedServer(t, db, erased, []uuid.UUID{member}, 1)

	require.NoError(t, eraseForTest(t, db, newFencedAccountService(t, db), erased))

	var servers int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM servers WHERE id = $1`, serverID).Scan(&servers))
	assert.Zero(t, servers, "the cascade deletes an owned server with its keys")
	var ledger int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM key_revocations`).Scan(&ledger))
	assert.Zero(t, ledger)
}

func TestEraseRefusedWithoutChannelFencer(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	serverID, channels := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 1)

	unwired := NewAccountService(db, logger.New("test"))
	require.False(t, unwired.HasChannelKeyFencer())
	err := eraseForTest(t, db, unwired, erased)
	require.ErrorIs(t, err, ErrChannelKeyFencerUnavailable)
	assert.Equal(t, 1, countUsers(t, db, erased))
	assert.True(t, membershipExists(t, db, serverID, erased))
	// The refusal comes before any write: the account stays enabled and no
	// erasure job is queued.
	var disabled, queued bool
	require.NoError(t, db.QueryRow(`SELECT disabled, EXISTS(SELECT 1 FROM account_erasure_jobs WHERE user_id = $1) FROM users WHERE id = $1`,
		erased).Scan(&disabled, &queued))
	assert.False(t, disabled, "an unwired fencer must not disable the account")
	assert.False(t, queued, "an unwired fencer must not queue an erasure job")
	_, _, found := channelRevocations(t, db, channels[0])
	assert.False(t, found)

	// An account with no non-owned membership needs no fencer.
	loner := testdb.CreateUser(t, db)
	require.NoError(t, eraseForTest(t, db, unwired, loner))
	assert.Equal(t, 0, countUsers(t, db, loner))
}

// TestEraseFailedFinalStepKeepsCommittedFences: the erasure job commits its
// fences in batches before the final transaction, so a final step that fails
// leaves the fences (and the departure) in place and the job queued.
func TestEraseFailedFinalStepKeepsCommittedFences(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	serverID, channels := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 1)

	// The account_deletions insert runs after the users delete, so renaming
	// its table fails the erasure after every fence was written.
	_, err := testdb.AdminDB(t).Exec(`ALTER TABLE account_deletions RENAME TO account_deletions_fence_rollback_test`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, restoreErr := testdb.AdminDB(t).Exec(`ALTER TABLE account_deletions_fence_rollback_test RENAME TO account_deletions`)
		require.NoError(t, restoreErr)
	})

	require.ErrorIs(t, eraseForTest(t, db, newFencedAccountService(t, db), erased), ErrErasureQueued)
	assert.Equal(t, 1, countUsers(t, db, erased))
	assert.False(t, membershipExists(t, db, serverID, erased), "the fence batch left the server")
	revoked, _, found := channelRevocations(t, db, channels[0])
	assert.True(t, found, "a committed fence batch survives a failed final step")
	assert.Equal(t, 1, revoked)
}
