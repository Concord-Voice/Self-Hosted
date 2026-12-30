package users

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

var errFencerFault = errors.New("injected fencer fault")

// faultingFencer fails one named step of the server channel key fence and
// otherwise delegates to the real fencer.
type faultingFencer struct {
	ChannelKeyFencer
	failLock, failFence bool
}

func (f faultingFencer) LockServerAuthorityChannelsTx(ctx context.Context, tx *sql.Tx, serverID string) ([]string, error) {
	if f.failLock {
		return nil, errFencerFault
	}
	return f.ChannelKeyFencer.LockServerAuthorityChannelsTx(ctx, tx, serverID)
}

func (f faultingFencer) FenceKnownLossTx(ctx context.Context, tx *sql.Tx, serverID, actor, removed string, channelIDs []string) ([]keyrotation.Rotation, map[string][]string, error) {
	if f.failFence {
		return nil, nil, errFencerFault
	}
	return f.ChannelKeyFencer.FenceKnownLossTx(ctx, tx, serverID, actor, removed, channelIDs)
}

// eraseDirect runs the single erasure transaction (the request-less form the
// job's final step wraps) for an account that has not been fenced yet.
func eraseDirect(ctx context.Context, service *AccountService, userID uuid.UUID, actor loginfamily.AccessIdentity) error {
	candidates, err := service.erasurePrivateCallCandidates(ctx, userID)
	if err != nil {
		return err
	}
	subjects := append([]uuid.UUID(nil), candidates...)
	_, err = service.deleteAccountWithActivityCleanup(ctx,
		AccountErasureRequest{Actor: actor, testBypassProof: true}, userID, candidates, &subjects)
	return err
}

// The erasure transaction itself leaves every non-owned server and fences its
// channels when no job has done it first, and reports the closed families.
func TestEraseDirectFencesNonOwnedServersAndCommits(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	serverID, channels := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 2)
	service := newFencedAccountService(t, db)
	ctx := testdb.ActorContext(context.Background(), t, db, erased.String())

	require.NoError(t, eraseDirect(ctx, service, erased, loginfamilyIdentityForTest(ctx, erased)))

	assert.Zero(t, countUsers(t, db, erased))
	assert.False(t, membershipExists(t, db, serverID, erased))
	for _, channelID := range channels {
		revoked, successor, found := channelRevocations(t, db, channelID)
		require.True(t, found)
		assert.Equal(t, 1, revoked)
		assert.Equal(t, 2, successor)
	}
}

// A request that arrives without the account's own verified login identity is
// refused before anything changes.
func TestEraseDirectRefusesARequestWithoutTheAccountsIdentity(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	service := newFencedAccountService(t, db)

	err := eraseDirect(context.Background(), service, erased, loginfamily.AccessIdentity{UserID: erased})

	require.Error(t, err)
	assert.Equal(t, 1, countUsers(t, db, erased), "a refused request erases nothing")
	disabled, _ := disabledFor(t, db, erased)
	assert.False(t, disabled)
}

// Each failing step of the in-transaction server fence rolls the erasure back:
// the account stays and its membership and keys are untouched.
func TestEraseDirectServerFenceFailuresRollBack(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, db *sql.DB, service *AccountService)
		want  string
	}{
		{"no fencer wired", func(_ *testing.T, _ *sql.DB, service *AccountService) { service.channelKeyFencer = nil }, ErrChannelKeyFencerUnavailable.Error()},
		{"lock server channels", func(_ *testing.T, _ *sql.DB, service *AccountService) {
			service.channelKeyFencer = faultingFencer{ChannelKeyFencer: service.channelKeyFencer, failLock: true}
		}, "lock server channels"},
		{"fence channel keys", func(_ *testing.T, _ *sql.DB, service *AccountService) {
			service.channelKeyFencer = faultingFencer{ChannelKeyFencer: service.channelKeyFencer, failFence: true}
		}, "fence server channel keys"},
		{"leave server", func(t *testing.T, _ *sql.DB, _ *AccountService) {
			failErasureStatement(t, "erase_leave_fail", "server_members", "DELETE", "TRUE", false)
		}, "leave server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, cleanup := testdb.SetupTestDB(t)
			t.Cleanup(cleanup)
			owner, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
			serverID, channels := seedKeyedServer(t, db, owner, []uuid.UUID{erased}, 2)
			service := newFencedAccountService(t, db)
			tc.setup(t, db, service)
			ctx := testdb.ActorContext(context.Background(), t, db, erased.String())

			err := eraseDirect(ctx, service, erased, loginfamilyIdentityForTest(ctx, erased))

			require.ErrorContains(t, err, tc.want)
			assert.Equal(t, 1, countUsers(t, db, erased))
			assert.True(t, membershipExists(t, db, serverID, erased), "a rolled-back erasure keeps the membership")
			for _, channelID := range channels {
				_, _, found := channelRevocations(t, db, channelID)
				assert.False(t, found, "a rolled-back erasure writes no revocation")
			}
		})
	}
}

// seedKeyedGroupDM creates a group DM created by creator with the given
// participants, each holding epoch 1.
func seedKeyedGroupDM(t *testing.T, db *sql.DB, creator uuid.UUID, participants ...uuid.UUID) uuid.UUID {
	t.Helper()
	conversation := uuid.New()
	_, err := db.Exec(`INSERT INTO dm_conversations (id, is_group, created_by) VALUES ($1, TRUE, $2)`, conversation, creator)
	require.NoError(t, err)
	everyone := append([]uuid.UUID{creator}, participants...)
	for _, user := range everyone {
		_, err = db.Exec(`INSERT INTO dm_participants (conversation_id, user_id) VALUES ($1, $2)`, conversation, user)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO dm_channel_keys (conversation_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'w', 1)`,
			conversation, user)
		require.NoError(t, err)
	}
	return conversation
}

type recordedDMRevocation struct {
	conversation string
	epoch        int
	reason       string
}

// A conversation the account joined but did not create is fenced in the
// erasure transaction, and its remaining participants are told after commit.
func TestEraseAnnouncesDMKeyFencesAfterCommit(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	creator, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
	conversation := seedKeyedGroupDM(t, db, creator, erased)
	service := newFencedAccountService(t, db)
	var mu sync.Mutex
	var announced []recordedDMRevocation
	service.SetDMKeyRevocationBroadcaster(func(_ context.Context, conversationID string, revokedEpoch int, reason string) {
		mu.Lock()
		defer mu.Unlock()
		announced = append(announced, recordedDMRevocation{conversationID, revokedEpoch, reason})
	})

	require.NoError(t, eraseForTest(t, db, service, erased))

	assert.Zero(t, countUsers(t, db, erased))
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []recordedDMRevocation{{conversation.String(), 1, "account_erased"}}, announced)
	var successor int
	require.NoError(t, db.QueryRow(`SELECT successor_epoch FROM dm_key_revocations WHERE conversation_id = $1 AND revoked_epoch = 1`,
		conversation).Scan(&successor))
	assert.Equal(t, 2, successor)
}

// A conversation fence that cannot be recorded, or the conversation lock that
// precedes it, fails the final step and leaves the account in place.
func TestEraseConversationFenceFailuresRollBack(t *testing.T) {
	t.Run("fence cannot be recorded", func(t *testing.T) {
		db, cleanup := testdb.SetupTestDB(t)
		t.Cleanup(cleanup)
		creator, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
		conversation := seedKeyedGroupDM(t, db, creator, erased)
		service := newFencedAccountService(t, db)
		failErasureStatement(t, "erase_dm_fence_fail", "dm_key_revocations", "INSERT", "TRUE", false)

		err := eraseForTest(t, db, service, erased)

		require.ErrorIs(t, err, ErrErasureQueued)
		require.ErrorContains(t, err, "fence conversation key")
		assert.Equal(t, 1, countUsers(t, db, erased))
		assert.Zero(t, countRows(t, db, `SELECT COUNT(*) FROM dm_key_revocations WHERE conversation_id = $1`, conversation))
	})

	t.Run("conversations cannot be locked", func(t *testing.T) {
		db, cleanup := testdb.SetupTestDB(t)
		t.Cleanup(cleanup)
		creator, erased := testdb.CreateUser(t, db), testdb.CreateUser(t, db)
		seedKeyedGroupDM(t, db, creator, erased)
		ctx := testdb.ActorContext(context.Background(), t, db, erased.String())
		prepared := newFencedAccountService(t, db)
		require.NoError(t, enqueueForTest(ctx, prepared, erased))
		_, err := prepared.runErasureEnumeration(context.Background(), erased, nil)
		require.NoError(t, err)

		faulty := newFencedAccountService(t, testdb.OpenFaulty(t, failOnStatement("created_by = $1, FALSE) FROM dm_conversations")))
		err = faulty.finishErasureJob(context.Background(), erased, "")

		require.ErrorContains(t, err, "lock conversations")
		assert.Equal(t, 1, countUsers(t, db, erased))
	})
}

func failOnStatement(marker string) func(string) error {
	return func(query string) error {
		if strings.Contains(query, marker) {
			return errFencerFault
		}
		return nil
	}
}

// A server fence's deleted channels are announced once, whichever rotation
// reports them first, and channels already announced are skipped.
func TestAppendFenceDeletedChannelsDeduplicates(t *testing.T) {
	fences := []erasureServerFence{
		{serverID: "s1", rotations: []keyrotation.Rotation{
			{DeletedChannelIDs: []string{"a", "b"}},
			{DeletedChannelIDs: []string{"b", "c"}},
		}},
		{serverID: "s2", rotations: []keyrotation.Rotation{{DeletedChannelIDs: []string{"c", "d"}}}},
	}

	channels, servers := appendFenceDeletedChannels(pq.StringArray{"a"}, pq.StringArray{"s0"}, fences)

	assert.Equal(t, pq.StringArray{"a", "b", "c", "d"}, channels)
	assert.Equal(t, pq.StringArray{"s0", "s1", "s1", "s2"}, servers, "each channel keeps the server of its first report")
}

// With no broadcaster wired the DM fences are skipped; with one wired each
// fence is announced with the erasure reason.
func TestDeliverErasureDMFences(t *testing.T) {
	service := NewAccountService(nil, logger.New("test"))
	fences := []erasureDMFence{{conversationID: "c1", revokedEpoch: 3}, {conversationID: "c2", revokedEpoch: 1}}
	assert.NotPanics(t, func() { service.deliverErasureDMFences(context.Background(), fences) })

	var got []recordedDMRevocation
	service.SetDMKeyRevocationBroadcaster(func(_ context.Context, conversationID string, revokedEpoch int, reason string) {
		got = append(got, recordedDMRevocation{conversationID, revokedEpoch, reason})
	})
	service.deliverErasureDMFences(context.Background(), fences)

	assert.Equal(t, []recordedDMRevocation{{"c1", 3, "account_erased"}, {"c2", 1, "account_erased"}}, got)
}
