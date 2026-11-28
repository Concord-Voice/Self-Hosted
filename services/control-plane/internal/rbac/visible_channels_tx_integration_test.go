package rbac_test

import (
	"context"
	"database/sql"
	"slices"
	"strconv"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// visibilityTxRollback rolls back a test transaction and fails the test on any
// error other than an already-finished transaction.
func visibilityTxRollback(t *testing.T, tx *sql.Tx) {
	t.Helper()
	if err := tx.Rollback(); err != nil && err != sql.ErrTxDone {
		t.Errorf("rollback visibility transaction: %v", err)
	}
}

// createLinkedTextChannel creates the text channel linked to a voice channel.
func createLinkedTextChannel(t *testing.T, ts *testhelpers.TestServer, serverID, voiceID, name string) string {
	t.Helper()
	channelID := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id)
		 VALUES ($1, $2, $3, 'text', $4)`,
		channelID, serverID, name, voiceID,
	)
	require.NoError(t, err)
	return channelID
}

func TestGetVisibleChannelIDsTx_MatchesPoolRead(t *testing.T) {
	resolver, ts := setupResolver(t)
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "vistxowner")
	member := ts.CreateTestUser(t, "vistxmember")
	serverID := ts.CreateTestServer(t, owner.ID, "Visibility Tx Server")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	visibleID := ts.CreateTestChannel(t, serverID, "vistx-visible")
	deniedID := ts.CreateTestChannel(t, serverID, "vistx-denied")
	ts.CreateChannelOverride(t, deniedID, "role", defaultRoleID(t, ts, serverID), 0, int64(rbac.PermViewTextChannels))

	for _, userID := range []string{owner.ID, member.ID} {
		poolIDs, err := resolver.GetVisibleChannelIDs(ctx, serverID, userID)
		require.NoError(t, err)

		tx, err := ts.DB.BeginTx(ctx, nil)
		require.NoError(t, err)
		txIDs, err := resolver.GetVisibleChannelIDsTx(ctx, tx, serverID, userID)
		require.NoError(t, err)
		visibilityTxRollback(t, tx)

		slices.Sort(poolIDs)
		slices.Sort(txIDs)
		assert.Equal(t, poolIDs, txIDs, "transaction read must equal the pool read")
	}

	memberIDs, err := resolver.GetVisibleChannelIDs(ctx, serverID, member.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{visibleID}, memberIDs, "fixture: the member sees only the visible channel")
}

// TestGetVisibleChannelIDsTx_ReadsOnTheTransaction proves every read runs on the
// caller's transaction, including the owner and administrator fast paths: a
// channel created and left uncommitted inside the transaction is visible to the
// transaction read and absent from the pool read.
func TestGetVisibleChannelIDsTx_ReadsOnTheTransaction(t *testing.T) {
	resolver, ts := setupResolver(t)
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "vistxsnapowner")
	admin := ts.CreateTestUser(t, "vistxsnapadmin")
	member := ts.CreateTestUser(t, "vistxsnapmember")
	serverID := ts.CreateTestServer(t, owner.ID, "Visibility Tx Snapshot Server")
	ts.AddMemberToServer(t, serverID, admin.ID, "member")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	adminRoleID := ts.CreateTestRole(t, serverID, "Snapshot Admin", 10, int64(rbac.PermAdministrator))
	ts.AssignRoleToUser(t, serverID, admin.ID, adminRoleID)

	for name, userID := range map[string]string{"owner": owner.ID, "administrator": admin.ID, "member": member.ID} {
		t.Run(name, func(t *testing.T) {
			tx, err := ts.DB.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer visibilityTxRollback(t, tx)

			uncommittedID := uuid.New().String()
			_, err = tx.ExecContext(ctx,
				`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'vistx-uncommitted', 'text')`,
				uncommittedID, serverID)
			require.NoError(t, err)

			txIDs, err := resolver.GetVisibleChannelIDsTx(ctx, tx, serverID, userID)
			require.NoError(t, err)
			assert.Contains(t, txIDs, uncommittedID, "the transaction read sees its own uncommitted channel")

			poolIDs, err := resolver.GetVisibleChannelIDs(ctx, serverID, userID)
			require.NoError(t, err)
			assert.NotContains(t, poolIDs, uncommittedID, "the pool read cannot see an uncommitted channel")
		})
	}
}

func TestGetVisibleChannelIDsTx_NonMemberSeesNothing(t *testing.T) {
	resolver, ts := setupResolver(t)
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "vistxnmowner")
	outsider := ts.CreateTestUser(t, "vistxnmoutsider")
	serverID := ts.CreateTestServer(t, owner.ID, "Visibility Tx Non-member Server")
	ts.CreateTestChannel(t, serverID, "vistx-nm")

	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer visibilityTxRollback(t, tx)
	ids, err := resolver.GetVisibleChannelIDsTx(ctx, tx, serverID, outsider.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{}, ids)
}

func TestGetVisibleChannelIDsTx_NilTransactionFails(t *testing.T) {
	resolver, ts := setupResolver(t)
	owner := ts.CreateTestUser(t, "vistxnilowner")
	serverID := ts.CreateTestServer(t, owner.ID, "Visibility Tx Nil Server")

	ids, err := resolver.GetVisibleChannelIDsTx(context.Background(), nil, serverID, owner.ID)
	require.EqualError(t, err, "visible channels transaction unavailable")
	assert.Nil(t, ids)
}

// TestVisibleChannelIDs_AgreesWithViewerFilter pins the batch visibility read
// to the distribution-admission filter. The two decide the owner and
// Administrator bypasses in different code (Go against SQL), so a divergence
// would let key requests and key distribution disagree about who views a
// channel.
func TestVisibleChannelIDs_AgreesWithViewerFilter(t *testing.T) {
	resolver, ts := setupResolver(t)
	ctx := context.Background()
	cache := rbac.NewPermissionCache(ts.Redis)

	viewText := int64(rbac.PermViewTextChannels)
	viewVoice := int64(rbac.PermViewVoiceChannels)
	viewBits := viewText | viewVoice

	type fixture struct {
		serverID      string
		defaultRoleID string
		owner         testhelpers.TestUser
		member        testhelpers.TestUser
		// channel ID -> the view bit its type requires
		channels map[string]int64
	}
	newFixture := func(t *testing.T, name string) fixture {
		t.Helper()
		owner := ts.CreateTestUser(t, "diffowner"+name)
		member := ts.CreateTestUser(t, "diffmember"+name)
		serverID := ts.CreateTestServer(t, owner.ID, "Differential "+name)
		ts.AddMemberToServer(t, serverID, member.ID, "member")
		textID := ts.CreateTestChannel(t, serverID, "diff-text")
		voiceID := ts.CreateVoiceChannel(t, serverID, "diff-voice")
		linkedID := createLinkedTextChannel(t, ts, serverID, voiceID, "diff-linked")
		return fixture{
			serverID:      serverID,
			defaultRoleID: defaultRoleID(t, ts, serverID),
			owner:         owner,
			member:        member,
			channels:      map[string]int64{textID: viewText, voiceID: viewVoice, linkedID: viewText},
		}
	}
	stripDefaultView := func(t *testing.T, f fixture) {
		t.Helper()
		_, err := ts.DB.Exec(`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE id = $1`,
			f.defaultRoleID, viewBits)
		require.NoError(t, err)
	}

	cases := []struct {
		name    string
		setup   func(t *testing.T, f fixture) string // returns the actor
		visible bool
	}{
		{
			name: "owner",
			setup: func(t *testing.T, f fixture) string {
				for ch, bit := range f.channels {
					ts.CreateChannelOverride(t, ch, "role", f.defaultRoleID, 0, bit)
					ts.CreateChannelOverride(t, ch, "user", f.owner.ID, 0, bit)
				}
				return f.owner.ID
			},
			visible: true,
		},
		{
			name: "administrator role with a channel view deny",
			setup: func(t *testing.T, f fixture) string {
				adminRoleID := ts.CreateTestRole(t, f.serverID, "Differential Admin", 10, int64(rbac.PermAdministrator))
				ts.AssignRoleToUser(t, f.serverID, f.member.ID, adminRoleID)
				for ch, bit := range f.channels {
					ts.CreateChannelOverride(t, ch, "role", adminRoleID, 0, bit)
					ts.CreateChannelOverride(t, ch, "role", f.defaultRoleID, 0, bit)
				}
				return f.member.ID
			},
			visible: true,
		},
		{
			name: "default role carries administrator, user view deny",
			setup: func(t *testing.T, f fixture) string {
				_, err := ts.DB.Exec(`UPDATE roles SET permissions = permissions | $2::bigint WHERE id = $1`,
					f.defaultRoleID, int64(rbac.PermAdministrator))
				require.NoError(t, err)
				for ch, bit := range f.channels {
					ts.CreateChannelOverride(t, ch, "user", f.member.ID, 0, bit)
				}
				return f.member.ID
			},
			visible: true,
		},
		{
			name: "role allow",
			setup: func(t *testing.T, f fixture) string {
				stripDefaultView(t, f)
				roleID := ts.CreateTestRole(t, f.serverID, "Differential Allow", 5, 0)
				ts.AssignRoleToUser(t, f.serverID, f.member.ID, roleID)
				for ch, bit := range f.channels {
					ts.CreateChannelOverride(t, ch, "role", roleID, bit, 0)
				}
				return f.member.ID
			},
			visible: true,
		},
		{
			name: "role deny",
			setup: func(t *testing.T, f fixture) string {
				roleID := ts.CreateTestRole(t, f.serverID, "Differential Deny", 5, 0)
				ts.AssignRoleToUser(t, f.serverID, f.member.ID, roleID)
				for ch, bit := range f.channels {
					ts.CreateChannelOverride(t, ch, "role", roleID, 0, bit)
				}
				return f.member.ID
			},
			visible: false,
		},
		{
			name: "user allow",
			setup: func(t *testing.T, f fixture) string {
				stripDefaultView(t, f)
				for ch, bit := range f.channels {
					ts.CreateChannelOverride(t, ch, "user", f.member.ID, bit, 0)
				}
				return f.member.ID
			},
			visible: true,
		},
		{
			name: "user deny",
			setup: func(t *testing.T, f fixture) string {
				for ch, bit := range f.channels {
					ts.CreateChannelOverride(t, ch, "user", f.member.ID, 0, bit)
				}
				return f.member.ID
			},
			visible: false,
		},
		{
			name: "role deny plus user allow",
			setup: func(t *testing.T, f fixture) string {
				for ch, bit := range f.channels {
					ts.CreateChannelOverride(t, ch, "role", f.defaultRoleID, 0, bit)
					ts.CreateChannelOverride(t, ch, "user", f.member.ID, bit, 0)
				}
				return f.member.ID
			},
			visible: true,
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, strconv.Itoa(i))
			actor := tc.setup(t, f)
			// The direct-DB override writes above do not invalidate the
			// permission cache the way the production override handlers do.
			require.NoError(t, cache.InvalidateServer(ctx, f.serverID))

			visibleIDs, err := resolver.GetVisibleChannelIDs(ctx, f.serverID, actor)
			require.NoError(t, err)
			for channelID := range f.channels {
				viewers, err := resolver.FilterVisibleUserIDsForChannelFresh(ctx, f.serverID, channelID, []string{actor})
				require.NoError(t, err)
				batchVerdict := slices.Contains(visibleIDs, channelID)
				filterVerdict := slices.Contains(viewers, actor)
				assert.Equal(t, filterVerdict, batchVerdict,
					"GetVisibleChannelIDs and FilterVisibleUserIDsForChannelFresh disagree on channel %s", channelID)
				assert.Equal(t, tc.visible, batchVerdict, "unexpected verdict on channel %s", channelID)
			}
		})
	}
}
