package rbac_test

import (
	"context"
	"database/sql"
	"errors"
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
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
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

// plantCrossServerMemberRole gives userID a member_roles row in serverID that
// names a role of another server. Migration 000144's composite foreign key
// refuses the row, so it is written the way a pre-000144 replica, a restore or
// direct SQL would: with replica mode confined to this transaction.
func plantCrossServerMemberRole(t *testing.T, ts *testhelpers.TestServer, serverID, userID, roleID string) {
	t.Helper()
	ctx := context.Background()
	tx, err := testhelpers.AdminDB(t).BeginTx(ctx, nil) // replica mode needs the owner
	require.NoError(t, err)
	_, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role = 'replica'`)
	if err == nil {
		_, err = tx.ExecContext(ctx,
			`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`, serverID, userID, roleID)
	}
	if err != nil {
		visibilityTxRollback(t, tx)
		require.NoError(t, err, "planting past the FK needs a superuser test role")
	}
	require.NoError(t, tx.Commit())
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
		// channel ID -> the view bit a uniform case writes on it. The linked
		// chat's own rows are inert since #467: its verdict follows the voice
		// channel, which every uniform case writes identically.
		channels                map[string]int64
		textID, voiceID, linked string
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
			textID:        textID,
			voiceID:       voiceID,
			linked:        linkedID,
		}
	}
	stripDefaultView := func(t *testing.T, f fixture) {
		t.Helper()
		_, err := ts.DB.Exec(`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE id = $1`,
			f.defaultRoleID, viewBits)
		require.NoError(t, err)
	}

	// foreignServerRole creates a role in a different server than the fixture's.
	foreignServerRole := func(t *testing.T, ts *testhelpers.TestServer, tag string, perms int64) string {
		t.Helper()
		otherOwner := ts.CreateTestUser(t, "difffor"+tag+uuid.New().String()[:6])
		otherServer := ts.CreateTestServer(t, otherOwner.ID, "Differential Foreign "+tag)
		return ts.CreateTestRole(t, otherServer, "Foreign "+tag, 999, perms)
	}

	cases := []struct {
		name    string
		setup   func(t *testing.T, f fixture) string // returns the actor
		visible bool
		// perChannel, when set, replaces the uniform visible verdict.
		perChannel func(f fixture) map[string]bool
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
		{
			name: "cross-server role carrying view, with an override naming it",
			setup: func(t *testing.T, f fixture) string {
				stripDefaultView(t, f)
				foreign := foreignServerRole(t, ts, "view", int64(rbac.PermViewTextChannels|rbac.PermViewVoiceChannels))
				plantCrossServerMemberRole(t, ts, f.serverID, f.member.ID, foreign)
				for ch, bit := range f.channels {
					ts.CreateChannelOverride(t, ch, "role", foreign, bit, 0)
				}
				return f.member.ID
			},
			visible: false,
		},
		{
			name: "cross-server administrator role",
			setup: func(t *testing.T, f fixture) string {
				stripDefaultView(t, f)
				foreign := foreignServerRole(t, ts, "admin", int64(rbac.PermAdministrator))
				plantCrossServerMemberRole(t, ts, f.serverID, f.member.ID, foreign)
				return f.member.ID
			},
			visible: false,
		},
		{
			name: "one role's override allow, another role's override deny",
			setup: func(t *testing.T, f fixture) string {
				stripDefaultView(t, f)
				allowRole := ts.CreateTestRole(t, f.serverID, "Stack Allow", 5, 0)
				denyRole := ts.CreateTestRole(t, f.serverID, "Stack Deny", 6, 0)
				ts.AssignRoleToUser(t, f.serverID, f.member.ID, allowRole)
				ts.AssignRoleToUser(t, f.serverID, f.member.ID, denyRole)
				for ch, bit := range f.channels {
					ts.CreateChannelOverride(t, ch, "role", allowRole, bit, 0)
					ts.CreateChannelOverride(t, ch, "role", denyRole, 0, bit)
				}
				return f.member.ID
			},
			visible: false,
		},
		{
			name: "base view on one role, another role's override denies it",
			setup: func(t *testing.T, f fixture) string {
				stripDefaultView(t, f)
				grantRole := ts.CreateTestRole(t, f.serverID, "Stack Grant", 5, viewBits)
				denyRole := ts.CreateTestRole(t, f.serverID, "Stack Deny Base", 6, 0)
				ts.AssignRoleToUser(t, f.serverID, f.member.ID, grantRole)
				ts.AssignRoleToUser(t, f.serverID, f.member.ID, denyRole)
				for ch, bit := range f.channels {
					ts.CreateChannelOverride(t, ch, "role", denyRole, 0, bit)
				}
				return f.member.ID
			},
			visible: false,
		},
		{
			// The chat takes its voice channel's permissions (#467).
			name: "voice view deny hides the linked chat",
			setup: func(t *testing.T, f fixture) string {
				ts.CreateChannelOverride(t, f.voiceID, "role", f.defaultRoleID, 0, viewVoice)
				return f.member.ID
			},
			perChannel: func(f fixture) map[string]bool {
				return map[string]bool{f.textID: true, f.voiceID: false, f.linked: false}
			},
		},
		{
			// Positive control (#467 L7): without View Text but with View Voice,
			// the member reads the chat, because it follows the voice channel.
			name: "view text loss keeps the linked chat visible with its voice channel",
			setup: func(t *testing.T, f fixture) string {
				_, err := ts.DB.Exec(`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE id = $1`,
					f.defaultRoleID, viewText)
				require.NoError(t, err)
				return f.member.ID
			},
			perChannel: func(f fixture) map[string]bool {
				return map[string]bool{f.textID: false, f.voiceID: true, f.linked: true}
			},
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
			tx, err := ts.DB.BeginTx(ctx, nil)
			require.NoError(t, err)
			txIDs, err := resolver.GetVisibleChannelIDsTx(ctx, tx, f.serverID, actor)
			visibilityTxRollback(t, tx)
			require.NoError(t, err)
			assert.ElementsMatch(t, visibleIDs, txIDs, "the transaction read must equal the pool read")

			want := map[string]bool{}
			for channelID := range f.channels {
				want[channelID] = tc.visible
			}
			if tc.perChannel != nil {
				want = tc.perChannel(f)
			}
			for channelID := range f.channels {
				viewers, err := resolver.FilterVisibleUserIDsForChannelFresh(ctx, f.serverID, channelID, []string{actor})
				require.NoError(t, err)
				batchVerdict := slices.Contains(visibleIDs, channelID)
				txVerdict := slices.Contains(txIDs, channelID)
				filterVerdict := slices.Contains(viewers, actor)
				assert.Equal(t, filterVerdict, batchVerdict,
					"GetVisibleChannelIDs and FilterVisibleUserIDsForChannelFresh disagree on channel %s", channelID)
				assert.Equal(t, filterVerdict, txVerdict,
					"GetVisibleChannelIDsTx and FilterVisibleUserIDsForChannelFresh disagree on channel %s", channelID)
				assert.Equal(t, want[channelID], batchVerdict, "unexpected verdict on channel %s", channelID)
			}
		})
	}
}
