//go:build integration

package rbac_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// Linked voice chat agreement (#467). Every entry point of spec §6.4 must give a
// voice channel's linked chat the answer mapping T gives the voice channel.
// Expected values are written out by hand from T, never computed by calling it.

const (
	lcBitInvite   = rbac.PermInvite // server-scope bit every member holds through @all
	lcBitViewText = rbac.PermViewTextChannels
	lcBitViewVC   = rbac.PermViewVoiceChannels
	lcBitSend     = rbac.PermSendMessages
	lcBitHistory  = rbac.PermReadMessageHistory
	lcBitJoin     = rbac.PermJoinVoice
)

type lcMember struct {
	name    string
	user    testhelpers.TestUser
	want    rbac.Permission // the chat's effective permissions under T
	visible bool            // sees the voice channel, and so the chat
}

type lcFixture struct {
	ts       *testhelpers.TestServer
	res      *rbac.Resolver
	cache    *rbac.PermissionCache
	owner    testhelpers.TestUser
	serverID string
	voiceID  string
	chatID   string
	plainID  string
	members  map[string]*lcMember
	order    []string
}

func lcInsertChat(t *testing.T, ts *testhelpers.TestServer, serverID, parentID string) string {
	t.Helper()
	id := uuid.New().String()
	_, err := ts.DB.Exec(
		`INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id) VALUES ($1, $2, $3, 'text', $4)`,
		id, serverID, "chat-"+id[:8], parentID)
	require.NoError(t, err)
	return id
}

func lcSetup(t *testing.T) *lcFixture {
	t.Helper()
	ts := testhelpers.SetupTestServer(t)
	cache := rbac.NewPermissionCache(ts.Redis)
	f := &lcFixture{
		ts:      ts,
		cache:   cache,
		res:     rbac.NewResolver(ts.DB, cache, logger.New("test")),
		members: map[string]*lcMember{},
	}
	f.owner = ts.CreateTestUser(t, "lcowner")
	f.serverID = ts.CreateTestServer(t, f.owner.ID, "lc server")
	// @all holds only a server-scope bit, so every channel bit below comes from
	// a named role and the expected values are exact.
	_, err := ts.DB.Exec(`UPDATE roles SET permissions = $2 WHERE server_id = $1 AND is_default`,
		f.serverID, int64(lcBitInvite))
	require.NoError(t, err)

	f.voiceID = ts.CreateVoiceChannel(t, f.serverID, "lc-voice")
	f.chatID = lcInsertChat(t, ts, f.serverID, f.voiceID)
	f.plainID = ts.CreateTestChannel(t, f.serverID, "lc-plain")

	viewer := ts.CreateTestRole(t, f.serverID, "viewer", 5, int64(lcBitViewVC|lcBitViewText|lcBitSend|lcBitHistory|lcBitJoin))
	noText := ts.CreateTestRole(t, f.serverID, "no-view-text", 5, int64(lcBitViewVC|lcBitSend|lcBitHistory|lcBitJoin))
	noVoice := ts.CreateTestRole(t, f.serverID, "no-view-voice", 5, int64(lcBitViewText|lcBitSend|lcBitHistory))
	adminRole := ts.CreateTestRole(t, f.serverID, "admin", 6, int64(rbac.PermAdministrator))

	add := func(name string, roleID string, want rbac.Permission, visible bool) {
		u := ts.CreateTestUser(t, "lc"+name)
		ts.AddMemberToServer(t, f.serverID, u.ID, roleMember)
		if roleID != "" {
			ts.AssignRoleToUser(t, f.serverID, u.ID, roleID)
		}
		f.members[name] = &lcMember{name: name, user: u, want: want, visible: visible}
		f.order = append(f.order, name)
	}
	// Literal expectations from mapping T (bit numbers in the comments).
	f.members["owner"] = &lcMember{name: "owner", user: f.owner,
		want: rbac.Permission(0x706FC0FDFF), visible: true} // {0-8,10-15,22-27,29,30,36,37,38}: 9, 16-21, 28 and 33-35 dropped
	f.order = append(f.order, "owner")
	add("admin", adminRole, rbac.PermAdministrator|lcBitInvite|lcBitViewText, true) // {62,6,10}
	add("voicedenied", viewer, lcBitInvite, false)                                  // {6}: bit 9 denied below
	add("control", viewer, lcBitInvite|lcBitViewText|lcBitSend|lcBitHistory, true)  // {6,10,11,12}
	add("notext", noText, lcBitInvite|lcBitViewText|lcBitSend|lcBitHistory, true)   // {6,10,11,12}: bit 9 grants 10
	add("novoice", noVoice, lcBitInvite, false)                                     // {6}
	ts.CreateChannelOverride(t, f.voiceID, "user", f.members["voicedenied"].user.ID, 0, int64(lcBitViewVC))
	return f
}

func (f *lcFixture) candidateIDs() []string {
	ids := make([]string, 0, len(f.order))
	for _, n := range f.order {
		ids = append(ids, f.members[n].user.ID)
	}
	return ids
}

func (f *lcFixture) wantViewers() []string {
	var ids []string
	for _, n := range f.order {
		if f.members[n].visible {
			ids = append(ids, f.members[n].user.ID)
		}
	}
	return ids
}

// assertAgreement asserts every §6.4 entry point against the hand-written
// expectation. run is called once cold and once warm so a cached entry is read.
func (f *lcFixture) assertAgreement(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for _, pass := range []string{"cold", "warm"} {
		for _, name := range f.order {
			m := f.members[name]
			t.Run(pass+"/"+name, func(t *testing.T) {
				uid := m.user.ID
				ok, err := f.res.HasPermission(ctx, f.serverID, uid, f.chatID, lcBitViewText)
				require.NoError(t, err)
				assert.Equal(t, m.visible, ok, "HasPermission(bit 10)")
				ok, err = f.res.HasPermission(ctx, f.serverID, uid, f.chatID, lcBitHistory)
				require.NoError(t, err)
				assert.Equal(t, m.visible, ok, "HasPermission(bit 12)")

				p, err := f.res.GetEffectivePermissions(ctx, f.serverID, uid, f.chatID)
				require.NoError(t, err)
				assert.Equal(t, m.want, p, "GetEffectivePermissions")
				p, err = f.res.ResolveEffectivePermissionsFresh(ctx, f.serverID, uid, f.chatID)
				require.NoError(t, err)
				assert.Equal(t, m.want, p, "ResolveEffectivePermissionsFresh")
				p, err = f.res.ResolveEffectivePermissionsUncached(ctx, f.serverID, uid, f.chatID)
				require.NoError(t, err)
				assert.Equal(t, m.want, p, "ResolveEffectivePermissionsUncached")

				tx, err := f.ts.DB.BeginTx(ctx, nil)
				require.NoError(t, err)
				defer func() { _ = tx.Rollback() }()
				p, err = f.res.ResolveChannelPermissionsTx(ctx, tx, f.serverID, uid, f.chatID)
				require.NoError(t, err)
				assert.Equal(t, m.want, p, "ResolveChannelPermissionsTx")
				canKey, err := f.res.CanDistributeChannelKeyTx(ctx, tx, f.serverID, f.chatID, uid)
				require.NoError(t, err)
				assert.Equal(t, m.visible, canKey, "CanDistributeChannelKeyTx")
				txViewers, err := f.res.FilterVisibleUserIDsForChannelTx(ctx, tx, f.serverID, f.chatID, []string{uid})
				require.NoError(t, err)
				assert.Equal(t, m.visible, len(txViewers) == 1, "FilterVisibleUserIDsForChannelTx")

				batch, err := f.res.ResolveEffectivePermissionsForChannelsFresh(ctx, f.serverID, uid, []string{f.voiceID, f.chatID})
				require.NoError(t, err)
				assert.Equal(t, m.want, batch[f.chatID], "ForChannelsFresh chat")
				assert.Equal(t, m.visible, batch[f.voiceID].Has(lcBitViewVC), "ForChannelsFresh voice sees bit 9 exactly when the chat is visible")

				lists := map[string]func() ([]string, error){
					"GetVisibleChannelIDs":     func() ([]string, error) { return f.res.GetVisibleChannelIDs(ctx, f.serverID, uid) },
					"GetReadableChannelIDs":    func() ([]string, error) { return f.res.GetReadableChannelIDs(ctx, f.serverID, uid) },
					"GetAllVisibleChannelIDs":  func() ([]string, error) { return f.res.GetAllVisibleChannelIDs(ctx, uid) },
					"GetAllReadableChannelIDs": func() ([]string, error) { return f.res.GetAllReadableChannelIDs(ctx, uid) },
				}
				for lname, list := range lists {
					ids, err := list()
					require.NoError(t, err, lname)
					if m.visible {
						assert.Contains(t, ids, f.chatID, lname)
						assert.Contains(t, ids, f.voiceID, lname)
					} else {
						assert.NotContains(t, ids, f.chatID, lname)
						assert.NotContains(t, ids, f.voiceID, lname)
					}
				}
			})
		}
	}

	viewers, err := f.res.FilterVisibleUserIDsForChannelFresh(ctx, f.serverID, f.chatID, f.candidateIDs())
	require.NoError(t, err)
	assert.ElementsMatch(t, f.wantViewers(), viewers, "FilterVisibleUserIDsForChannelFresh")
	voiceViewers, err := f.res.FilterVisibleUserIDsForChannelFresh(ctx, f.serverID, f.voiceID, f.candidateIDs())
	require.NoError(t, err)
	assert.ElementsMatch(t, f.wantViewers(), voiceViewers, "the voice channel itself agrees")
}

func TestLinkedChat_EveryEntryPointFollowsVoice(t *testing.T) {
	f := lcSetup(t)
	f.assertAgreement(t)
}

// A chat's own override rows carry no authority: planted by SQL, they change no
// answer. The liveness subtest proves the same rows DO bite on a plain channel.
func TestLinkedChat_ChatOwnRowsIgnored(t *testing.T) {
	f := lcSetup(t)
	ctx := context.Background()
	f.ts.CreateChannelOverride(t, f.chatID, "user", f.members["voicedenied"].user.ID, int64(lcBitViewText), 0)
	f.ts.CreateChannelOverride(t, f.chatID, "user", f.members["control"].user.ID, 0, int64(lcBitViewText))

	t.Run("liveness: the same deny bites a plain text channel", func(t *testing.T) {
		f.ts.CreateChannelOverride(t, f.plainID, "user", f.members["control"].user.ID, 0, int64(lcBitViewText))
		ok, err := f.res.HasPermission(ctx, f.serverID, f.members["control"].user.ID, f.plainID, lcBitViewText)
		require.NoError(t, err)
		assert.False(t, ok)
		ok, err = f.res.HasPermission(ctx, f.serverID, f.members["novoice"].user.ID, f.plainID, lcBitViewText)
		require.NoError(t, err)
		assert.True(t, ok, "CONTROL: an unaffected member still has it on the plain channel")
	})

	f.assertAgreement(t)
}

// A deny of bit 12 on the voice channel removes the chat from both readable
// lists and from HasPermission(bit 12), and leaves it in the visible lists.
func TestLinkedChat_ReadHistoryFollowsVoice(t *testing.T) {
	f := lcSetup(t)
	ctx := context.Background()
	control := f.members["control"].user.ID
	reader := f.members["notext"].user.ID
	f.ts.CreateChannelOverride(t, f.voiceID, "user", control, 0, int64(lcBitHistory))

	ok, err := f.res.HasPermission(ctx, f.serverID, control, f.chatID, lcBitHistory)
	require.NoError(t, err)
	assert.False(t, ok)
	ok, err = f.res.HasPermission(ctx, f.serverID, control, f.chatID, lcBitViewText)
	require.NoError(t, err)
	assert.True(t, ok, "history denial does not hide the chat")
	ok, err = f.res.HasPermission(ctx, f.serverID, reader, f.chatID, lcBitHistory)
	require.NoError(t, err)
	assert.True(t, ok, "CONTROL: another member keeps history")

	for name, list := range map[string]func(string) ([]string, error){
		"GetReadableChannelIDs":    func(u string) ([]string, error) { return f.res.GetReadableChannelIDs(ctx, f.serverID, u) },
		"GetAllReadableChannelIDs": func(u string) ([]string, error) { return f.res.GetAllReadableChannelIDs(ctx, u) },
	} {
		ids, err := list(control)
		require.NoError(t, err, name)
		assert.NotContains(t, ids, f.chatID, name)
		ids, err = list(reader)
		require.NoError(t, err, name)
		assert.Contains(t, ids, f.chatID, name+" CONTROL")
	}
	for name, list := range map[string]func(string) ([]string, error){
		"GetVisibleChannelIDs":    func(u string) ([]string, error) { return f.res.GetVisibleChannelIDs(ctx, f.serverID, u) },
		"GetAllVisibleChannelIDs": func(u string) ([]string, error) { return f.res.GetAllVisibleChannelIDs(ctx, u) },
	} {
		ids, err := list(control)
		require.NoError(t, err, name)
		assert.Contains(t, ids, f.chatID, name)
	}
}

// A cached chat grant is gone right after a voice deny, with no TTL wait: the
// chat has no cache entry of its own to go stale.
func TestLinkedChat_VoiceDenyDropsCachedChatGrant(t *testing.T) {
	f := lcSetup(t)
	ctx := context.Background()
	control := f.members["control"].user.ID

	ok, err := f.res.HasPermission(ctx, f.serverID, control, f.chatID, lcBitViewText)
	require.NoError(t, err)
	require.True(t, ok, "warm: the grant is cached")
	ok, err = f.res.HasPermission(ctx, f.serverID, control, f.chatID, lcBitViewText)
	require.NoError(t, err)
	require.True(t, ok)

	w := f.ts.DoRequest(http.MethodPut, "/api/v1/channels/"+f.voiceID+"/overrides", map[string]interface{}{
		"target_type": "user", "target_id": control,
		"allow": "0", "deny": fmt.Sprint(int64(lcBitViewVC)),
	}, testhelpers.AuthHeaders(f.owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	ok, err = f.res.HasPermission(ctx, f.serverID, control, f.chatID, lcBitViewText)
	require.NoError(t, err)
	assert.False(t, ok, "the voice deny reaches the chat immediately")
	ok, err = f.res.HasPermission(ctx, f.serverID, f.members["notext"].user.ID, f.chatID, lcBitViewText)
	require.NoError(t, err)
	assert.True(t, ok, "CONTROL: an undenied member keeps it")
}

func TestLinkedChat_SharesVoiceCacheEntry(t *testing.T) {
	f := lcSetup(t)
	ctx := context.Background()
	control := f.members["control"].user.ID

	// The first miss only seeds the generation tags; the second publishes.
	for i := 0; i < 2; i++ {
		ok, err := f.res.HasPermission(ctx, f.serverID, control, f.chatID, lcBitViewText)
		require.NoError(t, err)
		require.True(t, ok)
	}

	voiceKey := fmt.Sprintf("perm:%s:%s:%s", f.serverID, control, f.voiceID)
	n, err := f.ts.Redis.Exists(ctx, voiceKey).Result()
	require.NoError(t, err)
	assert.EqualValues(t, 1, n, "the chat check leaves the voice channel's key")

	keys, err := f.ts.Redis.Keys(ctx, "perm:*").Result()
	require.NoError(t, err)
	for _, k := range keys {
		assert.False(t, strings.Contains(k, f.chatID), "no cache key carries the chat ID: %s", k)
	}

	t.Run("a seeded voice entry answers the chat", func(t *testing.T) {
		seed := f.ts.CreateTestUser(t, "lcseed")
		f.ts.AddMemberToServer(t, f.serverID, seed.ID, roleMember)
		// The first Set only seeds the generations.
		require.NoError(t, f.cache.Set(ctx, f.serverID, seed.ID, f.voiceID, 0, f.cache.Generations(ctx, f.serverID, seed.ID)))
		tags := f.cache.Generations(ctx, f.serverID, seed.ID)
		require.NotEmpty(t, tags.User)
		// Bits 9 and 12 only; the user's real grant would differ, so the answer
		// can only come from this entry.
		require.NoError(t, f.cache.Set(ctx, f.serverID, seed.ID, f.voiceID, lcBitViewVC|lcBitHistory, tags))
		got, err := f.res.GetEffectivePermissions(ctx, f.serverID, seed.ID, f.chatID)
		require.NoError(t, err)
		assert.Equal(t, lcBitViewText|lcBitHistory, got)
	})
}

func lcAssertRefused(t *testing.T, f *lcFixture, userID, chatID, goodID string) {
	t.Helper()
	ctx := context.Background()
	ok, err := f.res.HasPermission(ctx, f.serverID, userID, chatID, lcBitViewText)
	if err != nil {
		assert.ErrorIs(t, err, rbac.ErrNotMember)
	}
	assert.False(t, ok, "HasPermission")
	if p, err := f.res.GetEffectivePermissions(ctx, f.serverID, userID, chatID); err == nil {
		assert.Zero(t, p, "GetEffectivePermissions")
	}
	if p, err := f.res.ResolveEffectivePermissionsFresh(ctx, f.serverID, userID, chatID); err == nil {
		assert.Zero(t, p, "ResolveEffectivePermissionsFresh")
	}
	_, err = f.res.ResolveEffectivePermissionsForChannelsFresh(ctx, f.serverID, userID, []string{chatID})
	assert.ErrorIs(t, err, rbac.ErrChannelNotInServer, "ForChannelsFresh")

	tx, err := f.ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = f.res.ResolveChannelPermissionsTx(ctx, tx, f.serverID, userID, chatID)
	assert.ErrorIs(t, err, rbac.ErrChannelNotInServer, "ResolveChannelPermissionsTx")

	viewers, err := f.res.FilterVisibleUserIDsForChannelFresh(ctx, f.serverID, chatID, []string{userID})
	require.NoError(t, err)
	assert.Empty(t, viewers, "FilterVisibleUserIDsForChannelFresh")

	for name, list := range map[string]func() ([]string, error){
		"GetVisibleChannelIDs":     func() ([]string, error) { return f.res.GetVisibleChannelIDs(ctx, f.serverID, userID) },
		"GetReadableChannelIDs":    func() ([]string, error) { return f.res.GetReadableChannelIDs(ctx, f.serverID, userID) },
		"GetAllVisibleChannelIDs":  func() ([]string, error) { return f.res.GetAllVisibleChannelIDs(ctx, userID) },
		"GetAllReadableChannelIDs": func() ([]string, error) { return f.res.GetAllReadableChannelIDs(ctx, userID) },
	} {
		ids, err := list()
		require.NoError(t, err, name)
		assert.NotContains(t, ids, chatID, name)
		assert.Contains(t, ids, goodID, name+" CONTROL: the list is not just empty")
	}
}

// D15: a chat linked to a non-voice channel is refused in Go and hidden in SQL,
// the owner included.
func TestLinkedChat_NonVoiceParentRefused(t *testing.T) {
	f := lcSetup(t)
	textParent := f.ts.CreateTestChannel(t, f.serverID, "lc-text-parent")
	bad := lcInsertChat(t, f.ts, f.serverID, textParent)

	for _, name := range []string{"owner", "control", "admin"} {
		t.Run(name, func(t *testing.T) {
			lcAssertRefused(t, f, f.members[name].user.ID, bad, f.chatID)
		})
	}
}

// D15: a chat of another server, and a chat linked to a voice channel of another
// server, are refused and hidden for the owner too.
func TestLinkedChat_CrossServerChatNotRemapped(t *testing.T) {
	f := lcSetup(t)
	ctx := context.Background()
	ownerB := f.ts.CreateTestUser(t, "lcownerb")
	serverB := f.ts.CreateTestServer(t, ownerB.ID, "lc server b")
	voiceB := f.ts.CreateVoiceChannel(t, serverB, "lc-voice-b")
	chatB := lcInsertChat(t, f.ts, serverB, voiceB)

	t.Run("a chat of another server", func(t *testing.T) {
		ok, err := f.res.HasPermission(ctx, f.serverID, f.owner.ID, chatB, lcBitViewText)
		if err != nil {
			assert.ErrorIs(t, err, rbac.ErrNotMember)
		}
		assert.False(t, ok)
		tx, err := f.ts.DB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = f.res.ResolveChannelPermissionsTx(ctx, tx, f.serverID, f.owner.ID, chatB)
		assert.ErrorIs(t, err, rbac.ErrChannelNotInServer)
		viewers, err := f.res.FilterVisibleUserIDsForChannelFresh(ctx, f.serverID, chatB, []string{f.owner.ID})
		require.NoError(t, err)
		assert.Empty(t, viewers)
		// CONTROL: the owner of B resolves the same chat in its own server.
		ok, err = f.res.HasPermission(ctx, serverB, ownerB.ID, chatB, lcBitViewText)
		require.NoError(t, err)
		assert.True(t, ok)
	})

	t.Run("a chat in A linked to a voice channel in B", func(t *testing.T) {
		// One chat per voice channel (unique index), so use a second voice of B.
		bad := lcInsertChat(t, f.ts, f.serverID, f.ts.CreateVoiceChannel(t, serverB, "lc-voice-b2"))
		for _, name := range []string{"owner", "control", "admin"} {
			lcAssertRefused(t, f, f.members[name].user.ID, bad, f.chatID)
		}
	})
}
