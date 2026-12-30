//go:build integration

package rbac_test

// #467 key-revocation fence (spec §6.7, D6). A voice channel's linked chat has
// no audience of its own: a member who loses the voice channel loses the chat,
// so every fenced write on the voice channel also revokes the chat's key.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	gorillaWS "github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

// TestVoiceOverrideDeny9_RevokesChatKey: a user override that denies View
// Voice Channels (bit 9) to a member on a voice channel purges that member's
// wrapped key and pending request for the linked chat and records the chat's
// key revocation. A control member who keeps the voice channel keeps the chat
// key.
func TestVoiceOverrideDeny9_RevokesChatKey(t *testing.T) {
	ts, owner, member, serverID := setupOwnerAndMember(t)
	control := ts.CreateTestUser(t, "hcontrol"+uuid.NewString()[:6])
	ts.AddMemberToServer(t, serverID, control.ID, "member")

	voiceID := ts.CreateVoiceChannel(t, serverID, "fence-deny9-voice")
	// The same row createLinkedTextChannel inserts for a new voice channel.
	chatID := uuid.NewString()
	_, err := ts.DB.Exec(`
		INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id, position)
		VALUES ($1, $2, 'fence-deny9-voice', 'text', $3, 1)`,
		chatID, serverID, voiceID)
	require.NoError(t, err)
	for _, userID := range []string{member.ID, control.ID} {
		_, err := ts.DB.Exec(
			`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'wrapped', 1)`,
			chatID, userID)
		require.NoError(t, err)
	}
	_, err = ts.DB.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, chatID, member.ID)
	require.NoError(t, err)

	w := ts.DoRequest("PUT", channelOverridesPath(voiceID), map[string]interface{}{
		"target_type": "user",
		"target_id":   member.ID,
		"allow":       "0",
		"deny":        bitsJSON(int64(rbac.PermViewVoiceChannels)),
	}, testhelpers.AuthHeaders(owner.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		require.NoError(t, ts.DB.QueryRow(query, args...).Scan(&n))
		return n
	}
	assert.Zero(t, count(`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, chatID, member.ID),
		"the member who lost the voice channel keeps no chat key")
	assert.Zero(t, count(`SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`, chatID, member.ID),
		"the member who lost the voice channel keeps no pending chat key request")
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, chatID),
		"the chat records one key revocation")
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, chatID, control.ID),
		"the control member keeps the voice channel and its chat key")
}

// TestRevokeDenied_SkipsChatDeletedWithItsVoice_ChatIDSortsFirst: the voice
// channel's initial key distribution is incomplete and its only distributor
// loses View Voice Channels in the fenced write, so the voice channel's
// rotation deletes it and, by cascade, its chat (#467, D13). The chat's id
// sorts before the voice channel's, so in plain id order the chat would be
// rotated first and the call would return a rotation for a channel it then
// deleted. In the D16 order the voice channel is rotated first and the chat is
// skipped.
func TestRevokeDenied_SkipsChatDeletedWithItsVoice_ChatIDSortsFirst(t *testing.T) {
	runSkipChatDeletedWithItsVoice(t, true)
}

// TestRevokeDenied_SkipsChatDeletedWithItsVoice is the same fixture with the
// voice channel's id sorting first, so the id order and the D16 order agree.
func TestRevokeDenied_SkipsChatDeletedWithItsVoice(t *testing.T) {
	runSkipChatDeletedWithItsVoice(t, false)
}

func runSkipChatDeletedWithItsVoice(t *testing.T, chatSortsFirst bool) {
	t.Helper()
	ts, owner, member, serverID := setupOwnerAndMember(t)
	chatID, voiceID := uuid.NewString(), uuid.NewString()
	if (chatID < voiceID) != chatSortsFirst {
		chatID, voiceID = voiceID, chatID
	}
	if chatSortsFirst {
		require.Less(t, chatID, voiceID, "the fixture needs the chat's id to sort first")
	} else {
		require.Less(t, voiceID, chatID, "the fixture needs the voice channel's id to sort first")
	}
	_, err := ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'fence-d13-voice', 'voice')`,
		voiceID, serverID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`
		INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id, position)
		VALUES ($1, $2, 'fence-d13-voice', 'text', $3, 1)`,
		chatID, serverID, voiceID)
	require.NoError(t, err)
	// The member is the voice channel's only initial distributor.
	_, err = ts.DB.Exec(`INSERT INTO channel_initial_key_distributions (channel_id, creator_id, key_version) VALUES ($1, $2, 1)`,
		voiceID, member.ID)
	require.NoError(t, err)

	cache := rbac.NewPermissionCache(ts.Redis)
	h := rbac.NewHandler(ts.DB, logger.New("test"), ts.Redis, ts.Hub, rbac.NewResolver(ts.DB, cache, logger.New("test")), cache, nil)
	ctx := context.Background()
	tx, err := ts.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })

	rotations, _, err := h.FencePostStateLossTx(ctx, tx, serverID, owner.ID, []string{voiceID, chatID}, func() error {
		_, writeErr := tx.ExecContext(ctx, `
			INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
			VALUES ($1, $2, 'user', $3, 0, $4)`,
			uuid.NewString(), voiceID, member.ID, int64(rbac.PermViewVoiceChannels))
		return writeErr
	})
	require.NoError(t, err, "the fenced write succeeds although its rotation deleted both channels")

	deleted := map[string]struct{}{}
	for _, rotation := range rotations {
		for _, id := range rotation.DeletedChannelIDs {
			deleted[id] = struct{}{}
		}
	}
	assert.Contains(t, deleted, voiceID, "the voice channel is deleted")
	assert.Contains(t, deleted, chatID, "its chat is deleted with it")
	for _, rotation := range rotations {
		if len(rotation.DeletedChannelIDs) > 0 {
			continue
		}
		assert.NotContains(t, deleted, rotation.ChannelID,
			"no rotation is returned for a channel the same call deleted")
	}
	require.Len(t, rotations, 1, "only the voice channel's deleting rotation is returned")
	assert.Equal(t, voiceID, rotations[0].ChannelID)

	var remaining int
	require.NoError(t, tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM channels WHERE id = ANY($1::uuid[])`, "{"+voiceID+","+chatID+"}",
	).Scan(&remaining))
	assert.Zero(t, remaining, "both channel rows are gone in the transaction")
}

// fenceFixture is a server whose @all role lacks View Voice Channels, with a
// voice channel and its linked chat. The control member sees the voice channel
// through a server role, so no voice override can take it away. Each test gives
// the losing member a view through exactly the authority it then removes.
type fenceFixture struct {
	ts                     *testhelpers.TestServer
	owner, member, control testhelpers.TestUser
	serverID               string
	voiceID, chatID        string
	viewerRole             string
	res                    *rbac.Resolver
}

func newFenceFixture(t *testing.T) *fenceFixture {
	t.Helper()
	ts, owner, member, serverID := setupOwnerAndMember(t)
	control := ts.CreateTestUser(t, "hcontrol"+uuid.NewString()[:6])
	ts.AddMemberToServer(t, serverID, control.ID, "member")
	_, err := ts.DB.Exec(
		`UPDATE roles SET permissions = permissions & ~$2::bigint WHERE server_id = $1 AND is_default`,
		serverID, int64(rbac.PermViewVoiceChannels))
	require.NoError(t, err)
	f := &fenceFixture{ts: ts, owner: owner, member: member, control: control, serverID: serverID}
	f.viewerRole = ts.CreateTestRole(t, serverID, "fence-viewer", 1, int64(rbac.PermViewVoiceChannels))
	ts.AssignRoleToUser(t, serverID, control.ID, f.viewerRole)
	f.voiceID = ts.CreateVoiceChannel(t, serverID, "fence-voice")
	f.chatID = uuid.NewString()
	// The same row createLinkedTextChannel inserts for a new voice channel.
	_, err = ts.DB.Exec(`
		INSERT INTO channels (id, server_id, name, type, linked_voice_channel_id, position)
		VALUES ($1, $2, 'fence-voice', 'text', $3, 1)`, f.chatID, serverID, f.voiceID)
	require.NoError(t, err)
	for _, userID := range []string{member.ID, control.ID} {
		_, err := ts.DB.Exec(
			`INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version) VALUES ($1, $2, 'wrapped', 1)`,
			f.chatID, userID)
		require.NoError(t, err)
	}
	_, err = ts.DB.Exec(`INSERT INTO pending_key_requests (channel_id, user_id) VALUES ($1, $2)`, f.chatID, member.ID)
	require.NoError(t, err)
	cache := rbac.NewPermissionCache(ts.Redis)
	f.res = rbac.NewResolver(ts.DB, cache, logger.New("test"))
	return f
}

// inCategory puts the voice channel and its chat in a new category. The voice
// channel is synced when synced is true; the chat never is.
func (f *fenceFixture) inCategory(t *testing.T, synced bool) string {
	t.Helper()
	categoryID := createTestCategory(t, f.ts, f.serverID, "fence-category-"+uuid.NewString()[:6])
	assignChannelToCategory(t, f.ts, f.voiceID, categoryID, synced)
	_, err := f.ts.DB.Exec(`UPDATE channels SET group_id = $1 WHERE id = $2`, categoryID, f.chatID)
	require.NoError(t, err)
	return categoryID
}

// userOverride plants a user override on the voice channel and returns its id.
func (f *fenceFixture) userOverride(t *testing.T, userID string, allow, deny rbac.Permission) string {
	t.Helper()
	id := uuid.NewString()
	_, err := f.ts.DB.Exec(`
		INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, $4, $5)`, id, f.voiceID, userID, int64(allow), int64(deny))
	require.NoError(t, err)
	return id
}

// categoryUserOverride plants a user row on the category, mirrored onto the
// voice channel when mirror is true (as a synced channel holds it).
func (f *fenceFixture) categoryUserOverride(t *testing.T, categoryID, userID string, allow, deny rbac.Permission, mirror bool) string {
	t.Helper()
	id := uuid.NewString()
	_, err := f.ts.DB.Exec(`
		INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, $4, $5)`, id, categoryID, userID, int64(allow), int64(deny))
	require.NoError(t, err)
	if mirror {
		f.userOverride(t, userID, allow, deny)
	}
	return id
}

// chatVisible reads the chat's View Text Channels for userID from the
// database, bypassing the cache.
func (f *fenceFixture) chatVisible(t *testing.T, userID string) bool {
	t.Helper()
	perms, err := f.res.ResolveEffectivePermissionsUncached(context.Background(), f.serverID, userID, f.chatID)
	require.NoError(t, err)
	return perms.Has(rbac.PermViewTextChannels)
}

func (f *fenceFixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	require.NoError(t, f.ts.DB.QueryRow(query, args...).Scan(&n))
	return n
}

// requireVisibility asserts, before the write, that the member sees the chat
// and the control does. Without it a fixture that never gave the member the
// chat would pass every loss assertion.
func (f *fenceFixture) requireVisibility(t *testing.T, member, control bool) {
	t.Helper()
	require.Equal(t, member, f.chatVisible(t, f.member.ID), "the member's chat visibility")
	require.Equal(t, control, f.chatVisible(t, f.control.ID), "the control member's chat visibility")
}

// assertChatFenced asserts the write took the chat from the member and left it
// with the control member.
func (f *fenceFixture) assertChatFenced(t *testing.T) {
	t.Helper()
	assert.False(t, f.chatVisible(t, f.member.ID), "the member no longer sees the chat")
	assert.True(t, f.chatVisible(t, f.control.ID), "the control member still sees the chat")
	assert.Zero(t, f.count(t, `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, f.chatID, f.member.ID),
		"the member keeps no chat key")
	assert.Zero(t, f.count(t, `SELECT COUNT(*) FROM pending_key_requests WHERE channel_id = $1 AND user_id = $2`, f.chatID, f.member.ID),
		"the member keeps no pending chat key request")
	assert.Equal(t, 1, f.count(t, `SELECT COUNT(*) FROM key_revocations WHERE channel_id = $1`, f.chatID),
		"the chat records one key revocation")
	assert.Equal(t, 1, f.count(t, `SELECT COUNT(*) FROM channel_keys WHERE channel_id = $1 AND user_id = $2`, f.chatID, f.control.ID),
		"the control member keeps the chat key")
}

func (f *fenceFixture) ownerAuth() http.Header {
	return testhelpers.AuthHeaders(f.owner.AccessToken)
}

// TestVoiceOverrideDelete_RevokesChatKey: deleting the allow of bit 9 that was
// the member's only view of the voice channel takes the chat key too.
func TestVoiceOverrideDelete_RevokesChatKey(t *testing.T) {
	f := newFenceFixture(t)
	overrideID := f.userOverride(t, f.member.ID, rbac.PermViewVoiceChannels, 0)
	f.requireVisibility(t, true, true)

	w := f.ts.DoRequest("DELETE", channelOverridePath(f.voiceID, overrideID), nil, f.ownerAuth())
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	f.assertChatFenced(t)
}

// TestCategoryUpsertCascade_RevokesSyncedVoiceChatKey: a category deny copied
// onto a synced voice channel takes the member's chat key.
func TestCategoryUpsertCascade_RevokesSyncedVoiceChatKey(t *testing.T) {
	f := newFenceFixture(t)
	f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, f.viewerRole)
	categoryID := f.inCategory(t, true)
	f.requireVisibility(t, true, true)

	w := f.ts.DoRequest("PUT", categoryOverridesPath(categoryID), map[string]interface{}{
		"target_type": "user",
		"target_id":   f.member.ID,
		"allow":       "0",
		"deny":        bitsJSON(int64(rbac.PermViewVoiceChannels)),
	}, f.ownerAuth())
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	f.assertChatFenced(t)
}

// TestCategoryDeleteCascade_RevokesSyncedVoiceChatKey: deleting the category
// allow that gave the member the synced voice channel takes the chat key.
func TestCategoryDeleteCascade_RevokesSyncedVoiceChatKey(t *testing.T) {
	f := newFenceFixture(t)
	categoryID := f.inCategory(t, true)
	overrideID := f.categoryUserOverride(t, categoryID, f.member.ID, rbac.PermViewVoiceChannels, 0, true)
	f.requireVisibility(t, true, true)

	w := f.ts.DoRequest("DELETE", categoryOverridePath(categoryID, overrideID), nil, f.ownerAuth())
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	f.assertChatFenced(t)
}

// TestEnableSync_RevokesChatKey: enabling sync copies a category deny onto the
// voice channel and takes the member's chat key.
func TestEnableSync_RevokesChatKey(t *testing.T) {
	f := newFenceFixture(t)
	f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, f.viewerRole)
	categoryID := f.inCategory(t, false)
	f.categoryUserOverride(t, categoryID, f.member.ID, 0, rbac.PermViewVoiceChannels, false)
	f.requireVisibility(t, true, true)

	w := f.ts.DoRequest(http.MethodPut, channelPermSyncPath(f.voiceID), map[string]bool{"sync_permissions": true}, f.ownerAuth())
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	f.assertChatFenced(t)
}

// TestRoleUnassign_RevokesChatKey: removing the role that gave the member the
// voice channel takes the chat key.
func TestRoleUnassign_RevokesChatKey(t *testing.T) {
	f := newFenceFixture(t)
	memberRole := f.ts.CreateTestRole(t, f.serverID, "fence-member-view", 2, int64(rbac.PermViewVoiceChannels))
	f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, memberRole)
	f.requireVisibility(t, true, true)

	w := f.ts.DoRequest("DELETE", unassignRolePath(f.serverID, f.member.ID, memberRole), nil, f.ownerAuth())
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	f.assertChatFenced(t)
}

// lcFenceFrame is one observed WebSocket frame.
type lcFenceFrame struct {
	Type string `json:"type"`
}

// lcFenceTap records the frame types a socket receives, on one reader
// goroutine, and keeps a read error so a dead socket fails the test instead of
// reading as a quiet one.
type lcFenceTap struct {
	mu     sync.Mutex
	types  []string
	err    error
	closed bool
}

func (tap *lcFenceTap) record(frameType string) {
	tap.mu.Lock()
	defer tap.mu.Unlock()
	tap.types = append(tap.types, frameType)
}

func (tap *lcFenceTap) count(frameType string) int {
	tap.mu.Lock()
	defer tap.mu.Unlock()
	n := 0
	for _, got := range tap.types {
		if got == frameType {
			n++
		}
	}
	return n
}

func (tap *lcFenceTap) alive(t *testing.T) {
	t.Helper()
	tap.mu.Lock()
	defer tap.mu.Unlock()
	require.NoError(t, tap.err, "the frame observer died before the window ended")
}

// dialChatObserver connects user, subscribes to the server and the chat, waits
// for the chat subscribe confirmation, and starts the tap.
func dialChatObserver(t *testing.T, ts *testhelpers.TestServer, srv *httptest.Server, user testhelpers.TestUser, serverID, chatID string) *lcFenceTap {
	t.Helper()
	conn, _, err := gorillaWS.DefaultDialer.Dial(
		"ws"+strings.TrimPrefix(srv.URL, "http")+"/api/v1/ws",
		http.Header{"Authorization": []string{"Bearer " + user.AccessToken}})
	require.NoError(t, err)
	tap := &lcFenceTap{}
	t.Cleanup(func() {
		tap.mu.Lock()
		tap.closed = true
		tap.mu.Unlock()
		_ = conn.Close()
	})
	require.Eventually(t, func() bool {
		return ts.Hub.GetUserClientCount(uuid.MustParse(user.ID)) > 0
	}, 2*time.Second, 10*time.Millisecond)
	deadline := time.Now().Add(3 * time.Second)
	require.NoError(t, conn.SetReadDeadline(deadline))
	_, _, err = conn.ReadMessage() // connection bootstrap
	require.NoError(t, err)
	require.NoError(t, conn.WriteJSON(map[string]interface{}{
		"type": "subscribe_server", "data": map[string]string{"server_id": serverID}}))
	require.NoError(t, conn.WriteJSON(map[string]interface{}{
		"type": "subscribe", "data": map[string]string{"channel_id": chatID}}))
	for {
		require.NoError(t, conn.SetReadDeadline(deadline))
		_, raw, readErr := conn.ReadMessage()
		require.NoError(t, readErr, "timed out waiting for the chat subscribe confirmation")
		var frame lcFenceFrame
		require.NoError(t, json.Unmarshal(raw, &frame))
		if frame.Type == "subscribed" {
			break
		}
	}
	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	go func() {
		for {
			_, raw, readErr := conn.ReadMessage()
			if readErr != nil {
				tap.mu.Lock()
				if !tap.closed {
					tap.err = readErr
				}
				tap.mu.Unlock()
				return
			}
			var frame lcFenceFrame
			if json.Unmarshal(raw, &frame) == nil {
				tap.record(frame.Type)
			}
		}
	}()
	return tap
}

// TestOverrideWrite_RevalidatesChatSubscribers: a voice override that takes the
// voice channel from a member prunes that member's subscription to the linked
// chat, though the write names only the voice channel. It is observed on real
// sockets: a probe broadcast to the chat reaches the control member's
// subscription and no longer the losing member's.
func TestOverrideWrite_RevalidatesChatSubscribers(t *testing.T) {
	f := newFenceFixture(t)
	f.ts.AssignRoleToUser(t, f.serverID, f.member.ID, f.viewerRole)
	f.requireVisibility(t, true, true)
	srv := httptest.NewServer(f.ts.Router)
	t.Cleanup(srv.Close)
	memberTap := dialChatObserver(t, f.ts, srv, f.member, f.serverID, f.chatID)
	controlTap := dialChatObserver(t, f.ts, srv, f.control, f.serverID, f.chatID)
	chatUUID := uuid.MustParse(f.chatID)
	const probe = "lcfence_probe"

	// Positive control before the write: both subscriptions receive a probe.
	f.ts.Hub.BroadcastToChannel(chatUUID, websocket.OutgoingMessage{Type: probe})
	require.Eventually(t, func() bool { return memberTap.count(probe) == 1 && controlTap.count(probe) == 1 },
		3*time.Second, 20*time.Millisecond, "both subscribers receive a chat broadcast before the write")

	w := f.ts.DoRequest("PUT", channelOverridesPath(f.voiceID), map[string]interface{}{
		"target_type": "user",
		"target_id":   f.member.ID,
		"allow":       "0",
		"deny":        bitsJSON(int64(rbac.PermViewVoiceChannels)),
	}, f.ownerAuth())
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	f.assertChatFenced(t)

	// Revalidation is queued to the hub; wait it out, then probe again.
	time.Sleep(time.Second)
	f.ts.Hub.BroadcastToChannel(chatUUID, websocket.OutgoingMessage{Type: probe})
	require.Eventually(t, func() bool { return controlTap.count(probe) == 2 },
		3*time.Second, 20*time.Millisecond, "the control member's chat subscription survives")
	time.Sleep(500 * time.Millisecond)
	memberTap.alive(t)
	controlTap.alive(t)
	assert.Equal(t, 1, memberTap.count(probe), "the losing member's chat subscription was pruned")
}

// TestPermanentOverrideSupersedingMoveGrant_RevokesChatKey: a permanent user
// override that denies View Voice Channels replaces the move grant that was the
// member's only view of the voice channel, so the chat key goes with it.
func TestPermanentOverrideSupersedingMoveGrant_RevokesChatKey(t *testing.T) {
	f := newFenceFixture(t)
	_, err := f.ts.DB.Exec(`
		INSERT INTO channel_permission_overrides
			(id, channel_id, target_type, target_id, allow, deny, is_temporary, temporary_reason, granted_at)
		VALUES ($1, $2, 'user', $3, $4, 0, TRUE, 'move_granted', NOW())`,
		uuid.NewString(), f.voiceID, f.member.ID, int64(rbac.PermViewVoiceChannels|rbac.PermJoinVoice))
	require.NoError(t, err)
	f.requireVisibility(t, true, true)

	w := f.ts.DoRequest("PUT", channelOverridesPath(f.voiceID), map[string]interface{}{
		"target_type": "user",
		"target_id":   f.member.ID,
		"allow":       "0",
		"deny":        bitsJSON(int64(rbac.PermViewVoiceChannels)),
	}, f.ownerAuth())
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	f.assertChatFenced(t)
}
