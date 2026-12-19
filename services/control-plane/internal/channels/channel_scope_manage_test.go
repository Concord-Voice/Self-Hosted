//go:build integration

package channels_test

// #452 PR 2 Task 2.10: UpdateChannel and DeleteChannel check Manage Channels
// (bit 3) per channel. A channel bit-3 allow renames or deletes that channel
// only; a group move also needs bit 3 at server scope; a channel deny blocks a
// server manager; and a legacy channel-override bit 62 is never bit 3.

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
)

const (
	scopeBodyTypeRefused = `{"error":"Channel type cannot be changed"}`
	scopeBit3            = int64(rbac.PermManageChannels)
)

// scopeFixture is newChanGateFixture (owner, mod with a server-wide bit 3 role,
// plain, allowOnly with a bit-3 allow on channelID alone) plus a second
// channel nobody holds a channel grant on and two categories.
type scopeFixture struct {
	chanGateFixture
	otherChannelID       string
	groupA, groupB       string
	patchPath, otherPath string
}

func newScopeFixture(t *testing.T, ts *testhelpers.TestServer) scopeFixture {
	t.Helper()
	f := scopeFixture{chanGateFixture: newChanGateFixture(t, ts)}
	f.otherChannelID = ts.CreateTestChannel(t, f.serverID, "other-channel")
	for i, id := range []*string{&f.groupA, &f.groupB} {
		*id = uuid.NewString()
		_, err := ts.DB.Exec(`INSERT INTO channel_groups (id, server_id, name, position) VALUES ($1, $2, $3, $4)`,
			*id, f.serverID, "scope-category-"+string(rune('a'+i)), i)
		require.NoError(t, err)
	}
	f.patchPath = pathChannelsPrefix + f.channelID
	f.otherPath = pathChannelsPrefix + f.otherChannelID
	return f
}

func scopeRename(name string) map[string]any {
	return map[string]any{"name": name, "type": "text"}
}

func scopeMove(name, groupID string) map[string]any {
	return map[string]any{"name": name, "type": "text", "group_id": groupID}
}

func scopeChannelName(t *testing.T, ts *testhelpers.TestServer, channelID string) string {
	t.Helper()
	var name string
	require.NoError(t, ts.DB.QueryRow(`SELECT name FROM channels WHERE id = $1`, channelID).Scan(&name))
	return name
}

func scopeChannelGroup(t *testing.T, ts *testhelpers.TestServer, channelID string) string {
	t.Helper()
	var group *string
	require.NoError(t, ts.DB.QueryRow(`SELECT group_id::text FROM channels WHERE id = $1`, channelID).Scan(&group))
	if group == nil {
		return ""
	}
	return *group
}

func scopeSend(ts *testhelpers.TestServer, method, path string, body any, u testhelpers.TestUser) (int, string) {
	w := ts.DoRequest(method, path, body, testhelpers.AuthHeaders(u.AccessToken))
	return w.Code, w.Body.String()
}

// scopeAssertForbidden asserts the generic 403 and nothing but the generic 403.
func scopeAssertForbidden(t *testing.T, code int, body, why string) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, code, "%s: %s", why, body)
	assert.JSONEq(t, chanGateBodyForbidden, body, why)
}

func TestUpdateChannel_ChannelBit3RenamesOnlyThatChannel(t *testing.T) {
	ts := setupTS(t)
	f := newScopeFixture(t, ts)

	code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("renamed-by-allow"), f.allowOnly)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, "renamed-by-allow", scopeChannelName(t, ts, f.channelID))

	code, body = scopeSend(ts, http.MethodPatch, f.otherPath, scopeRename("renamed-elsewhere"), f.allowOnly)
	scopeAssertForbidden(t, code, body, "the allow is on the first channel only")
	assert.Equal(t, "other-channel", scopeChannelName(t, ts, f.otherChannelID))

	code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("renamed-by-plain"), f.plain)
	scopeAssertForbidden(t, code, body, "a member without the bit")
	assert.Equal(t, "renamed-by-allow", scopeChannelName(t, ts, f.channelID))
}

// The plan names type changes alongside the group move, expecting server
// scope. PR 2 refuses every type change with a 400 for every actor, so the
// type legs assert that refusal at channel scope (a grant that passes the
// permission check reaches it, and nothing is written); the group move is the
// one change that still needs server-scope bit 3.
func TestUpdateChannel_TypeTextBulletin_VoiceText_GroupMove_RequireServerScope(t *testing.T) {
	ts := setupTS(t)

	t.Run("text to bulletin is refused, not authorized by the channel allow", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, map[string]any{"name": "to-bulletin", "type": "bulletin"}, f.allowOnly)
		require.Equal(t, http.StatusBadRequest, code, body)
		assert.JSONEq(t, scopeBodyTypeRefused, body)
		assert.Equal(t, "gated", scopeChannelName(t, ts, f.channelID))
	})

	t.Run("voice to text is refused, not authorized by the channel allow", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		_, err := ts.DB.Exec(`UPDATE channels SET type = 'voice' WHERE id = $1`, f.channelID)
		require.NoError(t, err)
		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("to-text"), f.allowOnly)
		require.Equal(t, http.StatusBadRequest, code, body)
		assert.JSONEq(t, scopeBodyTypeRefused, body)
		assert.Equal(t, "gated", scopeChannelName(t, ts, f.channelID))
	})

	t.Run("a member without the bit is refused before the type check", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, map[string]any{"name": "to-bulletin", "type": "bulletin"}, f.plain)
		scopeAssertForbidden(t, code, body, "no bit 3 anywhere")
	})

	t.Run("group move needs server-scope bit 3", func(t *testing.T) {
		f := newScopeFixture(t, ts)

		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("gated", f.groupA), f.allowOnly)
		scopeAssertForbidden(t, code, body, "a channel allow alone cannot move a channel between categories")
		assert.Empty(t, scopeChannelGroup(t, ts, f.channelID))

		code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("gated", f.groupA), f.plain)
		scopeAssertForbidden(t, code, body, "a member without the bit")
		assert.Empty(t, scopeChannelGroup(t, ts, f.channelID))

		code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("gated", f.groupA), f.mod)
		require.Equal(t, http.StatusOK, code, "server bit 3 holds at channel scope too: %s", body)
		assert.Equal(t, f.groupA, scopeChannelGroup(t, ts, f.channelID))
	})
}

func TestUpdateChannel_ResentSameGroupIDIsChannelScoped(t *testing.T) {
	ts := setupTS(t)
	f := newScopeFixture(t, ts)
	_, err := ts.DB.Exec(`UPDATE channels SET group_id = $1 WHERE id = $2`, f.groupA, f.channelID)
	require.NoError(t, err)

	code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("resent-same-group", f.groupA), f.allowOnly)
	require.Equal(t, http.StatusOK, code, "an unchanged group_id is not a move: %s", body)
	assert.Equal(t, "resent-same-group", scopeChannelName(t, ts, f.channelID))
	assert.Equal(t, f.groupA, scopeChannelGroup(t, ts, f.channelID))

	code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("really-moved", f.groupB), f.allowOnly)
	scopeAssertForbidden(t, code, body, "a changed group_id is a move")
	assert.Equal(t, f.groupA, scopeChannelGroup(t, ts, f.channelID))
	assert.Equal(t, "resent-same-group", scopeChannelName(t, ts, f.channelID))
}

func TestUpdateChannel_ChannelDenyBit3BlocksServerManager(t *testing.T) {
	ts := setupTS(t)
	f := newScopeFixture(t, ts)
	ts.CreateChannelOverride(t, f.channelID, "user", f.mod.ID, 0, scopeBit3)

	code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("denied-rename"), f.mod)
	scopeAssertForbidden(t, code, body, "a channel deny beats the server role")
	code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("denied-move", f.groupA), f.mod)
	scopeAssertForbidden(t, code, body, "a channel deny blocks a group move too")
	code, body = scopeSend(ts, http.MethodDelete, f.patchPath, nil, f.mod)
	scopeAssertForbidden(t, code, body, "and the delete")
	assert.Equal(t, "gated", scopeChannelName(t, ts, f.channelID))
	assert.Empty(t, scopeChannelGroup(t, ts, f.channelID))

	code, body = scopeSend(ts, http.MethodPatch, f.otherPath, scopeRename("allowed-elsewhere"), f.mod)
	require.Equal(t, http.StatusOK, code, "the deny is on one channel only: %s", body)

	// A role-target deny binds the same way as a user-target one.
	mod2 := ts.CreateTestUser(t, "scope-mod2"+uuid.NewString()[:6])
	ts.AddMemberToServer(t, f.serverID, mod2.ID, roleMember)
	roleID := ts.CreateTestRole(t, f.serverID, "scope role deny", 12, scopeBit3)
	ts.AssignRoleToUser(t, f.serverID, mod2.ID, roleID)
	ts.CreateChannelOverride(t, f.channelID, "role", roleID, 0, scopeBit3)

	code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("role-denied-rename"), mod2)
	scopeAssertForbidden(t, code, body, "a role-target channel deny blocks the rename")
	code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("role-denied-move", f.groupA), mod2)
	scopeAssertForbidden(t, code, body, "and the group move")
	code, body = scopeSend(ts, http.MethodDelete, f.patchPath, nil, mod2)
	scopeAssertForbidden(t, code, body, "and the delete")
	assert.Equal(t, "gated", scopeChannelName(t, ts, f.channelID))
	assert.True(t, chanGateChannelExists(t, ts.DB, f.channelID))
	code, body = scopeSend(ts, http.MethodPatch, f.otherPath, scopeRename("role-allowed-elsewhere"), mod2)
	require.Equal(t, http.StatusOK, code, "the role deny is on one channel only: %s", body)
}

func TestUpdateChannel_OwnerAdminBypassUnchanged(t *testing.T) {
	ts := setupTS(t)
	f := newScopeFixture(t, ts)
	admin := ts.CreateTestUser(t, "scope-admin"+uuid.NewString()[:6])
	ts.AddMemberToServer(t, f.serverID, admin.ID, roleMember)
	ts.AssignRoleToUser(t, f.serverID, admin.ID, ts.CreateTestRole(t, f.serverID, "scope admin", 11, int64(rbac.PermAdministrator)))
	for _, u := range []testhelpers.TestUser{f.owner, admin} {
		ts.CreateChannelOverride(t, f.channelID, "user", u.ID, 0, scopeBit3)
	}
	ts.CreateChannelOverride(t, f.otherChannelID, "user", f.owner.ID, 0, scopeBit3)

	// Each actor moves to a different category, so neither move is an
	// unchanged resend and each exercises the server-scope arm.
	legs := []struct {
		user  testhelpers.TestUser
		group string
	}{{f.owner, f.groupA}, {admin, f.groupB}}
	for _, leg := range legs {
		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("bypass-"+leg.user.ID[:6]), leg.user)
		require.Equal(t, http.StatusOK, code, "a channel bit-3 deny does not bind the bypass: %s", body)
		code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("bypass-"+leg.user.ID[:6], leg.group), leg.user)
		require.Equal(t, http.StatusOK, code, body)
		assert.Equal(t, leg.group, scopeChannelGroup(t, ts, f.channelID), "the move landed")
	}

	code, body := scopeSend(ts, http.MethodDelete, f.otherPath, nil, f.owner)
	require.Equal(t, http.StatusOK, code, "the owner deletes a channel that carries a bit-3 deny on them: %s", body)
	assert.False(t, chanGateChannelExists(t, ts.DB, f.otherChannelID))

	code, body = scopeSend(ts, http.MethodDelete, f.patchPath, nil, admin)
	require.Equal(t, http.StatusOK, code, body)
	assert.False(t, chanGateChannelExists(t, ts.DB, f.channelID))
}

func TestUpdateChannel_MFAEnrollmentRequiredBit3ChannelScope(t *testing.T) {
	ts := setupTS(t)

	t.Run("unenrolled holder of a channel allow gets the enrollment body on PATCH and DELETE", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)

		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("needs-enrollment"), f.allowOnly)
		require.Equal(t, http.StatusForbidden, code, body)
		assert.JSONEq(t, chanGateBodyEnrollment, body)
		code, body = scopeSend(ts, http.MethodDelete, f.patchPath, nil, f.allowOnly)
		require.Equal(t, http.StatusForbidden, code, body)
		assert.JSONEq(t, chanGateBodyEnrollment, body)
		assert.Equal(t, "gated", scopeChannelName(t, ts, f.channelID))
	})

	t.Run("unenrolled channel-allow holder moving the channel to another category gets the generic 403", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)

		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("gated", f.groupA), f.allowOnly)
		scopeAssertForbidden(t, code, body, "enrolling cannot give a channel allow server-scope bit 3")
		assert.Empty(t, scopeChannelGroup(t, ts, f.channelID))
	})

	t.Run("unenrolled server-role holder gets the enrollment body, enrolling is the only change that lets the same move through", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)

		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("gated", f.groupA), f.mod)
		require.Equal(t, http.StatusForbidden, code, body)
		assert.JSONEq(t, chanGateBodyEnrollment, body, "both halves are liftable by enrolling")
		assert.Empty(t, scopeChannelGroup(t, ts, f.channelID), "the refused move wrote nothing")
		assert.Equal(t, "gated", scopeChannelName(t, ts, f.channelID))

		enrollChanGateWebAuthn(t, ts.DB, f.mod.ID)
		// Enrolling in production drops the member's cached permissions; this
		// fixture inserts the credential directly, so drop them here.
		require.NoError(t, rbac.NewPermissionCache(ts.Redis).BumpUser(context.Background(), f.mod.ID))
		code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("gated", f.groupA), f.mod)
		require.Equal(t, http.StatusOK, code, "the same actor and request, now enrolled: %s", body)
		assert.Equal(t, f.groupA, scopeChannelGroup(t, ts, f.channelID), "the move landed")
	})

	t.Run("enrolled channel-allow holder renames", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)
		enrollChanGateWebAuthn(t, ts.DB, f.allowOnly.ID)
		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("enrolled-rename"), f.allowOnly)
		require.Equal(t, http.StatusOK, code, body)
	})

	for _, serverEnforces := range []bool{false, true} {
		name := "legacy channel bit 62 is not bit 3, server not enforcing"
		if serverEnforces {
			name = "legacy channel bit 62 is not bit 3, server enforcing and actor unenrolled"
		}
		t.Run(name, func(t *testing.T) {
			f := newScopeFixture(t, ts)
			legacy := ts.CreateTestUser(t, "scope-legacy"+uuid.NewString()[:6])
			ts.AddMemberToServer(t, f.serverID, legacy.ID, roleMember)
			ts.CreateLegacyChannelOverride(t, f.channelID, "user", legacy.ID, typeChangeAdministrator, 0)
			if serverEnforces {
				testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)
			}

			code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("legacy-rename"), legacy)
			scopeAssertForbidden(t, code, body, "PATCH: no mfa_enrollment_required for a legacy bit 62")
			code, body = scopeSend(ts, http.MethodDelete, f.patchPath, nil, legacy)
			scopeAssertForbidden(t, code, body, "DELETE: no mfa_enrollment_required for a legacy bit 62")
			assert.Equal(t, "gated", scopeChannelName(t, ts, f.channelID))
		})
	}
}

// insertScopeLinkedVoice makes a voice channel and links the text channel to
// it, so deleting the voice channel cascades to the text channel.
func insertScopeLinkedVoice(t *testing.T, ts *testhelpers.TestServer, serverID, textID string) string {
	t.Helper()
	voiceID := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'scope-voice', 'voice')`, voiceID, serverID)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE channels SET linked_voice_channel_id = $1 WHERE id = $2`, voiceID, textID)
	require.NoError(t, err)
	return voiceID
}

// Since #467 a linked chat's permissions are T of its voice channel's, so bit
// 3 on the voice channel carries to the chat when the actor can view the voice
// channel. The linked-chat check therefore refuses only an actor who holds bit
// 3 on the voice channel without View Voice Channels: T then strips bit 3 from
// the chat. The chat's own overrides no longer count either way.
func TestDeleteVoice_RequiresBit3OnLinkedText(t *testing.T) {
	ts := setupTS(t)

	t.Run("bit 3 on the voice channel without View Voice is refused on the chat and the rows stay", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		voiceID := insertScopeLinkedVoice(t, ts, f.serverID, f.otherChannelID)
		ts.CreateChannelOverride(t, voiceID, "user", f.allowOnly.ID, scopeBit3, int64(rbac.PermViewVoiceChannels))

		code, body := scopeSend(ts, http.MethodDelete, pathChannelsPrefix+voiceID, nil, f.allowOnly)
		scopeAssertForbidden(t, code, body, "the cascade also deletes the linked chat, where T strips bit 3")
		assert.True(t, chanGateChannelExists(t, ts.DB, voiceID))
		assert.True(t, chanGateChannelExists(t, ts.DB, f.otherChannelID))
	})

	t.Run("bit 3 on the linked text channel alone is refused", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		voiceID := insertScopeLinkedVoice(t, ts, f.serverID, f.channelID) // allowOnly holds bit 3 on this text channel

		code, body := scopeSend(ts, http.MethodDelete, pathChannelsPrefix+voiceID, nil, f.allowOnly)
		scopeAssertForbidden(t, code, body, "no bit 3 on the voice channel")
		assert.True(t, chanGateChannelExists(t, ts.DB, voiceID))
		assert.True(t, chanGateChannelExists(t, ts.DB, f.channelID))
	})

	t.Run("bit 3 on the voice channel deletes it and its chat", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		voiceID := insertScopeLinkedVoice(t, ts, f.serverID, f.otherChannelID)
		ts.CreateChannelOverride(t, voiceID, "user", f.allowOnly.ID, scopeBit3, 0)

		code, body := scopeSend(ts, http.MethodDelete, pathChannelsPrefix+voiceID, nil, f.allowOnly)
		require.Equal(t, http.StatusOK, code, body)
		assert.False(t, chanGateChannelExists(t, ts.DB, voiceID))
		assert.False(t, chanGateChannelExists(t, ts.DB, f.otherChannelID), "the linked chat cascades")
		assert.True(t, chanGateChannelExists(t, ts.DB, f.channelID))
	})
}

func TestDeleteChannel_ChannelBit3DeletesOnlyThatChannel(t *testing.T) {
	ts := setupTS(t)
	f := newScopeFixture(t, ts)

	code, body := scopeSend(ts, http.MethodDelete, f.otherPath, nil, f.allowOnly)
	scopeAssertForbidden(t, code, body, "the allow is on the first channel only")
	assert.True(t, chanGateChannelExists(t, ts.DB, f.otherChannelID))

	code, body = scopeSend(ts, http.MethodDelete, f.patchPath, nil, f.allowOnly)
	require.Equal(t, http.StatusOK, code, body)
	assert.False(t, chanGateChannelExists(t, ts.DB, f.channelID))
	assert.True(t, chanGateChannelExists(t, ts.DB, f.otherChannelID), "the other channel is untouched")
}

// scopeAuditAuthority is the authority on the newest audit row for action
// about channelID.
func scopeAuditAuthority(t *testing.T, ts *testhelpers.TestServer, channelID, action string) string {
	t.Helper()
	var authority string
	require.NoError(t, ts.DB.QueryRow(`SELECT metadata->>'authority' FROM audit_log
		WHERE target_id = $1 AND action = $2 ORDER BY created_at DESC LIMIT 1`, channelID, action).Scan(&authority))
	return authority
}

// Channel PATCH and DELETE write a post-commit audit row naming the
// authority that allowed them (#477 Phase 8 row 6): a channel-scope bit-3
// holder is "channel_delegate", the owner "server". Kills: the audit call removed (no
// row), or the authority fixed at one value.
func TestChannelChange_AuditRowNamesAuthority(t *testing.T) {
	ts := setupTS(t)
	f := newScopeFixture(t, ts)

	code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("audited-rename"), f.allowOnly)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, "channel_delegate", scopeAuditAuthority(t, ts, f.channelID, "channel_updated"))

	code, body = scopeSend(ts, http.MethodDelete, f.otherPath, nil, f.owner)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, "server", scopeAuditAuthority(t, ts, f.otherChannelID, "channel_deleted"))
}

// A permission-cache entry that predates a revocation lets the pooled check
// pass; the denial is then decided on the transaction, which reads the
// database. These two tests plant such entries and expect the transaction's 403
// with nothing written. A hooked statement only the transaction issues is the
// positive control: it proves the pool passed and the transaction refused.

func TestUpdateChannel_InTransactionDenialOnStaleCache(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newScopeFixture(t, ts)
	testhelpers.PublishPermissionCache(t, ts.Redis, f.serverID, f.plain.ID, f.channelID, rbac.PermManageChannels)

	hook.Arm([]string{"FROM channels WHERE id = $1 AND server_id = $2 FOR UPDATE"}, nil, nil)
	code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("stale-cache-rename"), f.plain)
	scopeAssertForbidden(t, code, body, "the cache says bit 3, the database does not")
	seen, _ := hook.Report()
	assert.Equal(t, 1, seen, "positive control: the transaction locked the channel, so the pool passed")
	assert.Equal(t, "gated", scopeChannelName(t, ts, f.channelID))
}

func TestDeleteVoice_InTransactionDenialOnStaleCacheForLinkedText(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)
	f := newScopeFixture(t, ts)
	voiceID := insertScopeLinkedVoice(t, ts, f.serverID, f.otherChannelID)
	ts.CreateChannelOverride(t, voiceID, "user", f.allowOnly.ID, scopeBit3, int64(rbac.PermViewVoiceChannels))
	// The stale cache entry for the voice channel, which a cached check on its
	// chat also reads (#467), still has View Voice, so the pool finds bit 3 on
	// both. The database denies View Voice, so T strips bit 3 from the chat.
	testhelpers.PublishPermissionCache(t, ts.Redis, f.serverID, f.allowOnly.ID, voiceID,
		rbac.PermManageChannels|rbac.PermViewVoiceChannels)

	hook.Arm([]string{"WHERE linked_voice_channel_id = $1 ORDER BY (linked_voice_channel_id IS NOT NULL), id FOR UPDATE"}, nil, nil)
	code, body := scopeSend(ts, http.MethodDelete, pathChannelsPrefix+voiceID, nil, f.allowOnly)
	scopeAssertForbidden(t, code, body, "the transaction re-reads the linked text channel")
	seen, _ := hook.Report()
	assert.Equal(t, 1, seen, "positive control: the transaction locked the linked channels, so the pool passed")
	assert.True(t, chanGateChannelExists(t, ts.DB, voiceID))
	assert.True(t, chanGateChannelExists(t, ts.DB, f.otherChannelID))
}

// The expiration route shares UpdateChannel's bitwise Manage Channels rule
// (#452 fix wave): a legacy channel-override bit 62 without bit 3 is refused
// with the generic 403 and never earns the enrollment prompt, while a real
// channel bit-3 allow still shortens, and earns the prompt when the server
// enforces and the actor is unenrolled.
func TestChannelExpiration_ChannelScopeBit3IsBitwise(t *testing.T) {
	ts := setupTS(t)
	shorten := func(f scopeFixture, u testhelpers.TestUser) (int, string) {
		return scopeSend(ts, http.MethodPatch, f.patchPath+"/expiration", shortenBody(""), u)
	}
	legacyMember := func(t *testing.T, f scopeFixture) testhelpers.TestUser {
		t.Helper()
		legacy := ts.CreateTestUser(t, "exp-legacy"+uuid.NewString()[:6])
		ts.AddMemberToServer(t, f.serverID, legacy.ID, roleMember)
		ts.CreateLegacyChannelOverride(t, f.channelID, "user", legacy.ID, int64(rbac.PermAdministrator), 0)
		return legacy
	}

	t.Run("legacy channel bit 62 without bit 3 is refused, server not enforcing", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		code, body := shorten(f, legacyMember(t, f))
		scopeAssertForbidden(t, code, body, "a legacy bit 62 is not bit 3")
		assertChanGateNothingWritten(t, ts.DB, f.chanGateFixture)
	})
	t.Run("legacy channel bit 62 gets the generic 403, server enforcing and actor unenrolled", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)
		code, body := shorten(f, legacyMember(t, f))
		scopeAssertForbidden(t, code, body, "no mfa_enrollment_required for a legacy bit 62")
		assertChanGateNothingWritten(t, ts.DB, f.chanGateFixture)
	})
	t.Run("a channel bit-3 allow shortens", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		code, body := shorten(f, f.allowOnly)
		require.Equal(t, http.StatusOK, code, body)
		assert.Equal(t, int64(3600), chanGateWindow(t, ts.DB, f.channelID))
	})
	t.Run("a channel bit-3 allow earns the enrollment prompt, server enforcing and actor unenrolled", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)
		code, body := shorten(f, f.allowOnly)
		require.Equal(t, http.StatusForbidden, code, body)
		assert.JSONEq(t, chanGateBodyEnrollment, body, "enrolling lifts a real channel bit-3 allow")
		assertChanGateNothingWritten(t, ts.DB, f.chanGateFixture)
	})
}

// scopeServerChannelState is every channel and category of the server, with
// the columns the server-scope routes write.
func scopeServerChannelState(t *testing.T, ts *testhelpers.TestServer, serverID string) string {
	t.Helper()
	var state string
	require.NoError(t, ts.DB.QueryRow(`
		SELECT COALESCE((SELECT string_agg(id::text || ':' || name || ':' || position::text || ':' || COALESCE(group_id::text, ''), ',' ORDER BY id)
			FROM channels WHERE server_id = $1), '')
		|| '|' ||
		COALESCE((SELECT string_agg(id::text || ':' || name || ':' || position::text, ',' ORDER BY id)
			FROM channel_groups WHERE server_id = $1), '')`, serverID).Scan(&state))
	return state
}

// The server-scope channel routes keep server-scope Manage Channels (#452
// §11): an actor whose only grant is a channel bit-3 allow is refused on
// create channel, reorder and every category route with that route's
// existing 403 body, and no channel or category changes.
func TestServerScopeChannelRoutes_ChannelBit3AllowRefused(t *testing.T) {
	ts := setupTS(t)
	f := newScopeFixture(t, ts)
	groupPath := pathServersPrefix + f.serverID + "/channel-groups"
	routes := []struct {
		name, method, path string
		body               any
	}{
		{"create channel", http.MethodPost, pathChannels, ts.WithWrappedKeyVersions(t, map[string]any{
			"server_id": f.serverID, "name": "scope-new", "type": "text",
			"wrapped_keys": map[string]string{f.allowOnly.ID: testhelpers.ValidCiphertext()},
		})},
		{"reorder channels", http.MethodPut, reorderPath(f.serverID), map[string]any{
			"channels": []map[string]any{{"channel_id": f.channelID, "position": 99}},
		}},
		{"create category", http.MethodPost, groupPath, map[string]any{"name": "scope-new-category"}},
		{"update category", http.MethodPatch, groupPath + "/" + f.groupA, map[string]any{"name": "scope-renamed"}},
		{"delete category", http.MethodDelete, groupPath + "/" + f.groupA, nil},
	}
	before := scopeServerChannelState(t, ts, f.serverID)
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			code, body := scopeSend(ts, route.method, route.path, route.body, f.allowOnly)
			scopeAssertForbidden(t, code, body, route.name)
			assert.Equal(t, before, scopeServerChannelState(t, ts, f.serverID), "%s: nothing changes", route.name)
		})
	}
}

// scopeMFAReadFragment is in every policy-P1 enrollment read (stepup's
// inlineMFAMethodsSQL), the statement MaskFor issues on every uncached resolve.
const scopeMFAReadFragment = "FROM user_mfa_webauthn WHERE user_id = $1"

// The bit-3 refusal probe (enrollmentCouldGrantManageChannels) resolves raw
// permissions without the MFA mask, so a member with no bit 3 anywhere is
// refused by the same statements whether or not the server enforces MFA: no
// enrollment read at all once the permissions are cached, on PATCH and DELETE.
// Kills: the probe resolving through ChannelPermissionsWithCandidate, whose
// MaskFor reads enrollment on every server.
func TestManageChannelsRefusal_RawBit3Probe_NoEnrollmentReadWithOrWithoutMFAEnforcement(t *testing.T) {
	hook, hookedDB := stmthook.Open(t)
	ts := testhelpers.SetupTestServerWithRouterDB(t, hookedDB)

	bodies := map[string]string{}
	for _, enforcing := range []bool{false, true} {
		f := newScopeFixture(t, ts)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, enforcing)
		// Seeded generations let the warm-up's resolve publish (#3453
		// seed-and-skip), so the masked pool check then reads Redis.
		testhelpers.SeedPermissionGenerations(t, ts.Redis, f.serverID, f.plain.ID)
		for _, method := range []string{http.MethodPatch, http.MethodDelete} {
			what := fmt.Sprintf("%s, enforcing=%v", method, enforcing)
			var body any
			if method == http.MethodPatch {
				body = scopeRename("probe-rename")
			}
			code, warm := scopeSend(ts, method, f.patchPath, body, f.plain)
			scopeAssertForbidden(t, code, warm, what+": warm the permission cache")

			hook.ArmArg([]string{scopeMFAReadFragment}, f.plain.ID, nil, nil)
			code, refused := scopeSend(ts, method, f.patchPath, body, f.plain)
			reads, _ := hook.Report()
			scopeAssertForbidden(t, code, refused, what)
			assert.Zero(t, reads, "%s: the refusal reads no enrollment", what)
			if prior, ok := bodies[method]; ok {
				assert.Equal(t, prior, refused, "%s: identical with and without enforcement", method)
			}
			bodies[method] = refused
		}
		assert.Equal(t, "gated", scopeChannelName(t, ts, f.channelID), "nothing written")
	}
}
