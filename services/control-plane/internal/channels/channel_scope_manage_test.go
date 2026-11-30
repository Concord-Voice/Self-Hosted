//go:build integration

package channels_test

// #452 PR 2 Task 2.10: UpdateChannel and DeleteChannel check Manage Channels
// (bit 3) per channel. A channel bit-3 allow renames or deletes that channel
// only; a group move also needs bit 3 at server scope; a channel deny blocks a
// server manager; and a legacy channel-override bit 62 is never bit 3.

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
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

	for _, u := range []testhelpers.TestUser{f.owner, admin} {
		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("bypass-"+u.ID[:6]), u)
		require.Equal(t, http.StatusOK, code, "a channel bit-3 deny does not bind the bypass: %s", body)
		code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("bypass-"+u.ID[:6], f.groupA), u)
		require.Equal(t, http.StatusOK, code, body)
		assert.Equal(t, f.groupA, scopeChannelGroup(t, ts, f.channelID))
	}
	code, body := scopeSend(ts, http.MethodDelete, f.patchPath, nil, admin)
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

	t.Run("unenrolled server-role holder gets the enrollment body, enrolled gets through", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		testhelpers.SetServerMFAEnforcement(t, ts.DB, f.serverID, true)

		code, body := scopeSend(ts, http.MethodPatch, f.patchPath, scopeMove("gated", f.groupA), f.mod)
		require.Equal(t, http.StatusForbidden, code, body)
		assert.JSONEq(t, chanGateBodyEnrollment, body, "both halves are liftable by enrolling")

		enrollChanGateWebAuthn(t, ts.DB, f.allowOnly.ID)
		code, body = scopeSend(ts, http.MethodPatch, f.patchPath, scopeRename("enrolled-rename"), f.allowOnly)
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

func TestDeleteVoice_RequiresBit3OnLinkedText(t *testing.T) {
	ts := setupTS(t)

	t.Run("bit 3 on the voice channel alone is refused and the rows stay", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		voiceID := insertScopeLinkedVoice(t, ts, f.serverID, f.otherChannelID)
		ts.CreateChannelOverride(t, voiceID, "user", f.allowOnly.ID, scopeBit3, 0)

		code, body := scopeSend(ts, http.MethodDelete, pathChannelsPrefix+voiceID, nil, f.allowOnly)
		scopeAssertForbidden(t, code, body, "the cascade also deletes the linked text channel")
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

	t.Run("bit 3 on both deletes both", func(t *testing.T) {
		f := newScopeFixture(t, ts)
		voiceID := insertScopeLinkedVoice(t, ts, f.serverID, f.channelID)
		ts.CreateChannelOverride(t, voiceID, "user", f.allowOnly.ID, scopeBit3, 0)

		code, body := scopeSend(ts, http.MethodDelete, pathChannelsPrefix+voiceID, nil, f.allowOnly)
		require.Equal(t, http.StatusOK, code, body)
		assert.False(t, chanGateChannelExists(t, ts.DB, voiceID))
		assert.False(t, chanGateChannelExists(t, ts.DB, f.channelID), "the linked text channel cascades")
		assert.True(t, chanGateChannelExists(t, ts.DB, f.otherChannelID))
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
