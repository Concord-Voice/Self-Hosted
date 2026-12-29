package rbac_test

import (
	"context"
	"slices"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChannelPermParity_AllTypesAndUnknownFailClosed(t *testing.T) {
	resolver, ts := setupResolver(t)
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "cp_owner")
	admin := ts.CreateTestUser(t, "cp_admin")
	viewer := ts.CreateTestUser(t, "cp_viewer")
	viewOnly := ts.CreateTestUser(t, "cp_view_only")
	historyOnly := ts.CreateTestUser(t, "cp_hist_only")
	nonMember := ts.CreateTestUser(t, "cp_non_member")

	serverID := ts.CreateTestServer(t, owner.ID, "ChannelPerm Parity Server")
	ts.AddMemberToServer(t, serverID, admin.ID, "member")
	ts.AddMemberToServer(t, serverID, viewer.ID, "member")
	ts.AddMemberToServer(t, serverID, viewOnly.ID, "member")
	ts.AddMemberToServer(t, serverID, historyOnly.ID, "member")

	adminRoleID := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO roles (id, server_id, name, permissions, is_default) VALUES ($1, $2, 'cp-admin', $3, FALSE)`,
		adminRoleID, serverID, int64(rbac.PermAdministrator))
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`,
		serverID, admin.ID, adminRoleID)
	require.NoError(t, err)

	memberRoleID := uuid.NewString()
	_, err = ts.DB.Exec(`INSERT INTO roles (id, server_id, name, permissions, is_default) VALUES ($1, $2, 'cp-member', $3, FALSE)`,
		memberRoleID, serverID, int64(rbac.PermViewTextChannels|rbac.PermViewVoiceChannels|rbac.PermReadMessageHistory))
	require.NoError(t, err)
	for _, u := range []string{viewer.ID, viewOnly.ID, historyOnly.ID} {
		_, err = ts.DB.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`,
			serverID, u, memberRoleID)
		require.NoError(t, err)
	}

	textID := ts.CreateTestChannel(t, serverID, "cp-text")
	bulletinID := uuid.NewString()
	_, err = ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'cp-bulletin', 'bulletin')`, bulletinID, serverID)
	require.NoError(t, err)
	voiceID := uuid.NewString()
	_, err = ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'cp-voice', 'voice')`, voiceID, serverID)
	require.NoError(t, err)
	linkedChatID := createLinkedTextChannel(t, ts, serverID, voiceID, "cp-voice-chat")
	stageID := uuid.NewString()
	_, err = ts.DB.Exec(`INSERT INTO channels (id, server_id, name, type) VALUES ($1, $2, 'cp-stage', 'stage')`, stageID, serverID)
	require.NoError(t, err)

	// viewOnly has VIEW but no ReadMessageHistory on each authority channel.
	// historyOnly has ReadMessageHistory but no VIEW on each authority channel.
	for _, tc := range []struct {
		chID    string
		viewBit rbac.Permission
	}{
		{textID, rbac.PermViewTextChannels},
		{bulletinID, rbac.PermViewTextChannels},
		{voiceID, rbac.PermViewVoiceChannels},
	} {
		ts.CreateChannelOverride(t, tc.chID, "user", viewOnly.ID, 0, int64(rbac.PermReadMessageHistory))
		ts.CreateChannelOverride(t, tc.chID, "user", historyOnly.ID, 0, int64(tc.viewBit))
	}

	candidates := []string{owner.ID, admin.ID, viewer.ID, viewOnly.ID, historyOnly.ID, nonMember.ID}
	allChannels := []string{textID, bulletinID, voiceID, linkedChatID, stageID}

	visibleMap, err := resolver.VisibleChannelIDsForUsersFresh(ctx, serverID, candidates, allChannels)
	require.NoError(t, err)

	for _, ch := range []struct {
		id, typ string
	}{
		{textID, "text"},
		{bulletinID, "bulletin"},
		{voiceID, "voice"},
		{linkedChatID, "text"},
		{stageID, "stage"},
	} {
		viewers, err := resolver.FilterVisibleUserIDsForChannelFresh(ctx, serverID, ch.id, candidates)
		require.NoError(t, err)
		allViewers, err := channelperm.AllViewers(ctx, ts.DB, serverID, ch.id)
		require.NoError(t, err)
		readers, err := resolver.FilterReadableUserIDsForChannelFresh(ctx, serverID, ch.id, candidates)
		require.NoError(t, err)

		assert.ElementsMatch(t, viewers, allViewers, "AllViewers must match FilterVisibleUserIDsForChannelFresh for %s", ch.typ)

		for _, u := range []string{owner.ID, admin.ID, viewer.ID, viewOnly.ID, historyOnly.ID} {
			perms, err := resolver.GetEffectivePermissions(ctx, serverID, u, ch.id)
			require.NoError(t, err)
			wantView := rbac.CanViewChannel(perms, ch.typ)
			wantRead := rbac.CanReadChannelContent(perms, ch.typ)

			assert.Equal(t, wantView, slices.Contains(viewers, u), "FilterUsers view parity for user=%s type=%s", u, ch.typ)
			assert.Equal(t, wantView, slices.Contains(visibleMap[u], ch.id), "VisibleChannels parity for user=%s type=%s", u, ch.typ)
			assert.Equal(t, wantRead, slices.Contains(readers, u), "FilterUsers read parity for user=%s type=%s", u, ch.typ)
		}

		assert.NotContains(t, viewers, nonMember.ID)
		assert.NotContains(t, readers, nonMember.ID)
		assert.Empty(t, visibleMap[nonMember.ID])
	}

	// Unknown channel type fails closed for owner and admin everywhere.
	stageViewers, err := resolver.FilterVisibleUserIDsForChannelFresh(ctx, serverID, stageID, candidates)
	require.NoError(t, err)
	assert.Empty(t, stageViewers)
	assert.NotContains(t, visibleMap[owner.ID], stageID)
	assert.NotContains(t, visibleMap[admin.ID], stageID)

	ownerList, err := resolver.GetVisibleChannelIDs(ctx, serverID, owner.ID)
	require.NoError(t, err)
	assert.NotContains(t, ownerList, stageID)
	assert.Contains(t, ownerList, textID)
	assert.Contains(t, ownerList, voiceID)
	assert.Contains(t, ownerList, linkedChatID)

	allOwnerList, err := resolver.GetAllVisibleChannelIDs(ctx, owner.ID)
	require.NoError(t, err)
	assert.NotContains(t, allOwnerList, stageID)

	// Linked chat follows voice channel deny.
	assert.NotContains(t, visibleMap[historyOnly.ID], linkedChatID)
	assert.Contains(t, visibleMap[viewOnly.ID], linkedChatID)
}

func TestFilterUsers_RequiredMaskIsAllOf(t *testing.T) {
	_, ts := setupResolver(t)
	ctx := context.Background()

	owner := ts.CreateTestUser(t, "mask_owner")
	member := ts.CreateTestUser(t, "mask_member")
	serverID := ts.CreateTestServer(t, owner.ID, "Mask Server")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	roleID := uuid.NewString()
	_, err := ts.DB.Exec(`INSERT INTO roles (id, server_id, name, permissions, is_default) VALUES ($1, $2, 'mask-member', $3, FALSE)`,
		roleID, serverID, int64(rbac.PermViewTextChannels|rbac.PermReadMessageHistory))
	require.NoError(t, err)
	_, err = ts.DB.Exec(`INSERT INTO member_roles (server_id, user_id, role_id) VALUES ($1, $2, $3)`,
		serverID, member.ID, roleID)
	require.NoError(t, err)
	channelID := ts.CreateTestChannel(t, serverID, "mask-ch")
	ts.CreateChannelOverride(t, channelID, "user", member.ID, 0, int64(rbac.PermViewTextChannels))

	readers, err := channelperm.FilterUsers(ctx, ts.DB, serverID, channelID, []string{member.ID}, channelperm.ReadMessageHistory)
	require.NoError(t, err)
	assert.Empty(t, readers, "member with ReadMessageHistory but VIEW denied must not match")

	emptyReaders, err := channelperm.FilterUsers(ctx, ts.DB, serverID, channelID, nil, 0)
	require.NoError(t, err)
	assert.Empty(t, emptyReaders)

	emptyMap, err := channelperm.VisibleChannels(ctx, ts.DB, serverID, nil, []string{channelID})
	require.NoError(t, err)
	assert.Empty(t, emptyMap)
}
