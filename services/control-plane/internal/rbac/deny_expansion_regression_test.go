package rbac

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExpandAnyRankDeny_ParentBits(t *testing.T) {
	assert.Equal(t,
		PermMuteMembers|PermMuteMembersAnyRank|PermMoveMembers|PermMoveMembersAnyRank,
		expandAnyRankDeny(PermMuteMembers|PermMoveMembers),
	)
	assert.Equal(t, PermDeafenMembersAnyRank, expandAnyRankDeny(PermDeafenMembersAnyRank))
}

func TestChannelOverrides_ParentDenyRequiresExplicitLaterRegrant(t *testing.T) {
	base := PermMoveMembers | PermMoveMembersAnyRank
	t.Run("parent deny clears its child", func(t *testing.T) {
		got := (channelOverrides{roleDeny: PermMoveMembers}).apply(base)
		assert.Zero(t, got&(PermMoveMembers|PermMoveMembersAnyRank))
	})
	t.Run("later parent allow does not restore the child", func(t *testing.T) {
		got := (channelOverrides{roleDeny: PermMoveMembers, userAllow: PermMoveMembers}).apply(base)
		assert.Equal(t, PermMoveMembers, got&(PermMoveMembers|PermMoveMembersAnyRank))
	})
	t.Run("later explicit child allow restores the child", func(t *testing.T) {
		got := (channelOverrides{roleDeny: PermMoveMembers, userAllow: PermMoveMembers | PermMoveMembersAnyRank}).apply(base)
		assert.Equal(t, PermMoveMembers|PermMoveMembersAnyRank, got&(PermMoveMembers|PermMoveMembersAnyRank))
	})
}

func TestEffectiveRoleValues_ParentDenyClearsAnyRank(t *testing.T) {
	_, with, ignored := effectiveRoleValues(PermMoveMembers|PermMoveMembersAnyRank, 0, PermMoveMembers, vset)
	assert.False(t, ignored)
	assert.Zero(t, with&(PermMoveMembers|PermMoveMembersAnyRank))
}

func TestRoleChannelConferralsHeld_InactiveFlagDependsOnDelegation(t *testing.T) {
	conferrals := []roleChannelConferral{{channelID: "voice-channel", bits: PermMoveMembers, inactive: PermMoveMembersAnyRank}}
	held := map[string]Permission{"voice-channel": PermMoveMembers}
	t.Run("owner or role administrator uses live grants", func(t *testing.T) {
		require.NoError(t, roleChannelConferralsHeld(conferrals, held, false))
	})
	t.Run("delegated assigner must hold the inactive flag", func(t *testing.T) {
		assert.True(t, errors.Is(roleChannelConferralsHeld(conferrals, held, true), errEscalationDenied))
	})
	t.Run("delegated assigner may confer a held inactive flag", func(t *testing.T) {
		require.NoError(t, roleChannelConferralsHeld(conferrals, map[string]Permission{"voice-channel": PermMoveMembers | PermMoveMembersAnyRank}, true))
	})
}

func TestParseCachedValue_ParentDenyVersionBoundary(t *testing.T) {
	_, _, oldOK := parseCachedValue("2|1048576|old-user|old-server")
	assert.False(t, oldOK, "v2 can retain a denied any-rank bit")
	got, tags, currentOK := parseCachedValue("3|1048576|user-generation|server-generation")
	assert.True(t, currentOK)
	assert.Equal(t, PermMoveMembers, got)
	assert.Equal(t, GenTags{User: "user-generation", Server: "server-generation"}, tags)
}

func TestVoiceAnyRankCapability_OnlyOverrideListsAdvertiseIt(t *testing.T) {
	assert.Equal(t, map[string]bool{
		"channel_scoped_management": true,
	}, channelScopedManagementCapability())

	assert.Equal(t, map[string]bool{
		"channel_scoped_management": true,
		"effective_permissions":     true,
		"voice_any_rank":            true,
	}, overrideListCapabilities())
}
