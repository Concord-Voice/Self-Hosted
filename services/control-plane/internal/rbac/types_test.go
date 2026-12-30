package rbac

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPermissionHasBasic(t *testing.T) {
	perms := PermViewTextChannels | PermSendMessages

	assert.True(t, perms.Has(PermViewTextChannels))
	assert.True(t, perms.Has(PermSendMessages))
	assert.False(t, perms.Has(PermManageChannels))
	assert.False(t, perms.Has(PermKick))
}

func TestPermissionHasAdministratorBypass(t *testing.T) {
	perms := PermAdministrator // Only admin bit set

	// Administrator should bypass all permission checks
	assert.True(t, perms.Has(PermViewTextChannels))
	assert.True(t, perms.Has(PermViewVoiceChannels))
	assert.True(t, perms.Has(PermSendMessages))
	assert.True(t, perms.Has(PermManageServer))
	assert.True(t, perms.Has(PermBan))
	assert.True(t, perms.Has(PermManageCryptoRotation))
	assert.True(t, perms.Has(PermTimeoutMembers))
}

func TestPermissionAdd(t *testing.T) {
	perms := PermViewTextChannels
	perms = perms.Add(PermSendMessages)

	assert.True(t, perms.Has(PermViewTextChannels))
	assert.True(t, perms.Has(PermSendMessages))
	assert.False(t, perms.Has(PermManageChannels))
}

func TestPermissionRemove(t *testing.T) {
	perms := PermViewTextChannels | PermSendMessages | PermManageChannels
	perms = perms.Remove(PermManageChannels)

	assert.True(t, perms.Has(PermViewTextChannels))
	assert.True(t, perms.Has(PermSendMessages))
	assert.False(t, perms.Has(PermManageChannels))
}

func TestPermissionAddIdempotent(t *testing.T) {
	perms := PermViewTextChannels
	perms = perms.Add(PermViewTextChannels) // Adding same perm again

	assert.Equal(t, PermViewTextChannels, perms)
}

func TestBasePermissionsContainsExpected(t *testing.T) {
	// BasePermissions should include all default member permissions
	assert.True(t, BasePermissions.Has(PermViewTextChannels))
	assert.True(t, BasePermissions.Has(PermViewVoiceChannels))
	assert.True(t, BasePermissions.Has(PermSendMessages))
	assert.True(t, BasePermissions.Has(PermReadMessageHistory))
	assert.True(t, BasePermissions.Has(PermManageOwnMessages))
	assert.True(t, BasePermissions.Has(PermPinMessages))
	assert.True(t, BasePermissions.Has(PermJoinVoice))
	assert.True(t, BasePermissions.Has(PermSpeak))
	assert.True(t, BasePermissions.Has(PermScreenShare))
	assert.True(t, BasePermissions.Has(PermVideo))
	assert.True(t, BasePermissions.Has(PermAttachFiles))
	assert.True(t, BasePermissions.Has(PermUseExternalEmoji))
	assert.True(t, BasePermissions.Has(PermMentionRoles))
	assert.True(t, BasePermissions.Has(PermMentionUsers))

	// BasePermissions should NOT include moderation/admin permissions
	assert.False(t, BasePermissions.Has(PermManageChannels))
	assert.False(t, BasePermissions.Has(PermManageRoles))
	assert.False(t, BasePermissions.Has(PermKick))
	assert.False(t, BasePermissions.Has(PermBan))
	assert.False(t, BasePermissions.Has(PermManageServer))
	assert.False(t, BasePermissions.Has(PermMentionEveryone))
	assert.False(t, BasePermissions.Has(PermManageDevResources))
	assert.False(t, BasePermissions.Has(PermTimeoutMembers))
}

func TestModeratorPermissionsExtendsBase(t *testing.T) {
	// Moderator should have all base permissions
	assert.True(t, ModeratorPermissions.Has(PermViewTextChannels))
	assert.True(t, ModeratorPermissions.Has(PermViewVoiceChannels))
	assert.True(t, ModeratorPermissions.Has(PermSendMessages))

	// Plus moderation permissions
	assert.True(t, ModeratorPermissions.Has(PermManageAllMessages))
	assert.True(t, ModeratorPermissions.Has(PermKick))
	assert.True(t, ModeratorPermissions.Has(PermMuteMembers))
	assert.True(t, ModeratorPermissions.Has(PermTimeoutMembers))
}

func TestAdminPermissionsExtendsModerator(t *testing.T) {
	assert.True(t, AdminPermissions.Has(PermManageChannels))
	assert.True(t, AdminPermissions.Has(PermManageRoles))
	assert.True(t, AdminPermissions.Has(PermBan))
	assert.True(t, AdminPermissions.Has(PermViewAuditLog))
	assert.True(t, AdminPermissions.Has(PermManageDevResources))
}

func TestOwnerPermissionsExtendsAdmin(t *testing.T) {
	assert.True(t, OwnerPermissions.Has(PermManageServer))
	assert.True(t, OwnerPermissions.Has(PermManageCryptoRotation))

	// Owner does NOT get PermAdministrator (explicit design decision)
	// Check the bit directly rather than via Has() which has admin-bypass logic
	assert.Equal(t, Permission(0), OwnerPermissions&PermAdministrator, "OwnerPermissions must not contain PermAdministrator bit")
}

func TestPermissionNamesAllMapped(t *testing.T) {
	// Every defined permission constant should have a name entry
	allPerms := []Permission{
		PermManageServer, PermManageRoles, PermManageRolesAssign, PermManageChannels,
		PermManageCryptoRotation, PermViewAuditLog, PermInvite, PermKick, PermBan,
		PermViewTextChannels, PermViewVoiceChannels, PermSendMessages, PermReadMessageHistory, PermManageOwnMessages,
		PermManageAllMessages, PermPinMessages, PermJoinVoice, PermSpeak, PermMuteMembers, PermDeafenMembers,
		PermMoveMembers, PermScreenShare, PermAttachFiles, PermUseExternalEmoji,
		PermMentionEveryone, PermMentionRoles, PermMentionUsers, PermManageDevResources, PermVideo, PermTimeoutMembers,
		PermManageSubscription, PermInitiateAfterburnerBoost, PermViewMemberActivity, PermAdministrator,
	}

	for _, perm := range allPerms {
		name, exists := PermissionNames[perm]
		assert.True(t, exists, "Permission %d should have a name mapping", perm)
		assert.NotEmpty(t, name, "Permission %d name should not be empty", perm)
	}
}

func TestPermissionNoBitOverlap(t *testing.T) {
	// Verify no two permissions share the same bit
	allPerms := []Permission{
		PermManageServer, PermManageRoles, PermManageRolesAssign, PermManageChannels,
		PermManageCryptoRotation, PermViewAuditLog, PermInvite, PermKick, PermBan,
		PermViewTextChannels, PermViewVoiceChannels, PermSendMessages, PermReadMessageHistory, PermManageOwnMessages,
		PermManageAllMessages, PermPinMessages, PermJoinVoice, PermSpeak, PermMuteMembers, PermDeafenMembers,
		PermMoveMembers, PermScreenShare, PermAttachFiles, PermUseExternalEmoji,
		PermMentionEveryone, PermMentionRoles, PermMentionUsers, PermManageDevResources, PermVideo, PermTimeoutMembers,
		PermManageSubscription, PermInitiateAfterburnerBoost, PermViewMemberActivity, PermAdministrator,
	}

	for i := 0; i < len(allPerms); i++ {
		for j := i + 1; j < len(allPerms); j++ {
			assert.Equal(t, Permission(0), allPerms[i]&allPerms[j],
				"Permissions %d and %d should not share bits", allPerms[i], allPerms[j])
		}
	}
}

// The catalog literals below are hand-derived from the bit table in types.go,
// never computed from the sets under test, so a wrong constant cannot agree with
// its own expectation (#452).
func TestChannelOverridablePermissions_PinsCatalog(t *testing.T) {
	assert.Equal(t, Permission(0xE5D7FFE08), ChannelOverridablePermissions, "C")
	assert.Equal(t, Permission(0x70228001F7), ServerOnlyPermissions, "S")
	assert.Zero(t, ChannelOverridablePermissions&ServerOnlyPermissions, "C and S are disjoint")

	// Every named permission except bit 62 is in exactly one of C and S, so a new
	// Perm* with no catalog decision fails here.
	var named Permission
	for p := range PermissionNames {
		if p == PermAdministrator {
			continue
		}
		inC := ChannelOverridablePermissions&p != 0
		inS := ServerOnlyPermissions&p != 0
		assert.True(t, inC != inS, "%s (%#x) must be in exactly one of C and S", PermissionNames[p], int64(p))
		named |= p
	}
	assert.Equal(t, ConcretePermissions, ChannelOverridablePermissions|ServerOnlyPermissions, "C|S == concrete")
	assert.Equal(t, ConcretePermissions, named, "the named permissions are exactly the concrete set")
	assert.Zero(t, (ChannelOverridablePermissions|ServerOnlyPermissions)&PermAdministrator, "bit 62 is in neither")
}

func TestChannelTypeCatalogs_PinLiterals(t *testing.T) {
	assert.Equal(t, Permission(0x4D40FC08), TextChannelOverridablePermissions, "C_text")
	assert.Equal(t, Permission(0xE5D7FFA08), VoiceChannelOverridablePermissions, "C_voice")
	assert.Equal(t, Permission(0xE5D7FFE08), ChannelOverridablePermissions, "C")
	assert.Equal(t, ChannelOverridablePermissions, TextChannelOverridablePermissions|VoiceChannelOverridablePermissions)
	assert.Equal(t, Permission(0xE103F0200),
		VoiceChannelOverridablePermissions&^TextChannelOverridablePermissions, "voice-only bits 9, 16-21, 28, 33-35")
	assert.Equal(t, Permission(0x400), TextChannelOverridablePermissions&^VoiceChannelOverridablePermissions, "text-only is exactly bit 10")

	// Bit 30 is a catalog bit on both types and on the union.
	assert.Equal(t, Permission(0xE5D7FFE08), ChannelOverridablePermissions)
	assert.Equal(t, PermManageChannelPermissions, ChannelOverridablePermissions&PermManageChannelPermissions)
	assert.Equal(t, PermManageChannelPermissions, TextChannelOverridablePermissions&PermManageChannelPermissions)
	assert.Equal(t, PermManageChannelPermissions, VoiceChannelOverridablePermissions&PermManageChannelPermissions)

	assert.Equal(t, Permission(1<<30), PermManageChannelPermissions)
	assert.Equal(t, "manage_channel_permissions", PermissionNames[PermManageChannelPermissions])
	assert.Equal(t, Permission(0x304200419B), DangerousPermissions)
	assert.Equal(t, Permission(0x7E7FFFFFFF), ConcretePermissions)
	assert.Equal(t, Permission(0x7E7FFFFFFF), OwnerPermissions)

	assert.Equal(t, VoiceChannelOverridablePermissions, OverridablePermissionsForChannelType("voice"))
	for _, ct := range []string{"text", "bulletin", "", "unknown"} {
		assert.Equal(t, TextChannelOverridablePermissions, OverridablePermissionsForChannelType(ct), "type %q fails closed to C_text", ct)
	}
}

func TestCanManageServerSubscriptionSetup(t *testing.T) {
	assert.True(t, CanManageServerSubscriptionSetup(true, false, 0))
	assert.True(t, CanManageServerSubscriptionSetup(true, true, 0))
	assert.False(t, CanManageServerSubscriptionSetup(false, false, PermManageSubscription))
	assert.False(t, CanManageServerSubscriptionSetup(false, false, PermAdministrator))
	assert.False(t, CanManageServerSubscriptionSetup(false, true, 0))
	assert.True(t, CanManageServerSubscriptionSetup(false, true, PermManageSubscription))
	assert.True(t, CanManageServerSubscriptionSetup(false, true, PermAdministrator))
}

func TestCanInitiateAfterburner(t *testing.T) {
	assert.False(t, CanInitiateAfterburner(true, false, PermAdministrator))
	assert.False(t, CanInitiateAfterburner(false, false, PermInitiateAfterburnerBoost))
	assert.True(t, CanInitiateAfterburner(true, true, 0))
	assert.False(t, CanInitiateAfterburner(false, true, 0))
	assert.True(t, CanInitiateAfterburner(false, true, PermInitiateAfterburnerBoost))
	assert.True(t, CanInitiateAfterburner(false, true, PermAdministrator))
}
