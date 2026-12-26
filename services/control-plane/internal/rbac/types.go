// Package rbac implements Role-Based Access Control (RBAC) and Server-Based Access Control (SBAC)
// for the Concord control plane. It provides a two-layer permission model:
//
// 1. RBAC (Server-wide roles): Users are assigned roles that grant base permissions across the server
// 2. SBAC (Channel-specific overrides): Channels can override role permissions for specific users/roles
//
// Permission Resolution Order:
// - Check if user has server membership (required for all operations)
// - Compute base permissions from all user's roles (OR'd together)
// - Apply channel-specific overrides (deny takes precedence over allow)
// - Cache result in Redis for 5 minutes
package rbac

import (
	"context"
	"fmt"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

// Permission represents a single permission bit in the bitfield
type Permission int64

// Server-level permissions (apply server-wide via roles)
const (
	// Administrative permissions
	PermManageServer         Permission = 1 << 0 // Edit server settings, icon, banner
	PermManageRoles          Permission = 1 << 1 // Create, edit, delete roles
	PermManageRolesAssign    Permission = 1 << 2 // Assign/unassign roles to members
	PermManageChannels       Permission = 1 << 3 // Create, edit, delete channels
	PermManageCryptoRotation Permission = 1 << 4 // Manually rotate E2EE keys (CSK)
	PermViewAuditLog         Permission = 1 << 5 // View permission audit log

	// Member management permissions
	PermInvite Permission = 1 << 6 // Create server invites
	PermKick   Permission = 1 << 7 // Remove members (temporary)
	PermBan    Permission = 1 << 8 // Ban members (prevents rejoin)

	// Channel permissions (can be overridden per-channel via SBAC).
	// Literal shifts keep standalone AST checks working; channelperm_alias_test.go
	// verifies parity with channelperm constants.
	PermViewTextChannels   Permission = 1 << 10 // See text and bulletin channels in the channel list
	PermViewVoiceChannels  Permission = 1 << 9  // See voice channels in the channel list
	PermSendMessages       Permission = 1 << 11 // Send text messages in channels
	PermReadMessageHistory Permission = 1 << 12 // Read past messages (vs. only seeing new ones)
	PermManageOwnMessages  Permission = 1 << 13 // Edit and delete own messages
	PermManageAllMessages  Permission = 1 << 14 // Delete any message and suppress embeds (moderation)
	PermPinMessages        Permission = 1 << 15 // Pin or unpin messages in channels

	// Voice permissions
	PermJoinVoice     Permission = 1 << 16 // Join voice channels
	PermSpeak         Permission = 1 << 17 // Transmit audio in voice channels
	PermMuteMembers   Permission = 1 << 18 // Server-mute other members
	PermDeafenMembers Permission = 1 << 19 // Server-deafen other members
	PermMoveMembers   Permission = 1 << 20 // Move members between voice channels
	PermScreenShare   Permission = 1 << 21 // Share screen in voice channels
	PermVideo         Permission = 1 << 28 // Enable camera/video in voice channels

	// Moderation permissions
	PermTimeoutMembers Permission = 1 << 29 // Temporarily bar members from sending messages and joining voice

	// Content permissions
	PermAttachFiles      Permission = 1 << 22 // Upload files and images in channels
	PermUseExternalEmoji Permission = 1 << 23 // Use emoji from other servers

	// Mention permissions
	PermMentionEveryone Permission = 1 << 24 // Use @all and @here mentions
	PermMentionRoles    Permission = 1 << 26 // Mention roles that are set as mentionable
	PermMentionUsers    Permission = 1 << 27 // Mention individual users with @username

	// Integration permissions
	PermManageDevResources Permission = 1 << 25 // Manage webhooks, API keys, and bot access

	// Override-management permissions
	PermManageChannelPermissions Permission = 1 << 30 // Edit permission overrides on channels and categories (#452)

	// Voice any-rank sub-permissions. Each extends its base
	// permission (bit 18, 19 or 20) to members of any rank, and takes effect
	// only while that base permission is on in the same row.
	PermMuteMembersAnyRank   Permission = 1 << 33 // Server-mute a member of any rank
	PermDeafenMembersAnyRank Permission = 1 << 34 // Server-deafen a member of any rank
	PermMoveMembersAnyRank   Permission = 1 << 35 // Move a member of any rank

	// Server subscription management
	PermManageSubscription       Permission = 1 << 36 // Manage server Mach-tier subscription setup
	PermInitiateAfterburnerBoost Permission = 1 << 37 // Initiate and cancel Afterburner crowd-funded boost pools
	// Member activity is aggregated at server scope and is never eligible for a
	// channel or category override. It is deliberately absent from every
	// automatic preset; owners and Administrators receive it, while other
	// members need an explicit role delegation.
	PermViewMemberActivity Permission = 1 << 38 // View aggregate visible-online and server activity dates

	// Administrator (superuser) - grants all permissions
	// Use bit 62 instead of 63 to avoid int64 overflow (bit 63 is sign bit)
	PermAdministrator Permission = 1 << 62
)

// CanViewChannel reports whether perms allows viewing a channel of channelType.
// Unknown channel types fail closed for owners and administrators as well.
func CanViewChannel(perms Permission, channelType string) bool {
	return channelperm.CanView(int64(perms), channelType)
}

// CanReadChannelContent reports whether perms allows reading content in a
// channel of channelType. Both VIEW and ReadMessageHistory are required.
func CanReadChannelContent(perms Permission, channelType string) bool {
	return channelperm.CanReadContent(int64(perms), channelType)
}

// ViewPermissionForChannelType maps a known channel type to the view
// permission bit that gates it. Unknown types return (0, false) and callers
// must fail closed.
func ViewPermissionForChannelType(channelType string) (Permission, bool) {
	bit, ok := channelperm.ViewBit(channelType)
	if !ok {
		return 0, false
	}
	return Permission(bit), true
}

// AnyRankPermissions (S) is the three voice any-rank sub-permissions, bits
// 33-35. S sits in ConcretePermissions, OwnerPermissions and
// VoiceChannelOverridablePermissions, and never in C_text,
// DangerousPermissions or a preset, so using a sub-bit is never masked.
const AnyRankPermissions = PermMuteMembersAnyRank | PermDeafenMembersAnyRank | PermMoveMembersAnyRank

// BasePermissions defines the minimal permissions for the @all default role
// These are granted to all server members by default
var BasePermissions = PermViewTextChannels | PermViewVoiceChannels | PermSendMessages | PermReadMessageHistory |
	PermManageOwnMessages | PermPinMessages | PermJoinVoice | PermSpeak | PermScreenShare |
	PermAttachFiles | PermUseExternalEmoji | PermMentionRoles | PermMentionUsers | PermVideo

// ModeratorPermissions extends base permissions with moderation capabilities
var ModeratorPermissions = BasePermissions | PermManageAllMessages | PermKick |
	PermMuteMembers | PermDeafenMembers | PermMoveMembers | PermTimeoutMembers

// AdminPermissions extends moderator permissions with administrative capabilities
var AdminPermissions = ModeratorPermissions | PermManageChannels | PermManageRoles |
	PermManageRolesAssign | PermInvite | PermBan | PermViewAuditLog | PermManageDevResources |
	PermManageChannelPermissions

// OwnerPermissions grants all non-administrator permissions plus server management
// Owner does NOT get PermAdministrator by default (explicit security decision).
// It holds the voice any-rank sub-permissions, which no preset does.
var OwnerPermissions = AdminPermissions | PermManageServer | PermManageCryptoRotation | PermMentionEveryone |
	AnyRankPermissions | PermManageSubscription | PermInitiateAfterburnerBoost | PermViewMemberActivity

// DangerousPermissions is the set an enforcing server withholds from a member
// with no inline MFA factor (#3453). Bits 0, 1, 3, 4, 7, 8, 14, 25, 30, 36 and 37.
// ManageRolesAssign is deliberately absent (D6), as are the reversible voice
// moderation bits, Invite, ViewAuditLog and MentionEveryone (spec §4, Q6).
const DangerousPermissions = PermManageServer | PermManageRoles | PermManageChannels |
	PermManageCryptoRotation | PermKick | PermBan | PermManageAllMessages | PermManageDevResources |
	PermManageChannelPermissions | PermManageSubscription | PermInitiateAfterburnerBoost

// DefinedPermissions is every bit a role may store. A role write carrying any
// other bit is refused, so no role can hold a bit before it gains a meaning.
// Migration 000231 stripped every other bit from existing roles, and 000236
// repeats that strip for a database that ran 000231's first version, which had
// none (keeping bit 36 there). A migration that names a new bit needs no strip
// while this holds.
const DefinedPermissions = ConcretePermissions | PermAdministrator

// hasUndefinedPermissionBits reports whether p sets a bit outside DefinedPermissions.
func hasUndefinedPermissionBits(p int64) bool {
	return Permission(p)&^DefinedPermissions != 0
}

// ConcretePermissions is every NAMED permission except PermAdministrator: what
// bit 62 means once it is expanded into real bits. It is a const rather than a
// value derived from PermissionNames because that map is a mutable var, and a
// new Perm* forgotten here must fail a pin test, not shift silently at runtime.
const ConcretePermissions = PermManageServer | PermManageRoles | PermManageRolesAssign |
	PermManageChannels | PermManageCryptoRotation | PermViewAuditLog | PermInvite | PermKick |
	PermBan | PermViewVoiceChannels | PermViewTextChannels | PermSendMessages |
	PermReadMessageHistory | PermManageOwnMessages | PermManageAllMessages | PermPinMessages |
	PermJoinVoice | PermSpeak | PermMuteMembers | PermDeafenMembers | PermMoveMembers |
	PermScreenShare | PermAttachFiles | PermUseExternalEmoji | PermMentionEveryone |
	PermManageDevResources | PermMentionRoles | PermMentionUsers | PermVideo | PermTimeoutMembers |
	PermManageChannelPermissions | PermMuteMembersAnyRank | PermDeafenMembersAnyRank | PermMoveMembersAnyRank |
	PermManageSubscription | PermInitiateAfterburnerBoost | PermViewMemberActivity

// TextChannelOverridablePermissions (C_text) is the set a permission override
// on a text or bulletin channel may carry (#452, D-M11): bits 3, 10-15, 22,
// 24, 26, 27 and 30. It is an explicit literal set, not derived, so a new
// Perm* must be placed in a catalog by hand and a pin test catches an omission.
const TextChannelOverridablePermissions = PermManageChannels | PermViewTextChannels |
	PermSendMessages | PermReadMessageHistory | PermManageOwnMessages | PermManageAllMessages |
	PermPinMessages | PermAttachFiles | PermMentionEveryone | PermMentionRoles | PermMentionUsers |
	PermManageChannelPermissions

// VoiceChannelOverridablePermissions (C_voice) is the set a permission override
// on a voice channel may carry (#452, D-M11, D-M12): C_text minus bit 10, plus
// the voice-only bits 9, 16-21, 28 and 33-35 (the any-rank sub-permissions).
// A voice channel accepts the other text bits because it carries
// an embedded text chat. Bit 10 (View Text Channels) is excluded because a
// voice channel's visibility is bit 9, so bit 10 is inert there. C_voice does
// not contain C_text: bit 10 is text-only. The voice-only set is
// C_voice &^ C_text and is never kept as its own literal.
const VoiceChannelOverridablePermissions = (TextChannelOverridablePermissions &^ PermViewTextChannels) |
	PermViewVoiceChannels | PermJoinVoice | PermSpeak | PermMuteMembers | PermDeafenMembers |
	PermMoveMembers | PermScreenShare | PermVideo | AnyRankPermissions

// ChannelOverridablePermissions (C) is C_text | C_voice, neither containing the
// other: what a category override may carry, and what the database CHECK on the
// override tables admits (#452). Bit 62 is in no catalog set.
const ChannelOverridablePermissions = TextChannelOverridablePermissions |
	VoiceChannelOverridablePermissions

// VoiceOnlyChannelPermissions are the voice bits with no meaning in a text
// channel: bits 9, 16-21, 28 and the any-rank sub-permissions 33-35,
// 0xE103F0200. A voice channel's linked chat never carries them (#467). It is
// derived from the two catalogs, so a voice bit added to C_voice later is
// dropped from the chat without another edit.
const VoiceOnlyChannelPermissions = VoiceChannelOverridablePermissions &^ TextChannelOverridablePermissions

// ServerOnlyPermissions is every concrete permission that only means something
// at server scope, so no override may carry it (#452): bits 0, 1, 2, 4-8, 23,
// 25, 29, 36-38. With ChannelOverridablePermissions it partitions
// ConcretePermissions.
const ServerOnlyPermissions = PermManageServer | PermManageRoles | PermManageRolesAssign |
	PermManageCryptoRotation | PermViewAuditLog | PermInvite | PermKick | PermBan |
	PermUseExternalEmoji | PermManageDevResources | PermTimeoutMembers | PermManageSubscription |
	PermInitiateAfterburnerBoost | PermViewMemberActivity

// OverridablePermissionsForChannelType returns the catalog set for a channel of
// the given type (#452, D-M11): C_voice for "voice" and C_text for every other
// value. Mapping an unknown type to C_text fails closed: it carries none of the
// voice-only bits, and it matches how both engines treat any non-voice type as
// text for visibility.
func OverridablePermissionsForChannelType(channelType string) Permission {
	if channelType == "voice" {
		return VoiceChannelOverridablePermissions
	}
	return TextChannelOverridablePermissions
}

// MFAMask is the MFA-enforcement state of one member on one server (#3453).
// The zero value masks nothing.
//
// The mask applies to a RESULT, never to an input. Every resolver bypass — the
// owner short-circuit and the Administrator override bypass — is decided on the
// raw value, and Apply runs once, at each public entry point's single exit. An
// unenrolled Administrator therefore still ignores channel overrides (raw bit
// 62 decides that) and only THEN loses the dangerous bits. Masking before a
// bypass decision is the defect this ordering exists to prevent: with bit 62
// gone the member would fall into channel-override evaluation, where a DENY
// that bit 62 is supposed to ignore would start to apply.
type MFAMask struct {
	Enforcing bool
	Enrolled  bool
}

// Apply returns p as an enforcing server exposes it (spec §4, invariant I1).
// When the mask does not bind (not enforcing, or enrolled) p is returned
// unchanged. Otherwise bit 62 is EXPANDED into ConcretePermissions — an
// Administrator keeps every non-dangerous concrete bit, because Permission.Has
// stops short-circuiting once bit 62 is cleared — and the dangerous bits are
// removed. Undefined bits 31–32 and 39–61 pass through untouched, though no
// stored role holds them: role writes refuse them and 000231/000236 cleared
// them. Bit 63 is never set. Apply is idempotent.
func (m MFAMask) Apply(p Permission) Permission {
	if !m.Enforcing || m.Enrolled {
		return p
	}
	if p&PermAdministrator != 0 {
		p = (p &^ PermAdministrator) | ConcretePermissions
	}
	return p &^ DangerousPermissions
}

// MaskFor reads userID's MFA enrollment on every call, whether or not the
// server enforces, so a masked resolve issues the same statements either way
// and its work cannot disclose the server's setting (the #1240 equal-work
// rule). This supersedes spec I2 / C-1, which kept a non-enforcing server's
// resolve one statement shorter (Mark, 2026-12-02). A non-enforcing server
// gets the zero mask whatever the read returned.
//
// Enrollment is policy P1, read through stepup.InlineMFAMethods so P1 has one
// definition. On an enforcing server a read error is returned wrapped AND with
// the restrictive mask (enforcing, not enrolled) beside it, so a caller that
// logs the error and carries on still fails closed on the permission.
func MaskFor(ctx context.Context, q rowQuerier, userID string, enforcing bool) (MFAMask, error) {
	methods, err := stepup.InlineMFAMethods(ctx, q, userID)
	if !enforcing {
		// A read error is ignored on purpose: the zero mask applies whatever
		// enrollment is, so the error changes no answer. The read ran, so the
		// work stayed equal. Ignoring it spares a pooled querier's resolve on a
		// non-enforcing server a dependency on a value it does not use. On a
		// transaction querier it spares nothing: the failed statement aborts the
		// transaction (25P02), so the caller's next statement fails and the
		// request still fails closed.
		return MFAMask{}, nil
	}
	if err != nil {
		return MFAMask{Enforcing: true}, fmt.Errorf("resolve MFA enrollment: %w", err)
	}
	return MFAMask{Enforcing: true, Enrolled: len(methods) > 0}, nil
}

// Has checks if a permission bitfield contains a specific permission
func (p Permission) Has(perm Permission) bool {
	// Administrator bypasses all permission checks
	if p&PermAdministrator != 0 {
		return true
	}
	return p&perm != 0
}

// Add adds a permission to the bitfield
func (p Permission) Add(perm Permission) Permission {
	return p | perm
}

// Remove removes a permission from the bitfield
func (p Permission) Remove(perm Permission) Permission {
	return p &^ perm
}

// PermissionNames maps permission constants to human-readable names (for audit log)
var PermissionNames = map[Permission]string{
	PermManageServer:             "manage_server",
	PermManageRoles:              "manage_roles",
	PermManageRolesAssign:        "manage_roles_assign",
	PermManageChannels:           "manage_channels",
	PermManageCryptoRotation:     "manage_crypto_rotation",
	PermViewAuditLog:             "view_audit_log",
	PermInvite:                   "create_invite",
	PermKick:                     "kick_members",
	PermBan:                      "ban_members",
	PermViewTextChannels:         "view_text_channels",
	PermViewVoiceChannels:        "view_voice_channels",
	PermSendMessages:             "send_messages",
	PermReadMessageHistory:       "read_message_history",
	PermManageOwnMessages:        "manage_own_messages",
	PermManageAllMessages:        "manage_all_messages",
	PermPinMessages:              "pin_messages",
	PermJoinVoice:                "join_voice",
	PermSpeak:                    "speak",
	PermMuteMembers:              "mute_members",
	PermDeafenMembers:            "deafen_members",
	PermMoveMembers:              "move_members",
	PermScreenShare:              "screen_share",
	PermAttachFiles:              "attach_files",
	PermUseExternalEmoji:         "use_external_emoji",
	PermMentionEveryone:          "mention_everyone",
	PermMentionRoles:             "mention_roles",
	PermMentionUsers:             "mention_users",
	PermManageDevResources:       "manage_dev_resources",
	PermVideo:                    "video",
	PermTimeoutMembers:           "timeout_members",
	PermManageChannelPermissions: "manage_channel_permissions",
	PermMuteMembersAnyRank:       "mute_members_any_rank",
	PermDeafenMembersAnyRank:     "deafen_members_any_rank",
	PermMoveMembersAnyRank:       "move_members_any_rank",
	PermManageSubscription:       "manage_subscription",
	PermInitiateAfterburnerBoost: "initiate_afterburner_boost",
	PermViewMemberActivity:       "view_member_activity",
	PermAdministrator:            "administrator",
}

// CanManageServerSubscriptionSetup reports whether a principal has ownership
// or delegated role authority to set up or pay for a new Mach subscription for
// a server. Server owners are always allowed; non-owners require both the
// server's allow_role_subscription_management toggle and PermManageSubscription
// (or PermAdministrator via Permission.Has).
//
// effectivePerms must be the member's effective server permissions after the
// dangerous-action MFA mask, never a raw role bitfield: Has passes any holder of
// PermAdministrator, and only the mask withholds PermManageSubscription from an
// unenrolled member on a server that enforces MFA.
//
// This helper evaluates ownership/delegation authority only; mutating billing
// routes must still enforce step-up MFA (mfaenforce.Require) when the server
// enables dangerous-action MFA enforcement.
func CanManageServerSubscriptionSetup(isOwner, allowRoleManagement bool, effectivePerms Permission) bool {
	if isOwner {
		return true
	}
	if !allowRoleManagement {
		return false
	}
	return effectivePerms.Has(PermManageSubscription)
}

// CanInitiateAfterburner reports whether a principal has ownership or role
// authority to initiate or cancel an Afterburner crowd-funded boost pool on a
// server. The server's allow_afterburner setting must be enabled for everyone,
// including the server owner.
func CanInitiateAfterburner(isOwner, allowAfterburner bool, effectivePerms Permission) bool {
	if !allowAfterburner {
		return false
	}
	if isOwner {
		return true
	}
	return effectivePerms.Has(PermInitiateAfterburnerBoost)
}
