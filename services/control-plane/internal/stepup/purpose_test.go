package stepup

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPurposes_ClosedSet pins the consumer purpose set: every constant is
// valid, distinct, and in Purposes(); nothing outside it is. A purpose two
// routes shared would let a token minted for one be spent on the other.
func TestPurposes_ClosedSet(t *testing.T) {
	all := Purposes()
	require.Len(t, all, 71, "one purpose per consumer route; update the table and this count together")

	seen := map[Purpose]bool{}
	for _, p := range all {
		require.True(t, p.Valid(), "%q must be valid", p)
		require.False(t, seen[p], "%q is listed twice", p)
		seen[p] = true
	}
	for _, p := range []Purpose{
		PurposeBackupEmailSet, PurposeEmailSmsDisable, PurposePhoneEnrollment, PurposePhoneDisable, PurposeServerMFAEnforcementOff,
		PurposeTOTPRotate,
		PurposeDMPurge, PurposeSessionRevoke, PurposeOwnershipTransfer, PurposePasswordChange, PurposeE2EEKeyReset,
		PurposeMessageDelete, PurposeMessageEdit, PurposeDMMessageDelete, PurposeDMMessageEdit, PurposeChannelPurge, PurposeServerPurge,
		PurposeAccountErase, PurposeWebAuthnDelete, PurposeSSOUnlink, PurposeSSOTrustEnable, PurposeOwnershipTransferConfirm,
		PurposePrimaryEmailChange, PurposePrimaryEmailChangeSecondary, PurposePasswordChangeSecondary, PurposePasswordForgotSupplemental,
	} {
		require.True(t, seen[p], "%q must be in the closed set", p)
	}

	for _, p := range []Purpose{"", "not.a.purpose", "MFA_SETTINGS.BACKUP_EMAIL_SET", "mfa_settings.backup_email_set ", "mfa_settings"} {
		require.False(t, p.Valid(), "%q must not be valid", p)
	}

	// The delete and self-purge purposes are mirrored in the desktop's StepUpPurpose union
	// (#3455), so their wire spelling is pinned here as well as there.
	require.Equal(t, Purpose("messages.delete"), PurposeMessageDelete)
	require.Equal(t, Purpose("messages.edit"), PurposeMessageEdit)
	require.Equal(t, Purpose("dm.expiration"), PurposeDMExpiration)
	require.Equal(t, Purpose("dm.group_delete"), PurposeDMGroupDelete)
	require.Equal(t, Purpose("dm.message_delete"), PurposeDMMessageDelete)
	require.Equal(t, Purpose("dm.message_edit"), PurposeDMMessageEdit)
	require.Equal(t, Purpose("messages.channel_purge"), PurposeChannelPurge)
	require.Equal(t, Purpose("messages.server_purge"), PurposeServerPurge)
	require.Equal(t, Purpose("mfa_settings.totp_rotate"), PurposeTOTPRotate)
	require.Equal(t, Purpose("mfa_settings.phone_enrollment"), PurposePhoneEnrollment)
	require.Equal(t, Purpose("mfa_settings.phone_disable"), PurposePhoneDisable)

	// The dangerous-action purposes (#3454) are wire-visible: #3456's desktop
	// sends them in the WebAuthn begin body. Pinned by value, in A-5's order.
	dangerous := map[Purpose]string{
		PurposeChannelDelete:               "channels.delete",
		PurposeServerUpdate:                "servers.update",
		PurposeServerIconUpload:            "media.server_icon_upload",
		PurposeServerBannerUpload:          "media.server_banner_upload",
		PurposeMemberBan:                   "members.ban",
		PurposeMemberKickPurge:             "members.kick_purge",
		PurposeRoleDelete:                  "roles.delete",
		PurposeRoleCreate:                  "roles.create",
		PurposeRoleUpdate:                  "roles.update",
		PurposeChannelExpirationShorten:    "channels.expiration_shorten",
		PurposeServerDelete:                "servers.delete",
		PurposeChannelOverrideUpsert:       "overrides.channel_upsert",
		PurposeCategoryOverrideUpsert:      "overrides.category_upsert",
		PurposeServerBillingCheckout:       "servers.billing_checkout",
		PurposeServerBillingCancel:         "servers.billing_cancel",
		PurposeServerVanityInviteSet:       "servers.vanity_invite_set",
		PurposeServerVanityInviteDelete:    "servers.vanity_invite_delete",
		PurposeServerDirectoryUpdate:       "servers.directory_update",
		PurposeServerDirectoryDelete:       "servers.directory_delete",
		PurposeServerDirectoryRotateInvite: "servers.directory_rotate_invite",
		PurposeServerAfterburnerPoolCreate: "servers.afterburner_pool_create",
		PurposeServerAfterburnerPoolCancel: "servers.afterburner_pool_cancel",
		PurposeServerEmojiCreate:           "servers.emoji_create",
		PurposeServerEmojiUpdate:           "servers.emoji_update",
		PurposeServerEmojiDelete:           "servers.emoji_delete",
	}
	require.Len(t, dangerous, 25, "A-5 + server billing + vanity invites + airspace directory + Afterburner + server emojis adds 25 dangerous purposes")
	for p, wire := range dangerous {
		require.Equal(t, Purpose(wire), p)
		require.True(t, seen[p], "%q must be in the closed set", p)
		require.False(t, p.OwnRule(), "%q must never accept a password token (A-5)", p)
	}

	all[0] = "mutated"
	require.True(t, Purposes()[0].Valid(), "Purposes returns a copy")
}

// TestGraceEligiblePurposes_ClosedSet pins which routes a step-up grace may
// cover (#3454 D-2, A-5). Adding a purpose here lets a stolen session repeat
// that action for ten minutes after one confirmation, so the always-fresh
// routes are asserted by name as well as by count.
func TestGraceEligiblePurposes_ClosedSet(t *testing.T) {
	want := []Purpose{
		PurposeMessageDelete, PurposeMessageEdit, PurposeDMMessageDelete, PurposeDMMessageEdit, PurposeChannelPurge, PurposeServerPurge,
		PurposeChannelDelete, PurposeServerUpdate, PurposeServerIconUpload, PurposeServerBannerUpload,
		PurposeMemberBan, PurposeMemberKickPurge, PurposeRoleDelete, PurposeChannelExpirationShorten,
		PurposeServerVanityInviteSet, PurposeServerVanityInviteDelete,
		PurposeServerDirectoryUpdate, PurposeServerDirectoryDelete, PurposeServerDirectoryRotateInvite,
		PurposeServerEmojiCreate, PurposeServerEmojiUpdate, PurposeServerEmojiDelete,
	}
	require.ElementsMatch(t, want, GraceEligiblePurposes())

	for _, p := range Purposes() {
		require.Equal(t, slices.Contains(want, p), p.GraceEligible(), "%q", p)
	}

	for _, p := range []Purpose{
		PurposeServerDelete, PurposeServerMFAEnforcementOff, PurposeRoleCreate, PurposeRoleUpdate,
		PurposeChannelOverrideUpsert, PurposeCategoryOverrideUpsert,
		PurposeServerBillingCheckout, PurposeServerBillingCancel,
		PurposeServerAfterburnerPoolCreate, PurposeServerAfterburnerPoolCancel,
		// The own-rule-only and settings routes are outside D-2 entirely.
		PurposeDMClear, PurposeDMPurge, PurposeDMExpiration, PurposeDMGroupDelete, PurposeTOTPDisable, PurposePhoneEnrollment, PurposePhoneDisable, PurposePasswordChange,
		PurposeAccountErase, PurposeWebAuthnDelete, PurposeSSOUnlink, PurposeSSOTrustEnable, PurposeOwnershipTransferConfirm,
		PurposePrimaryEmailChange, PurposePrimaryEmailChangeSecondary, PurposePasswordChangeSecondary, PurposePasswordForgotSupplemental,
		"", "not.a.purpose",
	} {
		require.False(t, p.GraceEligible(), "%q must always ask for a fresh confirmation", p)
	}

	// The fresh-proof purposes verify a password and code in their own
	// transaction; none may accept a password token. PurposeDMClear is
	// deliberately own-rule, so it is not in this list.
	for _, p := range []Purpose{
		PurposeAccountErase, PurposeWebAuthnDelete, PurposeSSOUnlink, PurposeSSOTrustEnable, PurposeOwnershipTransferConfirm,
		PurposePrimaryEmailChange, PurposePrimaryEmailChangeSecondary, PurposePasswordChangeSecondary, PurposePasswordForgotSupplemental,
	} {
		require.False(t, p.OwnRule(), "%q must never accept a password token", p)
	}

	got := GraceEligiblePurposes()
	got[0] = PurposeServerDelete
	require.False(t, PurposeServerDelete.GraceEligible(), "GraceEligiblePurposes returns a copy")
}
