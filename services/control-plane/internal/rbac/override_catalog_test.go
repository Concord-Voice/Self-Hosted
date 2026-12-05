package rbac

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// voiceOnlyBits are bits 9, 16-21, 28 and 33-35: in C_voice, not in C_text.
var voiceOnlyBits = []int{9, 16, 17, 18, 19, 20, 21, 28, 33, 34, 35}

// The expected sets below derive from ChannelOverridablePermissions; that value
// is fixed to the literal 0xE5D7FFE08 by TestChannelTypeCatalogs_PinLiterals.
func TestValidateOverrideBits_Matrix(t *testing.T) {
	// Every bit 0-63 against the union Stage A accepts.
	for i := 0; i < 64; i++ {
		bit := int64(1) << i
		if i == 63 {
			continue // the sign bit is refused at binding (gte=0), never reaches the validator
		}
		accepted := int64(ChannelOverridablePermissions)&bit != 0
		for _, side := range []string{"allow", "deny"} {
			allow, deny := bit, int64(0)
			if side == "deny" {
				allow, deny = 0, bit
			}
			got := invalidOverrideBits(allow, deny, ChannelOverridablePermissions)
			if accepted {
				assert.Zero(t, got, "bit %d in %s is a catalog bit", i, side)
			} else {
				assert.Equal(t, bit, got, "bit %d in %s is outside the catalog", i, side)
			}
		}
	}
	// Named controls and refusals.
	assert.Zero(t, invalidOverrideBits(int64(PermSendMessages), int64(PermViewTextChannels), ChannelOverridablePermissions), "catalog-only control")
	assert.Equal(t, int64(1)<<62, invalidOverrideBits(1<<62, 0, ChannelOverridablePermissions), "bit 62")
	assert.Zero(t, invalidOverrideBits(1<<30, 1<<30, ChannelOverridablePermissions), "bit 30 is accepted in allow and deny")
	assert.Equal(t, int64(1)<<40, invalidOverrideBits(int64(PermSendMessages)|1<<40, 0, ChannelOverridablePermissions), "only the refused bit is reported")
	assert.Equal(t, int64(PermKick), invalidOverrideBits(0, int64(PermKick), ChannelOverridablePermissions), "server-only bit in deny")
}

func TestValidateOverrideBits_TextChannelRefusesVoiceOnly(t *testing.T) {
	for _, channelType := range []string{"text", "bulletin", ""} {
		accepted := OverridablePermissionsForChannelType(channelType)
		// CONTROL: text-catalog bits are accepted by the same set, so an
		// accept-nothing validator fails this test.
		assert.Zero(t, invalidOverrideBits(int64(PermSendMessages), int64(PermManageChannels), accepted), "%q accepts text bits", channelType)
		for _, i := range voiceOnlyBits {
			bit := int64(1) << i
			assert.Equal(t, bit, invalidOverrideBits(bit, 0, accepted), "%q allow bit %d", channelType, i)
			assert.Equal(t, bit, invalidOverrideBits(0, bit, accepted), "%q deny bit %d", channelType, i)
		}
	}
}

func TestValidateOverrideBits_VoiceChannelAcceptsVoiceCatalogRefusesViewText(t *testing.T) {
	accepted := OverridablePermissionsForChannelType("voice")
	viewText := int64(PermViewTextChannels)
	for i := 0; i < 31; i++ {
		bit := int64(1) << i
		if int64(VoiceChannelOverridablePermissions)&int64(ChannelOverridablePermissions)&bit == 0 {
			assert.Equal(t, bit, invalidOverrideBits(bit, 0, accepted), "bit %d is outside the voice catalog", i)
			assert.Equal(t, bit, invalidOverrideBits(0, bit, accepted), "bit %d is outside the voice catalog (deny)", i)
			continue
		}
		assert.Zero(t, invalidOverrideBits(bit, 0, accepted), "voice allow bit %d", i)
		assert.Zero(t, invalidOverrideBits(0, bit, accepted), "voice deny bit %d", i)
	}
	assert.Equal(t, int64(1024), viewText, "setup: bit 10 is View Text Channels")
	assert.Equal(t, viewText, invalidOverrideBits(viewText, 0, accepted), "bit 10 allow is refused on a voice channel")
	assert.Equal(t, viewText, invalidOverrideBits(0, viewText, accepted), "bit 10 deny is refused on a voice channel")
	assert.Equal(t, viewText, invalidOverrideBits(viewText|int64(PermSpeak), viewText|int64(PermSpeak), accepted), "only bit 10 is reported when mixed with accepted bits")
	assert.Zero(t, invalidOverrideBits(viewText, viewText, OverridablePermissionsForChannelType("text")), "CONTROL: bit 10 stays accepted on a text channel")
	assert.Zero(t, invalidOverrideBits(1<<30, 1<<30, accepted), "bit 30 is accepted on a voice channel")
	assert.Zero(t, invalidOverrideBits(int64(AnyRankPermissions), 0, accepted), "the any-rank bits 33-35 are accepted in a voice allow")
}

// Bit 30 is in the text, voice and category sets; a bit outside the type's set
// is still refused beside it.
// Kills: bit 30 dropped from ChannelOverridablePermissions (types.go), or from
// either per-type catalog.
func TestValidatorAcceptsBit30(t *testing.T) {
	bit30 := int64(PermManageChannelPermissions)
	require.Equal(t, int64(1)<<30, bit30, "setup: bit 30 is Manage Channel Permissions")
	cases := []struct {
		name     string
		accepted Permission
		outside  int64 // a bit this set refuses, sent alongside bit 30
	}{
		{"text", OverridablePermissionsForChannelType("text"), int64(PermJoinVoice)},
		{"voice", OverridablePermissionsForChannelType("voice"), int64(PermViewTextChannels)},
		{"category", ChannelOverridablePermissions, int64(PermKick)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Zero(t, invalidOverrideBits(bit30, 0, tc.accepted), "bit 30 in allow")
			assert.Zero(t, invalidOverrideBits(0, bit30, tc.accepted), "bit 30 in deny")
			assert.Equal(t, tc.outside, invalidOverrideBits(bit30|tc.outside, 0, tc.accepted),
				"only the bit outside the set is reported, bit 30 is not")
			assert.Equal(t, tc.outside, invalidOverrideBits(0, bit30|tc.outside, tc.accepted), "same in deny")
		})
	}
}

func TestValidateOverrideBits_CategoryAcceptsUnion(t *testing.T) {
	union := int64(TextChannelOverridablePermissions | VoiceChannelOverridablePermissions)
	assert.Equal(t, int64(ChannelOverridablePermissions), union, "setup: the union is the catalog, bit 30 included")
	assert.Zero(t, invalidOverrideBits(union, union, ChannelOverridablePermissions), "every catalog bit, bit 30 included")
	for _, i := range voiceOnlyBits {
		assert.Zero(t, invalidOverrideBits(1<<i, 0, ChannelOverridablePermissions), "category accepts voice-only bit %d", i)
	}
	assert.Equal(t, int64(PermBan), invalidOverrideBits(int64(PermBan), 0, ChannelOverridablePermissions))
}

func TestErrOverrideBitsInvalidForChannelType_Error(t *testing.T) {
	var err error = errOverrideBitsInvalidForChannelType{invalid: 1 << 16}
	assert.Equal(t, "override bits invalid for channel type: 65536", err.Error())
}
