package rbac

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// voiceOnlyBits are bits 9, 16-21 and 28: in C_voice, not in C_text.
var voiceOnlyBits = []int{9, 16, 17, 18, 19, 20, 21, 28}

// The expected sets below derive from acceptedOverrideBitsPR1; that value is
// fixed to the literal 0x1D7FFE08 by TestChannelTypeCatalogs_PinLiterals.
func TestValidateOverrideBits_Matrix(t *testing.T) {
	// Every bit 0-63 against the union Stage A accepts in PR 1.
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
	assert.Equal(t, int64(1)<<30, invalidOverrideBits(1<<30, 0, ChannelOverridablePermissions), "bit 30 is refused in PR 1")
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
	assert.Equal(t, int64(1)<<30, invalidOverrideBits(1<<30, 0, accepted), "bit 30 stays refused on voice in PR 1")
}

func TestValidateOverrideBits_CategoryAcceptsUnion(t *testing.T) {
	union := int64(TextChannelOverridablePermissions | VoiceChannelOverridablePermissions)
	assert.Zero(t, invalidOverrideBits(union&^(1<<30), union&^(1<<30), ChannelOverridablePermissions), "every catalog bit but 30")
	for _, i := range voiceOnlyBits {
		assert.Zero(t, invalidOverrideBits(1<<i, 0, ChannelOverridablePermissions), "category accepts voice-only bit %d", i)
	}
	assert.Equal(t, int64(PermBan), invalidOverrideBits(int64(PermBan), 0, ChannelOverridablePermissions))
}

func TestErrOverrideBitsInvalidForChannelType_Error(t *testing.T) {
	var err error = errOverrideBitsInvalidForChannelType{invalid: 1 << 16}
	assert.Equal(t, "override bits invalid for channel type: 65536", err.Error())
}
