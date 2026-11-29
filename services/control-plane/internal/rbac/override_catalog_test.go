package rbac

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		accepted := int64(acceptedOverrideBitsPR1)&bit != 0
		for _, side := range []string{"allow", "deny"} {
			allow, deny := bit, int64(0)
			if side == "deny" {
				allow, deny = 0, bit
			}
			got := invalidOverrideBits(allow, deny, acceptedOverrideBitsPR1)
			if accepted {
				assert.Zero(t, got, "bit %d in %s is a catalog bit", i, side)
			} else {
				assert.Equal(t, bit, got, "bit %d in %s is outside the catalog", i, side)
			}
		}
	}
	// Named controls and refusals.
	assert.Zero(t, invalidOverrideBits(int64(PermSendMessages), int64(PermViewTextChannels), acceptedOverrideBitsPR1), "catalog-only control")
	assert.Equal(t, int64(1)<<62, invalidOverrideBits(1<<62, 0, acceptedOverrideBitsPR1), "bit 62")
	assert.Equal(t, int64(1)<<30, invalidOverrideBits(1<<30, 0, acceptedOverrideBitsPR1), "bit 30 is refused in PR 1")
	assert.Equal(t, int64(1)<<40, invalidOverrideBits(int64(PermSendMessages)|1<<40, 0, acceptedOverrideBitsPR1), "only the refused bit is reported")
	assert.Equal(t, int64(PermKick), invalidOverrideBits(0, int64(PermKick), acceptedOverrideBitsPR1), "server-only bit in deny")
}

func TestValidateOverrideBits_TextChannelRefusesVoiceOnly(t *testing.T) {
	for _, channelType := range []string{"text", "bulletin", ""} {
		accepted := acceptedChannelOverrideBits(channelType)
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
	accepted := acceptedChannelOverrideBits("voice")
	viewText := int64(PermViewTextChannels)
	for i := 0; i < 31; i++ {
		bit := int64(1) << i
		if int64(VoiceChannelOverridablePermissions)&int64(acceptedOverrideBitsPR1)&bit == 0 {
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
	assert.Zero(t, invalidOverrideBits(viewText, viewText, acceptedChannelOverrideBits("text")), "CONTROL: bit 10 stays accepted on a text channel")
	assert.Equal(t, int64(1)<<30, invalidOverrideBits(1<<30, 0, accepted), "bit 30 stays refused on voice in PR 1")
}

func TestValidateOverrideBits_CategoryAcceptsUnion(t *testing.T) {
	union := int64(TextChannelOverridablePermissions | VoiceChannelOverridablePermissions)
	assert.Zero(t, invalidOverrideBits(union&^(1<<30), union&^(1<<30), acceptedOverrideBitsPR1), "every catalog bit but 30")
	for _, i := range voiceOnlyBits {
		assert.Zero(t, invalidOverrideBits(1<<i, 0, acceptedOverrideBitsPR1), "category accepts voice-only bit %d", i)
	}
	assert.Equal(t, int64(PermBan), invalidOverrideBits(int64(PermBan), 0, acceptedOverrideBitsPR1))
}

// TestMergeOverrideToType pins the D-P24 per-row rule of an in-place type
// change: {local, unedited copy, edited copy} in both directions, a bit-62
// row, and the asymmetric-view category of the Phase 4 ruling. Expected rows
// are written out by hand from the catalog literals, never computed by the
// function under test.
func TestMergeOverrideToType(t *testing.T) {
	const (
		viewVoice = Permission(1 << 9)  // 512
		viewText  = Permission(1 << 10) // 1024
		send      = Permission(1 << 11) // in C_text and C_voice
		speak     = PermSpeak           // voice only
		admin     = PermAdministrator   // bit 62
	)
	require.Equal(t, viewVoice, PermViewVoiceChannels)
	require.Equal(t, viewText, PermViewTextChannels)
	require.Equal(t, send, PermSendMessages)
	require.Zero(t, speak&TextChannelOverridablePermissions, "setup: Speak is voice-only")
	cat := func(allow, deny Permission) *[2]Permission { return &[2]Permission{allow, deny} }
	for _, tc := range []struct {
		name                string
		newType             string
		allow, deny         Permission
		category            *[2]Permission
		wantAllow, wantDeny Permission
	}{
		// Local rows: no category row, the D-P20 translation.
		{"local voice to text", "text", viewVoice | send, speak, nil, viewText | send, 0},
		{"local text to voice", "voice", viewText | send, viewText, nil, viewVoice | send, viewVoice},
		{"local bit-62 row", "text", admin | viewVoice, admin, nil, viewText, 0},
		// Unedited copies: equal to the category row masked to the old type,
		// so they become the category row masked to the new type.
		{"unedited voice to text", "text", send | speak, viewVoice, cat(send|speak, viewVoice|viewText), send, viewText},
		{"unedited text to voice", "voice", send, viewText, cat(send|speak, viewVoice|viewText), send | speak, viewVoice},
		{"unedited text to voice takes the category's voice deny", "voice", 0, 0, cat(0, speak), 0, speak},
		{"asymmetric view: @all copy, voice to text", "text", 0, 0, cat(0, viewText), 0, viewText},
		{"asymmetric view: staff copy, voice to text", "text", 0, 0, cat(viewText, 0), viewText, 0},
		// Edited copies: the translation plus the category's denies of the
		// bits the new type adds, never its allows of them.
		{"edited text to voice keeps the edit and adds the voice deny", "voice", 0, send, cat(0, speak), 0, send | speak},
		{"edited voice to text adds the text view deny", "text", 0, send, cat(0, viewText), 0, send | viewText},
		{"edited text to voice gets no category allow", "voice", 0, 0, cat(viewVoice|viewText|speak, 0), 0, 0},
		{"edited voice to text gets no category allow", "text", 0, 0, cat(viewVoice|viewText, 0), 0, 0},
		{"legacy bit-62 copy is an edited copy", "text", send | admin, 0, cat(send, 0), send, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allow, deny := mergeOverrideToType(tc.allow, tc.deny, tc.category, tc.newType)
			assert.Equal(t, [2]Permission{tc.wantAllow, tc.wantDeny}, [2]Permission{allow, deny})
			assert.Zero(t, (allow|deny)&admin, "no merged row keeps bit 62")
		})
	}
}

func TestErrOverrideBitsInvalidForChannelType_Error(t *testing.T) {
	var err error = errOverrideBitsInvalidForChannelType{invalid: 1 << 16}
	assert.Equal(t, "override bits invalid for channel type: 65536", err.Error())
}
