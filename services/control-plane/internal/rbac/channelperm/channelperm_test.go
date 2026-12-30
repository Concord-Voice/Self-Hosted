package channelperm

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCanView_Table(t *testing.T) {
	cases := []struct {
		name        string
		channelType string
		perms       int64
		want        bool
	}{
		{"text none", "text", 0, false},
		{"text view-text", "text", ViewTextChannels, true},
		{"text view-voice", "text", ViewVoiceChannels, false},
		{"text admin", "text", Administrator, true},
		{"bulletin view-text", "bulletin", ViewTextChannels, true},
		{"bulletin view-voice", "bulletin", ViewVoiceChannels, false},
		{"bulletin admin", "bulletin", Administrator, true},
		{"voice none", "voice", 0, false},
		{"voice view-text", "voice", ViewTextChannels, false},
		{"voice view-voice", "voice", ViewVoiceChannels, true},
		{"voice admin", "voice", Administrator, true},
		{"empty type admin", "", Administrator, false},
		{"stage type view-text", "stage", ViewTextChannels, false},
		{"stage type view-voice", "stage", ViewVoiceChannels, false},
		{"stage type admin", "stage", Administrator, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, CanView(tc.perms, tc.channelType))
		})
	}
}

func TestCanReadContent_RequiresBothBits(t *testing.T) {
	assert.False(t, CanReadContent(ViewTextChannels, "text"))
	assert.False(t, CanReadContent(ReadMessageHistory, "text"))
	assert.True(t, CanReadContent(ViewTextChannels|ReadMessageHistory, "text"))
	assert.True(t, CanReadContent(ViewVoiceChannels|ReadMessageHistory, "voice"))
	assert.False(t, CanReadContent(ViewTextChannels|ReadMessageHistory, "voice"))
	assert.True(t, CanReadContent(Administrator, "text"))
	assert.False(t, CanReadContent(Administrator, "stage"))
}

func TestHas_CombinedMaskTrap(t *testing.T) {
	assert.False(t, Has(Administrator, 0))
	assert.False(t, Has(ViewTextChannels, ViewTextChannels|ReadMessageHistory))
	assert.False(t, Has(ReadMessageHistory, ViewTextChannels|ReadMessageHistory))
	assert.True(t, Has(ViewTextChannels|ReadMessageHistory, ViewTextChannels|ReadMessageHistory))
	assert.False(t, CanReadContent(ViewTextChannels, "text"))
	assert.False(t, CanReadContent(ReadMessageHistory, "text"))
}

func TestViewBit(t *testing.T) {
	bit, ok := ViewBit("text")
	assert.True(t, ok)
	assert.Equal(t, ViewTextChannels, bit)

	bit, ok = ViewBit("bulletin")
	assert.True(t, ok)
	assert.Equal(t, ViewTextChannels, bit)

	bit, ok = ViewBit("voice")
	assert.True(t, ok)
	assert.Equal(t, ViewVoiceChannels, bit)

	bit, ok = ViewBit("stage")
	assert.False(t, ok)
	assert.Equal(t, int64(0), bit)

	bit, ok = ViewBit("")
	assert.False(t, ok)
	assert.Equal(t, int64(0), bit)
}
