package models_test

import (
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/stretchr/testify/assert"
)

func TestParseCustomEmojiToken(t *testing.T) {
	const canonicalID = "550e8400-e29b-41d4-a716-446655440000"

	t.Run("valid canonical lowercase UUID", func(t *testing.T) {
		id, ok := models.ParseCustomEmojiToken("custom:" + canonicalID)
		assert.True(t, ok)
		assert.Equal(t, canonicalID, id)
	})

	invalidTokens := []struct {
		name  string
		token string
	}{
		{name: "uppercase UUID", token: "custom:" + "550E8400-E29B-41D4-A716-446655440000"},
		{name: "mixed case UUID", token: "custom:" + "550e8400-e29b-41d4-A716-446655440000"},
		{name: "braces around UUID", token: "custom:{" + canonicalID + "}"},
		{name: "urn prefix", token: "custom:urn:uuid:" + canonicalID},
		{name: "bare 32 hex without hyphens", token: "custom:" + "550e8400e29b41d4a716446655440000"},
		{name: "leading whitespace", token: " custom:" + canonicalID},
		{name: "trailing whitespace", token: "custom:" + canonicalID + " "},
		{name: "whitespace after prefix", token: "custom: " + canonicalID},
		{name: "missing prefix", token: canonicalID},
		{name: "wrong prefix", token: "emoji:" + canonicalID},
		{name: "uppercase prefix", token: "CUSTOM:" + canonicalID},
		{name: "empty id", token: "custom:"},
		{name: "invalid UUID", token: "custom:" + "not-a-uuid"},
		{name: "empty string", token: ""},
	}

	for _, tc := range invalidTokens {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			id, ok := models.ParseCustomEmojiToken(tc.token)
			assert.False(t, ok)
			assert.Empty(t, id)
		})
	}
}

func TestEmojiHelpers(t *testing.T) {
	const serverID = "11111111-1111-4111-8111-111111111111"
	const emojiID = "22222222-2222-4222-8222-222222222222"

	token := models.FormatCustomEmojiToken(emojiID)
	assert.Equal(t, "custom:"+emojiID, token)
	parsedID, ok := models.ParseCustomEmojiToken(token)
	assert.True(t, ok)
	assert.Equal(t, emojiID, parsedID)

	assert.Equal(t, "/api/v1/media/emojis/"+serverID+"/"+emojiID, models.EmojiMediaURL(serverID, emojiID))
	assert.Equal(t, "emojis/"+serverID+"/"+emojiID, models.EmojiStorageKey(serverID, emojiID))
}

func TestNormalizeEmojiName(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{raw: "Wave_1", want: "wave_1"},
		{raw: "  PARTY_PARROT  ", want: "party_parrot"},
		{raw: "\tA_1\n", want: "a_1"},
		{raw: "", want: ""},
	}

	for _, tc := range cases {
		assert.Equal(t, tc.want, models.NormalizeEmojiName(tc.raw))
	}
}

func TestIsValidEmojiName(t *testing.T) {
	valid := []string{
		"ab",
		"a_1",
		"09",
		"__",
		"party_parrot_2026",
		strings.Repeat("a", 32),
	}
	for _, name := range valid {
		t.Run("valid/"+name, func(t *testing.T) {
			assert.True(t, models.IsValidEmojiName(name))
		})
	}

	invalid := []struct {
		name string
		val  string
	}{
		{name: "empty", val: ""},
		{name: "too short (1 char)", val: "a"},
		{name: "too long (33 chars)", val: strings.Repeat("a", 33)},
		{name: "uppercase not normalized", val: "Ab"},
		{name: "hyphen", val: "a-b"},
		{name: "space", val: "a b"},
		{name: "unicode emoji", val: "wave😀"},
		{name: "unicode latin", val: "café"},
		{name: "punctuation", val: "a.b"},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			assert.False(t, models.IsValidEmojiName(tc.val))
		})
	}

	// Uppercase input becomes valid after NormalizeEmojiName when charset matches.
	normalized := models.NormalizeEmojiName("  Wave_1  ")
	assert.Equal(t, "wave_1", normalized)
	assert.True(t, models.IsValidEmojiName(normalized))
}
