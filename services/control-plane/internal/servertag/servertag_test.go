package servertag_test

import (
	"context"
	"database/sql"
	"testing"
	"unicode/utf8"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servertag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubServerTierResolver struct {
	tiers       map[string]string
	singleCalls []string
	batchCalls  [][]string
}

func (s *stubServerTierResolver) GetServerTier(_ context.Context, serverID string) string {
	s.singleCalls = append(s.singleCalls, serverID)
	return s.tiers[serverID]
}

func (s *stubServerTierResolver) GetServerTiers(_ context.Context, serverIDs []string) map[string]string {
	cp := make([]string, len(serverIDs))
	copy(cp, serverIDs)
	s.batchCalls = append(s.batchCalls, cp)
	out := make(map[string]string, len(serverIDs))
	for _, id := range serverIDs {
		if tier, ok := s.tiers[id]; ok {
			out[id] = tier
		}
	}
	return out
}

func TestValidate_ValidUnicode(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		wantText  string
		wantRunes int
	}{
		{name: "ascii uppercase", input: "APEX", wantText: "APEX", wantRunes: 4},
		{name: "ascii 2-rune minimum", input: "go", wantText: "go", wantRunes: 2},
		{name: "ascii 5-rune maximum", input: "ABCDE", wantText: "ABCDE", wantRunes: 5},
		{name: "case preservation", input: "aPeX", wantText: "aPeX", wantRunes: 4},
		{name: "accented latin NFC", input: "Café", wantText: "Café", wantRunes: 4},
		{name: "accented latin NFD normalized to NFC", input: "Cafe\u0301", wantText: "Café", wantRunes: 4},
		{name: "cjk", input: "東京", wantText: "東京", wantRunes: 2},
		{name: "hangul", input: "서울", wantText: "서울", wantRunes: 2},
		{name: "cyrillic", input: "Киев", wantText: "Киев", wantRunes: 4},
		{name: "greek", input: "Αλφα", wantText: "Αλφα", wantRunes: 4},
		{name: "exact 5-rune 20-byte utf8 boundary", input: "𠀀𠀀𠀀𠀀𠀀", wantText: "𠀀𠀀𠀀𠀀𠀀", wantRunes: 5},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := servertag.Validate(tc.input, "shield", "cobalt")
			require.NoError(t, err)
			assert.Equal(t, tc.wantText, got.Text)
			assert.Equal(t, tc.wantRunes, utf8.RuneCountInString(got.Text))
			assert.LessOrEqual(t, len(got.Text), servertag.MaxTextBytes)
			assert.Equal(t, "shield", got.Icon)
			assert.Equal(t, "cobalt", got.Color)
		})
	}
}

func TestValidate_RejectedText(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{name: "empty", input: ""},
		{name: "1 rune ascii", input: "A"},
		{name: "1 rune cjk", input: "東"},
		{name: "6 runes ascii", input: "ABCDEF"},
		{name: "6 runes multibyte", input: "あいうえおか"},
		{name: "over 20 utf8 bytes", input: "あいうえおかき"},
		{name: "invalid utf8 bytes", input: "\xff\xfe\xfd"},
		{name: "invalid utf8 mixed", input: "AB\xff"},
		{name: "leading space", input: " AB"},
		{name: "trailing space", input: "AB "},
		{name: "interior space", input: "A B"},
		{name: "non-breaking space", input: "A\u00A0B"},
		{name: "tab", input: "A\tB"},
		{name: "newline", input: "A\nB"},
		{name: "control nul", input: "A\x00B"},
		{name: "control unit separator", input: "A\x1fB"},
		{name: "control del", input: "A\x7fB"},
		{name: "bidi override RLO", input: "\u202EAB"},
		{name: "bidi isolate LRI", input: "\u2066AB"},
		{name: "zero-width space", input: "A\u200BB"},
		{name: "zero-width non-joiner", input: "A\u200CB"},
		{name: "zero-width joiner", input: "A\u200DB"},
		{name: "bom", input: "\uFEFFAB"},
		{name: "soft hyphen", input: "A\u00ADB"},
		{name: "non-composing combining mark Mn", input: "X\u0336"},
		{name: "zalgo combining stack", input: "A\u0300\u0301\u0302"},
		{name: "enclosing combining mark Me", input: "A\u20DD"},
		{name: "spacing combining mark Mc", input: "क\u093E"},
		{name: "private use area Co", input: "A\uE000"},
		{name: "markup less-than", input: "A<B"},
		{name: "markup greater-than", input: "A>B"},
		{name: "markup ampersand", input: "A&B"},
		{name: "markup double quote", input: "A\"B"},
		{name: "markup single quote", input: "A'B"},
		{name: "markup backtick", input: "A`B"},
		{name: "markup forward slash", input: "A/B"},
		{name: "markup backslash", input: "A\\B"},
		{name: "hangul choseong filler U+115F", input: "\u115F\u115F"},
		{name: "hangul jungseong filler U+1160", input: "\u1160\u1160"},
		{name: "braille pattern blank U+2800", input: "\u2800\u2800"},
		{name: "hangul filler U+3164", input: "\u3164\u3164"},
		{name: "halfwidth hangul filler U+FFA0", input: "\uFFA0\uFFA0"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := servertag.Validate(tc.input, "shield", "cobalt")
			require.Error(t, err)
			var ve *servertag.ValidationError
			require.ErrorAs(t, err, &ve)
			assert.Equal(t, servertag.CodeInvalidText, ve.Code)
			assert.NotEmpty(t, ve.Error())
		})
	}
}

func TestValidate_ReservedBlocklist(t *testing.T) {
	reserved := []struct {
		name  string
		input string
	}{
		{name: "uppercase ADMIN", input: "ADMIN"},
		{name: "lowercase admin", input: "admin"},
		{name: "mixed case aDmIn", input: "aDmIn"},
		{name: "cyrillic homoglyph ADMIN", input: "\u0410DMIN"},
		{name: "greek homoglyph ADMIN", input: "\u0391DMIN"},
		{name: "leet 4DM1N", input: "4DM1N"},
		{name: "leet 5TAFF", input: "5TAFF"},
		{name: "punctuated M.O.D", input: "M.O.D"},
		{name: "bracketed [MOD]", input: "[MOD]"},
		{name: "leet C0NC0", input: "C0NC0"},
		{name: "DEV", input: "DEV"},
		{name: "BOT", input: "BOT"},
		{name: "ROOT", input: "ROOT"},
		{name: "OWNER", input: "OWNER"},
		{name: "1-to-l variant HE1P", input: "HE1P"},
		{name: "fullwidth ADMIN", input: "ＡＤＭＩＮ"},
		{name: "STAFF", input: "STAFF"},
		{name: "MODS", input: "MODS"},
		{name: "SYS", input: "SYS"},
		{name: "TEAM", input: "TEAM"},
		{name: "CORP", input: "CORP"},
		{name: "SEC", input: "SEC"},
		{name: "cyrillic uppercase M in ADMIN", input: "AD\u041cIN"},
		{name: "cyrillic uppercase M in MOD", input: "\u041cOD"},
		{name: "greek uppercase M in MOD", input: "\u039cOD"},
		{name: "cyrillic uppercase T in STAFF", input: "S\u0422AFF"},
		{name: "greek uppercase T in STAFF", input: "S\u03a4AFF"},
		{name: "cyrillic uppercase T in TEAM", input: "\u0422EAM"},
		{name: "cyrillic uppercase B in BOT", input: "\u0412OT"},
		{name: "greek uppercase B in BOT", input: "\u0392OT"},
		{name: "cyrillic uppercase T in ROOT", input: "ROO\u0422"},
		{name: "cyrillic uppercase H in HELP", input: "\u041dELP"},
		{name: "greek uppercase H in HELP", input: "\u0397ELP"},
		{name: "greek uppercase N in ADMIN", input: "ADMI\u039d"},
		{name: "greek uppercase N in OWNER", input: "OW\u039dER"},
		{name: "latin dotless i in VERIF", input: "VER\u0131F"},
		{name: "cyrillic palochka in VERIF", input: "VER\u04c0F"},
		{name: "leet bang in VER!F", input: "VER!F"},
		{name: "leet pipe in HE|P", input: "HE|P"},
		{name: "accented latin precomposed ADMIN", input: "ÁDMÍN"},
		{name: "accented latin NFD ADMIN", input: "A\u0301DMI\u0301N"},
		{name: "accented latin MOD", input: "MÖD"},
		{name: "accented latin STAFF", input: "STÄFF"},
		{name: "accented latin BOT", input: "BÖT"},
		{name: "accented latin DEV", input: "DÉV"},
		{name: "accented latin OWNER", input: "ÒWNÉR"},
		{name: "accented latin ROOT", input: "RÖÖT"},
		{name: "accented latin TEAM", input: "TÉAM"},
		{name: "accented latin HELP", input: "HÉLP"},
		{name: "lowercase l for I in ADMIN", input: "ADMlN"},
		{name: "uppercase I for l in HELP", input: "HEIP"},
		{name: "lowercase l for I in VERIF", input: "VERlF"},
		{name: "lowercase i for l in OFFCL", input: "OFFCi"},
		{name: "mixed Greek uppercase and lowercase l ADMIN", input: "AD\u039cl\u039d"},
	}

	for _, tc := range reserved {
		t.Run("reserved/"+tc.name, func(t *testing.T) {
			_, err := servertag.Validate(tc.input, "shield", "cobalt")
			require.Error(t, err)
			var ve *servertag.ValidationError
			require.ErrorAs(t, err, &ve)
			assert.Equal(t, servertag.CodeReservedText, ve.Code)
		})
	}

	allowed := []string{"APEX", "LABS", "CREW", "GEMS", "MOD2", "DEV1"}
	for _, input := range allowed {
		t.Run("allowed/"+input, func(t *testing.T) {
			got, err := servertag.Validate(input, "shield", "cobalt")
			require.NoError(t, err)
			assert.Equal(t, input, got.Text)
		})
	}
}

func TestValidate_IconAndColor(t *testing.T) {
	expectedIcons := []string{
		"shield", "star", "flame", "zap",
		"crown", "swords", "compass", "rocket",
		"gem", "leaf", "heart", "music",
		"gamepad", "code", "globe", "sparkles",
	}
	expectedColors := []string{
		"rose", "crimson", "ember", "amber",
		"lime", "emerald", "teal", "sky",
		"cobalt", "indigo", "violet", "slate",
	}

	icons := servertag.ValidIcons()
	assert.Equal(t, expectedIcons, icons)
	icons[0] = "MUTATED"
	assert.Equal(t, "shield", servertag.ValidIcons()[0], "ValidIcons must return a defensive copy")

	colors := servertag.ValidColors()
	assert.Equal(t, expectedColors, colors)
	colors[0] = "MUTATED"
	assert.Equal(t, "rose", servertag.ValidColors()[0], "ValidColors must return a defensive copy")

	for _, icon := range expectedIcons {
		t.Run("valid_icon/"+icon, func(t *testing.T) {
			assert.True(t, servertag.IsValidIcon(icon))
			got, err := servertag.Validate("APEX", icon, "cobalt")
			require.NoError(t, err)
			assert.Equal(t, icon, got.Icon)
		})
	}

	for _, color := range expectedColors {
		t.Run("valid_color/"+color, func(t *testing.T) {
			assert.True(t, servertag.IsValidColor(color))
			got, err := servertag.Validate("APEX", "shield", color)
			require.NoError(t, err)
			assert.Equal(t, color, got.Color)
		})
	}

	invalidIcons := []struct {
		name string
		icon string
	}{
		{name: "empty", icon: ""},
		{name: "xss svg", icon: "<svg>"},
		{name: "uppercase", icon: "SHIELD"},
		{name: "unknown", icon: "unknown"},
		{name: "trailing space", icon: "shield "},
	}
	for _, tc := range invalidIcons {
		t.Run("invalid_icon/"+tc.name, func(t *testing.T) {
			assert.False(t, servertag.IsValidIcon(tc.icon))
			_, err := servertag.Validate("APEX", tc.icon, "cobalt")
			require.Error(t, err)
			var ve *servertag.ValidationError
			require.ErrorAs(t, err, &ve)
			assert.Equal(t, servertag.CodeInvalidIcon, ve.Code)
		})
	}

	invalidColors := []struct {
		name  string
		color string
	}{
		{name: "empty", color: ""},
		{name: "hex", color: "#ff0000"},
		{name: "uppercase", color: "RED"},
		{name: "unknown", color: "unknown"},
		{name: "trailing space", color: "cobalt "},
	}
	for _, tc := range invalidColors {
		t.Run("invalid_color/"+tc.name, func(t *testing.T) {
			assert.False(t, servertag.IsValidColor(tc.color))
			_, err := servertag.Validate("APEX", "shield", tc.color)
			require.Error(t, err)
			var ve *servertag.ValidationError
			require.ErrorAs(t, err, &ve)
			assert.Equal(t, servertag.CodeInvalidColor, ve.Code)
		})
	}

	t.Run("precedence text before icon before color", func(t *testing.T) {
		_, err := servertag.Validate("X", "<svg>", "#ff0000")
		var ve *servertag.ValidationError
		require.ErrorAs(t, err, &ve)
		assert.Equal(t, servertag.CodeInvalidText, ve.Code)

		_, err = servertag.Validate("APEX", "<svg>", "#ff0000")
		require.ErrorAs(t, err, &ve)
		assert.Equal(t, servertag.CodeInvalidIcon, ve.Code)
	})
}

func TestValidateWithOptions_SkipReservedTerms(t *testing.T) {
	opts := servertag.ValidateOptions{SkipReservedTerms: true}

	got, err := servertag.ValidateWithOptions("CNCRD", "shield", "cobalt", opts)
	require.NoError(t, err)
	assert.Equal(t, "CNCRD", got.Text)

	got, err = servertag.ValidateWithOptions("STAFF", "shield", "cobalt", opts)
	require.NoError(t, err)
	assert.Equal(t, "STAFF", got.Text)

	// Default strict call still rejects reserved tags.
	_, strictErr := servertag.Validate("CNCRD", "shield", "cobalt")
	require.Error(t, strictErr)
	var ve *servertag.ValidationError
	require.ErrorAs(t, strictErr, &ve)
	assert.Equal(t, servertag.CodeReservedText, ve.Code)

	// Structural checks still run even with SkipReservedTerms.
	_, err = servertag.ValidateWithOptions("X", "shield", "cobalt", opts)
	require.ErrorAs(t, err, &ve)
	assert.Equal(t, servertag.CodeInvalidText, ve.Code)

	_, err = servertag.ValidateWithOptions("STAFF", "invalid", "cobalt", opts)
	require.ErrorAs(t, err, &ve)
	assert.Equal(t, servertag.CodeInvalidIcon, ve.Code)

	_, err = servertag.ValidateWithOptions("STAFF", "shield", "invalid", opts)
	require.ErrorAs(t, err, &ve)
	assert.Equal(t, servertag.CodeInvalidColor, ve.Code)
}

func TestEqualNormalized(t *testing.T) {
	candidate := models.ServerTag{Text: "Café", Icon: "shield", Color: "cobalt"}

	cases := []struct {
		name        string
		storedText  sql.NullString
		storedIcon  sql.NullString
		storedColor sql.NullString
		candidate   models.ServerTag
		want        bool
	}{
		{
			name:        "exact NFC match",
			storedText:  sql.NullString{String: "Café", Valid: true},
			storedIcon:  sql.NullString{String: "shield", Valid: true},
			storedColor: sql.NullString{String: "cobalt", Valid: true},
			candidate:   candidate,
			want:        true,
		},
		{
			name:        "stored NFD matches candidate NFC",
			storedText:  sql.NullString{String: "Cafe\u0301", Valid: true},
			storedIcon:  sql.NullString{String: "shield", Valid: true},
			storedColor: sql.NullString{String: "cobalt", Valid: true},
			candidate:   candidate,
			want:        true,
		},
		{
			name:        "stored NFC matches candidate NFD",
			storedText:  sql.NullString{String: "Café", Valid: true},
			storedIcon:  sql.NullString{String: "shield", Valid: true},
			storedColor: sql.NullString{String: "cobalt", Valid: true},
			candidate:   models.ServerTag{Text: "Cafe\u0301", Icon: "shield", Color: "cobalt"},
			want:        true,
		},
		{
			name:        "case mismatch",
			storedText:  sql.NullString{String: "café", Valid: true},
			storedIcon:  sql.NullString{String: "shield", Valid: true},
			storedColor: sql.NullString{String: "cobalt", Valid: true},
			candidate:   candidate,
			want:        false,
		},
		{
			name:        "icon mismatch",
			storedText:  sql.NullString{String: "Café", Valid: true},
			storedIcon:  sql.NullString{String: "star", Valid: true},
			storedColor: sql.NullString{String: "cobalt", Valid: true},
			candidate:   candidate,
			want:        false,
		},
		{
			name:        "color mismatch",
			storedText:  sql.NullString{String: "Café", Valid: true},
			storedIcon:  sql.NullString{String: "shield", Valid: true},
			storedColor: sql.NullString{String: "rose", Valid: true},
			candidate:   candidate,
			want:        false,
		},
		{
			name:        "null text",
			storedText:  sql.NullString{Valid: false},
			storedIcon:  sql.NullString{String: "shield", Valid: true},
			storedColor: sql.NullString{String: "cobalt", Valid: true},
			candidate:   candidate,
			want:        false,
		},
		{
			name:        "null icon",
			storedText:  sql.NullString{String: "Café", Valid: true},
			storedIcon:  sql.NullString{Valid: false},
			storedColor: sql.NullString{String: "cobalt", Valid: true},
			candidate:   candidate,
			want:        false,
		},
		{
			name:        "null color",
			storedText:  sql.NullString{String: "Café", Valid: true},
			storedIcon:  sql.NullString{String: "shield", Valid: true},
			storedColor: sql.NullString{Valid: false},
			candidate:   candidate,
			want:        false,
		},
		{
			name:        "all null",
			storedText:  sql.NullString{},
			storedIcon:  sql.NullString{},
			storedColor: sql.NullString{},
			candidate:   candidate,
			want:        false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := servertag.EqualNormalized(tc.storedText, tc.storedIcon, tc.storedColor, tc.candidate)
			assert.Equal(t, tc.want, got)
		})
	}
}

func makeRawTag(serverID, text, icon, color string) servertag.RawTag {
	return servertag.RawTag{
		ServerID: serverID,
		Text:     sql.NullString{String: text, Valid: true},
		Icon:     sql.NullString{String: icon, Valid: true},
		Color:    sql.NullString{String: color, Valid: true},
	}
}

func TestFilterForTier(t *testing.T) {
	raw := makeRawTag("srv-1", "APEX", "shield", "cobalt")

	for _, tier := range []string{entitlements.TierMach2, entitlements.TierMach3, entitlements.TierSelfHost} {
		t.Run("entitled/"+tier, func(t *testing.T) {
			got := servertag.FilterForTier(tier, raw)
			require.NotNil(t, got)
			assert.Equal(t, models.ServerTag{Text: "APEX", Icon: "shield", Color: "cobalt"}, *got)
		})
	}

	for _, tier := range []string{"", "unknown", entitlements.TierGroundspeed, entitlements.TierMach1} {
		t.Run("suppressed/"+tier, func(t *testing.T) {
			assert.Nil(t, servertag.FilterForTier(tier, raw))
		})
	}

	t.Run("incomplete tuple fails closed", func(t *testing.T) {
		incomplete := servertag.RawTag{
			ServerID: "srv-1",
			Text:     sql.NullString{String: "APEX", Valid: true},
			Icon:     sql.NullString{String: "shield", Valid: true},
		}
		assert.Nil(t, servertag.FilterForTier(entitlements.TierMach2, incomplete))
	})
}

func TestFilterForDisplay(t *testing.T) {
	ctx := context.Background()

	t.Run("entitled tiers return ServerTag", func(t *testing.T) {
		for _, tier := range []string{entitlements.TierMach2, entitlements.TierMach3, entitlements.TierSelfHost} {
			t.Run(tier, func(t *testing.T) {
				resolver := &stubServerTierResolver{tiers: map[string]string{"srv-1": tier}}
				got := servertag.FilterForDisplay(ctx, resolver, makeRawTag("srv-1", "APEX", "shield", "cobalt"))
				require.NotNil(t, got)
				assert.Equal(t, models.ServerTag{Text: "APEX", Icon: "shield", Color: "cobalt"}, *got)
				assert.Equal(t, []string{"srv-1"}, resolver.singleCalls)
			})
		}
	})

	t.Run("unentitled and unknown tiers fail closed to nil", func(t *testing.T) {
		for _, tier := range []string{entitlements.TierGroundspeed, entitlements.TierMach1, "unknown", ""} {
			t.Run("tier="+tier, func(t *testing.T) {
				resolver := &stubServerTierResolver{tiers: map[string]string{"srv-1": tier}}
				got := servertag.FilterForDisplay(ctx, resolver, makeRawTag("srv-1", "APEX", "shield", "cobalt"))
				assert.Nil(t, got)
			})
		}
	})

	t.Run("nil resolver fails closed", func(t *testing.T) {
		got := servertag.FilterForDisplay(ctx, nil, makeRawTag("srv-1", "APEX", "shield", "cobalt"))
		assert.Nil(t, got)
	})

	t.Run("empty server ID returns nil without calling resolver", func(t *testing.T) {
		resolver := &stubServerTierResolver{tiers: map[string]string{"": entitlements.TierMach3}}
		got := servertag.FilterForDisplay(ctx, resolver, makeRawTag("", "APEX", "shield", "cobalt"))
		assert.Nil(t, got)
		assert.Empty(t, resolver.singleCalls)
	})

	t.Run("incomplete SQL NullString tuple returns nil without calling resolver", func(t *testing.T) {
		incomplete := []servertag.RawTag{
			{
				ServerID: "srv-1",
				Text:     sql.NullString{Valid: false},
				Icon:     sql.NullString{String: "shield", Valid: true},
				Color:    sql.NullString{String: "cobalt", Valid: true},
			},
			{
				ServerID: "srv-1",
				Text:     sql.NullString{String: "APEX", Valid: true},
				Icon:     sql.NullString{Valid: false},
				Color:    sql.NullString{String: "cobalt", Valid: true},
			},
			{
				ServerID: "srv-1",
				Text:     sql.NullString{String: "APEX", Valid: true},
				Icon:     sql.NullString{String: "shield", Valid: true},
				Color:    sql.NullString{Valid: false},
			},
			{
				ServerID: "srv-1",
				Text:     sql.NullString{String: "", Valid: true},
				Icon:     sql.NullString{String: "shield", Valid: true},
				Color:    sql.NullString{String: "cobalt", Valid: true},
			},
		}
		for i, raw := range incomplete {
			resolver := &stubServerTierResolver{tiers: map[string]string{"srv-1": entitlements.TierMach3}}
			assert.False(t, raw.HasCompleteTuple(), "case %d", i)
			assert.Nil(t, raw.ToModel(), "case %d", i)
			assert.Nil(t, servertag.FilterForDisplay(ctx, resolver, raw), "case %d", i)
			assert.Empty(t, resolver.singleCalls, "case %d", i)
		}
	})
}

func TestBatchFilterForDisplay(t *testing.T) {
	ctx := context.Background()

	t.Run("deduplicates server IDs, skips incomplete entries, and resolves once", func(t *testing.T) {
		resolver := &stubServerTierResolver{
			tiers: map[string]string{
				"srv-mach2":    entitlements.TierMach2,
				"srv-mach3":    entitlements.TierMach3,
				"srv-selfhost": entitlements.TierSelfHost,
				"srv-mach1":    entitlements.TierMach1,
				"srv-free":     entitlements.TierGroundspeed,
				"srv-unknown":  "unknown",
			},
		}
		raws := []servertag.RawTag{
			makeRawTag("srv-mach2", "APEX", "shield", "cobalt"),
			makeRawTag("srv-free", "FREE", "star", "rose"),
			makeRawTag("srv-mach2", "APEX", "shield", "cobalt"), // duplicate server ID
			{
				ServerID: "srv-incomplete",
				Text:     sql.NullString{String: "INC", Valid: true},
				Icon:     sql.NullString{Valid: false},
				Color:    sql.NullString{String: "teal", Valid: true},
			},
			makeRawTag("", "NONE", "flame", "ember"), // empty server ID
			makeRawTag("srv-mach1", "M1", "zap", "amber"),
			makeRawTag("srv-mach3", "M3", "crown", "violet"),
			makeRawTag("srv-selfhost", "SELF", "rocket", "emerald"),
			makeRawTag("srv-unknown", "UNK", "leaf", "lime"),
		}

		got := servertag.BatchFilterForDisplay(ctx, resolver, raws)
		require.Len(t, got, len(raws))

		assert.Equal(t, &models.ServerTag{Text: "APEX", Icon: "shield", Color: "cobalt"}, got[0])
		assert.Nil(t, got[1])
		assert.Equal(t, &models.ServerTag{Text: "APEX", Icon: "shield", Color: "cobalt"}, got[2])
		assert.Nil(t, got[3])
		assert.Nil(t, got[4])
		assert.Nil(t, got[5])
		assert.Equal(t, &models.ServerTag{Text: "M3", Icon: "crown", Color: "violet"}, got[6])
		assert.Equal(t, &models.ServerTag{Text: "SELF", Icon: "rocket", Color: "emerald"}, got[7])
		assert.Nil(t, got[8])

		assert.Empty(t, resolver.singleCalls)
		require.Len(t, resolver.batchCalls, 1)
		assert.Equal(t, []string{
			"srv-mach2",
			"srv-free",
			"srv-mach1",
			"srv-mach3",
			"srv-selfhost",
			"srv-unknown",
		}, resolver.batchCalls[0])
	})

	t.Run("nil resolver fails closed to nil slice entries", func(t *testing.T) {
		raws := []servertag.RawTag{
			makeRawTag("srv-1", "APEX", "shield", "cobalt"),
			makeRawTag("srv-2", "LABS", "gem", "sky"),
		}
		got := servertag.BatchFilterForDisplay(ctx, nil, raws)
		require.Len(t, got, 2)
		assert.Nil(t, got[0])
		assert.Nil(t, got[1])
	})

	t.Run("empty input returns empty slice without calling resolver", func(t *testing.T) {
		resolver := &stubServerTierResolver{}
		got := servertag.BatchFilterForDisplay(ctx, resolver, nil)
		assert.Empty(t, got)
		assert.Empty(t, resolver.batchCalls)
		assert.Empty(t, resolver.singleCalls)
	})

	t.Run("all incomplete or empty server IDs skip resolver call", func(t *testing.T) {
		resolver := &stubServerTierResolver{
			tiers: map[string]string{"srv-1": entitlements.TierMach3},
		}
		raws := []servertag.RawTag{
			{
				ServerID: "srv-1",
				Text:     sql.NullString{String: "APEX", Valid: true},
				Icon:     sql.NullString{Valid: false},
				Color:    sql.NullString{String: "cobalt", Valid: true},
			},
			makeRawTag("", "LABS", "gem", "sky"),
		}
		got := servertag.BatchFilterForDisplay(ctx, resolver, raws)
		require.Len(t, got, 2)
		assert.Nil(t, got[0])
		assert.Nil(t, got[1])
		assert.Empty(t, resolver.batchCalls)
		assert.Empty(t, resolver.singleCalls)
	})
}
