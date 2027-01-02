package vanityinvite_test

import (
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/vanityinvite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateSlug_Grammar(t *testing.T) {
	valid := []struct {
		raw  string
		want string
	}{
		{"abc", "abc"},
		{"Apex-Squad-1", "apex-squad-1"},
		{"a-b", "a-b"},
		{"12345678901234567890123456789012", "12345678901234567890123456789012"},
		{"retro-gaming", "retro-gaming"},
		{"mod-pack-2026", "mod-pack-2026"},
	}
	for _, tc := range valid {
		got, err := vanityinvite.ValidateSlug(tc.raw)
		require.NoError(t, err, "expected valid slug for %q", tc.raw)
		assert.Equal(t, tc.want, got)
	}

	invalid := []string{
		"",
		"ab",
		"123456789012345678901234567890123", // 33 chars
		"-abc",
		"abc-",
		"a--b",
		"foo---bar",
		" abc",
		"abc ",
		"under_score",
		"dot.slug",
		"slash/slug",
		"café",
		"\u212abc", // Kelvin sign K
	}
	for _, raw := range invalid {
		_, err := vanityinvite.ValidateSlug(raw)
		require.Error(t, err, "expected invalid slug error for %q", raw)
		var ve *vanityinvite.ValidationError
		require.True(t, errors.As(err, &ve))
		assert.Equal(t, vanityinvite.CodeInvalidSlug, ve.Code)
	}
}

func TestValidateSlug_ReservedAndBrandSquatting(t *testing.T) {
	reserved := []string{
		"api", "download", "friends", "login", "well-known",
		"concord", "concordvoice", "concord-voice", "concrod", "conc0rd",
		"concord-hq", "con-cord-team", "c0nc0rd",
		"official", "offical", "0ff1c1al", //nolint:misspell
		"support", "suport", "5upp0rt", //nolint:misspell
		"security", "5ecur1ty",
		"verified", "verifed", "ver1f1ed",
		"admin", "admnin", "4dmin", "adm1n",
		"staff", "5taff", "staf",
		"billing", "bi11ing",
	}
	for _, raw := range reserved {
		_, err := vanityinvite.ValidateSlug(raw)
		require.Error(t, err, "expected reserved error for %q", raw)
		var ve *vanityinvite.ValidationError
		require.True(t, errors.As(err, &ve))
		assert.Equal(t, vanityinvite.CodeReservedSlug, ve.Code, "slug %q", raw)
	}
}

func TestValidateSlug_Tier3ExplicitDropsAllowed(t *testing.T) {
	allowed := []string{
		"nightwatch",
		"airspace",
		"mach",
		"mach1",
		"mach2",
		"mach3",
		"supersonic",
		"hypersonic",
		"groundspeed",
		"wing",
		"squadron",
		"afterburner",
		"founders",
	}
	for _, raw := range allowed {
		got, err := vanityinvite.ValidateSlug(raw)
		require.NoError(t, err, "dropped Tier-3 word %q must be allowed", raw)
		assert.Equal(t, raw, got)
	}
}

func TestValidateSlug_ProfanitySlursLeetAndProximity(t *testing.T) {
	blocked := []string{
		// Tier 1 severe + leet + repeat + proximity <= 1
		"fuck",
		"fuuuuck",
		"f-u-c-k",
		"fvck-club",
		"nigger",
		"n1gg3r",
		"niggxr",
		"my-n1gga-hub",
		"faggot",
		"f4gg0t",
		"faggt",
		"hitler",
		"h1tl3r",
		"heil-hitler",
		"nazi-guild",
		"n4z1",
		"retard",
		"r3t4rd",
		"retad",
		"cunt-club",
		"pussy-cat",
		"rapist",
		"1488",
		// Tier 2 profanity exact/segment/compact
		"bitch",
		"b1tch",
		"my-shit-post",
		"puta-madre",
	}
	for _, raw := range blocked {
		_, err := vanityinvite.ValidateSlug(raw)
		require.Error(t, err, "expected disallowed error for %q", raw)
		var ve *vanityinvite.ValidationError
		require.True(t, errors.As(err, &ve))
		assert.Equal(t, vanityinvite.CodeDisallowedSlug, ve.Code, "slug %q", raw)
	}
}

func TestValidateSlug_BenignCommunityAndScunthorpeAllowed(t *testing.T) {
	allowed := []string{
		"classic",
		"cockpit",
		"peacock",
		"grape",
		"scrape",
		"assassin",
		"knight",
		"night",
		"document",
		"title",
		"analysis",
		"scunthorpe",
		"sussex",
		"essex",
		"hello",
		"shell",
		"helldivers",
		"demon-slayers",
		"titan-squad",
		"hero-zero",
		"gay-gamers",
		"queer-craft",
		"lesbian-book-club",
		"trans-writers",
		"apex-guild",
		"twitch-streamers",
		"witcher-fans",
		"think-tank",
		"seven-seas",
		"invest-club",
		"kitchen-crew",
		"concept-art",
		"chrono-trigger",
		"skywalker",
		"you-got-this",
		"play-with-words",
		"chess-pawn",
		"water-pistol",
	}
	for _, raw := range allowed {
		got, err := vanityinvite.ValidateSlug(raw)
		require.NoError(t, err, "benign slug %q must not false-positive", raw)
		assert.Equal(t, raw, got)
	}
}

func TestIsValidLookupSlug(t *testing.T) {
	assert.True(t, vanityinvite.IsValidLookupSlug("Apex-Squad"))
	assert.True(t, vanityinvite.IsValidLookupSlug("abc"))
	assert.False(t, vanityinvite.IsValidLookupSlug("ab"))
	assert.False(t, vanityinvite.IsValidLookupSlug("a--b"))
	assert.False(t, vanityinvite.IsValidLookupSlug("-abc"))
	assert.False(t, vanityinvite.IsValidLookupSlug("abc-"))
	assert.Equal(t, "apex-squad", vanityinvite.NormalizeLookup("Apex-Squad"))
}

func TestValidateSlugWithOptions_SkipBrandReserved(t *testing.T) {
	opts := vanityinvite.ValidateOptions{SkipBrandReserved: true}

	for _, slug := range []string{"concord", "concord-voice", "official", "concord-support", "staff"} {
		got, err := vanityinvite.ValidateSlugWithOptions(slug, opts)
		require.NoError(t, err, "allowlisted slug %q should pass", slug)
		assert.Equal(t, slug, got)

		// Default strict call still blocks it.
		_, strictErr := vanityinvite.ValidateSlug(slug)
		require.Error(t, strictErr)
		var ve *vanityinvite.ValidationError
		require.ErrorAs(t, strictErr, &ve)
		assert.Equal(t, vanityinvite.CodeReservedSlug, ve.Code)
	}

	// Structural/route-colliding slugs stay blocked even when allowlisted.
	for _, slug := range []string{"api", "login", "well-known", "robots"} {
		_, err := vanityinvite.ValidateSlugWithOptions(slug, opts)
		require.Error(t, err, "structural slug %q must stay blocked", slug)
		var ve *vanityinvite.ValidationError
		require.ErrorAs(t, err, &ve)
		assert.Equal(t, vanityinvite.CodeReservedSlug, ve.Code)
	}

	// Slurs and profanity stay blocked even when allowlisted.
	for _, slug := range []string{"concord-fuck", "n1gg3r"} {
		_, err := vanityinvite.ValidateSlugWithOptions(slug, opts)
		require.Error(t, err, "disallowed slug %q must stay blocked", slug)
		var ve *vanityinvite.ValidationError
		require.ErrorAs(t, err, &ve)
		assert.Equal(t, vanityinvite.CodeDisallowedSlug, ve.Code)
	}
}
