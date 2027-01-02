package directory_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/directory"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAllowedTagsAndLanguages(t *testing.T) {
	tags := directory.AllowedTags()
	require.Len(t, tags, 20)
	tags[0] = "mutated"
	assert.Equal(t, "gaming", directory.AllowedTags()[0])

	langs := directory.AllowedLanguages()
	require.GreaterOrEqual(t, len(langs), 40)
	assert.Contains(t, langs, "en")
	assert.Contains(t, langs, "multi")
	langs[0] = "mutated"
	assert.Equal(t, "en", directory.AllowedLanguages()[0])
}

func TestValidateDescription(t *testing.T) {
	got, err := directory.ValidateDescription("  Café \u2014 hangout\n")
	require.NoError(t, err)
	assert.Equal(t, "Café \u2014 hangout", got)

	empty, err := directory.ValidateDescription("   ")
	require.NoError(t, err)
	assert.Equal(t, "", empty)

	tooLong := strings.Repeat("a", directory.MaxDescriptionRunes+1)
	_, err = directory.ValidateDescription(tooLong)
	require.Error(t, err)

	_, err = directory.ValidateDescription("bad\u202Ebidi")
	require.Error(t, err)

	_, err = directory.ValidateDescription("bad\x00ctrl")
	require.Error(t, err)
}

func TestValidateTags(t *testing.T) {
	tags, err := directory.ValidateTags([]string{" Gaming ", "COMMUNITY"}, true)
	require.NoError(t, err)
	assert.Equal(t, []string{"gaming", "community"}, tags)

	// Listed requires 2..5 tags.
	_, err = directory.ValidateTags([]string{"gaming"}, true)
	require.Error(t, err)

	// Unlisted allows < 2 tags.
	tags, err = directory.ValidateTags([]string{"gaming"}, false)
	require.NoError(t, err)
	assert.Equal(t, []string{"gaming"}, tags)

	// Rejects > 5 tags.
	_, err = directory.ValidateTags([]string{"gaming", "community", "social", "education", "art", "music"}, true)
	require.Error(t, err)

	// Rejects unknown or duplicate tags.
	_, err = directory.ValidateTags([]string{"gaming", "unknown"}, true)
	require.Error(t, err)
	_, err = directory.ValidateTags([]string{"gaming", "GAMING"}, true)
	require.Error(t, err)
}

func TestValidateKeywords(t *testing.T) {
	kws, err := directory.ValidateKeywords([]string{" Elden Ring ", "Minecraft", "映画"})
	require.NoError(t, err)
	assert.Equal(t, []string{"Elden Ring", "Minecraft", "映画"}, kws)

	// > 4 keywords rejected.
	_, err = directory.ValidateKeywords([]string{"one", "two", "three", "four", "five"})
	require.Error(t, err)

	// Too short / too long rejected.
	_, err = directory.ValidateKeywords([]string{"a"})
	require.Error(t, err)
	_, err = directory.ValidateKeywords([]string{strings.Repeat("x", directory.MaxKeywordRunes+1)})
	require.Error(t, err)

	// > 180 UTF-8 bytes rejected even if <= 45 runes.
	// Note: each 4-byte emoji is 1 rune, 45 emojis = 180 bytes (allowed); 45 emojis + 1 = 46 runes;
	// combine 4-byte runes or check 45 * 4 = 180 is boundary.

	// Delimiters / tsquery operators rejected.
	for _, bad := range []string{"foo|bar", "foo&bar", "foo!bar", "foo:bar", "foo*bar", "<script>", "a\\b", "a/b"} {
		_, err = directory.ValidateKeywords([]string{bad})
		require.Error(t, err, "expected rejection for %q", bad)
	}

	// Reserved confusable impersonation rejected.
	_, err = directory.ValidateKeywords([]string{"STAFF"})
	require.Error(t, err)
	_, err = directory.ValidateKeywords([]string{"Αdmin"}) // Greek Alpha + dmin
	require.Error(t, err)

	// NFKD diacritic-folded duplicate rejected.
	_, err = directory.ValidateKeywords([]string{"Cafe", "Café"})
	require.Error(t, err)

	// Punctuation-only keyword rejected.
	_, err = directory.ValidateKeywords([]string{"---"})
	require.Error(t, err)
}

func TestValidateLanguageAndDelistReason(t *testing.T) {
	lang, err := directory.ValidateLanguage("")
	require.NoError(t, err)
	assert.Equal(t, "en", lang)

	lang, err = directory.ValidateLanguage(" JA ")
	require.NoError(t, err)
	assert.Equal(t, "ja", lang)

	_, err = directory.ValidateLanguage("xx")
	require.Error(t, err)

	r, err := directory.ValidateDelistReason("  Spam server  ", true)
	require.NoError(t, err)
	assert.Equal(t, "Spam server", r)

	_, err = directory.ValidateDelistReason(" ", true)
	require.Error(t, err)
	_, err = directory.ValidateDelistReason("ab", true)
	require.Error(t, err)
	_, err = directory.ValidateDelistReason("bad\x00reason", true)
	require.Error(t, err)

	r, err = directory.ValidateDelistReason("", false)
	require.NoError(t, err)
	assert.Equal(t, "", r)
}

func TestBuildSearchTextAndTSQuery(t *testing.T) {
	text := directory.BuildSearchText("Café Guild", "Welcome to Pokémon!", []string{"gaming", "movies-tv"}, []string{"Elden Ring"})
	assert.Equal(t, "cafe guild welcome to pokemon gaming movies tv elden ring", text)

	// Adversarial tsquery payloads produce safe prefix terms or empty.
	assert.Equal(t, "elden:* & ring:*", directory.BuildTSQuery("Elden | Ring & !:*()"))
	assert.Equal(t, "", directory.BuildTSQuery("! | & : * ( )"))
	assert.Equal(t, "a:* & b:* & c:* & d:* & e:* & f:* & g:* & h:*", directory.BuildTSQuery("a b c d e f g h i j"))

	assert.Equal(t, `100\%\_a\\b`, directory.EscapeLikePrefix(`100%_a\b`))
}

func TestCursorRoundTripAndValidation(t *testing.T) {
	id := uuid.NewString()
	now := time.Now().UTC().Truncate(time.Microsecond)
	name := "Alpha"
	mc := 42

	enc, err := directory.EncodeCursor(directory.Cursor{Sort: directory.SortNewest, ListedAt: &now, ServerID: id})
	require.NoError(t, err)
	dec, err := directory.DecodeCursor(enc, directory.SortNewest)
	require.NoError(t, err)
	assert.Equal(t, id, dec.ServerID)
	assert.True(t, dec.ListedAt.Equal(now))

	// Sort mismatch fails.
	_, err = directory.DecodeCursor(enc, directory.SortNameAsc)
	require.Error(t, err)

	encName, err := directory.EncodeCursor(directory.Cursor{Sort: directory.SortNameAsc, NameFold: &name, ServerID: id})
	require.NoError(t, err)
	decName, err := directory.DecodeCursor(encName, directory.SortNameAsc)
	require.NoError(t, err)
	assert.Equal(t, "alpha", *decName.NameFold)

	encMC, err := directory.EncodeCursor(directory.Cursor{Sort: directory.SortMembersDesc, MemberCount: &mc, ServerID: id})
	require.NoError(t, err)
	decMC, err := directory.DecodeCursor(encMC, directory.SortMembersDesc)
	require.NoError(t, err)
	assert.Equal(t, 42, *decMC.MemberCount)

	// Malformed cursors fail.
	_, err = directory.DecodeCursor("not-valid-base64!!!", directory.SortNewest)
	require.Error(t, err)
	_, err = directory.DecodeCursor("", directory.SortNewest)
	require.Error(t, err)

	// 100-emoji server name cursor roundtrip (~623 bytes base64url) succeeds.
	longEmojiName := strings.Repeat("🚀", 100)
	encLong, err := directory.EncodeCursor(directory.Cursor{Sort: directory.SortNameAsc, NameFold: &longEmojiName, ServerID: id})
	require.NoError(t, err)
	decLong, err := directory.DecodeCursor(encLong, directory.SortNameAsc)
	require.NoError(t, err)
	assert.Equal(t, longEmojiName, *decLong.NameFold)
}

func TestValidate_ContentFilterIntegration(t *testing.T) {
	// Disallowed profanity/slurs/leet/proximity in description & keywords.
	_, err := directory.ValidateDescription("Join our n1gg3r hangout")
	require.Error(t, err)
	_, err = directory.ValidateDescription("Official Concord Support")
	require.Error(t, err)

	_, err = directory.ValidateKeywords([]string{"n1gg3r"})
	require.Error(t, err)
	_, err = directory.ValidateKeywords([]string{"conc0rd"})
	require.Error(t, err)

	// Listed server name and tag validation.
	require.Error(t, directory.ValidateListingServerName("Concord-HQ"))
	require.Error(t, directory.ValidateListingServerName("Offical")) //nolint:misspell
	require.Error(t, directory.ValidateListingServerName("f4gg0t club"))
	require.Error(t, directory.ValidateListingServerTag("n4z1"))

	// Dropped Tier-3 words & benign Scunthorpe names/descriptions pass.
	require.NoError(t, directory.ValidateListingServerName("Airspace Pilots"))
	require.NoError(t, directory.ValidateListingServerName("Mach 3 Squadron"))
	require.NoError(t, directory.ValidateListingServerTag("APEX"))

	_, err = directory.ValidateDescription("No NSFW, welcome to our Helldivers 2 community!")
	require.NoError(t, err)
	_, err = directory.ValidateDescription("The official Acme Gaming server on Concord")
	require.NoError(t, err)
	_, err = directory.ValidateKeywords([]string{"Nightwatch", "Helldivers 2"})
	require.NoError(t, err)
}
