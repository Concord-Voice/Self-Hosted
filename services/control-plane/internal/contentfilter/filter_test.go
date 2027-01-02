package contentfilter_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/contentfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func assertCode(t *testing.T, err error, wantCode string, input string) {
	t.Helper()
	require.Error(t, err, "expected error for %q", input)
	var ve *contentfilter.ViolationError
	require.True(t, errors.As(err, &ve), "expected *contentfilter.ViolationError for %q, got %T", input, err)
	assert.Equal(t, wantCode, ve.Code, "input %q", input)
	// Error message must never echo candidate text.
	if len(strings.TrimSpace(input)) >= 3 {
		assert.NotContains(t, strings.ToLower(ve.Error()), strings.ToLower(strings.TrimSpace(input)))
	}
}

func TestCheckDirectoryName_Tier1SlursLeetHomoglyphAndProximity(t *testing.T) {
	blocked := []string{
		"fuck",
		"fuck!",
		"f u c k us",
		"to f a g us",
		"FUUUUCK",
		"nigggger",
		"faggggot",
		"f.u.c.k",
		"f u c k",
		"shit!",
		"cunt!",
		"nigger",
		"N1gg3r",
		"niggxr",
		"n_i_g_g_e_r",
		"n 1 g g 3 r",
		"faggot",
		"f4gg0t",
		"faggt",
		"hitler",
		"h1tl3r",
		"Heil Hitler",
		"nazi guild",
		"n4z1",
		"retard",
		"r3t4rd",
		"retad",
		"cunt club",
		"1488",
		"f\u00e1ggot",           // NFKD diacritic
		"\u043f\u0456gg\u0435r", // mixed homoglyph e/i
		"h\u0456tl\u0435r",      // Cyrillic i/e homoglyphs
		"k\u0430ke kike",        // Cyrillic a + slur
	}
	for _, name := range blocked {
		assertCode(t, contentfilter.CheckDirectoryName(name), contentfilter.CodeDirectoryDisallowed, name)
	}
}

func TestCheckDirectoryName_Tier2Profanity(t *testing.T) {
	blocked := []string{
		"bitch",
		"b1tch",
		"my shit post",
		"puta madre",
		"whorehouse",
		"fvck-club",
	}
	for _, name := range blocked {
		assertCode(t, contentfilter.CheckDirectoryName(name), contentfilter.CodeDirectoryDisallowed, name)
	}
}

func TestCheckDirectoryName_Tier3SquattingAndProximity(t *testing.T) {
	reserved := []string{
		"Concord",
		"Conc0rd",
		"Concrod",
		"Concord-HQ",
		"C o n c o r d",
		"\u0421oncord", // Cyrillic Es
		"Official",
		"Offical", //nolint:misspell
		"Admnin",  //nolint:misspell
		"Verifed", //nolint:misspell
		"Suport",  //nolint:misspell
		"STAFF",
		"\u0391dmin", // Greek Alpha
		"0ff1c1al",
		"5upp0rt",
		"Support!!",
		"Concrd!!",
	}
	for _, name := range reserved {
		assertCode(t, contentfilter.CheckDirectoryName(name), contentfilter.CodeDirectoryReserved, name)
	}
}

func TestCheckDirectory_Tier3ExplicitDropsAllowed(t *testing.T) {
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
		"Airspace Pilots",
		"Mach 3 Squadron",
	}
	for _, item := range allowed {
		require.NoError(t, contentfilter.CheckDirectoryName(item), "dropped Tier-3 word %q must be allowed as name", item)
		require.NoError(t, contentfilter.CheckDirectoryKeyword(item), "dropped Tier-3 word %q must be allowed as keyword", item)
	}
}

func TestCheckDirectory_BenignAndScunthorpeAllowed(t *testing.T) {
	allowedNames := []string{
		"Classic Gaming",
		"Cockpit Pilots",
		"Peacock Art",
		"Grape & Wine",
		"Assassin's Guild",
		"Knight's Watch",
		"Document Hub",
		"Title Fight",
		"Analysis Lab",
		"Scunthorpe United",
		"Sussex Dev",
		"Hello World",
		"Helldivers 2",
		"Demon Slayers",
		"Titan Squad",
		"Hero Zero",
		"Gay Gamers",
		"Queer Craft",
		"Lesbian Book Club",
		"Trans Writers",
		"Invest Club",
		"Skyscraper Builders",
		"Saltwater Aquariums",
		"Torpedo Bay",
		"Raccoon Caf\u00e9",
		"Spicy Food",
		"Lollipop Guild",
		"Linux Support",
		"Domination & Inferno CS2 Server",
		"3D Rigger Community",
		"Best Regards",
		"Modest Bakers",
		"Banker & Walker Guild",
		"Monkey Business",
		"Anti-Racist Allies",
		"Burn & Build",
		"Coke Zero Fans",
		"Klondike Explorers",
		"Violin & Aioli",
		"AlphaGaming",
		"Concordia University Study Group",
		"Concorde Flight Sim Team",
		"Sweetwater Musicians",
		"Fishing Club",
		"Hooked on Books",
		"Basement Gamers",
		"Comic Con",
		"Night City",
		"K-Pop Music",
		"Bob's Burgers",
		"Chiller Lounge",
		"Hockey Club",
		"Spades Club",
		"Ski Slopes",
		"Skeet Shooting",
		"Pickleball Dinks",
		"Sega Retro",
		"Gays and Queers",
		"Queers Who Game",
		"Lesbians Who Code",
		"Four Horsemen",
		"Norsemen Gaming",
		"Reimbursement & Appeasement",
		"Noncentral Hub",
		"Pussycat Dolls",
		"Blacks Who Code",
		"Blackman Family",
		"Cheeseheads United",
		"Clansman Gaming",
		"Bitte Lesen",
		"Against Tyranny",
		"Tyranny Players",
		"Daily Rewards",
		"Reward Club",
		"No Setback",
		"Stuff",
		"Hardcore Gaming",
		"Necro Builds",
		"Foobar Developers",
		"Maryland Crabs",
		"House Flipping",
		"Scallywag Crew",
		"Nicht Kompetitiv",
		"Gatos negros",
	}
	for _, name := range allowedNames {
		require.NoError(t, contentfilter.CheckDirectoryName(name), "benign name %q must not false-positive", name)
	}

	allowedDescriptions := []string{
		"",
		"   ",
		"No NSFW content, 18+ friendly!",
		"We watch ink drawings and share pen sketches",
		"Welcome! We support new players and verify speedruns.",
		"Classic Helldivers 2 cockpit pilots & Scunthorpe united!",
		"Domination & Inferno CS2 Server with 3D Rigger Community.",
		"Hanging out in the basement playing retro games!",
		"Join us at Spades Club or on the Ski Slopes this weekend!",
		"Community hosted on Concord where players share clips, art, music, and weekly tournament schedules for our team.",
		"Blacks Who Code is a community for software engineers.",
		"Blackman Family reunion and gaming server.",
		"Against Tyranny players sharing builds and guides.",
		"Talking about cool stuff on Concord with friends.",
		"Hardcore Gaming community for ARPG players.",
		"Example foobar snippets and code reviews.",
		"Wir spielen nicht kompetitiv",
		"Comunidad de café negro y gatos negros.",
	}
	for _, desc := range allowedDescriptions {
		require.NoError(t, contentfilter.CheckDirectoryDescription(desc), "benign description %q must not false-positive", desc)
	}
}

func TestCheckDirectoryDescription_BlockedCases(t *testing.T) {
	disallowed := []string{
		"Welcome to our n1gg3r hangout",
		"Join f u c k club today",
		"Join f u c k us today",
		"Best h1tl3r memes",
		"b1tch please join us",
	}
	for _, desc := range disallowed {
		assertCode(t, contentfilter.CheckDirectoryDescription(desc), contentfilter.CodeDirectoryDisallowed, desc)
	}

	reserved := []string{
		"Official Concord Support server",
		"Conc0rd Staff announcements",
		"Welcome to Concord Voice!",
		"Welcome to C o n c o r d V o i c e",
		"Welcome to ConcordStaff",
		"ConcordOfficial announcements",
		"C o n c o r d S t a f f",
		"C o n c o r d Staff",
		"Official C o n c o r d",
		"Concord S t a f f",
		"Welcome to Concord V o i c e",
		"Welcome to Concord V o i c e!",
		"Welcome to C o n c o r d Voice",
		"Welcome to C o n c o r d Voice!",
		"Concord Support!!",
	}
	for _, desc := range reserved {
		assertCode(t, contentfilter.CheckDirectoryDescription(desc), contentfilter.CodeDirectoryReserved, desc)
	}
}

func TestCheckDirectoryKeyword(t *testing.T) {
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Elden Ring"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Nightwatch"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Helldivers 2"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Basement Gamers"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Spades Club"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Ski Slopes"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Four Horsemen"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Norsemen Gaming"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Blacks Who Code"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Blackman Family"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Against Tyranny"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Tyranny Players"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Reward"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Stuff"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Hardcore Gaming"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Foobar Developers"))
	require.NoError(t, contentfilter.CheckDirectoryKeyword("Gatos negros"))

	assertCode(t, contentfilter.CheckDirectoryKeyword("f u c k us"), contentfilter.CodeDirectoryDisallowed, "f u c k us")
	assertCode(t, contentfilter.CheckDirectoryKeyword("semen"), contentfilter.CodeDirectoryDisallowed, "semen")
	assertCode(t, contentfilter.CheckDirectoryKeyword("s e m e n"), contentfilter.CodeDirectoryDisallowed, "s e m e n")
	assertCode(t, contentfilter.CheckDirectoryKeyword("nonce"), contentfilter.CodeDirectoryDisallowed, "nonce")
	assertCode(t, contentfilter.CheckDirectoryKeyword("n o n c e"), contentfilter.CodeDirectoryDisallowed, "n o n c e")

	assertCode(t, contentfilter.CheckDirectoryKeyword("STAFF"), contentfilter.CodeDirectoryReserved, "STAFF")
	assertCode(t, contentfilter.CheckDirectoryKeyword("\u0391dmin"), contentfilter.CodeDirectoryReserved, "\u0391dmin")
	assertCode(t, contentfilter.CheckDirectoryKeyword("conc0rd"), contentfilter.CodeDirectoryReserved, "conc0rd")
	assertCode(t, contentfilter.CheckDirectoryKeyword("n1gg3r"), contentfilter.CodeDirectoryDisallowed, "n1gg3r")
}

func TestCheckDirectoryServerTag(t *testing.T) {
	require.NoError(t, contentfilter.CheckDirectoryServerTag(""))
	require.NoError(t, contentfilter.CheckDirectoryServerTag("APEX"))
	require.NoError(t, contentfilter.CheckDirectoryServerTag("HELL2"))

	assertCode(t, contentfilter.CheckDirectoryServerTag("f4gg0"), contentfilter.CodeDirectoryDisallowed, "f4gg0")
	assertCode(t, contentfilter.CheckDirectoryServerTag("n4z1"), contentfilter.CodeDirectoryDisallowed, "n4z1")
	assertCode(t, contentfilter.CheckDirectoryServerTag("b1tch"), contentfilter.CodeDirectoryDisallowed, "b1tch")
}

func TestCheckDirectoryWithOptions_SkipReservedTerms(t *testing.T) {
	opts := contentfilter.CheckOptions{SkipReservedTerms: true}

	require.NoError(t, contentfilter.CheckDirectoryNameWithOptions("Concord Voice", opts))
	require.NoError(t, contentfilter.CheckDirectoryNameWithOptions("Official Concord Support", opts))
	require.NoError(t, contentfilter.CheckDirectoryKeywordWithOptions("Concord", opts))
	require.NoError(t, contentfilter.CheckDirectoryKeywordWithOptions("STAFF", opts))
	require.NoError(t, contentfilter.CheckDirectoryDescriptionWithOptions("Concord Voice Official Support", opts))

	// Default strict calls still block reserved terms.
	assertCode(t, contentfilter.CheckDirectoryName("Concord Voice"), contentfilter.CodeDirectoryReserved, "Concord Voice")
	assertCode(t, contentfilter.CheckDirectoryKeyword("Concord"), contentfilter.CodeDirectoryReserved, "Concord")
	assertCode(t, contentfilter.CheckDirectoryDescription("Concord Voice Official Support"), contentfilter.CodeDirectoryReserved, "Concord Voice Official Support")

	// Slurs and profanity remain blocked even with SkipReservedTerms.
	assertCode(t, contentfilter.CheckDirectoryNameWithOptions("Concord n1gg3r", opts), contentfilter.CodeDirectoryDisallowed, "Concord n1gg3r")
	assertCode(t, contentfilter.CheckDirectoryKeywordWithOptions("f u c k us", opts), contentfilter.CodeDirectoryDisallowed, "f u c k us")
	assertCode(t, contentfilter.CheckDirectoryDescriptionWithOptions("Official Concord f4gg0t", opts), contentfilter.CodeDirectoryDisallowed, "Official Concord f4gg0t")
}
