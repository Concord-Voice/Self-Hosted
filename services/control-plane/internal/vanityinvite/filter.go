package vanityinvite

import (
	"embed"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/contentfilter"
)

//go:embed wordlists/severe_roots.txt wordlists/profanity_exact.txt
var wordlistFS embed.FS

// structuralReservedExactWords are route-colliding or platform-structural slugs
// that remain blocked even for servers on server_reserved_term_allowlist.
var structuralReservedExactWords = []string{
	"api", "app", "auth", "cdn", "docs", "download", "downloads", "f",
	"favicon", "friends", "health", "healthz", "home", "index",
	"invite", "invites", "join", "login", "logout", "media", "oauth",
	"privacy", "readyz", "register", "robots", "settings",
	"signup", "sitemap", "static", "status", "terms", "tos",
	"updates", "verify", "well-known", "ws", "www",
	"billing", "pricing", "redeem", "sso", "feedback", "abuse", "legal",
	"dmca", "internal", "localhost", "null", "undefined", "server",
	"servers", "channel", "channels", "user", "users", "account",
	"profile", "explore", "discover",
}

// brandAuthorityExactWords are brand and authority terms that may be bypassed
// only for servers explicitly listed in server_reserved_term_allowlist.
var brandAuthorityExactWords = []string{
	"concord", "concordvoice", "concord-voice", "admin", "administrator",
	"staff", "moderator", "mod", "mods", "owner", "system", "official",
	"verified", "team", "dev", "devs", "developer", "developers", "root",
	"bot", "bots", "trust", "safety", "help", "support", "security",
}

var brandProximityRoots = []string{
	"concord", "concordvoice", "official", "support", "security",
	"verified", "admin", "staff", "moderator", "system", "billing",
}

// benignMaskWords prevents Scunthorpe false positives during Tier-1 substring
// and sliding-window scans without exempting real slurs elsewhere in a slug.
var benignMaskWords = []string{
	"scunthorpe", "therapist", "assassin", "document", "analysis",
	"cockpit", "peacock", "hancock", "babcock", "hitchcock", "cocktail",
	"cockerel", "cockatoo", "classic", "dickens", "helldivers", "hellhound",
	"knight", "shiitake", "shitake", "scrape", "drape", "trapeze",
	"grape", "sussex", "essex", "fickle", "flicker", "flick", "title",
	"class", "grass", "bass", "pass", "hello", "shell", "night", "invest",
}

var (
	structuralReservedSet map[string]struct{}
	brandAuthoritySet     map[string]struct{}
	foldedBrandRoots      []string
	foldedBenignMaskWords []string
	benignMaskSet         map[string]struct{}
	severeRoots           []string
	severeProximityRoots  []string
	collapsedSevereRoots  map[string]struct{}
	profanityExactSet     map[string]struct{}
	collapsedProfanitySet map[string]struct{}
)

func init() {
	structuralReservedSet = make(map[string]struct{}, len(structuralReservedExactWords))
	for _, w := range structuralReservedExactWords {
		structuralReservedSet[w] = struct{}{}
	}
	brandAuthoritySet = make(map[string]struct{}, len(brandAuthorityExactWords))
	for _, w := range brandAuthorityExactWords {
		brandAuthoritySet[w] = struct{}{}
	}
	foldedBrandRoots = make([]string, len(brandProximityRoots))
	for i, r := range brandProximityRoots {
		foldedBrandRoots[i] = foldLeet(r)
	}
	benignMaskSet = make(map[string]struct{}, len(benignMaskWords))
	foldedBenignMaskWords = make([]string, 0, len(benignMaskWords)*2)
	for _, b := range benignMaskWords {
		benignMaskSet[b] = struct{}{}
		foldedBenignMaskWords = append(foldedBenignMaskWords, b)
		if fb := foldLeet(b); fb != b {
			foldedBenignMaskWords = append(foldedBenignMaskWords, fb)
		}
	}
	rawSevere := loadWordList("wordlists/severe_roots.txt")
	severeSet := make(map[string]struct{}, len(rawSevere)*2)
	collapsedSevereRoots = make(map[string]struct{}, len(rawSevere))
	for _, r := range rawSevere {
		fr := foldLeet(r)
		severeSet[r] = struct{}{}
		severeSet[fr] = struct{}{}
		if len(fr) >= 6 {
			severeProximityRoots = append(severeProximityRoots, fr)
		}
		if c := collapseRepeats(fr); len(c) >= 4 {
			collapsedSevereRoots[c] = struct{}{}
		}
	}
	severeRoots = make([]string, 0, len(severeSet))
	for r := range severeSet {
		severeRoots = append(severeRoots, r)
	}
	exactList := loadWordList("wordlists/profanity_exact.txt")
	profanityExactSet = make(map[string]struct{}, len(exactList)*2)
	collapsedProfanitySet = make(map[string]struct{}, len(exactList))
	for _, w := range exactList {
		fw := foldLeet(w)
		profanityExactSet[w] = struct{}{}
		profanityExactSet[fw] = struct{}{}
		if c := collapseRepeats(fw); len(c) >= 3 {
			collapsedProfanitySet[c] = struct{}{}
		}
	}
}

func loadWordList(path string) []string {
	raw, err := wordlistFS.ReadFile(path)
	if err != nil {
		panic("vanityinvite: missing embedded wordlist " + path + ": " + err.Error())
	}
	return contentfilter.ParseWordList(raw)
}

func isStructuralReserved(slug string) bool {
	if _, ok := structuralReservedSet[slug]; ok {
		return true
	}
	compact := strings.ReplaceAll(slug, "-", "")
	_, ok := structuralReservedSet[compact]
	return ok
}

func isBrandOrAuthorityReserved(slug string) bool {
	if _, ok := brandAuthoritySet[slug]; ok {
		return true
	}
	compact := strings.ReplaceAll(slug, "-", "")
	if _, ok := brandAuthoritySet[compact]; ok {
		return true
	}
	if matchesBrandImpersonation(compact) || matchesBrandImpersonation(collapseRepeats(foldLeet(compact))) {
		return true
	}
	return matchesBrandProximity(slug, compact)
}

func matchesBrandImpersonation(s string) bool {
	return strings.Contains(s, "concord")
}

func matchesBrandProximity(slug, compact string) bool {
	candidates := append(strings.Split(slug, "-"), compact)
	for _, cand := range candidates {
		folded := foldLeet(cand)
		collapsed := collapseRepeats(folded)
		for _, root := range foldedBrandRoots {
			if damerauLevenshteinWithin1(folded, root) || damerauLevenshteinWithin1(collapsed, root) {
				return true
			}
		}
	}
	return false
}

func isDisallowedContent(slug string) bool {
	segments := strings.Split(slug, "-")
	compact := strings.ReplaceAll(slug, "-", "")

	if matchesExactProfanity(slug, compact, segments) {
		return true
	}
	return matchesSevereTier(segments, compact)
}

func matchesExactProfanity(slug, compact string, segments []string) bool {
	if tokenInProfanity(slug) || tokenInProfanity(compact) {
		return true
	}
	for _, seg := range segments {
		if tokenInProfanity(seg) {
			return true
		}
	}
	return false
}

func tokenInProfanity(tok string) bool {
	if tok == "" {
		return false
	}
	if _, benign := benignMaskSet[tok]; benign {
		return false
	}
	if _, ok := profanityExactSet[tok]; ok {
		return true
	}
	leet := foldLeet(tok)
	if _, ok := profanityExactSet[leet]; ok {
		return true
	}
	if _, ok := collapsedProfanitySet[collapseRepeats(leet)]; ok {
		return true
	}
	return false
}

func matchesSevereTier(segments []string, compact string) bool {
	maskedCompact := maskBenignSubstrings(compact)
	if scanSevereForm(maskedCompact) || scanSevereForm(maskBenignSubstrings(foldLeet(compact))) {
		return true
	}
	collapsedLeet := maskBenignSubstrings(collapseRepeats(foldLeet(compact)))
	if scanCollapsedSevereForm(collapsedLeet) {
		return true
	}
	for _, seg := range segments {
		maskedSeg := maskBenignSubstrings(seg)
		if segmentMatchesSevereProximity(maskedSeg) || segmentMatchesSevereProximity(maskBenignSubstrings(foldLeet(seg))) {
			return true
		}
	}
	return false
}

func maskBenignSubstrings(s string) string {
	return contentfilter.MaskSubstrings(s, foldedBenignMaskWords)
}

func scanSevereForm(s string) bool {
	return contentfilter.ContainsAnySubstring(s, severeRoots)
}

func scanCollapsedSevereForm(s string) bool {
	return contentfilter.ContainsAnyMapKey(s, collapsedSevereRoots)
}

func segmentMatchesSevereProximity(seg string) bool {
	return contentfilter.MatchesProximityWithin1(seg, severeProximityRoots, 4)
}
