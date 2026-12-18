package vanityinvite

import (
	"embed"
	"strings"
)

//go:embed data/severe_roots.txt data/profanity_exact.txt
var wordlistFS embed.FS

var reservedExactWords = []string{
	"api", "app", "auth", "cdn", "docs", "download", "downloads", "f",
	"favicon", "friends", "health", "healthz", "help", "home", "index",
	"invite", "invites", "join", "login", "logout", "media", "oauth",
	"privacy", "readyz", "register", "robots", "security", "settings",
	"signup", "sitemap", "static", "status", "support", "terms", "tos",
	"updates", "verify", "well-known", "ws", "www",
	"billing", "pricing", "redeem", "sso", "feedback", "abuse", "legal",
	"dmca", "internal", "localhost", "null", "undefined", "server",
	"servers", "channel", "channels", "user", "users", "account",
	"profile", "explore", "discover",
	"concord", "concordvoice", "concord-voice", "admin", "administrator",
	"staff", "moderator", "mod", "mods", "owner", "system", "official",
	"verified", "team", "dev", "devs", "developer", "developers", "root",
	"bot", "bots", "trust", "safety",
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
	"class", "grass", "bass", "pass", "hello", "shell", "night",
}

var (
	reservedExactSet      map[string]struct{}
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
	reservedExactSet = make(map[string]struct{}, len(reservedExactWords))
	for _, w := range reservedExactWords {
		reservedExactSet[w] = struct{}{}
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
	rawSevere := loadWordList("data/severe_roots.txt")
	severeSet := make(map[string]struct{}, len(rawSevere)*2)
	collapsedSevereRoots = make(map[string]struct{}, len(rawSevere))
	for _, r := range rawSevere {
		fr := foldLeet(r)
		severeSet[r] = struct{}{}
		severeSet[fr] = struct{}{}
		if len(fr) >= 5 {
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
	exactList := loadWordList("data/profanity_exact.txt")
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
	lines := strings.Split(string(raw), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		w := strings.TrimSpace(line)
		if w == "" || strings.HasPrefix(w, "#") {
			continue
		}
		out = append(out, w)
	}
	return out
}

func isReservedOrSquatting(slug string) bool {
	if _, ok := reservedExactSet[slug]; ok {
		return true
	}
	compact := strings.ReplaceAll(slug, "-", "")
	if _, ok := reservedExactSet[compact]; ok {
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
	return compactMatchesSevereWindow(maskedCompact) || compactMatchesSevereWindow(maskBenignSubstrings(foldLeet(compact)))
}

func maskBenignSubstrings(s string) string {
	for _, benign := range foldedBenignMaskWords {
		if strings.Contains(s, benign) {
			s = strings.ReplaceAll(s, benign, "-")
		}
	}
	return s
}

func scanSevereForm(s string) bool {
	for _, root := range severeRoots {
		if strings.Contains(s, root) {
			return true
		}
	}
	return false
}

func scanCollapsedSevereForm(s string) bool {
	for root := range collapsedSevereRoots {
		if strings.Contains(s, root) {
			return true
		}
	}
	return false
}

func segmentMatchesSevereProximity(seg string) bool {
	if len(seg) < 4 {
		return false
	}
	for _, root := range severeProximityRoots {
		if damerauLevenshteinWithin1(seg, root) {
			return true
		}
	}
	return false
}

func compactMatchesSevereWindow(compact string) bool {
	for _, root := range severeProximityRoots {
		rLen := len(root)
		for wLen := rLen - 1; wLen <= rLen+1; wLen++ {
			if wLen < 4 || len(compact) < wLen {
				continue
			}
			for start := 0; start <= len(compact)-wLen; start++ {
				if damerauLevenshteinWithin1(compact[start:start+wLen], root) {
					return true
				}
			}
		}
	}
	return false
}
