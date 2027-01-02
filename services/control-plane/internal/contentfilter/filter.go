package contentfilter

import (
	"embed"
	"strings"
)

// Machine-readable error codes returned inside ViolationError.
const (
	CodeDirectoryDisallowed = "directory_listing_disallowed"
	CodeDirectoryReserved   = "directory_listing_reserved"
)

// ViolationError describes a directory content filter rejection with a stable
// machine-readable API error code. Messages never echo candidate text.
type ViolationError struct {
	Code    string
	Message string
}

// Error implements the error interface.
func (e *ViolationError) Error() string {
	return e.Message
}

func newDisallowedError() error {
	return &ViolationError{
		Code:    CodeDirectoryDisallowed,
		Message: "Public directory listing contains disallowed language",
	}
}

func newReservedError() error {
	return &ViolationError{
		Code:    CodeDirectoryReserved,
		Message: "Public directory listing uses a reserved or impersonated term",
	}
}

//go:embed wordlists/severe_roots.txt wordlists/profanity_exact.txt
var wordlistFS embed.FS

var brandRoots = []string{
	"concord",
	"concordvoice",
}

var authorityProximityRoots = []string{
	"official",
	"staff",
	"admin",
	"administrator",
	"moderator",
	"support",
	"security",
	"verified",
	"system",
	"billing",
}

var authorityExactWords = []string{
	"mod", "mods", "owner", "root", "team", "dev", "devs", "bot", "bots",
	"help", "trust", "safe", "safety", "sys", "corp", "sec", "cnrd", "cncrd", "conco",
	"offcl", "supp", "supt", "verif", "guard", "admn", "staf", "ownr",
}

// benignMaskWords prevents Scunthorpe false positives during Tier-1 substring
// scans without exempting real slurs elsewhere in the same string.
var benignMaskWords = []string{
	"scunthorpe", "therapist", "therapists", "assassin", "document", "analysis",
	"cockpit", "peacock", "hancock", "babcock", "hitchcock", "cocktail",
	"cockerel", "cockatoo", "classic", "dickens", "dickson", "helldivers",
	"hellhound", "knight", "shiitake", "shitake", "mishit", "mishits",
	"scrape", "scrapes", "scraping", "skyscraper", "skyscrapers",
	"drape", "drapes", "draping", "trapeze", "trapezoid",
	"grape", "grapes", "grapefruit", "parapet", "sussex", "essex",
	"fickle", "flicker", "flick", "title", "class", "grass", "bass",
	"pass", "hello", "shell", "night", "nightwatch", "invest",
	"shuttlecock", "woodcock", "stopcock", "weathercock",
	"raccoon", "raccoons", "cocoon", "tycoon",
	"spice", "spices", "spicy", "spiced",
	"auspicious", "suspicious", "conspicuous", "despicable", "hospice",
	"torpedo", "torpedoes", "pedometer", "lollipop", "lollipops",
	"wristwatch", "wristwatches", "saltwater", "sweetwater", "outwatch",
	"swanky", "esophagus", "sarcophagus", "macrophage",
	"rigger", "riggers", "bigger", "digger", "diggers",
	"regard", "regards", "hitter", "modest", "cooker", "booker",
	"banker", "tanker", "ranker", "wander", "walker",
	"monkey", "donkey", "piglet", "granny", "maggot", "beaver",
	"racist", "antiracist", "jigger", "tigger", "nagger",
	"whiskys", "blueskys",
	"fishing", "hooked", "booked", "cooked", "looked",
	"basement", "basements", "casement", "casements",
	"easement", "easements", "endorsement", "endorsements",
	"advertisement", "advertisements",
	"chiller", "chillers", "chilling", "staff",
	"hockey", "pussycat", "pussycats",
	"tyranny", "cranny", "reward", "rewards", "petard",
	"setback", "setbacks", "hither", "hiller", "pitier", "titler", "snigger",
}

// severeProximityAllowlist restricts Damerau-Levenshtein <= 1 fuzzy matching
// to high-severity slurs/extremism roots so common 6-letter words (honkey/hockey,
// hooker/hooked, fisting/fishing, wanker/banker, beaner/beaver, molest/modest)
// do not cause false positives while still blocking exact/leet/substring forms.
var severeProximityAllowlist = map[string]struct{}{
	"nigger": {}, "faggot": {}, "hitler": {}, "retard": {}, "niglet": {},
	"tranny": {}, "wetback": {}, "raghead": {}, "shemale": {}, "neonazi": {},
	"holocaust": {}, "swastika": {}, "gestapo": {}, "heilhitler": {},
	"whitepower": {}, "pedophile": {}, "paedophile": {}, "molester": {},
	"rapist": {},
}

var benignBrandWords = []string{
	"concorde", "concordes", "concordia", "concordance",
}

var (
	foldedBrandRoots      []string
	foldedAuthProxRoots   []string
	authExactSet          map[string]struct{}
	foldedBenignMaskWords []string
	benignMaskSet         map[string]struct{}
	severeExactSet        map[string]struct{}
	severeSubstringRoots  []string
	severeProximityRoots  []string
	collapsedSevereRoots  map[string]struct{}
	profanityExactSet     map[string]struct{}
)

func init() {
	foldedBrandRoots = foldSlice(brandRoots)
	foldedAuthProxRoots = foldSlice(authorityProximityRoots)
	authExactSet = buildFoldedSet(authorityExactWords)
	for _, r := range authorityProximityRoots {
		authExactSet[r] = struct{}{}
		authExactSet[foldLeet(r)] = struct{}{}
	}
	initBenignMasks()
	initSevereWordlists()
	initProfanityWordlists()
}

func foldSlice(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = foldLeet(s)
	}
	return out
}

func buildFoldedSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items)*2)
	for _, item := range items {
		out[item] = struct{}{}
		out[foldLeet(item)] = struct{}{}
	}
	return out
}

func initBenignMasks() {
	benignMaskSet = make(map[string]struct{}, len(benignMaskWords)*2)
	seen := make(map[string]struct{}, len(benignMaskWords)*3)
	foldedBenignMaskWords = make([]string, 0, len(benignMaskWords)*3)
	addMask := func(w string) {
		if w == "" {
			return
		}
		if _, ok := seen[w]; ok {
			return
		}
		seen[w] = struct{}{}
		foldedBenignMaskWords = append(foldedBenignMaskWords, w)
	}
	for _, b := range benignMaskWords {
		benignMaskSet[b] = struct{}{}
		addMask(b)
		fb := foldLeet(b)
		addMask(fb)
		if cb := CollapseRepeats(fb); len(cb) >= 4 {
			benignMaskSet[cb] = struct{}{}
			addMask(cb)
		}
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

var severeExactOnlyRoots = map[string]struct{}{
	"semen": {},
	"nonce": {},
}

func initSevereWordlists() {
	rawSevere := loadWordList("wordlists/severe_roots.txt")
	severeExactSet = make(map[string]struct{}, len(rawSevere)*2)
	subSet := make(map[string]struct{}, len(rawSevere)*2)
	collapsedSevereRoots = make(map[string]struct{}, len(rawSevere))
	for _, r := range rawSevere {
		addSevereRoot(r, subSet)
	}
	severeSubstringRoots = make([]string, 0, len(subSet))
	for r := range subSet {
		severeSubstringRoots = append(severeSubstringRoots, r)
	}
}

func addSevereRoot(r string, subSet map[string]struct{}) {
	severeExactSet[r] = struct{}{}
	if isAllDigits(r) {
		return
	}
	fr := foldLeet(r)
	severeExactSet[fr] = struct{}{}
	_, exactOnly := severeExactOnlyRoots[r]
	if c := CollapseRepeats(fr); len(c) >= 4 {
		severeExactSet[c] = struct{}{}
		if !exactOnly && len(fr) >= 5 {
			collapsedSevereRoots[c] = struct{}{}
		}
	}
	if !exactOnly && len(r) >= 5 && len(fr) >= 5 {
		subSet[r] = struct{}{}
		subSet[fr] = struct{}{}
	}
	if _, ok := severeProximityAllowlist[r]; ok {
		severeProximityRoots = append(severeProximityRoots, fr)
	}
}

func initProfanityWordlists() {
	exactList := loadWordList("wordlists/profanity_exact.txt")
	profanityExactSet = make(map[string]struct{}, len(exactList)*2)
	for _, w := range exactList {
		profanityExactSet[w] = struct{}{}
		if isAllDigits(w) {
			continue
		}
		profanityExactSet[foldLeet(w)] = struct{}{}
	}
}

// ParseWordList parses non-empty, non-comment lines from an embedded wordlist.
func ParseWordList(raw []byte) []string {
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

func loadWordList(path string) []string {
	raw, err := wordlistFS.ReadFile(path)
	if err != nil {
		panic("contentfilter: missing embedded wordlist " + path + ": " + err.Error())
	}
	return ParseWordList(raw)
}

// CheckOptions configures optional bypasses for directory content checks.
// Tier-1 slurs and Tier-2 profanity are always enforced regardless of options.
type CheckOptions struct {
	// SkipReservedTerms skips Tier-3 brand and authority impersonation checks
	// for servers explicitly listed in server_reserved_term_allowlist.
	SkipReservedTerms bool
}

// CheckDirectoryName validates a listed server name against profanity, slurs,
// Concord brand impersonation, and whole-name authority squatting.
func CheckDirectoryName(name string) error {
	return CheckDirectoryNameWithOptions(name, CheckOptions{})
}

// CheckDirectoryNameWithOptions validates a listed server name with optional
// reserved-term bypass while always enforcing Tier-1/2 slurs and profanity.
func CheckDirectoryNameWithOptions(name string, opts CheckOptions) error {
	groups := tokenizeNormalized(name)
	runs := extractShortTokenRuns(groups)
	if hasDisallowedGroups(groups, runs) {
		return newDisallowedError()
	}
	if !opts.SkipReservedTerms && (hasBrandSquatting(groups, runs) || hasWholePhraseAuthoritySquatting(groups)) {
		return newReservedError()
	}
	return nil
}

// CheckDirectoryKeyword validates a directory search keyword against profanity,
// slurs, Concord brand impersonation, and whole-keyword authority squatting.
func CheckDirectoryKeyword(keyword string) error {
	return CheckDirectoryKeywordWithOptions(keyword, CheckOptions{})
}

// CheckDirectoryKeywordWithOptions validates a directory search keyword with
// optional reserved-term bypass while always enforcing Tier-1/2 slurs and profanity.
func CheckDirectoryKeywordWithOptions(keyword string, opts CheckOptions) error {
	return CheckDirectoryNameWithOptions(keyword, opts)
}

// CheckDirectoryDescription validates a directory description against profanity,
// slurs, and combined Concord-authority impersonation without penalizing
// unrelated adjacent prose words.
func CheckDirectoryDescription(description string) error {
	return CheckDirectoryDescriptionWithOptions(description, CheckOptions{})
}

// CheckDirectoryDescriptionWithOptions validates a directory description with
// optional reserved-term bypass while always enforcing Tier-1/2 slurs and profanity.
func CheckDirectoryDescriptionWithOptions(description string, opts CheckOptions) error {
	if strings.TrimSpace(description) == "" {
		return nil
	}
	groups := tokenizeNormalized(description)
	runs := extractShortTokenRuns(groups)
	if hasDisallowedGroups(groups, runs) {
		return newDisallowedError()
	}
	if !opts.SkipReservedTerms && hasDescriptionImpersonation(groups, runs) {
		return newReservedError()
	}
	return nil
}

// CheckDirectoryServerTag validates an active server tag text for a listed
// server against Tier-1 slurs and Tier-2 profanity.
func CheckDirectoryServerTag(tagText string) error {
	if strings.TrimSpace(tagText) == "" {
		return nil
	}
	groups := tokenizeNormalized(tagText)
	runs := extractShortTokenRuns(groups)
	if hasDisallowedGroups(groups, runs) {
		return newDisallowedError()
	}
	return nil
}

func hasDisallowedGroups(groups []tokenGroup, runs []string) bool {
	for _, g := range groups {
		if tokenMatchesDisallowed(g.compact) {
			return true
		}
		for _, sub := range g.subtokens {
			if tokenMatchesDisallowed(sub) {
				return true
			}
		}
	}
	for _, run := range runs {
		if tokenMatchesDisallowed(run) {
			return true
		}
	}
	return false
}

func tokenMatchesDisallowed(tok string) bool {
	if checkSingleTokenDisallowed(tok) {
		return true
	}
	trimmed := strings.Trim(tok, "!|@$")
	return trimmed != "" && trimmed != tok && checkSingleTokenDisallowed(trimmed)
}

func checkSingleTokenDisallowed(tok string) bool {
	if tok == "" {
		return false
	}
	if _, benign := benignMaskSet[tok]; benign {
		return false
	}
	if tokenInProfanity(tok) {
		return true
	}
	return tokenMatchesSevere(tok)
}

func tokenInProfanity(tok string) bool {
	if _, benign := benignMaskSet[tok]; benign {
		return false
	}
	if _, ok := profanityExactSet[tok]; ok {
		return true
	}
	leet := foldLeet(tok)
	if _, benign := benignMaskSet[leet]; benign {
		return false
	}
	if _, ok := profanityExactSet[leet]; ok {
		return true
	}
	if _, ok := profanityExactSet[collapseStretched(leet, 1)]; ok {
		return true
	}
	_, ok := profanityExactSet[collapseStretched(leet, 2)]
	return ok
}

func tokenMatchesSevere(tok string) bool {
	if tokenMatchesSevereExact(tok) {
		return true
	}
	masked := maskBenignSubstrings(tok)
	if scanSevereForm(masked) {
		return true
	}
	leet := foldLeet(tok)
	if scanSevereForm(maskBenignSubstrings(leet)) {
		return true
	}
	if scanCollapsedSevereForm(maskBenignSubstrings(CollapseRepeats(leet))) {
		return true
	}
	return matchesSevereProximity(masked) || matchesSevereProximity(maskBenignSubstrings(leet))
}

func tokenMatchesSevereExact(tok string) bool {
	if _, ok := severeExactSet[tok]; ok {
		return true
	}
	leet := foldLeet(tok)
	if _, ok := severeExactSet[leet]; ok {
		return true
	}
	_, ok := severeExactSet[CollapseRepeats(leet)]
	return ok
}

// MaskSubstrings replaces each matching mask substring in s with "-".
func MaskSubstrings(s string, masks []string) string {
	for _, benign := range masks {
		if strings.Contains(s, benign) {
			s = strings.ReplaceAll(s, benign, "-")
		}
	}
	return s
}

// ContainsAnySubstring reports whether s contains any entry in roots.
func ContainsAnySubstring(s string, roots []string) bool {
	for _, root := range roots {
		if strings.Contains(s, root) {
			return true
		}
	}
	return false
}

// ContainsAnyMapKey reports whether s contains any key in roots.
func ContainsAnyMapKey(s string, roots map[string]struct{}) bool {
	for root := range roots {
		if strings.Contains(s, root) {
			return true
		}
	}
	return false
}

// MatchesProximityWithin1 reports whether seg (of length >= minLen) is within
// Damerau-Levenshtein distance <= 1 of any entry in roots.
func MatchesProximityWithin1(seg string, roots []string, minLen int) bool {
	if len(seg) < minLen {
		return false
	}
	for _, root := range roots {
		if DamerauLevenshteinWithin1(seg, root) {
			return true
		}
	}
	return false
}

func maskBenignSubstrings(s string) string {
	return MaskSubstrings(s, foldedBenignMaskWords)
}

func scanSevereForm(s string) bool {
	return ContainsAnySubstring(s, severeSubstringRoots)
}

func scanCollapsedSevereForm(s string) bool {
	return ContainsAnyMapKey(s, collapsedSevereRoots)
}

func matchesSevereProximity(seg string) bool {
	return MatchesProximityWithin1(seg, severeProximityRoots, 4)
}

func hasBrandSquatting(groups []tokenGroup, runs []string) bool {
	whole := joinCompactGroups(groups)
	if whole != "" && matchesBrandString(whole) {
		return true
	}
	for _, g := range groups {
		if matchesBrandCandidate(g.compact) {
			return true
		}
		for _, sub := range g.subtokens {
			if matchesBrandCandidate(sub) {
				return true
			}
		}
	}
	for _, run := range runs {
		if matchesBrandCandidate(run) {
			return true
		}
	}
	return false
}

func matchesBrandCandidate(cand string) bool {
	if matchesBrandForm(cand) {
		return true
	}
	trimmed := strings.Trim(cand, "!|@$")
	return trimmed != cand && matchesBrandForm(trimmed)
}

func matchesBrandForm(cand string) bool {
	masked := maskBenignBrandWords(cand)
	if masked == "-" {
		return false
	}
	if matchesBrandString(masked) {
		return true
	}
	folded := foldLeet(masked)
	collapsed := CollapseRepeats(folded)
	for _, root := range foldedBrandRoots {
		if DamerauLevenshteinWithin1(folded, root) || DamerauLevenshteinWithin1(collapsed, root) {
			return true
		}
	}
	return false
}

func maskBenignBrandWords(s string) string {
	for _, b := range benignBrandWords {
		if strings.Contains(s, b) {
			s = strings.ReplaceAll(s, b, "-")
		}
		if fb := foldLeet(b); fb != b && strings.Contains(s, fb) {
			s = strings.ReplaceAll(s, fb, "-")
		}
	}
	return s
}

func matchesBrandString(s string) bool {
	if strings.Contains(maskBenignBrandWords(s), "concord") {
		return true
	}
	leet := foldLeet(s)
	maskedLeet := maskBenignBrandWords(leet)
	return strings.Contains(maskedLeet, "concord") || strings.Contains(maskBenignBrandWords(CollapseRepeats(leet)), "concord")
}

func hasWholePhraseAuthoritySquatting(groups []tokenGroup) bool {
	whole := joinCompactGroups(groups)
	if whole == "" {
		return false
	}
	return matchesAuthorityToken(whole)
}

func hasDescriptionImpersonation(groups []tokenGroup, runs []string) bool {
	posRuns := extractPositionedShortRuns(groups)
	if hasBrandVoiceAdjacent(groups, posRuns) || hasCombinedBrandAuthorityRun(runs) {
		return true
	}
	return hasWindowedImpersonation(groups, posRuns)
}

func hasWindowedImpersonation(groups []tokenGroup, posRuns []positionedRun) bool {
	const maxTokenWindow = 4
	runByEnd := indexRunsByEnd(posRuns)
	lastBrand := -100
	lastAuth := -100
	for i, g := range groups {
		if hasCombinedBrandAuthorityGroup(g) {
			return true
		}
		b, a := scanGroupImpersonation(g)
		if b {
			lastBrand = i
		}
		if a {
			lastAuth = i
		}
		if (b && i-lastAuth <= maxTokenWindow) || (a && i-lastBrand <= maxTokenWindow) {
			return true
		}
		if checkPositionedRunsAtIndex(runByEnd[i], &lastBrand, &lastAuth, maxTokenWindow) {
			return true
		}
	}
	return false
}

func checkPositionedRunsAtIndex(runs []positionedRun, lastBrand, lastAuth *int, maxWindow int) bool {
	for _, pr := range runs {
		rb, ra := matchesBrandCandidate(pr.text), matchesAuthorityToken(pr.text)
		if (rb && pr.startIdx-*lastAuth <= maxWindow) || (ra && pr.startIdx-*lastBrand <= maxWindow) {
			return true
		}
		if rb {
			*lastBrand = max(*lastBrand, pr.endIdx)
		}
		if ra {
			*lastAuth = max(*lastAuth, pr.endIdx)
		}
	}
	return false
}

func indexRunsByEnd(posRuns []positionedRun) map[int][]positionedRun {
	if len(posRuns) == 0 {
		return nil
	}
	m := make(map[int][]positionedRun, len(posRuns))
	for _, r := range posRuns {
		m[r.endIdx] = append(m[r.endIdx], r)
	}
	return m
}

func hasCombinedBrandAuthorityGroup(g tokenGroup) bool {
	if hasCombinedBrandAuthorityToken(g.compact) {
		return true
	}
	for _, sub := range g.subtokens {
		if hasCombinedBrandAuthorityToken(sub) {
			return true
		}
	}
	return false
}

func hasCombinedBrandAuthorityRun(runs []string) bool {
	for _, run := range runs {
		if hasCombinedBrandAuthorityToken(run) {
			return true
		}
	}
	return false
}

func hasCombinedBrandAuthorityToken(tok string) bool {
	if !matchesBrandString(tok) {
		return false
	}
	folded := foldLeet(tok)
	stripped := strings.ReplaceAll(folded, "concord", "")
	if stripped == "" {
		return false
	}
	return matchesAuthorityToken(stripped)
}

func scanGroupImpersonation(g tokenGroup) (hasBrand, hasAuth bool) {
	hasBrand = matchesBrandCandidate(g.compact)
	hasAuth = matchesAuthorityToken(g.compact)
	for _, sub := range g.subtokens {
		hasBrand = hasBrand || matchesBrandCandidate(sub)
		hasAuth = hasAuth || matchesAuthorityToken(sub)
	}
	return hasBrand, hasAuth
}

func hasBrandVoiceAdjacent(groups []tokenGroup, posRuns []positionedRun) bool {
	for _, pr := range posRuns {
		cur := foldLeet(strings.Trim(pr.text, "!|@$"))
		if strings.Contains(cur, "concordvoice") {
			return true
		}
		if cur == "concord" && hasVoiceAt(groups, posRuns, pr.endIdx+1) {
			return true
		}
	}
	for i, g := range groups {
		cur := foldLeet(strings.Trim(g.compact, "!|@$"))
		if strings.Contains(cur, "concordvoice") {
			return true
		}
		if cur == "concord" && hasVoiceAt(groups, posRuns, i+1) {
			return true
		}
	}
	return false
}

func hasVoiceAt(groups []tokenGroup, posRuns []positionedRun, idx int) bool {
	if idx < len(groups) && foldLeet(strings.Trim(groups[idx].compact, "!|@$")) == "voice" {
		return true
	}
	for _, pr := range posRuns {
		if pr.startIdx == idx && foldLeet(strings.Trim(pr.text, "!|@$")) == "voice" {
			return true
		}
	}
	return false
}

var benignAuthorityWords = map[string]struct{}{
	"stuff": {}, "stiff": {}, "admit": {}, "willing": {}, "killing": {},
	"filling": {}, "boiling": {}, "milling": {}, "belling": {}, "bulling": {},
	"moderato": {}, "verifier": {},
}

func matchesAuthorityToken(tok string) bool {
	if matchesAuthorityForm(tok) {
		return true
	}
	trimmed := strings.Trim(tok, "!|@$")
	return trimmed != tok && matchesAuthorityForm(trimmed)
}

func matchesAuthorityForm(tok string) bool {
	if tok == "" {
		return false
	}
	if _, benign := benignAuthorityWords[tok]; benign {
		return false
	}
	if _, ok := authExactSet[tok]; ok {
		return true
	}
	folded := foldLeet(tok)
	collapsed := CollapseRepeats(folded)
	if _, ok := authExactSet[folded]; ok {
		return true
	}
	if _, ok := authExactSet[collapsed]; ok {
		return true
	}
	for _, root := range foldedAuthProxRoots {
		if DamerauLevenshteinWithin1(folded, root) || DamerauLevenshteinWithin1(collapsed, root) {
			return true
		}
	}
	return false
}

func joinCompactGroups(groups []tokenGroup) string {
	var b strings.Builder
	for _, g := range groups {
		b.WriteString(g.compact)
	}
	return b.String()
}
