// Package contentfilter provides profanity, hate-speech/slur, squatting, and
// leet-speak/homoglyph proximity filtering for Airspace public directory listings.
package contentfilter

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

type tokenGroup struct {
	compact   string
	subtokens []string
}

type positionedRun struct {
	text     string
	startIdx int
	endIdx   int
}

// uppercaseConfusableMap folds uppercase Cyrillic and Greek homoglyphs to
// ASCII lowercase before lowercasing so visually identical letters (e.g.
// Cyrillic 'А', 'С', 'О') map identically to Latin ASCII.
var uppercaseConfusableMap = map[rune]rune{
	'\u0410': 'a', // А
	'\u0412': 'b', // В
	'\u0421': 'c', // С
	'\u0415': 'e', // Е
	'\u041d': 'h', // Н
	'\u0406': 'i', // І
	'\u0408': 'j', // Ј
	'\u041a': 'k', // К
	'\u041c': 'm', // М
	'\u041e': 'o', // О
	'\u0420': 'p', // Р
	'\u0405': 's', // Ѕ
	'\u0422': 't', // Т
	'\u0425': 'x', // Х
	'\u04c0': 'i', // Ӏ
	'\u0391': 'a', // Α
	'\u0392': 'b', // Β
	'\u0395': 'e', // Ε
	'\u0397': 'h', // Η
	'\u0399': 'i', // Ι
	'\u039a': 'k', // Κ
	'\u039c': 'm', // Μ
	'\u039d': 'n', // Ν
	'\u039f': 'o', // Ο
	'\u03a1': 'p', // Ρ
	'\u03a4': 't', // Τ
	'\u03a7': 'x', // Χ
	'\u03a5': 'y', // Υ
	'\u0396': 'z', // Ζ
}

var lowercaseConfusableMap = map[rune]rune{
	'\u0131': 'i', // ı
	'\u0430': 'a', // а
	'\u0435': 'e', // е
	'\u0456': 'i', // і
	'\u04cf': 'i', // ӏ
	'\u043e': 'o', // о
	'\u0440': 'p', // р
	'\u0441': 'c', // с
	'\u0443': 'y', // у
	'\u0445': 'x', // х
	'\u0455': 's', // ѕ
	'\u0458': 'j', // ј
	'\u03b1': 'a', // α
	'\u03b5': 'e', // ε
	'\u03b9': 'i', // ι
	'\u03bf': 'o', // ο
	'\u03c1': 'p', // ρ
	'\u03c5': 'u', // υ
	'\u03c7': 'x', // χ
}

var singleLeetMap = buildSingleLeetMap()

// BuildBaseLeetMap builds the core single-character leet/lookalike lookup
// table shared across contentfilter and vanityinvite.
func BuildBaseLeetMap() [256]byte {
	var m [256]byte
	for i := 0; i < 256; i++ {
		m[i] = byte(i)
	}
	m['0'] = 'o'
	m['1'] = 'i'
	m['l'] = 'i'
	m['2'] = 'z'
	m['3'] = 'e'
	m['4'] = 'a'
	m['5'] = 's'
	m['6'] = 'g'
	m['7'] = 't'
	m['8'] = 'b'
	m['9'] = 'g'
	return m
}

func buildSingleLeetMap() [256]byte {
	m := BuildBaseLeetMap()
	m['!'] = 'i'
	m['|'] = 'i'
	m['@'] = 'a'
	m['$'] = 's'
	return m
}

func foldConfusableRune(r rune) rune {
	if mapped, ok := uppercaseConfusableMap[r]; ok {
		return mapped
	}
	lower := unicode.ToLower(r)
	if mapped, ok := lowercaseConfusableMap[lower]; ok {
		return mapped
	}
	return lower
}

func isTokenRune(r rune) bool {
	if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
		return true
	}
	return r == '!' || r == '|' || r == '$' || r == '@'
}

// normalizeText decomposes text with NFKD, strips combining marks, and folds
// Cyrillic/Greek/Latin homoglyphs to ASCII lowercase while preserving spaces.
func normalizeText(raw string) string {
	decomposed := norm.NFKD.String(raw)
	var b strings.Builder
	b.Grow(len(decomposed))
	for _, r := range decomposed {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if unicode.IsSpace(r) {
			b.WriteByte(' ')
			continue
		}
		mapped := foldConfusableRune(r)
		if isTokenRune(mapped) {
			b.WriteRune(mapped)
			continue
		}
		// Keep ASCII punctuation as internal subtoken separators.
		b.WriteByte('-')
	}
	return b.String()
}

func tokenizeNormalized(raw string) []tokenGroup {
	normed := normalizeText(raw)
	fields := strings.Fields(normed)
	groups := make([]tokenGroup, 0, len(fields))
	for _, f := range fields {
		grp := buildTokenGroup(f)
		if grp.compact != "" {
			groups = append(groups, grp)
		}
	}
	return groups
}

func buildTokenGroup(word string) tokenGroup {
	var compact strings.Builder
	compact.Grow(len(word))
	var subtokens []string
	var cur strings.Builder

	for i := 0; i < len(word); i++ {
		c := word[i]
		if c == '-' {
			if cur.Len() > 0 {
				subtokens = append(subtokens, cur.String())
				cur.Reset()
			}
			continue
		}
		compact.WriteByte(c)
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		subtokens = append(subtokens, cur.String())
	}
	return tokenGroup{
		compact:   compact.String(),
		subtokens: subtokens,
	}
}

// extractShortTokenRuns joins contiguous runs of >= 3 whitespace-separated
// tokens whose compact length is 1-2 chars (e.g. "f u c k" -> "fuck"),
// including bounded contiguous subranges so adjacent short words ("f u c k us")
// do not mask a prohibited sequence.
func extractShortTokenRuns(groups []tokenGroup) []string {
	positioned := extractPositionedShortRuns(groups)
	runs := make([]string, len(positioned))
	for i, r := range positioned {
		runs[i] = r.text
	}
	return runs
}

func extractPositionedShortRuns(groups []tokenGroup) []positionedRun {
	var runs []positionedRun
	var buf []string
	startIdx := 0

	flush := func(endIdx int) {
		if len(buf) >= 3 {
			for _, text := range emitShortRunSubranges(buf) {
				runs = append(runs, positionedRun{
					text:     text,
					startIdx: startIdx,
					endIdx:   endIdx,
				})
			}
		}
		buf = buf[:0]
	}

	for i, g := range groups {
		if len(g.compact) >= 1 && len(g.compact) <= 2 {
			if len(buf) == 0 {
				startIdx = i
			}
			buf = append(buf, g.compact)
			continue
		}
		flush(i - 1)
	}
	flush(len(groups) - 1)
	return runs
}

func emitShortRunSubranges(tokens []string) []string {
	const maxWindowTokens = 12
	var out []string
	for start := 0; start <= len(tokens)-3; start++ {
		var b strings.Builder
		limit := min(len(tokens), start+maxWindowTokens)
		for end := start; end < limit; end++ {
			b.WriteString(tokens[end])
			if end-start+1 >= 3 {
				out = append(out, b.String())
			}
		}
	}
	return out
}

// FoldLeetWithTable applies single-character leet/lookalike folding using table
// plus multi-character substitutions (ph->f, vv->w, ck->k, and optionally rn->m).
func FoldLeetWithTable(s string, table *[256]byte, foldRN bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if i+1 < len(s) {
			if sub, ok := foldDigraph(s[i], s[i+1], foldRN); ok {
				b.WriteByte(sub)
				i++
				continue
			}
		}
		b.WriteByte(table[s[i]])
	}
	return b.String()
}

func foldLeet(s string) string {
	return FoldLeetWithTable(s, &singleLeetMap, false)
}

func foldDigraph(a, b byte, foldRN bool) (byte, bool) {
	switch {
	case a == 'p' && b == 'h':
		return 'f', true
	case a == 'v' && b == 'v':
		return 'w', true
	case foldRN && a == 'r' && b == 'n':
		return 'm', true
	case a == 'c' && b == 'k':
		return 'k', true
	default:
		return 0, false
	}
}

// collapseStretched collapses runs of >= 3 consecutive identical bytes down
// to maxRun (1 or 2), leaving 1- and 2-byte runs untouched (e.g. "fuuuuck" ->
// "fuck" with maxRun=1; "nigggger" -> "nigger" with maxRun=2).
func collapseStretched(s string, maxRun int) string {
	if len(s) <= 2 || maxRun < 1 {
		return s
	}
	if maxRun == 1 {
		return collapseThreePlusToOne(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	var prev byte
	run := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i > 0 && c == prev {
			run++
		} else {
			prev = c
			run = 1
		}
		if run <= 2 || run <= maxRun {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func collapseThreePlusToOne(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		j := i + 1
		for j < len(s) && s[j] == s[i] {
			j++
		}
		b.WriteByte(s[i])
		if j-i == 2 {
			b.WriteByte(s[i])
		}
		i = j
	}
	return b.String()
}

// CollapseRepeats collapses consecutive identical bytes (e.g. "fuuuuck" -> "fuck").
func CollapseRepeats(s string) string {
	if len(s) <= 1 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	var prev byte
	for i := 0; i < len(s); i++ {
		if i == 0 || s[i] != prev {
			b.WriteByte(s[i])
			prev = s[i]
		}
	}
	return b.String()
}

// DamerauLevenshteinWithin1 returns true if ASCII strings a and b are within
// optimal string alignment (Damerau-Levenshtein) distance <= 1 without heap
// allocations.
func DamerauLevenshteinWithin1(a, b string) bool {
	if a == b {
		return true
	}
	la, lb := len(a), len(b)
	diff := la - lb
	if diff < -1 || diff > 1 {
		return false
	}
	if la == lb {
		return equalLenWithin1(a, b)
	}
	if la < lb {
		return differsByOneInsertion(a, b)
	}
	return differsByOneInsertion(b, a)
}

func equalLenWithin1(a, b string) bool {
	mismatch := -1
	for i := 0; i < len(a); i++ {
		if a[i] == b[i] {
			continue
		}
		if mismatch == -1 {
			mismatch = i
			continue
		}
		if i == mismatch+1 && a[mismatch] == b[i] && a[i] == b[mismatch] {
			return a[i+1:] == b[i+1:]
		}
		return false
	}
	return true
}

func differsByOneInsertion(shorter, longer string) bool {
	i, j := 0, 0
	skipped := false
	for i < len(shorter) && j < len(longer) {
		if shorter[i] == longer[j] {
			i++
			j++
			continue
		}
		if skipped {
			return false
		}
		skipped = true
		j++
	}
	return true
}
