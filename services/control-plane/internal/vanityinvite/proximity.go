package vanityinvite

import "strings"

var singleLeetMap = buildSingleLeetMap()

func buildSingleLeetMap() [256]byte {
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

// foldLeet applies single-character leet/lookalike folding plus common
// multi-character visual/phonetic substitutions (ph->f, vv->w, rn->m, ck->k).
func foldLeet(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if i+1 < len(s) {
			if sub, ok := foldDigraph(s[i], s[i+1]); ok {
				b.WriteByte(sub)
				i++
				continue
			}
		}
		b.WriteByte(singleLeetMap[s[i]])
	}
	return b.String()
}

func foldDigraph(a, b byte) (byte, bool) {
	switch {
	case a == 'p' && b == 'h':
		return 'f', true
	case a == 'v' && b == 'v':
		return 'w', true
	case a == 'r' && b == 'n':
		return 'm', true
	case a == 'c' && b == 'k':
		return 'k', true
	default:
		return 0, false
	}
}

// collapseRepeats collapses consecutive identical bytes (e.g. "fuuuuck" -> "fuck").
func collapseRepeats(s string) string {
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

// damerauLevenshteinWithin1 returns true if ASCII strings a and b are within
// optimal string alignment (Damerau-Levenshtein) distance <= 1 without heap
// allocations.
func damerauLevenshteinWithin1(a, b string) bool {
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
		// Adjacent transposition: swap at (mismatch, mismatch+1) and verify rest match.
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
