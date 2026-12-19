package vanityinvite

import "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/contentfilter"

var singleLeetMap = contentfilter.BuildBaseLeetMap()

// foldLeet applies single-character leet/lookalike folding plus common
// multi-character visual/phonetic substitutions (ph->f, vv->w, rn->m, ck->k).
func foldLeet(s string) string {
	return contentfilter.FoldLeetWithTable(s, &singleLeetMap, true)
}

func collapseRepeats(s string) string {
	return contentfilter.CollapseRepeats(s)
}

func damerauLevenshteinWithin1(a, b string) bool {
	return contentfilter.DamerauLevenshteinWithin1(a, b)
}
