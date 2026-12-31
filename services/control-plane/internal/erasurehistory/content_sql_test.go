package erasurehistory

import (
	"strings"
	"testing"
)

func TestWorkableItemPredicateIsShared(t *testing.T) {
	claim := strings.Split(claimContentSQL, "/* workable item */")
	next := strings.Split(nextContentItemSQL, "/* workable item */")
	if len(claim) != 3 || len(next) != 3 {
		t.Fatal("each query must mark the predicate once")
	}
	if claim[1] != next[1] {
		t.Fatal("claiming and advancing content must use the same hold rules")
	}
}
