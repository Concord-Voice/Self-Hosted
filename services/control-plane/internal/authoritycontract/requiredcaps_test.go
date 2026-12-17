package authoritycontract

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestRequiredCapsGrammar: delegation #20 is a<s≤32 matching
// [a-z0-9][a-z0-9._-]{0,31}>[0..4], strictly ascending.
func TestRequiredCapsGrammar(t *testing.T) {
	t.Parallel()
	k := fieldKind(t, &Delegation{}, "required_caps")
	w := func(in ...string) error { return writeStrings(new(bytes.Buffer), k, in) }
	c32 := func(c byte) string { return strings.Repeat(string(c), 32) }
	require.NoError(t, w())
	require.NoError(t, w(c32('0'), c32('a'), c32('b'), c32('z')), "four 32-character capabilities")
	require.NoError(t, w("a", "b.c", "d-e", "f_g9"))
	for name, in := range map[string][]string{
		"five items":         {"a", "b", "c", "d", "e"},
		"33 characters":      {strings.Repeat("a", 33)},
		"uppercase":          {"Upgrade"},
		"duplicate":          {"a", "a"},
		"empty string":       {""},
		"leading dot":        {".a"},
		"leading dash":       {"-a"},
		"slash":              {"a/b"},
		"space":              {"a b"},
		"leading underscore": {"_a"},
	} {
		require.ErrorIs(t, w(in...), ErrMalformed, name)
	}

	r := newTestRealm(t)
	d := r.del(1, func(d *Delegation) { d.RequiredCaps = []string{"x"} })
	b := roundTrip(t, d)
	got, err := DecodeDelegation(b)
	require.NoError(t, err)
	require.Equal(t, []string{"x"}, got.RequiredCaps)

	// The encoder sorts, so an unsorted list is built by rewriting #20.
	two := r.del(1, func(d *Delegation) { d.RequiredCaps = []string{"a", "b"} }).Encode()
	require.NotNil(t, two)
	_, err = DecodeDelegation(two)
	require.NoError(t, err, "control: the sorted list decodes")
	swapped := trustRewrite(t, two, func(arr []any) {
		a, ok := arr[20].([]any)
		require.True(t, ok)
		a[0], a[1] = a[1], a[0]
	})
	_, err = DecodeDelegation(swapped)
	require.ErrorIs(t, err, ErrMalformed, "unsorted")
}

// TestUnknownCapabilityIsUpgradeRequired: a v1 verifier knows no capability,
// so a status under a delegation that lists one is refused for a new secret
// (upgrade_required, RefuseOp, with a notice), and history still reads.
func TestUnknownCapabilityIsUpgradeRequired(t *testing.T) {
	t.Parallel()
	require.Equal(t, VerdictRefuseOp, ReasonUpgradeRequired.Verdict())
	require.True(t, ReasonUpgradeRequired.Notice())
	require.Contains(t, AllReasons(), ReasonUpgradeRequired)

	for name, tc := range map[string]struct {
		caps    []string
		newSec  Reason
		history Reason
	}{
		"none":    {[]string{}, ReasonOK, ReasonOK},
		"unknown": {[]string{"x"}, ReasonUpgradeRequired, ReasonOK},
	} {
		t.Run(name, func(t *testing.T) {
			r := newTestRealm(t)
			r.addDel(1, func(d *Delegation) { d.RequiredCaps = tc.caps })
			acct, pin := newID(), d48("pin")
			st := r.status(t, func(s *Status) { s.AccountID, s.LegacyEKDigest = acct, pin })
			now := time.UnixMilli(int64(testT0) + 1_000)
			head := GenesisHead(r.ID, acct)
			vs, _, got := VerifyStatus(r.trust(t), HighWater{}, head, st, AccountMemory{}, now, UseNewSecret)
			require.Equal(t, tc.newSec, got)
			require.Equal(t, tc.newSec, vs.Reason)
			_, ok := vs.WrapKey(nil)
			if tc.newSec != ReasonOK {
				require.False(t, ok, "no new secret is sealed under an unknown capability")
			}
			_, _, got = VerifyStatus(r.trust(t), HighWater{}, head, st, AccountMemory{}, now, UseHistory)
			require.Equal(t, tc.history, got)
		})
	}
}

// TestRequiredCapsAreWrittenEmpty: no non-test Go file sets a non-empty
// required_caps, so no v1 writer, route or ceremony emits a capability.
// This regexp scan is a tripwire, not a guarantee: it sees only a literal
// `RequiredCaps:` or `RequiredCaps =` assignment, so a value set through a
// helper, append or reflection passes it. PrecheckDelegation's refusal of a
// non-empty list is the enforcement; this only flags the obvious edit.
func TestRequiredCapsAreWrittenEmpty(t *testing.T) {
	t.Parallel()
	root := os.DirFS(filepath.Join("..", "..")) // services/control-plane, the module
	set := regexp.MustCompile(`RequiredCaps\s*(?::|=)\s*(\S+)`)
	var hits []string
	err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := fs.ReadFile(root, p)
		if err != nil {
			return err
		}
		for _, m := range set.FindAllStringSubmatch(string(b), -1) {
			if !strings.HasPrefix(m[1], "[]string{}") {
				hits = append(hits, p+": "+strings.TrimSpace(m[0]))
			}
		}
		return nil
	})
	require.NoError(t, err)
	require.Empty(t, hits, "a v1 writer sets required_caps to []string{} only")
}

// TestPrecheckDelegationRefusesRequiredCaps: a v1 ceremony signs no
// delegation that lists a capability, though T3 retains one that a later
// release signed (its statuses then read upgrade_required).
func TestPrecheckDelegationRefusesRequiredCaps(t *testing.T) {
	t.Parallel()
	r := newTestRealm(t)
	r.addDel(1, nil)
	tr := r.trust(t)
	require.NoError(t, tr.PrecheckDelegation(r.del(2, func(d *Delegation) { d.RequiredCaps = []string{} }).Encode()),
		"control: an empty list passes")
	d := r.del(2, func(d *Delegation) { d.RequiredCaps = []string{"x"} })
	err := tr.PrecheckDelegation(d.Encode())
	require.ErrorIs(t, err, ErrPrecheck)
	require.ErrorContains(t, err, "required_caps")
	g := r.Gens[0]
	require.NoError(t, tr.AddSigned(r.signDel(d, g.A, g.B)), "T3 still retains it")
}
