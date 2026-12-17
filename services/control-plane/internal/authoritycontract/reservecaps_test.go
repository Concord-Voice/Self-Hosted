package authoritycontract

import (
	"bytes"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// fieldKind returns the kind of the named position of m's layout.
func fieldKind(t *testing.T, m specer, name string) kind {
	t.Helper()
	_, fs := m.spec()
	for _, f := range fs {
		if f.name == name {
			return f.k
		}
	}
	t.Fatalf("no position %q", name)
	return kind{}
}

// TestReserveCaps pins the size reserves for larger key sizes: each position
// admits its cap and refuses cap+1, and each standalone cap refuses a body one
// byte over before parse.
func TestReserveCaps(t *testing.T) {
	t.Parallel()
	positions := []struct {
		name  string
		m     specer
		field string
		list  bool
		cap   int
	}{
		{"bundle.ek_binding", &Bundle{}, "ek_binding", false, 12288},
		{"submit.ek_binding", &Submit{}, "ek_binding", false, 12288},
		{"relay-recover.ek_binding", &RelayRecover{}, "ek_binding", false, 12288},
		{"history.bundles[]", &History{}, "bundles", true, 40960},
		{"query-resp.bundles[]", &QueryResp{}, "bundles", true, 40960},
		{"import-item.bundle", &ImportItem{}, "bundle", false, 40960},
		{"head.latest_bundle", &Head{}, "latest_bundle", false, 40960},
		{"hold-req.bundles[]", &HoldReq{}, "bundles", true, 40960},
	}
	for _, p := range positions {
		k := fieldKind(t, p.m, p.field)
		if p.list {
			k = *k.elem
		}
		require.NoError(t, k.checkBytes(rnd(p.cap)), p.name+" at cap")
		require.ErrorIs(t, k.checkBytes(rnd(p.cap+1)), ErrMalformed, p.name+" at cap+1")
	}

	standalone := []struct {
		name string
		m    specer
		cap  int
	}{
		{"bundle", &Bundle{}, 40960},
		{"relay-recover", &RelayRecover{}, 24576},
		{"submit", &Submit{}, 32768},
	}
	for _, s := range standalone {
		require.Equal(t, s.cap, capOf(s.m), s.name)
		require.LessOrEqual(t, layoutMax(s.m), s.cap, s.name+" layout fits its cap")
		tag, _ := s.m.spec()
		_, err := Decode(tag, make([]byte, s.cap+1))
		require.ErrorIs(t, err, ErrMalformed, s.name+" at cap+1")
	}
	require.Equal(t, CapBundle, 40960)
	require.Equal(t, CapRelayRecover, 24576)
	require.Equal(t, CapSubmit, 32768)
}

// TestDelegationScopeBound: scope holds every scope value (sixteen) and a
// seventeen-item array is malformed.
func TestDelegationScopeBound(t *testing.T) {
	t.Parallel()
	k := fieldKind(t, &Delegation{}, "scope")
	require.Equal(t, 16, k.maxN)
	all := slices.Sorted(slices.Values(scopeValues))
	require.Len(t, all, 16, "the scope bound holds every scope value, the reserved rotate_dkx included")
	require.NoError(t, writeStrings(new(bytes.Buffer), k, all))
	over := append(slices.Clone(all), slices.Repeat([]string{all[0]}, 17-len(all))...)
	require.ErrorIs(t, writeStrings(new(bytes.Buffer), k, over), ErrMalformed)
}
