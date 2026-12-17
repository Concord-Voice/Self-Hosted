package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// rev1Fixture was made by the v0.4.1 tool (testdata/rev1/PROVENANCE.md).
const rev1Fixture = "testdata/rev1"

// fixtureKey is one of the fixture's test-only product-root keys: its scalar
// is SHA-384 of a public label, so no private key is committed.
func fixtureKey(t *testing.T, name string) *ecdsa.PrivateKey {
	t.Helper()
	d := sha512.Sum384([]byte("concord-voice authority-ceremony rev1 fixture " + name))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), d[:])
	require.NoError(t, err)
	return k
}

func point(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	b, err := k.PublicKey.Bytes()
	require.NoError(t, err)
	return b
}

func fixtureFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(rev1Fixture, name)) //nolint:gosec // G304: the package's testdata
	require.NoError(t, err)
	return b
}

// keyFiles writes the named fixture keys as 0600 PKCS#8 PEM files.
func keyFiles(t *testing.T, names ...string) []string {
	dir := t.TempDir()
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = keyFile(t, dir, n+".pem", keyPEM(t, fixtureKey(t, n)), 0o600)
	}
	return out
}

// archive is the directory upgrade-contract hands convert-rev1: the 0.4.x
// anchors, trust and ceremony records. files replaces or adds files; a nil
// value removes one.
func archive(t *testing.T, files map[string][]byte) string {
	dir := t.TempDir()
	all := map[string][]byte{
		"anchors": fixtureFile(t, "public/anchors"), "trust": fixtureFile(t, "public/trust"),
		"delegation-1.signed": fixtureFile(t, "ceremony/delegation-1.signed"),
		"delegation-2.signed": fixtureFile(t, "ceremony/delegation-2.signed"),
	}
	for name, b := range files {
		all[name] = b
	}
	for name, b := range all {
		if b != nil {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), b, 0o600))
		}
	}
	return dir
}

func convert(t *testing.T, in, out string, keys ...string) (int, string, string) {
	t.Helper()
	args := []string{"convert-rev1", "--in", in, "--out", out}
	for _, k := range keys {
		args = append(args, "--key-file", k)
	}
	if len(keys) > 0 {
		args = append(args, "--yes")
	}
	return runTool("", args...)
}

func positions(t *testing.T, b []byte) []json.RawMessage {
	t.Helper()
	var pos []json.RawMessage
	require.NoError(t, json.Unmarshal(b, &pos))
	return pos
}

// edit rewrites a canonical message's positions.
func edit(t *testing.T, b []byte, f func([]json.RawMessage) []json.RawMessage) []byte {
	t.Helper()
	return joinArray(f(positions(t, b)))
}

// signedBy is a `signed` envelope of msg under the fixture's keys a and b.
func signedBy(t *testing.T, typ string, msg []byte, a, b string) []byte {
	t.Helper()
	ka, kb := fixtureKey(t, a), fixtureKey(t, b)
	s := keySigner{hex.EncodeToString(point(t, ka)): ka, hex.EncodeToString(point(t, kb)): kb}
	sigA, err := s.sign(msg, point(t, ka))
	require.NoError(t, err)
	sigB, err := s.sign(msg, point(t, kb))
	require.NoError(t, err)
	out := ac.Signed{Type: typ, Msg: msg, SigA: sigA, SigB: sigB}.Encode()
	require.NotNil(t, out)
	return out
}

// rev1Items is the fixture trust's items and their revision-1 msgs.
func rev1Items(t *testing.T) (items, msgs [][]byte) {
	t.Helper()
	te, err := ac.DecodeTrustEnvelope(fixtureFile(t, "public/trust"))
	require.NoError(t, err)
	for _, it := range te.Items {
		s, err := ac.DecodeSigned(it)
		require.NoError(t, err)
		msgs = append(msgs, s.Msg)
	}
	return te.Items, msgs
}

// trustWith re-signs the fixture's delegation serial 2 after f edits it.
func trustWith(t *testing.T, f func([]json.RawMessage) []json.RawMessage) []byte {
	items, msgs := rev1Items(t)
	items[1] = signedBy(t, "delegation", edit(t, msgs[1], f), "primary-a", "primary-b")
	return ac.TrustEnvelope{Items: items}.Encode()
}

// readOut reads a file convert-rev1 wrote.
func readOut(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: the test's own temp directory
	require.NoError(t, err)
	return b
}

func without(pos []json.RawMessage, i int) []byte {
	return joinArray(slices.Delete(slices.Clone(pos), i, i+1))
}

func TestConvertRev1Fixture(t *testing.T) {
	out := filepath.Join(t.TempDir(), "staging")
	code, stdout, stderr := convert(t, archive(t, nil), out, keyFiles(t, "primary-a", "primary-b")...)
	require.Equal(t, 0, code, stderr)

	oldAnchors := fixtureFile(t, "public/anchors")
	anchors := readOut(t, out, "anchors")
	a, err := ac.DecodeAnchors(anchors)
	require.NoError(t, err)
	require.Zero(t, a.RootGen)
	pos := positions(t, anchors)
	require.Equal(t, "0", string(pos[8]))
	require.Equal(t, oldAnchors, without(pos, 8), "only root_gen was inserted")
	require.Equal(t, point(t, fixtureKey(t, "primary-a")), a.PrimaryA)
	require.Equal(t, point(t, fixtureKey(t, "recovery-b")), a.RecoveryB)
	require.Contains(t, stdout, "sha384="+hex.EncodeToString(ac.Digest(anchors))+"\n")

	trust := readOut(t, out, "trust")
	te, err := ac.CheckTrustEnvelope(trust)
	require.NoError(t, err)
	_, oldMsgs := rev1Items(t)
	require.Len(t, te.Items, len(oldMsgs))
	for i, it := range te.Items {
		s, err := ac.DecodeSigned(it)
		require.NoError(t, err)
		d, err := ac.DecodeDelegation(s.Msg)
		require.NoError(t, err)
		require.Equal(t, uint64(i+1), d.Serial)
		require.Equal(t, a.RealmID, d.RealmID)
		require.Empty(t, d.RequiredCaps)
		dp := positions(t, s.Msg)
		require.Equal(t, "[]", string(dp[20]))
		require.Equal(t, oldMsgs[i], without(dp, 20), "only required_caps was inserted")
		require.True(t, ac.VerifyP384(a.PrimaryA, s.Msg, s.SigA))
		require.True(t, ac.VerifyP384(a.PrimaryB, s.Msg, s.SigB))
		rec := readOut(t, out, recordName(d.Serial))
		require.Equal(t, it, rec)
	}

	tr, err := loadTrust(filepath.Join(out, "anchors"), filepath.Join(out, "trust"))
	require.NoError(t, err)
	require.Nil(t, tr.Halted())
	hw := tr.HighWater()
	require.Equal(t, [2]uint64{0, 2}, [2]uint64{hw.Gen, hw.Serial})

	// Again from the same archive: the same msg bytes; ECDSA signatures are randomized.
	out2 := filepath.Join(t.TempDir(), "staging")
	code, _, stderr = convert(t, archive(t, nil), out2, keyFiles(t, "primary-a", "primary-b")...)
	require.Equal(t, 0, code, stderr)
	anchors2 := readOut(t, out2, "anchors")
	require.Equal(t, anchors, anchors2)
	trust2 := readOut(t, out2, "trust")
	te2, err := ac.CheckTrustEnvelope(trust2)
	require.NoError(t, err)
	for i := range te.Items {
		s1, err := ac.DecodeSigned(te.Items[i])
		require.NoError(t, err)
		s2, err := ac.DecodeSigned(te2.Items[i])
		require.NoError(t, err)
		require.Equal(t, s1.Msg, s2.Msg)
	}
}

func TestConvertRev1AlreadyRev2IsNothingToDo(t *testing.T) {
	done := filepath.Join(t.TempDir(), "staging")
	code, _, stderr := convert(t, archive(t, nil), done, keyFiles(t, "primary-a", "primary-b")...)
	require.Equal(t, 0, code, stderr)
	out := filepath.Join(t.TempDir(), "again")
	code, _, stderr = convert(t, done, out) // no key is needed to find nothing to do
	require.Equal(t, 3, code, stderr)
	require.Contains(t, stderr, "already contract v1r2")
	require.NoFileExists(t, out)
	require.NoDirExists(t, out)
}

func TestConvertRev1Refuses(t *testing.T) {
	_, msgs := rev1Items(t)
	anchors := fixtureFile(t, "public/anchors")
	rec2 := fixtureFile(t, "ceremony/delegation-2.signed")
	primaries := []string{"primary-a", "primary-b"}
	noRecords := map[string][]byte{"delegation-1.signed": nil, "delegation-2.signed": nil}
	with := func(m map[string][]byte, name string, b []byte) map[string][]byte {
		out := map[string][]byte{name: b}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	items, _ := rev1Items(t)
	b64 := func(b []byte) json.RawMessage {
		return json.RawMessage(`"` + base64.StdEncoding.EncodeToString(b) + `"`)
	}
	next := ac.Succession{RealmID: positionString(t, anchors, 3), PrevRootGen: 0, NewRootGen: 1,
		NewPrimaryA: point(t, fixtureKey(t, "next-a")), NewPrimaryB: point(t, fixtureKey(t, "next-b")),
		NewRecoveryA: point(t, fixtureKey(t, "next-ra")), NewRecoveryB: point(t, fixtureKey(t, "next-rb"))}.Encode()
	require.NotNil(t, next)
	forged := signedBy(t, "delegation", msgs[1], "primary-a", "recovery-a")

	for name, c := range map[string]struct {
		files map[string][]byte
		keys  []string
		want  string
	}{
		"a forged signature": {files: with(noRecords, "trust", ac.TrustEnvelope{Items: [][]byte{items[0], forged}}.Encode()),
			keys: primaries, want: "not signed by the anchors' primaries"},
		"a key file that is not the anchors' primary": {keys: []string{"primary-a", "recovery-a"},
			want: "primary B: no --key-file holds this key"},
		"a succession": {files: with(noRecords, "trust", ac.TrustEnvelope{Items: append([][]byte{
			signedBy(t, "succession", next, "recovery-a", "recovery-b")}, items...)}.Encode()),
			keys: primaries, want: "re-initialise"},
		"a generation 1 delegation": {files: with(noRecords, "trust", trustWith(t, func(p []json.RawMessage) []json.RawMessage {
			p[6] = json.RawMessage("1")
			return p
		})), keys: primaries, want: "generation 1: 0.4.x could not renew after a succession"},
		"a wrong anchors tag": {files: map[string][]byte{"anchors": edit(t, anchors, func(p []json.RawMessage) []json.RawMessage {
			p[2] = json.RawMessage(`"trust"`)
			return p
		})}, keys: primaries, want: "anchors: wrong tag"},
		"an anchors position missing": {files: map[string][]byte{"anchors": edit(t, anchors, func(p []json.RawMessage) []json.RawMessage {
			return p[:7]
		})}, keys: primaries, want: "anchors: 7 positions where revision 1 has 8"},
		"an extra anchors position": {files: map[string][]byte{"anchors": edit(t, anchors, func(p []json.RawMessage) []json.RawMessage {
			return append(p, json.RawMessage(`"x"`))
		})}, keys: primaries, want: "anchors: 9 positions where revision 1 has 8"},
		"an extra delegation position": {files: with(noRecords, "trust", trustWith(t, func(p []json.RawMessage) []json.RawMessage {
			return append(p, json.RawMessage("1"))
		})), keys: primaries, want: "delegation: 21 positions where revision 1 has 20"},
		"non-canonical anchors": {files: map[string][]byte{"anchors": append([]byte("[ "), anchors[1:]...)},
			keys: primaries, want: "anchors: not canonical"},
		"revision-2 anchors with a revision-1 trust": {files: map[string][]byte{"anchors": edit(t, anchors, func(p []json.RawMessage) []json.RawMessage {
			return append(p, json.RawMessage("0"))
		})}, keys: primaries, want: "the anchors are revision 2 but the trust does not load"},
		"a ceremony record that is not the trust's item": {files: map[string][]byte{"delegation-1.signed": rec2},
			keys: primaries, want: "delegation-1.signed differs"},
		"a ceremony record the trust lacks": {files: map[string][]byte{"delegation-3.signed": rec2},
			keys: primaries, want: "delegation-3.signed is not a delegation in the trust"},
		// It converts and signs, then the written trust halts: T3 ignores a
		// delegation whose RSK is an anchor key, leaving none for generation 0.
		"a converted trust that halts": {files: with(noRecords, "trust", ac.TrustEnvelope{Items: [][]byte{
			signedBy(t, "delegation", edit(t, msgs[0], func(p []json.RawMessage) []json.RawMessage {
				p[7] = json.RawMessage("[" + string(b64(point(t, fixtureKey(t, "primary-a")))) + "]")
				return p
			}), "primary-a", "primary-b")}}.Encode()),
			keys: primaries, want: "the converted trust is halted"},
	} {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "staging")
			code, _, stderr := convert(t, archive(t, c.files), out, keyFiles(t, c.keys...)...)
			require.Equal(t, 1, code, stderr)
			require.Contains(t, stderr, c.want)
			require.NoDirExists(t, out)
			require.NoFileExists(t, out)
		})
	}

	t.Run("an existing --out", func(t *testing.T) {
		out := t.TempDir()
		code, _, stderr := convert(t, archive(t, nil), out, keyFiles(t, primaries...)...)
		require.Equal(t, 1, code, stderr)
		require.Contains(t, stderr, "already exists")
		ents, err := os.ReadDir(out)
		require.NoError(t, err)
		require.Empty(t, ents)
	})
}

func positionString(t *testing.T, b []byte, i int) string {
	t.Helper()
	var s string
	require.NoError(t, json.Unmarshal(positions(t, b)[i], &s))
	return s
}

func TestConvertRev1Usage(t *testing.T) {
	for name, args := range map[string][]string{
		"no --in":         {"convert-rev1", "--out", "o"},
		"no --out":        {"convert-rev1", "--in", "i"},
		"--yes alone":     {"convert-rev1", "--in", "i", "--out", "o", "--yes"},
		"keys and a slot": {"convert-rev1", "--in", "i", "--out", "o", "--key-file", "k", "--slot", "9c"},
		"version extra":   {"version", "x"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := runTool("", args...)
			require.Equal(t, 2, code)
			require.Contains(t, stderr, "usage:")
		})
	}
}

func TestVersion(t *testing.T) {
	code, stdout, _ := runTool("", "version")
	require.Equal(t, 0, code)
	require.Equal(t, "contract=v1r2\n", stdout)
}

// TestRev1InsertsAreTheRevision2Positions pins the table to the layouts: the
// inserted position decodes as the field revision 2 added, and dropping it
// leaves a message the strict decoder refuses.
func TestRev1InsertsAreTheRevision2Positions(t *testing.T) {
	anchors := fixtureFile(t, "public/anchors")
	up, err := upgradeRev1(anchors, "anchors")
	require.NoError(t, err)
	a, err := ac.DecodeAnchors(up)
	require.NoError(t, err)
	a.RootGen = 7
	require.Equal(t, "7", string(positions(t, a.Encode())[rev1Inserts["anchors"].at]))

	_, msgs := rev1Items(t)
	up, err = upgradeRev1(msgs[0], "delegation")
	require.NoError(t, err)
	d, err := ac.DecodeDelegation(up)
	require.NoError(t, err)
	d.RequiredCaps = []string{"x"}
	require.Equal(t, `["x"]`, string(positions(t, d.Encode())[rev1Inserts["delegation"].at]))
	require.True(t, bytes.HasPrefix(up, msgs[0][:len(msgs[0])-1]))
}

// checkConverted compares the whole high water, min_valid_serial included:
// output whose floor differs from the input's is refused.
func TestCheckConvertedComparesMinValid(t *testing.T) {
	in := archive(t, nil)
	out := filepath.Join(t.TempDir(), "staging")
	code, _, stderr := convert(t, in, out, keyFiles(t, "primary-a", "primary-b")...)
	require.Equal(t, 0, code, stderr)
	a, _, items, err := readRev1(in)
	require.NoError(t, err)
	require.NoError(t, checkConverted(out, a, items), "the control")
	last := len(items) - 1
	require.Equal(t, uint64(2), items[last].d.MinValidSerial)
	items[last].d.MinValidSerial = 1
	err = checkConverted(out, a, items)
	require.ErrorContains(t, err, "min_valid 2, not generation 0 serial 2 min_valid 1")
}
