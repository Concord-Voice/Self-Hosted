package authoritycontract

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// rev1Fixture is the anchors, trust and ceremony records the v0.4.1
// authority-ceremony tool wrote (contract v1 revision 1; see its PROVENANCE.md).
const rev1Fixture = "../../cmd/authority-ceremony/testdata/rev1"

func readRev1(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(rev1Fixture, name)) //nolint:gosec // G304: the repository's testdata
	require.NoError(t, err)
	return b
}

// TestRev1BlobsAreRefused pins that the decoders stay strict: no revision-1
// object decodes as revision 2, so only authority-ceremony convert-rev1 reads
// one. The outer `trust` and `signed` layouts are unchanged, so they decode;
// what they carry does not.
func TestRev1BlobsAreRefused(t *testing.T) {
	anchors := readRev1(t, "public/anchors")
	_, err := DecodeAnchors(anchors)
	require.ErrorIs(t, err, ErrMalformed)
	_, err = Decode("anchors", anchors)
	require.ErrorIs(t, err, ErrMalformed)

	trust := readRev1(t, "public/trust")
	_, err = CheckTrustEnvelope(trust)
	require.ErrorIs(t, err, ErrMalformed)
	env, err := DecodeTrustEnvelope(trust)
	require.NoError(t, err)
	require.Len(t, env.Items, 2)

	// Any revision-2 anchors: AddTrust and AddSigned refuse the revision-1
	// bytes on their layout, before a key is used.
	tr, err := NewTrust(newTestRealm(t).Anchors)
	require.NoError(t, err)
	require.ErrorIs(t, tr.AddTrust(trust), ErrMalformed)

	blobs := map[string][]byte{"trust item 1": env.Items[0], "trust item 2": env.Items[1],
		"delegation-1.signed": readRev1(t, "ceremony/delegation-1.signed"),
		"delegation-2.signed": readRev1(t, "ceremony/delegation-2.signed")}
	for name, b := range blobs {
		t.Run(name, func(t *testing.T) {
			s, err := DecodeSigned(b)
			require.NoError(t, err)
			require.Equal(t, "delegation", s.Type)
			_, err = DecodeDelegation(s.Msg)
			require.ErrorIs(t, err, ErrMalformed)
			_, err = Decode("delegation", s.Msg)
			require.ErrorIs(t, err, ErrMalformed)
			require.ErrorIs(t, tr.AddSigned(b), ErrMalformed)
		})
	}
}
