package authoritycontract

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestReservedOpDecodesButIsNeverApplied: rotate_dkx is a reserved device-ledger
// op (§4.7). The codec admits it in device-intent #6, device-result #8 and
// delegation scope #14, and the device-submit pattern admits its name, so it
// is never a 400 malformed. ApplyDeviceOp's step 6 refuses it, so it is never
// applied, and the per-op private table has no row for it.
func TestReservedOpDecodesButIsNeverApplied(t *testing.T) {
	t.Parallel()
	require.Equal(t, "rotate_dkx", OpRotateDKX)
	require.Contains(t, deviceOps, OpRotateDKX)
	require.Contains(t, scopeValues, OpRotateDKX)
	require.NotContains(t, publishedOps, OpRotateDKX, "a reserved op has no published intent")
	require.NotContains(t, secretsOps, OpRotateDKX)

	di := devIntent(OpRotateDKX)
	di.ExpiresAtMs, di.ExpectedDseq, di.ExpectedDeviceHead, di.ActorDeviceID = 9, 2, digestOf("dh"), newID()
	dib := roundTrip(t, di)
	roundTrip(t, DeviceResult{RealmID: newID(), AccountID: newID(), RequestID: newID(), DeviceIntentDigest: digestOf("D"),
		CPAuthzDigest: digestOf("c"), Op: OpRotateDKX, Dseq: 4, PrevDeviceEntryDigest: digestOf("p"), ChainSeq: 2,
		ChainEntryDigest: digestOf("ce"), DeviceSetDigest: digestOf("s"), IssuedAtMs: 1, DelegationSerial: 1})

	k := fieldKind(t, &Delegation{}, "scope")
	all := slices.Sorted(slices.Values(scopeValues))
	require.Len(t, all, 16)
	require.NoError(t, writeStrings(new(bytes.Buffer), k, all))

	s := rnd(96)
	sub := DeviceSubmit{DeviceIntent: dib, SigRoot: s, SigActor: s, CPAuthz: rnd(300), CPAuthzSig: rnd(96), CPEvidence: rnd(200)}
	_, err := CheckDeviceSubmit(sub.Encode())
	require.NoError(t, err, "the device-submit pattern admits the reserved op's name")

	require.Equal(t, RefusalMalformedForOp, DeviceIntentForOp(di, nil))
	a := testDev(t, 100)
	set := setB{realm: newID(), acct: newID(), active: []DeviceEntry{a}}
	out, r := ApplyDeviceOp(set.bytes(t), DeviceOpInput{Op: OpRotateDKX, Actor: a.ID, Head: activeHead()}, 200, tDelta)
	require.Equal(t, RefusalMalformedForOp, r)
	require.Nil(t, out)
}

// TestReservedOpIsNamedOnlyByTheContract: no non-test Go file outside the
// three contract files that define, admit and refuse the reserved op names it,
// so no writer, route or ceremony can emit it.
func TestReservedOpIsNamedOnlyByTheContract(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	allowed := map[string]bool{
		filepath.Join("internal", "authoritycontract", "enums.go"):       true,
		filepath.Join("internal", "authoritycontract", "patterns.go"):    true,
		filepath.Join("internal", "authoritycontract", "devicerules.go"): true,
	}
	var hits []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		src := string(b)
		if strings.Contains(src, `"rotate_dkx"`) && rel != filepath.Join("internal", "authoritycontract", "enums.go") {
			hits = append(hits, rel+": literal")
		}
		if strings.Contains(src, "OpRotateDKX") && !allowed[rel] {
			hits = append(hits, rel)
		}
		return nil
	})
	require.NoError(t, err)
	require.Empty(t, hits, "only enums.go, patterns.go and devicerules.go may name the reserved op")
}
