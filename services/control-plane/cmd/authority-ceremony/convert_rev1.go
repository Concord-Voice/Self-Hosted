package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// contractRev names the stored layouts this tool reads and writes: contract
// v1, revision 2. A future signature-algorithm change bumps the layout
// version, not another positional revision.
const contractRev = "v1r2"

// errNothingToDo is exit 3: the input is already contract v1r2.
var errNothingToDo = errors.New("nothing to do")

// errReinit refuses a realm 0.4.x could not have renewed past: one with a
// succession or a delegation of generation 1 or later.
var errReinit = errors.New("0.4.x could not renew after a succession, so this realm cannot be converted; " +
	"re-initialise it with concord-selfhost authority init")

// rev1Insert is the whole of revision 1: the one position each stored layout
// gained in revision 2 and the value a revision-1 object meant there. n is the
// revision-1 length (prefix, version and tag included) and at is the inserted
// position's revision-2 index (msg_trust.go).
type rev1Insert struct {
	n, at int
	raw   string
}

var rev1Inserts = map[string]rev1Insert{
	"anchors":    {n: 8, at: 8, raw: "0"},    // root_gen: revision 1 had only generation 0
	"delegation": {n: 20, at: 20, raw: "[]"}, // required_caps: a v1 verifier holds none
}

// upgradeRev1 returns b, a canonical revision-1 tag object, with its
// revision-2 position inserted. The caller decodes the result strictly.
func upgradeRev1(b []byte, tag string) ([]byte, error) {
	ins := rev1Inserts[tag]
	var pos []json.RawMessage
	if err := json.Unmarshal(b, &pos); err != nil {
		return nil, fmt.Errorf("%s: not a JSON array", tag)
	}
	if !bytes.Equal(joinArray(pos), b) {
		return nil, fmt.Errorf("%s: not canonical", tag)
	}
	if len(pos) < 3 || string(pos[2]) != `"`+tag+`"` {
		return nil, fmt.Errorf("%s: wrong tag", tag)
	}
	if len(pos) != ins.n {
		return nil, fmt.Errorf("%s: %d positions where revision 1 has %d", tag, len(pos), ins.n)
	}
	return joinArray(slices.Insert(pos, ins.at, json.RawMessage(ins.raw))), nil
}

func joinArray(pos []json.RawMessage) []byte {
	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, p := range pos {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(p)
	}
	buf.WriteByte(']')
	return buf.Bytes()
}

// readRev decodes b strictly as a revision-2 tag object, or as revision 1
// through its insert. The bool reports revision 2; the bytes are the
// revision-2 object.
func readRev[T interface{ Encode() []byte }](b []byte, tag string, decode func([]byte) (T, error)) (T, []byte, bool, error) {
	var zero T
	if m, err := decode(b); err == nil {
		return m, b, true, nil
	}
	msg, err := upgradeRev1(b, tag)
	if err != nil {
		return zero, nil, false, err
	}
	m, err := decode(msg)
	if err != nil {
		return zero, nil, false, fmt.Errorf("%s: not revision 1: %w", tag, err)
	}
	if !bytes.Equal(m.Encode(), msg) {
		return zero, nil, false, fmt.Errorf("%s: not canonical", tag)
	}
	return m, msg, false, nil
}

// rev1Delegation is one trust item: its revision-2 msg, ready to re-sign.
type rev1Delegation struct {
	d   ac.Delegation
	msg []byte
	old []byte // the revision-1 signed item
}

// convertRev1 upgrades a 0.4.x authority's anchors and trust (contract v1
// revision 1) to revision 2. --in holds the archived anchors, trust and any
// delegation-N.signed ceremony records; --out is a staging directory it
// creates. Each delegation's two signatures are verified under the anchors'
// primaries, the revision-2 bytes (the same content, required_caps []) are
// signed again by primaries A and B at the same serial, and the output is
// kept only if it loads as an unhalted trust with the input's realm, four
// keys and high water. Any failure leaves no --out. Input already in
// revision 2 is exit 3, before any key or --out is touched.
func convertRev1(args []string, e env) error {
	fs := newFlags("convert-rev1", e)
	in := fs.String("in", "", "")
	out := fs.String("out", "", "")
	sf := addSignerFlags(fs)
	if err := parse(fs, args); err != nil || *in == "" || *out == "" || !sf.valid() {
		return errUsage
	}
	a, anchors, items, err := readRev1(*in)
	if err != nil {
		return err
	}
	if err := refuseExisting(*out); err != nil {
		return err
	}
	keys := [2]named{{"primary A", a.PrimaryA}, {"primary B", a.PrimaryB}}
	p, err := sf.signer(e, keys)
	if err != nil {
		return err
	}
	signed := make([][]byte, len(items))
	for i, it := range items {
		if signed[i], err = resign(e, p, *sf.yes, keys, it); err != nil {
			return err
		}
	}
	trust := ac.TrustEnvelope{Items: signed}.Encode()
	if trust == nil {
		return errors.New("the converted trust does not encode; nothing was written")
	}
	if _, err := ac.CheckTrustEnvelope(trust); err != nil {
		return fmt.Errorf("the converted trust: %w; nothing was written", err)
	}
	files := map[string][]byte{"anchors": anchors, "trust": trust}
	for i, it := range items {
		files[recordName(it.d.Serial)] = signed[i]
	}
	if err := writeStaging(*out, files, func() error { return checkConverted(*out, a, items) }); err != nil {
		return err
	}
	last := items[len(items)-1].d // CheckTrustEnvelope: ascending serials
	p2 := &printer{w: e.out}
	p2.f("wrote %s: anchors, trust and %d delegation record(s), contract %s\nrealm_id=%s\ngeneration=%d\nserial=%d\nsha384=%s\n",
		*out, len(items), contractRev, a.RealmID, last.ProductRootGen, last.Serial, hex.EncodeToString(ac.Digest(anchors)))
	return p2.err
}

// readRev1 reads and checks the archive: revision-1 anchors, a trust of
// generation-0 delegations only, each dual-signed under the anchors'
// primaries, and ceremony records equal to the trust's items. It returns
// errNothingToDo when the anchors are revision 2 and the trust loads under them.
func readRev1(dir string) (ac.Anchors, []byte, []rev1Delegation, error) {
	anchorsPath := filepath.Join(dir, "anchors")
	ab, err := os.ReadFile(anchorsPath) //nolint:gosec // G304: operator-supplied directory
	if err != nil {
		return ac.Anchors{}, nil, nil, err
	}
	tb, err := os.ReadFile(filepath.Join(dir, "trust")) //nolint:gosec // G304: operator-supplied directory
	if err != nil {
		return ac.Anchors{}, nil, nil, err
	}
	a, anchors, rev2, err := readRev(ab, "anchors", ac.DecodeAnchors)
	if err != nil {
		return ac.Anchors{}, nil, nil, err
	}
	if rev2 {
		// A revision-1 trust does not load under revision-2 anchors, so a
		// mixed archive is refused here.
		if err := loadTrustBytes(anchorsPath, tb); err != nil {
			return ac.Anchors{}, nil, nil, fmt.Errorf("the anchors are revision 2 but the trust does not load: %w", err)
		}
		return ac.Anchors{}, nil, nil, fmt.Errorf("%w: %s is already contract %s", errNothingToDo, dir, contractRev)
	}
	// The outer `trust` and `signed` layouts did not change; only their
	// nested messages did, so CheckTrustEnvelope refuses a revision-1 trust.
	te, err := ac.DecodeTrustEnvelope(tb)
	if err != nil {
		return ac.Anchors{}, nil, nil, fmt.Errorf("trust: %w", err)
	}
	items := make([]rev1Delegation, 0, len(te.Items))
	for _, item := range te.Items {
		it, err := readRev1Item(a, item)
		if err != nil {
			return ac.Anchors{}, nil, nil, err
		}
		items = append(items, it)
	}
	if err := checkRecords(dir, items); err != nil {
		return ac.Anchors{}, nil, nil, err
	}
	return a, anchors, items, nil
}

// readRev1Item checks one revision-1 trust item against the anchors.
func readRev1Item(a ac.Anchors, item []byte) (rev1Delegation, error) {
	s, err := ac.DecodeSigned(item)
	if err != nil {
		return rev1Delegation{}, fmt.Errorf("trust: %w", err)
	}
	if s.Type != "delegation" {
		return rev1Delegation{}, fmt.Errorf("the trust holds a %s: %w", s.Type, errReinit)
	}
	d, msg, rev2, err := readRev(s.Msg, "delegation", ac.DecodeDelegation)
	if err != nil {
		return rev1Delegation{}, fmt.Errorf("trust: %w", err)
	}
	switch {
	case rev2:
		return rev1Delegation{}, fmt.Errorf("delegation serial %d is revision 2 but the anchors are revision 1", d.Serial)
	case d.ProductRootGen != 0:
		return rev1Delegation{}, fmt.Errorf("delegation serial %d is generation %d: %w", d.Serial, d.ProductRootGen, errReinit)
	case d.RealmID != a.RealmID:
		return rev1Delegation{}, fmt.Errorf("delegation serial %d is for realm %s, not the anchors' %s", d.Serial, d.RealmID, a.RealmID)
	case !ac.VerifyP384(a.PrimaryA, s.Msg, s.SigA) || !ac.VerifyP384(a.PrimaryB, s.Msg, s.SigB):
		return rev1Delegation{}, fmt.Errorf("delegation serial %d is not signed by the anchors' primaries A and B", d.Serial)
	}
	return rev1Delegation{d: d, msg: msg, old: item}, nil
}

func recordName(serial uint64) string {
	return "delegation-" + strconv.FormatUint(serial, 10) + ".signed"
}

// checkRecords refuses a ceremony record that is not the trust's item at its serial.
func checkRecords(dir string, items []rev1Delegation) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, ent := range ents {
		name := ent.Name()
		if !strings.HasPrefix(name, "delegation-") || !strings.HasSuffix(name, ".signed") {
			continue
		}
		i := slices.IndexFunc(items, func(it rev1Delegation) bool { return recordName(it.d.Serial) == name })
		if i < 0 {
			return fmt.Errorf("%s is not a delegation in the trust", name)
		}
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: a file in the operator-supplied directory
		if err != nil {
			return err
		}
		if !bytes.Equal(b, items[i].old) {
			return fmt.Errorf("%s differs from the trust's delegation serial %d", name, items[i].d.Serial)
		}
	}
	return nil
}

// resign signs one delegation's revision-2 msg with primaries A and B.
func resign(e env, p signer, yes bool, keys [2]named, it rev1Delegation) ([]byte, error) {
	var sigs [2][]byte
	for i, k := range keys {
		if !yes {
			if err := showDelegation(e.out, it.msg, it.d); err != nil {
				return nil, err
			}
			if err := confirm(e, it.msg, k.name); err != nil {
				return nil, err
			}
		}
		sig, err := p.sign(it.msg, k.point)
		if err != nil {
			return nil, fmt.Errorf("delegation serial %d, %s: %w", it.d.Serial, k.name, err)
		}
		sigs[i] = sig
	}
	b := ac.Signed{Type: "delegation", Msg: it.msg, SigA: sigs[0], SigB: sigs[1]}.Encode()
	if b == nil {
		return nil, fmt.Errorf("delegation serial %d: the signed envelope does not encode", it.d.Serial)
	}
	return b, nil
}

// writeStaging creates dir, writes files into it and runs check over them.
// On any failure it removes what it wrote and dir, so nothing is left.
func writeStaging(dir string, files map[string][]byte, check func() error) (err error) {
	if err = os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	var written []string
	defer func() {
		if err == nil {
			return
		}
		for _, p := range written {
			_ = os.Remove(p)
		}
		_ = os.Remove(dir)
		err = fmt.Errorf("%w; nothing was written", err)
	}()
	for _, name := range slices.Sorted(maps.Keys(files)) {
		p := filepath.Join(dir, name)
		if err = writeNew(p, files[name]); err != nil {
			return err
		}
		written = append(written, p)
	}
	return check()
}

// checkConverted loads the written anchors and trust as a client would and
// requires the input's realm, four keys and high water, with no halt.
func checkConverted(dir string, a ac.Anchors, items []rev1Delegation) error {
	tr, err := loadTrust(filepath.Join(dir, "anchors"), filepath.Join(dir, "trust"))
	if err != nil {
		return fmt.Errorf("the converted trust does not load: %w", err)
	}
	if h := tr.Halted(); h != nil {
		return fmt.Errorf("the converted trust is halted: %w", h)
	}
	cur, ok := tr.Current()
	pa, pb := tr.CurrentPrimaries()
	ra, rb := tr.CurrentRecoveries()
	if !ok || cur.RealmID != a.RealmID || tr.CurrentGen() != 0 || !bytes.Equal(pa, a.PrimaryA) ||
		!bytes.Equal(pb, a.PrimaryB) || !bytes.Equal(ra, a.RecoveryA) || !bytes.Equal(rb, a.RecoveryB) {
		return errors.New("the converted trust does not hold the input's realm and four keys")
	}
	// The input's high water: its highest serial, all of generation 0, and
	// that delegation's min_valid_serial, which a client's T11 floor reads.
	var want ac.Delegation
	for _, it := range items {
		if it.d.Serial >= want.Serial {
			want = it.d
		}
	}
	if hw := tr.HighWater(); hw.Gen != 0 || hw.Serial != want.Serial || hw.MinValid != want.MinValidSerial {
		return fmt.Errorf("the converted trust's high water is generation %d serial %d min_valid %d, not generation 0 serial %d min_valid %d",
			hw.Gen, hw.Serial, hw.MinValid, want.Serial, want.MinValidSerial)
	}
	return nil
}

// version prints the contract revision this tool writes; renew requires it.
func version(args []string, e env) error {
	if len(args) != 0 {
		return errUsage
	}
	_, err := fmt.Fprintf(e.out, "contract=%s\n", contractRev)
	return err
}
