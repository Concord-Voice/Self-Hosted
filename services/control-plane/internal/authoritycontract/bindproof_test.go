package authoritycontract

import (
	"crypto/ecdsa"
	"testing"

	"github.com/stretchr/testify/require"
)

// The committed vectors (recoveryVectors in gen.mjs) carry §2.22's checks
// end to end. These tests pin what no well-formed chain can reach: each
// check's own refusal when the caller's invariants (headPub, linkCheck,
// presenceOf, parseBundle) are not there to stand in for it.

// bindProofFixture is a row-20 bundleCtx whose proof is valid: a B bound at
// seq n under root k, checked by a recover at seq resSeq against a head that
// holds `records` seq_index records.
type bindProofFixture struct {
	k   *ecdsa.PrivateKey
	c   *bundleCtx
	rec []byte // B.chain_entry_digest, the entry digest of result n
}

func newBindProofFixture(t *testing.T, n, resSeq uint64, records int) bindProofFixture {
	t.Helper()
	k := testKey(t)
	root := pointOf(t, k)
	realm, account := newID(), newID()
	entry := rnd(48)
	b := RecoveryBind{RealmID: realm, AccountID: account, RequestID: newID(), Kind: BindKindBind,
		RecoveryKey: testPoint(t), ChainSeq: n, ChainEntryDigest: entry, BindingRootDigest: Digest(root),
		EscrowPublicKey: testPoint(t)}
	d := Digest(b.Encode())
	head := ChainHead{RealmID: realm, AccountID: account,
		RootIndex: []string{RootRecord(Digest(root), root, AssuranceInitial)}}
	for i := 1; i <= records; i++ {
		rec := SeqRecord(rnd(48), nil)
		if uint64(i) == n {
			rec = SeqRecord(entry, Digest(root))
		}
		head.SeqIndex = append(head.SeqIndex, rec)
	}
	pb := parsedBundle{bind: &b, bindDigest: d,
		intent: Intent{RealmID: realm, AccountID: account, RecoveryBindDigest: d},
		res:    Result{Seq: resSeq},
		raw:    Bundle{RecoveryBindSig: signP1363(t, k, sigMsg(RoleCurrentRoot, d))}}
	return bindProofFixture{k: k, c: &bundleCtx{head: head, pb: pb}, rec: entry}
}

func TestCheckBindingProofAcceptsAValidProof(t *testing.T) {
	f := newBindProofFixture(t, 2, 4, 3)
	require.Equal(t, ReasonOK, checkBindingProof(f.c))
	require.Equal(t, Assurance(AssuranceInitial), f.c.bindingSegment, "check 5 reads the binding root's segment")
}

// Check 2's position is "B.chain_seq < the recover's seq". A consistent head
// holds exactly seq − 1 records (headPub, linkCheck), so the bound on the
// seq_index read refuses the same B; here the head carries one record more,
// and only the position check can refuse B at the recover's own seq.
func TestCheckBindingProofPositionIsBelowTheRecoversSeq(t *testing.T) {
	f := newBindProofFixture(t, 4, 4, 4)
	require.Equal(t, ReasonTransitionInvalid, checkBindingProof(f.c))
	f = newBindProofFixture(t, 5, 4, 5)
	require.Equal(t, ReasonTransitionInvalid, checkBindingProof(f.c))
}

// Each refusal no well-formed row-20 bundle reaches: no B or no proof
// signature (presenceOf requires both), chain_seq 0 (V2-04 forbids it on a
// bind), a position past the head's records, a recorded bind root that
// root_index lacks, and a recover_index record that does not parse.
func TestCheckBindingProofRefusesWhatItsCallersRuleOut(t *testing.T) {
	cases := map[string]func(f bindProofFixture){
		"no recovery-bind":     func(f bindProofFixture) { f.c.pb.bind = nil },
		"no recovery_bind_sig": func(f bindProofFixture) { f.c.pb.raw.RecoveryBindSig = nil },
		"chain_seq 0":          func(f bindProofFixture) { f.c.pb.bind.ChainSeq = 0 },
		"past the records":     func(f bindProofFixture) { f.c.head.SeqIndex = f.c.head.SeqIndex[:1] },
		"root not in root_index": func(f bindProofFixture) {
			f.c.head.RootIndex = nil
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f := newBindProofFixture(t, 2, 4, 3)
			mut(f)
			require.Equal(t, ReasonTransitionInvalid, checkBindingProof(f.c))
		})
	}
}

func TestCheckBindingProofRecoverIndexClauses(t *testing.T) {
	f := newBindProofFixture(t, 2, 4, 3)
	key := Digest(f.c.pb.bind.RecoveryKey)
	b := f.c.pb.bind
	f.c.head.RecoverIndex = []string{RecoverRecord(2, rnd(48))}
	require.Equal(t, ReasonOK, checkRecoverIndex(f.c.head, b), "B at the activated recover's own seq is at least it")
	f.c.head.RecoverIndex = []string{RecoverRecord(3, rnd(48))}
	require.Equal(t, ReasonTransitionInvalid, checkRecoverIndex(f.c.head, b), "position below an activated recover")
	require.Equal(t, ReasonOK, checkBindingProof(f.c), "check 6's position clause is not a selection check (E3-06)")
	f.c.head.RecoverIndex = []string{RecoverRecord(1, key)}
	require.Equal(t, ReasonTransitionInvalid, checkRecoverIndex(f.c.head, b), "a key an activated recover burned")
	require.Equal(t, ReasonOK, checkBindingProof(f.c), "check 6's key clause is not a selection check (E3-06)")
	f.c.head.RecoverIndex = []string{"x." + b64s(rnd(48))}
	require.Equal(t, ReasonTransitionInvalid, checkRecoverIndex(f.c.head, b), "an unparseable recover_index record")
}

func TestRootByDigest(t *testing.T) {
	root := testPoint(t)
	h := ChainHead{RootIndex: []string{RootRecord(Digest(root), root, AssuranceRecovery)}}
	require.Equal(t, root, rootByDigest(h, Digest(root)))
	require.Nil(t, rootByDigest(h, rnd(48)))
	h.RootIndex = []string{b64s(Digest(root)) + ".%%%." + AssuranceRecovery}
	require.Nil(t, rootByDigest(h, Digest(root)), "an undecodable point is no root")
}

func TestCheckPendingRecoveryKey(t *testing.T) {
	k := testKey(t)
	d := rnd(48)
	c := &bundleCtx{head: ChainHead{PendingRecoveryKey: pointOf(t, k)},
		pb: parsedBundle{intentDigest: d, raw: Bundle{SigRecovery: signP1363(t, k, sigMsg(RoleRecoveryKey, d))}}}
	require.Equal(t, ReasonOK, checkPendingRecoveryKey(c))
	c.pb.raw.SigRecovery = signP1363(t, testKey(t), sigMsg(RoleRecoveryKey, d))
	require.Equal(t, ReasonBadSignature, checkPendingRecoveryKey(c))
	c.head.PendingRecoveryKey = nil
	require.Equal(t, ReasonTransitionInvalid, checkPendingRecoveryKey(c), "a head with no pending recover has no row 21")
}

// E3-06: result n is a pending recover, and n+1, issued at or
// after n's anb and built on H_act, is a recover that replays n's binding
// proof. Under H_pend n never activated, so the key is not burned and the
// proof passes, but the result describes H_act's post-state and checkPost
// refuses it. H_act passes every selection check, R3 selects it, and check
// 6's key clause then refuses the burned key: transition_invalid, never
// hypothesis_conflict.
func TestE3_06RecoverReusingBurnedKey(t *testing.T) {
	v := vectorOf(t, "neg/e3-06/recover-reuses-burned-key", "bundle-verify")
	tr, r := trustOf(t, v)
	require.Equal(t, ReasonOK, r)
	prev := prevHeadOf(t, v)
	bundle := mustB64(t, v.BytesB64)
	pb, r := parseBundle(bundle)
	require.Equal(t, ReasonOK, r)
	pp, r := headPub(prev)
	require.Equal(t, ReasonOK, r)
	prevRes, err := DecodeResult(prev.HeadResult)
	require.NoError(t, err)
	dels := tr.delegations(pb.res.DelegationGen, pb.res.DelegationSerial)
	require.NotEmpty(t, dels)
	hs := hypotheses(pp, pb.res.IssuedAtMs)
	require.Len(t, hs, 2, "n is raw pending and n+1 is issued at or after its anb")
	for _, h := range hs {
		head, move := formHypothesis(prev, prevRes, h)
		c := &bundleCtx{t: tr, head: head, pb: pb, f: h.p, act: h.act, del: dels[0], move: move}
		got := c.match()
		require.Equal(t, 20, c.row.N, "row 20 is admitted under both hypotheses")
		if h.act {
			require.Equal(t, ReasonOK, got, "H_act passes every selection check")
			require.Equal(t, ReasonTransitionInvalid, checkRecoverIndex(c.head, pb.bind), "n's activation burned the key")
			continue
		}
		require.Equal(t, ReasonOK, checkBindingProof(c), "under H_pend the key is not burned")
		post := checkPost(c.row, c.f, rowCtx{in: pb.intent, res: pb.res, outcomeP: pb.res.State == StatePending,
			segment: segmentOf(c.head, c.f.Root), bindingSegment: c.bindingSegment})
		require.NotEqual(t, ReasonOK, post, "H_pend fails checkPost: the result is H_act's post-state")
		require.Equal(t, post, got)
	}
	_, got := VerifyBundle(tr, hwOf(v.HW), prev, bundle, nil)
	require.Equal(t, ReasonTransitionInvalid, got)
}
