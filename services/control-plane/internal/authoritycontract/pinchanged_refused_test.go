package authoritycontract

// A chain pin mismatch is refused by the bundle step as pin_changed
// (underSigningDelegation). pin_changed is also a state verdict
// (stateReasons), so the Reason alone cannot say whether a status verified:
// VerifiedStatus.Verified() does. These pin the refusal at VerifyChain and
// at VerifyDeviceLedger's gate, which once let a refused chain through to
// the device-status stage with a zero Status.

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// pinMismatchInput is an honest row-1 chain of account A (no pin), a status
// RSK-signed for an unrelated account B, and a first-sight pin for A: the
// seq-0 hypothesis carries that pin, so the row-1 result's "" is a mismatch.
func pinMismatchInput(t *testing.T) (*forgeChain, ChainInput, AccountMemory) {
	t.Helper()
	c := newForgeChain(t)
	b1, _, _, _ := c.enrollNew(testKey(t), forgedEK(t), testT0)
	// A status for ANOTHER account (B): passes T6 (RSK, delegation, window)
	// and nothing else. verifyStatus would refuse it as realm_mismatch.
	foreign := c.r.status(t, func(s *Status) { s.AsOfMs = testT0 + 1_000 })
	return c, ChainInput{Bundles: [][]byte{b1}, Status: foreign}, AccountMemory{Pin: digestOf("first-sight pin of A")}
}

func TestChainPinMismatchIsNotAVerifiedStatus(t *testing.T) {
	c, in, mem := pinMismatchInput(t)
	from := GenesisHead(c.realm, c.account)

	// Control: with no first-sight pin the chain itself verifies, and the
	// foreign status is then judged and refused, outside stateReasons.
	_, vs0, _, r0 := VerifyChain(c.tr, HighWater{}, from, in, AccountMemory{}, nowOf(t, testT0+1_000), UseNewSecret)
	require.Equal(t, ReasonRealmMismatch, r0, "control: the foreign status is refused once the chain verifies")
	require.False(t, stateReasons[r0])
	require.Equal(t, ReasonRealmMismatch, vs0.Reason)

	// The chain refused at its first step (pin mismatch): pin_changed, and no
	// status was judged, so the verdict is not a verified one.
	head, vs, _, r := VerifyChain(c.tr, HighWater{}, from, in, mem, nowOf(t, testT0+1_000), UseNewSecret)
	require.Equal(t, ReasonPinChanged, r, "the committed vectors require pin_changed for a chain pin mismatch")
	require.False(t, vs.Verified(), "a refused chain is not a verified status")
	require.Equal(t, Status{}, vs.Status, "no status was judged")
	require.Nil(t, vs.Pin, "no pin to store")
	_, ok := vs.WrapKey(nil)
	require.False(t, ok)
	require.Equal(t, from.Bytes(), head.Bytes(), "the head is from, unchanged")

	// A status that names this account but a head that does not exist
	// (seq 99), under History: still refused at the chain, never judged.
	bogus := c.status(Status{Seq: 99, HeadEntryDigest: digestOf("no such head"), State: StateActive,
		ActiveRootDigest: digestOf("root"), EKBindingDigest: digestOf("ekb"), AsOfMs: testT0 + 1_000})
	in.Status = bogus
	head, vs, _, r = VerifyChain(c.tr, HighWater{}, from, in, mem, nowOf(t, testT0+1_000), UseHistory)
	require.Equal(t, ReasonPinChanged, r)
	require.False(t, vs.Verified())
	require.Equal(t, from.Bytes(), head.Bytes())

	// Positive control for Verified(): a status-level pin_changed (the chain
	// verifies, the status's pin differs from the first-sight pin) is judged.
	b1, _, _, st := c.enrollNew(testKey(t), forgedEK(t), testT0)
	c2 := ChainInput{Bundles: [][]byte{b1}, Status: st}
	_, vsOK, _, rOK := VerifyChain(c.tr, HighWater{}, from, c2, AccountMemory{}, nowOf(t, testT0+1_000), UseNewSecret)
	require.Equal(t, ReasonOK, rOK)
	require.True(t, vsOK.Verified(), "a status verifyStatus judged is Verified")
}

// VerifyDeviceLedger's gate refuses a refused chain with the chain's own
// Reason, before the device-status is read: a genuine device-status for the
// account and garbage device-status bytes give the same pin_changed, and
// from is returned unchanged.
func TestDeviceLedgerRefusesARefusedChain(t *testing.T) {
	c, in, mem := pinMismatchInput(t)
	from := GenesisDeviceHead(c.realm, c.account, "")
	// A genuine, RSK-signed device-status for account A.
	ds := DeviceStatus{RealmID: c.realm, AccountID: c.account, ChainSeq: 1, ChainHeadDigest: digestOf("x"),
		DeviceSetDigest: digestOf("set"), AsOfMs: testT0 + 1_000, ValidUntilMs: testT0 + 3_600_000, DelegationSerial: 1}
	dsMsg := ds.Encode()
	require.NotNil(t, dsMsg)
	dsB := Signed{Type: signedDeviceStatus, Msg: dsMsg, SigA: c.sign(c.r.RSK, dsMsg)}.Encode()
	require.NotNil(t, dsB)

	for name, dsBytes := range map[string][]byte{"a genuine device-status": dsB, "garbage": []byte("garbage")} {
		chain, dh, view, _, r := VerifyDeviceLedger(c.tr, HighWater{}, from,
			DeviceLedgerInput{ChainBundles: in.Bundles, Status: in.Status, DeviceStatus: dsBytes}, mem,
			nowOf(t, testT0+1_000), UseNewSecret)
		require.Equal(t, ReasonPinChanged, r, "%s: the gate returns the chain's Reason, not the device-status stage's", name)
		require.Equal(t, from.Chain.Bytes(), chain.Bytes(), name)
		wantD, wantC := from.Bytes()
		gotD, gotC := dh.Bytes()
		require.Equal(t, wantD, gotD, name)
		require.Equal(t, wantC, gotC, name)
		require.Equal(t, DeviceView{}, view, name)
	}
}

// eraseFromA0 is a row-18 erase of the genesis head issued at issued, its
// result carrying pin (nil for an honest erase).
func (c *forgeChain) eraseFromA0(issued uint64, pin []byte) (bundle, entry []byte) {
	in := Intent{RequestID: newID(), Op: OpErase, ExpiresAtMs: issued + 600_000}
	a := CPAuthz{Actor: ActorUser, AssertedAtMs: issued, EvidenceDigest: digestOf("ev-erase")}
	res := Result{Seq: 1, State: StatePending, PriorState: StateAbsent, RecoveryGen: 1, LegacyEKDigest: pin,
		ActivationNotBeforeMs: issued + 259_200_000 + 900_000, IssuedAtMs: issued}
	return c.finish(in, a, res, forgeSigs{})
}

// The three seq-0 injections TestCheckPostLeavesTheSeqZeroPinToTheChain
// shows checkPost admits are each refused as pin_changed by the chain step,
// through VerifyBundle and VerifyChain, with the head unchanged and no
// verified status. Deleting the pin comparison in underSigningDelegation
// turns every case here red.
func TestChainRefusesEachSeqZeroPinInjection(t *testing.T) {
	injected := digestOf("injected")
	now := nowOf(t, testT0+2_000)

	t.Run("a row-18 erase from A0 carrying a pin", func(t *testing.T) {
		c := newForgeChain(t)
		genesis := GenesisHead(c.realm, c.account)
		honest, _ := c.eraseFromA0(testT0, nil)
		head, r := VerifyBundle(c.tr, HighWater{}, genesis, honest, nil)
		require.Equal(t, ReasonOK, r, "control: the erase from A0 without a pin")
		require.NotEqual(t, genesis.Bytes(), head.Bytes())

		forged, entry := c.eraseFromA0(testT0, injected)
		head, r = VerifyBundle(c.tr, HighWater{}, genesis, forged, nil)
		require.Equal(t, ReasonPinChanged, r)
		require.Equal(t, genesis.Bytes(), head.Bytes())

		// A status showing the erase pending with no pin: first contact
		// takes "" as the seq-0 pin, so the result's pin is a mismatch.
		st := c.status(Status{Seq: 1, HeadEntryDigest: entry, State: StatePending, PriorState: StateAbsent,
			ActivationNotBeforeMs: testT0 + 259_200_000 + 900_000, AsOfMs: testT0 + 1_000})
		head, vs, _, r := VerifyChain(c.tr, HighWater{}, genesis, ChainInput{Bundles: [][]byte{forged}, Status: st},
			AccountMemory{}, now, UseNewSecret)
		require.Equal(t, ReasonPinChanged, r)
		require.False(t, vs.Verified())
		require.Equal(t, genesis.Bytes(), head.Bytes())
	})

	t.Run("a cancel from Pe(absent) carrying a pin", func(t *testing.T) {
		c := newForgeChain(t)
		genesis := GenesisHead(c.realm, c.account)
		erase, entry1 := c.eraseFromA0(testT0, nil)
		pe, r := VerifyBundle(c.tr, HighWater{}, genesis, erase, nil)
		require.Equal(t, ReasonOK, r, "control: the honest erase gives Pe(absent) with no pin")
		issued := testT0 + 1_000
		in := Intent{RequestID: newID(), Op: OpCancelPending, ExpiresAtMs: issued + 600_000, ExpectedSeq: 1,
			ExpectedRecoveryGen: 1, ExpectedHeadDigest: entry1}
		a := CPAuthz{Actor: ActorUser, AssertedAtMs: issued, EvidenceDigest: digestOf("ev-cancel")}
		res := Result{Seq: 2, State: StateAbsent, PrevEntryDigest: entry1, RecoveryGen: 2, LegacyEKDigest: injected,
			IssuedAtMs: issued}
		cancel, entry2 := c.finish(in, a, res, forgeSigs{})

		head, r := VerifyBundle(c.tr, HighWater{}, pe, cancel, nil)
		require.Equal(t, ReasonPinChanged, r)
		require.Equal(t, pe.Bytes(), head.Bytes())

		// A status with no pin: the seq-0 pin is "", the erase step passes,
		// and the cancel step is refused.
		st := c.status(Status{Seq: 2, HeadEntryDigest: entry2, State: StateAbsent, AsOfMs: issued + 500})
		chain, vs, _, r := VerifyChain(c.tr, HighWater{}, genesis, ChainInput{Bundles: [][]byte{erase, cancel}, Status: st},
			AccountMemory{}, now, UseNewSecret)
		require.Equal(t, ReasonPinChanged, r)
		require.False(t, vs.Verified())
		require.Equal(t, genesis.Bytes(), chain.Bytes())
	})

	// The row-2 enrolment under a pin other than the seq-0 hypothesis's is the
	// committed pin/seq0 vectors' (gen.mjs, real PoP): under another
	// first-sight pin VerifyChain refuses it, and VerifyBundle, whose genesis
	// knows no pin, refuses it too.
	t.Run("a row-2 enrolment under another pin", func(t *testing.T) {
		cv := vectorOf(t, "pin/seq0/chain-under-another-first-sight-pin", "chain")
		ci := chainInputsOf(t, cv)
		head, vs, _, r := ci.chain(ci.tr, listB64(t, cv.Bundles), ci.status, ci.mem)
		require.Equal(t, ReasonPinChanged, r)
		require.False(t, vs.Verified())
		require.Equal(t, ci.prev.Bytes(), head.Bytes())

		bv := vectorOf(t, "pin/seq0/bundle-without-a-fix-knows-no-pin", "bundle-verify")
		tr, r := trustOf(t, bv)
		require.Equal(t, ReasonOK, r)
		prev := prevHeadOf(t, bv)
		head, r = VerifyBundle(tr, hwOf(bv.HW), prev, mustB64(t, bv.BytesB64), nil)
		require.Equal(t, ReasonPinChanged, r)
		require.Equal(t, prev.Bytes(), head.Bytes())
	})
}
