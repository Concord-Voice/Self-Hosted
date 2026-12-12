package authoritycontract

// R4's two fix slots: the chain head keeps the earliest activation fix (fix)
// and, beside it, the latest pending fix (fix_pending), so R4 applies both of
// its bounds at once (DoR:738).

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestChainHeadHasPendingFixSlot(t *testing.T) {
	t.Parallel()
	tag, fs := (&ChainHead{}).spec()
	require.Equal(t, "chain-head", tag)
	require.Len(t, fs, 14, "17 elements")
	require.Equal(t, "fix", fs[3].name, "#6")
	require.Equal(t, "fix_pending", fs[4].name, "#7")
	require.Equal(t, 6144, fs[4].k.upTo)
	require.True(t, fs[4].k.empty)
}

// A pending fix at T1 and a later activation fix at T2 are both kept: the
// pending fix still rules out H_act for issued ≤ T1, and the activation fix
// rules out H_pend for issued ≥ T2.
func TestPendingFixBoundsHActAfterActivationFixKept(t *testing.T) {
	p := newForgePendingReplace(t)
	h := p.headSawActivate
	h.Fix, h.FixPending = nil, nil
	t1 := p.anb + 500
	held := p.heldStatus(t1)
	st, err := fixStatus(held)
	require.NoError(t, err)
	h = retainFix(h, held, *st)
	require.Equal(t, held, h.FixPending)
	require.Empty(t, h.Fix, "a held status never fills the activation slot")
	st, err = fixStatus(p.s1) // the activation at t1' > t1
	require.NoError(t, err)
	h = retainFix(h, p.s1, *st)
	require.Equal(t, p.s1, h.Fix)
	require.Equal(t, held, h.FixPending, "the pending fix stays beside the activation fix")
	require.NotNil(t, h.Bytes())

	hp, r := headPub(h)
	require.Equal(t, ReasonOK, r)
	act, pend, err := fixStatuses(h)
	require.NoError(t, err)
	require.False(t, fixesAllow(act, pend, hp, t1, true), "the pending fix rules out H_act for issued ≤ T1")
	require.True(t, fixesAllow(act, pend, hp, t1, false))
	require.False(t, fixesAllow(act, pend, hp, p.t1, false), "the activation fix rules out H_pend for issued ≥ T2")
	require.True(t, fixesAllow(act, pend, hp, p.t1, true))
	require.True(t, fixesAllow(act, pend, hp, t1+1, true), "between the bounds both stand")
	require.True(t, fixesAllow(act, pend, hp, t1+1, false))
}

// A newer held status replaces an older non-held pending fix in fix_pending
// (decision A8: held or not, the newer pending fix stays) and never touches fix.
func TestHeldStatusFillsPendingSlot(t *testing.T) {
	p := newForgePendingReplace(t)
	h := p.headSawActivate
	h.FixPending = p.pending(p.anb-1, false)
	held := p.heldStatus(p.t1 + 60_000)
	st, err := fixStatus(held)
	require.NoError(t, err)
	got := retainFix(h, held, *st)
	require.Equal(t, held, got.FixPending)
	require.Equal(t, p.s1, got.Fix)

	older := p.pending(p.anb-2, false)
	st, err = fixStatus(older)
	require.NoError(t, err)
	require.Equal(t, held, retainFix(got, older, *st).FixPending, "an older pending status does not replace a newer one")
}

// Moving the head (a verified result) clears both slots, as does a head that
// is not raw pending.
func TestHeadMoveClearsBothFixSlots(t *testing.T) {
	p := newForgePendingReplace(t)
	h := p.headSawActivate
	h.FixPending = p.pending(p.anb-1, false)
	b3 := p.restoreCancel(p.t1+120_000, p.heldStatus(p.t1+120_000))
	h.Fix = nil // no activation fix: the restore-cancel (H_pend) is admitted
	h.FixPending = p.heldStatus(p.t1 + 130_000)
	after, r := VerifyBundle(p.tr, HighWater{}, h, b3, nil)
	require.Equal(t, ReasonOK, r)
	require.Empty(t, after.Fix)
	require.Empty(t, after.FixPending)

	st, err := fixStatus(p.s1)
	require.NoError(t, err)
	cleared := retainFix(after, p.s1, *st)
	require.Empty(t, cleared.Fix, "a head that is not raw pending keeps no fix")
	require.Empty(t, cleared.FixPending)
}

// The ledger walk reads the raw pending head under both retained fixes: a held
// pending fix at T rules out reading it as activated for an event at or before T.
func TestLedgerReadHonoursThePendingFix(t *testing.T) {
	f := newLedgerFixture(t)
	from, raw := carriedHead(t, f, OpRecover, f.s.bytes(t), 3, nil)
	from.Chain.FixPending = newTestRealm(t).status(t, func(s *Status) {
		s.Seq, s.HeadEntryDigest, s.State, s.PriorState, s.Held = 3, raw.Entry, StatePending, StateActive, 1
		s.ActivationNotBeforeMs = raw.ANB
		s.AsOfMs, s.ValidUntilMs = 7_000, 7_000+259_200_000
	})
	w := carriedWalk(t, from, activate(raw), 9_000)
	require.False(t, w.mayRead(raw, 3, 6_000, true), "the pending fix rules out H_act for an event at or before its as_of")
	require.True(t, w.mayRead(raw, 3, 6_000, false))
	require.True(t, w.mayRead(raw, 3, 9_000, true), "control: after the fix's as_of H_act stands")
}
