package authoritytest

import (
	"testing"

	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// Publish appends b to the account's published chain with no database, as the
// authority commits it at the realm's clock under its current delegation: a
// replacement or an erase ends pending, and a second replacement disputed. The
// account's head moves on to the result.
func (a *Account) Publish(t testing.TB, b Built) {
	t.Helper()
	h := a.published
	if h.Seq == 0 {
		h = ac.GenesisPublishedHead()
	}
	in, sub, d := b.Parts.Intent, b.Parts.Submit, a.R.Current.D
	bundle := ac.Bundle{Intent: sub.Intent, SigCandidate: sub.SigCandidate, SigCurrentRoot: sub.SigCurrentRoot,
		SigOperator: sub.SigOperator, SigRecovery: sub.SigRecovery, LegacyPopSig: sub.LegacyPopSig,
		LegacySPKI: sub.LegacySPKI, EKBinding: sub.EKBinding, EKBindingSig: sub.EKBindingSig,
		RecoveryBind: sub.RecoveryBind, RecoveryBindSig: sub.RecoveryBindSig, CPAuthz: sub.CPAuthz,
		CPAuthzSig: sub.CPAuthzSig}
	row, r := ac.SelectRow(h, bundle)
	if r != ac.ReasonOK {
		t.Fatalf("authoritytest: no row admits %s: %s", in.Op, r)
	}
	post := ac.ExpectedPost(row, h, in, true)
	res := ac.Result{RealmID: a.R.ID, AccountID: a.ID, RequestID: in.RequestID, IntentDigest: ac.Digest(sub.Intent),
		CPAuthzDigest: ac.Digest(sub.CPAuthz), Op: in.Op, Seq: h.Seq + 1, State: post.State, PriorState: post.Prior,
		SuspendedBy: post.Susp, ActiveRoot: post.Root, RootRevoked: post.RootRevoked, EKBindingDigest: post.EK,
		PendingRoot: post.PendRoot, PendingEKBindingDigest: post.PendEK, LegacyEKDigest: h.Pin,
		LegacyPinRevoked: post.PinRevoked, PrevEntryDigest: h.Entry, RecoveryGen: h.RG + row.DeltaRG,
		IssuedAtMs: a.R.Clock.Ms, DelegationGen: d.ProductRootGen, DelegationSerial: d.Serial}
	ek, pendEK := h.EKGen, uint64(0)
	switch {
	case post.State == ac.StatePending:
		res.ActivationNotBeforeMs = b.Parts.CPAuthz.AssertedAtMs + d.DeltaMs + d.GMs
		if len(post.PendRoot) > 0 {
			res.Assurance, pendEK = ac.AssuranceUnverified, ek+1
		}
	case in.Op == ac.OpEnrollNew, in.Op == ac.OpRotateRoot:
		res.Assurance = ac.AssuranceInitial
		if h.Seq > 0 {
			res.Assurance = ac.AssuranceContinuity
		}
		ek++
		a.Activated()
	}
	bundle.Result = res.Encode()
	sig, err := a.R.RSK.Sign(bundle.Result)
	if err != nil {
		t.Fatal(err)
	}
	bundle.ResultSig = sig
	raw := bundle.Encode()
	if raw == nil {
		t.Fatalf("authoritytest: the published %s does not encode", in.Op)
	}
	a.Bundles = append(a.Bundles, raw)
	a.published = ac.HeadOfResult(res, bundle.Result, ek, pendEK)
	a.Head = HeadView{Seq: res.Seq, RG: res.RecoveryGen, EKGen: ek, Entry: a.published.Entry, Root: res.ActiveRoot,
		State: res.State}
}

// Status is the status the authority signs for the published chain at the
// realm's clock, valid for 72 h.
func (a *Account) Status() ac.Status {
	h, d, now := a.published, a.R.Current.D, a.R.Clock.Ms
	if h.Seq == 0 {
		h = ac.GenesisPublishedHead()
	}
	if h.State == ac.StatePending && now >= h.ANB {
		h = h.Activated()
	}
	return ac.Status{RealmID: a.R.ID, AccountID: a.ID, Seq: h.Seq, HeadEntryDigest: h.Entry, State: h.State,
		PriorState: h.Prior, SuspendedBy: h.Susp, ActiveRootDigest: digestOrNil(h.Root), RootRevoked: h.RootRevoked,
		EKBindingDigest: h.EK, PendingRootDigest: digestOrNil(h.PendRoot), PendingEKBindingDigest: h.PendEK,
		LegacyEKDigest: h.Pin, LegacyPinRevoked: h.PinRevoked, ActivationNotBeforeMs: h.ANB, AsOfMs: now,
		ValidUntilMs: now + ac.VMaxMs, DelegationGen: d.ProductRootGen, DelegationSerial: d.Serial}
}
