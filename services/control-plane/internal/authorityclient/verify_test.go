package authorityclient

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/authorityinproc"
)

// verdictTable is every ac.Reason with the verdict it maps to (spec § 7).
// TestVerdictMapping fails when reason.go gains a reason this table lacks.
var verdictTable = map[ac.Reason]Verdict{
	ac.ReasonOK:                  VerdictVerified,
	ac.ReasonDelegationUnknown:   VerdictInconclusive,
	ac.ReasonSupersededUncovered: VerdictSuperseded,

	ac.ReasonOKAcceptedPin:        VerdictRefused,
	ac.ReasonNetwork:              VerdictRefused,
	ac.ReasonStatusStaleTau:       VerdictRefused,
	ac.ReasonStatusExpired:        VerdictRefused,
	ac.ReasonChainBehind:          VerdictRefused,
	ac.ReasonSuspended:            VerdictRefused,
	ac.ReasonDisputed:             VerdictRefused,
	ac.ReasonHeld:                 VerdictRefused,
	ac.ReasonErased:               VerdictRefused,
	ac.ReasonPendingErase:         VerdictRefused,
	ac.ReasonRootRevoked:          VerdictRefused,
	ac.ReasonPendingFromActive:    VerdictRefused,
	ac.ReasonPendingFromSuspended: VerdictRefused,
	ac.ReasonPendingFromAbsent:    VerdictRefused,
	ac.ReasonPinRevoked:           VerdictRefused,
	ac.ReasonFork:                 VerdictRefused,
	ac.ReasonHypothesisConflict:   VerdictRefused,
	ac.ReasonFieldMismatch:        VerdictRefused,
	ac.ReasonANBMismatch:          VerdictRefused,
	ac.ReasonIssuedBounds:         VerdictRefused,
	ac.ReasonPinChanged:           VerdictRefused,
	ac.ReasonMalformed:            VerdictRefused,
	ac.ReasonBadSignature:         VerdictRefused,
	ac.ReasonCAKUnlisted:          VerdictRefused,
	ac.ReasonTransitionInvalid:    VerdictRefused,
	ac.ReasonChainGap:             VerdictRefused,
	ac.ReasonHeadMismatch:         VerdictRefused,
	ac.ReasonStatusFuture:         VerdictRefused,
	ac.ReasonAbsentUnpinned:       VerdictRefused,
	ac.ReasonAbsentAfterCutover:   VerdictRefused,
	ac.ReasonAbsentAfterEnrolled:  VerdictRefused,
	ac.ReasonDelegationWindow:     VerdictRefused,
	ac.ReasonOutOfScope:           VerdictRefused,
	ac.ReasonStatusSuperseded:     VerdictRefused,
	ac.ReasonRealmMismatch:        VerdictRefused,
	ac.ReasonTrustHalt:            VerdictRefused,
	ac.ReasonSenderSide:           VerdictRefused,
	ac.ReasonUpgradeRequired:      VerdictRefused,
	ac.ReasonDeviceBehind:         VerdictRefused,
	ac.ReasonDeviceStatusStale:    VerdictRefused,
	ac.ReasonDeviceStatusMismatch: VerdictRefused,
	ac.ReasonDeviceGap:            VerdictRefused,
	ac.ReasonDeviceFork:           VerdictRefused,
	ac.ReasonDeviceRule:           VerdictRefused,
	ac.ReasonWrapInvalid:          VerdictRefused,
}

// reasonConstants is the value of every constant of type Reason that
// reason.go declares, read from its source.
func reasonConstants(t *testing.T) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "../authoritycontract/reason.go", nil, 0)
	require.NoError(t, err)
	var out []string
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "Reason" {
				continue
			}
			for _, v := range vs.Values {
				lit, ok := v.(*ast.BasicLit)
				require.True(t, ok && lit.Kind == token.STRING, "a Reason constant that is not a string literal")
				s, err := strconv.Unquote(lit.Value)
				require.NoError(t, err)
				out = append(out, s)
			}
		}
	}
	return out
}

func TestVerdictMapping(t *testing.T) {
	declared := reasonConstants(t)
	require.Contains(t, declared, string(ac.ReasonDelegationUnknown), "positive control: the parse found the constants")
	listed := make([]string, 0, len(verdictTable))
	for r := range verdictTable {
		listed = append(listed, string(r))
	}
	assert.ElementsMatch(t, declared, listed, "the table lists every Reason constant in reason.go")
	all := make([]string, 0, len(ac.AllReasons()))
	for _, r := range ac.AllReasons() {
		all = append(all, string(r))
	}
	assert.ElementsMatch(t, all, listed, "the table lists every reason ac.AllReasons knows")

	for r, want := range verdictTable {
		assert.Equal(t, want, verdictFor(r), "verdictFor(%s)", r)
	}
	assert.Equal(t, VerdictRefused, verdictFor("no_such_reason"), "an unknown reason is refused")
	assert.Equal(t, VerdictRefused, Verdict(0), "the zero Verdict is refused")
}

// withoutEnrollExisting is the scope a realm must have before the client
// starts (§ build).
func withoutEnrollExisting(d *ac.Delegation) {
	d.Scope = slices.DeleteFunc(d.Scope, func(s string) bool { return s == ac.OpEnrollExisting })
}

// startAuthority is an in-process authority whose realm the client accepts,
// and a Live loaded from its current delegation.
func startAuthority(t *testing.T) (*authorityinproc.Authority, *Live) {
	t.Helper()
	a := authorityinproc.Start(t, withoutEnrollExisting)
	l, err := NewLive(loadedFrom(t, a.Realm, a.Realm.CAK, a.Realm.Current))
	require.NoError(t, err)
	return a, l
}

// enroll submits a fresh enroll_new and returns its published bundle (the
// submit's positions, the committed result and its signature, no held
// status), the account id and the delegation serial the result names.
func enroll(t *testing.T, a *authorityinproc.Authority) (ac.Bundle, string, uint64) {
	t.Helper()
	acct := a.Realm.NewAccount(t)
	built := acct.EnrollNew(t)
	status, resp := a.Submit(t, built.Bytes)
	require.Equal(t, http.StatusOK, status, "enroll_new commits")
	c, err := ac.DecodeCommitted(resp)
	require.NoError(t, err)
	sub, err := ac.DecodeSubmit(built.Bytes)
	require.NoError(t, err)
	res, err := ac.DecodeResult(c.Result)
	require.NoError(t, err)
	return ac.Bundle{Intent: sub.Intent, SigCandidate: sub.SigCandidate, SigCurrentRoot: sub.SigCurrentRoot,
		SigOperator: sub.SigOperator, SigRecovery: sub.SigRecovery, LegacyPopSig: sub.LegacyPopSig,
		LegacySPKI: sub.LegacySPKI, EKBinding: sub.EKBinding, EKBindingSig: sub.EKBindingSig,
		RecoveryBind: sub.RecoveryBind, RecoveryBindSig: sub.RecoveryBindSig, CPAuthz: sub.CPAuthz,
		CPAuthzSig: sub.CPAuthzSig, Result: c.Result, ResultSig: c.ResultSig}, acct.ID, res.DelegationSerial
}

// goodRead is a trust read of a file holding ds, with no refusal: its Trust
// is built fresh from the anchors, as readTrust builds one.
func goodRead(t *testing.T, r *authoritytest.Realm, ds ...authoritytest.SignedDelegation) *trustRead {
	t.Helper()
	cur := ds[len(ds)-1]
	return &trustRead{digest: ac.Digest(cur.Msg), current: cur.D, points: clonePoints(cur.D.AuthorityTLSKeys),
		trust: r.Trust(t, ds...)}
}

func TestReadTrustCarriesItsTrust(t *testing.T) {
	t.Run("a read that is not halted carries a fresh Trust", func(t *testing.T) {
		r := newRealm(t)
		cfg, _, _ := reloadable(t, r)
		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		require.NoError(t, err)
		require.NotNil(t, got.trust)
		assert.NotSame(t, cfg.Trust, got.trust, "every read builds its own Trust")
		_, ok := got.trust.Current()
		assert.True(t, ok)
	})
	t.Run("a halted read carries none", func(t *testing.T) {
		r := newRealm(t)
		cfg, _, path := reloadable(t, r)
		rewrite(t, path, newRealm(t).Current)
		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		require.NoError(t, err)
		require.True(t, got.halted)
		assert.Nil(t, got.trust)
	})
}

func TestVerifyPublishedVerifiesAFreshEnrollment(t *testing.T) {
	a, l := startAuthority(t)
	b, account, _ := enroll(t, a)
	l.apply(goodRead(t, a.Realm, a.Realm.Current), nil, false)
	assert.Equal(t, VerdictVerified, l.VerifyPublished(b, a.Realm.ID, account))
}

func TestVerifyPublishedBeforeAnyRead(t *testing.T) {
	a, l := startAuthority(t)
	b, account, _ := enroll(t, a)
	assert.Equal(t, VerdictInconclusive, l.VerifyPublished(b, a.Realm.ID, account), "no read has published a Trust")
	l.apply(goodRead(t, a.Realm, a.Realm.Current), nil, false)
	assert.Equal(t, VerdictVerified, l.VerifyPublished(b, a.Realm.ID, account), "control: the same bundle after a read")
}

func TestVerifyPublishedWhileHalted(t *testing.T) {
	a, l := startAuthority(t)
	b, account, _ := enroll(t, a)
	l.apply(goodRead(t, a.Realm, a.Realm.Current), nil, false)
	require.Equal(t, VerdictVerified, l.VerifyPublished(b, a.Realm.ID, account), "control")

	l.apply(&trustRead{halted: true}, nil, false)
	assert.Equal(t, VerdictInconclusive, l.VerifyPublished(b, a.Realm.ID, account), "a halted read publishes no Trust")
	l.apply(goodRead(t, a.Realm, a.Realm.Current), nil, false)
	assert.Equal(t, VerdictInconclusive, l.VerifyPublished(b, a.Realm.ID, account), "the halt is sticky")
}

func TestVerifyPublishedDuringAnOutage(t *testing.T) {
	a, l := startAuthority(t)
	b, account, _ := enroll(t, a)
	l.apply(goodRead(t, a.Realm, a.Realm.Current), nil, false)
	require.Equal(t, VerdictVerified, l.VerifyPublished(b, a.Realm.ID, account), "control")

	l.apply(nil, nil, true)
	assert.Equal(t, VerdictInconclusive, l.VerifyPublished(b, a.Realm.ID, account), "an outage publishes no Trust")
	l.apply(goodRead(t, a.Realm, a.Realm.Current), nil, false)
	assert.Equal(t, VerdictVerified, l.VerifyPublished(b, a.Realm.ID, account), "the first good read ends it")
}

// A signing refusal is about this client, not about the authority's chain. N+1
// raises min_valid_serial and lists a CAK the client does not hold, so the
// read is refused (cak_unlisted). A result signed under N must still be judged
// against N+1's high-water mark, never verified against the older Trust.
func TestVerifyPublishedUsesARefusedReadsTrust(t *testing.T) {
	a, l := startAuthority(t)
	n := a.Realm.Current
	b, account, serial := enroll(t, a)
	require.Equal(t, n.D.Serial, serial, "the authority signed under N")
	l.apply(goodRead(t, a.Realm, n), nil, false)
	require.Equal(t, VerdictVerified, l.VerifyPublished(b, a.Realm.ID, account), "control")

	other := authoritytest.Point(newKey(t))
	n1 := a.Realm.NextDelegation(t, func(d *ac.Delegation) { d.CAKPublicKeys = [][]byte{other} })
	require.Equal(t, n1.D.Serial, n1.D.MinValidSerial, "N+1 raises min_valid_serial past N")
	refused := goodRead(t, a.Realm, n, n1)
	refused.refusal = RefusalCAKUnlisted
	l.apply(refused, nil, false)
	assert.NotEqual(t, VerdictVerified, l.VerifyPublished(b, a.Realm.ID, account),
		"a result under N is not verified once N+1 superseded it")
	assert.Equal(t, VerdictSuperseded, l.VerifyPublished(b, a.Realm.ID, account))
}

func TestVerifyPublishedNewDelegationNotYetRead(t *testing.T) {
	a, l := startAuthority(t)
	n := a.Realm.Current
	n1 := a.Renew(t)
	b, account, serial := enroll(t, a)
	require.Equal(t, n1.D.Serial, serial, "the authority signed under N+1")

	l.apply(goodRead(t, a.Realm, n), nil, false)
	assert.Equal(t, VerdictInconclusive, l.VerifyPublished(b, a.Realm.ID, account), "the snapshot holds only N")
	l.apply(goodRead(t, a.Realm, n, n1), nil, false)
	assert.Equal(t, VerdictVerified, l.VerifyPublished(b, a.Realm.ID, account), "control: once N+1 is read")
}

func TestVerifyPublishedAfterARenewalSupersedes(t *testing.T) {
	a, l := startAuthority(t)
	n := a.Realm.Current
	b, account, serial := enroll(t, a)
	require.Equal(t, n.D.Serial, serial, "the authority signed under N")

	l.apply(goodRead(t, a.Realm, n), nil, false)
	require.Equal(t, VerdictVerified, l.VerifyPublished(b, a.Realm.ID, account), "control")
	// N+1's min_valid_serial is its own serial, so T7 calls N superseded.
	n1 := a.Realm.NextDelegation(t)
	l.apply(goodRead(t, a.Realm, n, n1), nil, false)
	assert.Equal(t, VerdictSuperseded, l.VerifyPublished(b, a.Realm.ID, account))
}

func TestVerifyPublishedTamperedResultIsRefused(t *testing.T) {
	a, l := startAuthority(t)
	b, account, _ := enroll(t, a)
	l.apply(goodRead(t, a.Realm, a.Realm.Current), nil, false)
	require.Equal(t, VerdictVerified, l.VerifyPublished(b, a.Realm.ID, account), "control")

	tampered := b
	tampered.Result = slices.Clone(b.Result)
	tampered.Result[len(tampered.Result)-1] ^= 0x01
	assert.Equal(t, VerdictRefused, l.VerifyPublished(tampered, a.Realm.ID, account))
	assert.Equal(t, VerdictRefused, l.VerifyPublished(b, a.Realm.ID, "00000000-0000-4000-8000-000000000001"),
		"another account's genesis head")
}

func TestVerifyPublishedConcurrentCallers(t *testing.T) {
	a, l := startAuthority(t)
	b, account, _ := enroll(t, a)
	reads := make([]*trustRead, 32)
	for i := range reads {
		reads[i] = goodRead(t, a.Realm, a.Realm.Current)
	}
	l.apply(reads[0], nil, false)

	var wrong atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for _, r := range reads[1:] {
			l.apply(r, nil, false)
		}
	}()
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 8 {
				if l.VerifyPublished(b, a.Realm.ID, account) != VerdictVerified {
					wrong.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	assert.Zero(t, wrong.Load(), "every concurrent verify verified")
}

// covered is an enrollment the authority signed under N, read once N+1
// superseded it: its bundle, account and the account's status under N+1.
func covered(t *testing.T) (a *authorityinproc.Authority, l *Live, b ac.Bundle, account string, status []byte) {
	t.Helper()
	a, l = startAuthority(t)
	n := a.Realm.Current
	b, account, _ = enroll(t, a)
	n1 := a.Renew(t)
	l.apply(goodRead(t, a.Realm, n, n1), nil, false)
	return a, l, b, account, a.Status(t, account)
}

// restatus is status, changed by mutate and signed again by the realm's RSK.
func restatus(t *testing.T, r *authoritytest.Realm, status []byte, mutate func(*ac.Status)) []byte {
	t.Helper()
	sg, err := ac.DecodeSigned(status)
	require.NoError(t, err)
	st, err := ac.DecodeStatus(sg.Msg)
	require.NoError(t, err)
	mutate(&st)
	return r.SignStatus(t, st)
}

func TestVerifyCoveredClearsASupersededResult(t *testing.T) {
	a, l, b, account, status := covered(t)
	require.Equal(t, VerdictSuperseded, l.VerifyPublished(b, a.Realm.ID, account), "control: no status, no cover")
	assert.Equal(t, VerdictVerified, cover(l, b, a.Realm.ID, account, status))

	// It waits for the mutex that guards the published Trust.
	l.verifyMu.Lock()
	got := make(chan Verdict, 1)
	go func() { got <- cover(l, b, a.Realm.ID, account, status) }()
	select {
	case <-got:
		t.Fatal("VerifyCovered ran without verifyMu")
	case <-time.After(200 * time.Millisecond):
	}
	l.verifyMu.Unlock()
	assert.Equal(t, VerdictVerified, <-got)
}

// Only the reason ok verifies, only fork is forked, and nothing is refused: a
// cover can open a stored result, never block it.
func TestVerifyCoveredVerdicts(t *testing.T) {
	a, l, b, account, status := covered(t)
	realm := a.Realm.ID
	resign := func(mutate func(*ac.Status)) []byte { return restatus(t, a.Realm, status, mutate) }
	_, other, _ := enroll(t, a)
	flip := func(p []byte) []byte { c := slices.Clone(p); c[len(c)-1] ^= 0x01; return c }
	forged, err := ac.DecodeSigned(status)
	require.NoError(t, err)
	forged.SigA = flip(forged.SigA)
	nowMs := uint64(time.Now().UnixMilli())

	for _, tc := range []struct {
		name   string
		status []byte
		want   Verdict
	}{
		{"control: signed again unchanged", resign(func(*ac.Status) {}), VerdictVerified},
		{"sequence 0", restatus(t, a.Realm, a.Status(t, "00000000-0000-4000-8000-000000000001"),
			func(st *ac.Status) { st.AccountID = account }), VerdictForked},
		{"another entry at sequence 1", resign(func(st *ac.Status) { st.HeadEntryDigest = flip(st.HeadEntryDigest) }), VerdictForked},
		{"sequence 2", resign(func(st *ac.Status) { st.Seq = 2 }), VerdictInconclusive},
		{"held", resign(func(st *ac.Status) { st.Held = 1 }), VerdictInconclusive},
		{"expired", resign(func(st *ac.Status) { st.AsOfMs, st.ValidUntilMs = nowMs-1_800_000, nowMs-600_000 }), VerdictInconclusive},
		{"control: older than tau, not expired", resign(func(st *ac.Status) { st.AsOfMs, st.ValidUntilMs = nowMs-1_800_000, nowMs+600_000 }), VerdictVerified},
		{"from the future", resign(func(st *ac.Status) { st.AsOfMs += 600_000; st.ValidUntilMs += 600_000 }), VerdictInconclusive},
		{"under the superseded delegation", resign(func(st *ac.Status) { st.DelegationSerial-- }), VerdictInconclusive},
		{"under a delegation not yet read", resign(func(st *ac.Status) { st.DelegationSerial++ }), VerdictInconclusive},
		{"a bad signature", forged.Encode(), VerdictInconclusive},
		{"another account's", a.Status(t, other), VerdictInconclusive},
		{"another realm's", resign(func(st *ac.Status) { st.RealmID = other }), VerdictInconclusive},
		{"none", nil, VerdictInconclusive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, cover(l, b, realm, account, tc.status))
		})
	}
	t.Run("a tampered result", func(t *testing.T) {
		bad := b
		bad.ResultSig = flip(b.ResultSig)
		assert.Equal(t, VerdictInconclusive, cover(l, bad, realm, account, status))
		assert.Equal(t, VerdictInconclusive, cover(l, ac.Bundle{}, realm, account, status), "a bundle that does not encode")
	})
	t.Run("no trust", func(t *testing.T) {
		l.apply(nil, nil, true)
		assert.Equal(t, VerdictInconclusive, cover(l, b, realm, account, status), "an outage")
		l.apply(&trustRead{halted: true}, nil, false)
		assert.Equal(t, VerdictInconclusive, cover(l, b, realm, account, status), "a halt")
	})
}

func TestTrustOnlyChangeReportsNoTransition(t *testing.T) {
	f := newFixture(t)
	l, err := NewLive(f.cfgN)
	require.NoError(t, err)
	first := f.acceptedRead(t, f.n, authoritytest.Point(f.r.CAK))
	first.trust = f.r.Trust(t, f.n)
	l.apply(first, f.seen(f.n), false)
	require.Same(t, first.trust, l.snap.Load().trust)

	// The same file read again: only the Trust is new.
	again := *first
	again.trust = f.r.Trust(t, f.n)
	tr := l.apply(&again, f.seen(f.n), false)
	assert.Equal(t, transition{}, tr, "a trust-only change reports no transition")
	assert.Same(t, again.trust, l.snap.Load().trust, "the newer good read's Trust is published")
}

// cover is VerifyCovered's verdict.
func cover(l *Live, b ac.Bundle, realm, account string, status []byte) Verdict {
	v, _ := l.VerifyCovered(b, realm, account, status)
	return v
}
