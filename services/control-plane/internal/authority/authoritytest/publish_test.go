package authoritytest

import (
	"testing"
	"time"

	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// A chain made by Publish verifies as an authority's does, in every state the
// client's tests use.
func TestPublishMakesAChainThatVerifies(t *testing.T) {
	r := NewRealm(t)
	a := r.NewAccount(t)
	trust := r.Trust(t, r.Current)
	verify := func(want string) {
		t.Helper()
		st := a.Status()
		if st.State != want {
			t.Fatalf("the state is %s, want %s", st.State, want)
		}
		_, vs, _, reason := ac.VerifyChain(trust, trust.HighWater(), ac.GenesisHead(r.ID, a.ID),
			ac.ChainInput{Bundles: a.Bundles, Status: r.SignStatus(t, st)}, ac.AccountMemory{}, time.Now(), ac.UseHistory)
		if !vs.Verified() {
			t.Fatalf("a %s chain of %d entries: %s", want, len(a.Bundles), reason)
		}
	}
	start := r.Clock.Ms
	r.Clock.Ms = start - 20*60*1000
	verify(ac.StateAbsent)
	a.Publish(t, a.EnrollNew(t))
	a.Publish(t, a.RotateRoot(t))
	verify(ac.StateActive)
	a.Publish(t, a.ReplaceRoot(t))
	verify(ac.StatePending)
	a.Publish(t, a.ReplaceRoot(t))
	verify(ac.StateDisputed)
	a.Publish(t, a.CancelByRoot(t))
	verify(ac.StateActive)
	a.Publish(t, a.Erase(t, ac.ActorUser))
	verify(ac.StatePending)
	a.Publish(t, a.CancelByRoot(t))
	a.Publish(t, a.ReplaceRoot(t))
	verify(ac.StatePending)
	r.Clock.Ms = start
	verify(ac.StateActive)
}
