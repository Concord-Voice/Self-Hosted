package authorityclient

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// published is a Live with the realm's Trust and an account that is active at
// sequence 1.
func published(t *testing.T) (*authoritytest.Realm, *Live, *authoritytest.Account) {
	t.Helper()
	r := newRealm(t)
	l, err := NewLive(loadedFrom(t, r, r.CAK, r.Current))
	require.NoError(t, err)
	l.apply(goodRead(t, r, r.Current), nil, false)
	a := r.NewAccount(t)
	a.Publish(t, a.EnrollNew(t))
	return r, l, a
}

// A chain verifies from genesis and is then extended from the head it gave, and
// a refusal returns the head it was given.
func TestVerifyHeadExtendsAChain(t *testing.T) {
	r, l, a := published(t)
	first, status, reason := l.VerifyHead(a.ID, nil, ac.ChainInput{Bundles: a.Bundles, Status: r.SignStatus(t, a.Status())})
	require.True(t, status.Verified())
	assert.Equal(t, ac.ReasonOK, reason)
	assert.Equal(t, a.Head.Entry, status.Status.HeadEntryDigest)

	a.Publish(t, a.ReplaceRoot(t))
	in := ac.ChainInput{Bundles: a.Bundles[1:], Status: r.SignStatus(t, a.Status())}
	same, status, reason := l.VerifyHead(a.ID, nil, in)
	assert.False(t, status.Verified())
	assert.Equal(t, ac.ReasonChainGap, reason, "genesis does not lead to sequence 2")
	assert.Equal(t, ac.GenesisHead(r.ID, a.ID), same)

	second, status, reason := l.VerifyHead(a.ID, &first, in)
	require.True(t, status.Verified())
	assert.Equal(t, ac.ReasonPendingFromActive, reason)
	assert.Len(t, second.SeqIndex, 2)
	assert.NotEmpty(t, second.FixPending, "the status is retained as the pending fix")

	in.Status[len(in.Status)-10] ^= 1
	same, status, _ = l.VerifyHead(a.ID, &first, in)
	assert.False(t, status.Verified())
	assert.Equal(t, first, same, "a refusal returns from")

	other := r.NewAccount(t)
	_, status, reason = l.VerifyHead(other.ID, nil, ac.ChainInput{Status: r.SignStatus(t, a.Status())})
	assert.False(t, status.Verified())
	assert.Equal(t, ac.ReasonRealmMismatch, reason, "another account's status")
}

func TestVerifyHeadNeedsAPublishedTrust(t *testing.T) {
	r, l, a := published(t)
	in := ac.ChainInput{Bundles: a.Bundles, Status: r.SignStatus(t, a.Status())}
	_, status, _ := l.VerifyHead(a.ID, nil, in)
	require.True(t, status.Verified(), "control")
	for name, stop := range map[string]func(){
		"an outage": func() { l.apply(nil, nil, true) },
		"a halt":    func() { l.apply(&trustRead{halted: true}, nil, false) },
	} {
		stop()
		_, status, reason := l.VerifyHead(a.ID, nil, in)
		assert.False(t, status.Verified(), name)
		assert.Equal(t, ac.ReasonTrustHalt, reason, name)
		_, _, reason = l.VerifyHead("", nil, ac.ChainInput{})
		assert.Equal(t, ac.ReasonTrustHalt, reason, "%s: whatever the input", name)
	}
}

func TestVerifyHeadWaitsForTheMutex(t *testing.T) {
	r, l, a := published(t)
	in := ac.ChainInput{Bundles: a.Bundles, Status: r.SignStatus(t, a.Status())}
	l.verifyMu.Lock()
	got := make(chan bool, 1)
	go func() { _, status, _ := l.VerifyHead(a.ID, nil, in); got <- status.Verified() }()
	select {
	case <-got:
		t.Fatal("VerifyHead ran without verifyMu")
	case <-time.After(200 * time.Millisecond):
	}
	l.verifyMu.Unlock()
	assert.True(t, <-got)
}
