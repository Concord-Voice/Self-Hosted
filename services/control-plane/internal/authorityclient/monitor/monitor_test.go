package monitor

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

const listPath = "/v1/pending-heads"

// A listed account is only unverified: it is a Member once its own head
// verified, and an account the complete list does not name is Outside.
func TestAListedAccountIsAMemberOnceVerified(t *testing.T) {
	f := newFixture(t)
	a := f.pending(t)
	assert.Equal(t, Unknown, f.answers(a.ID), "before the first pass")
	assert.Equal(t, Unknown, f.answers(absent), "before the first pass")

	f.list(a.ID)
	f.answer[headPath(a.ID)] = code(http.StatusNotFound)
	_, signals := f.pass(t)
	assert.Equal(t, []string{ClassRead}, signals)
	h, got := f.m.Lookup(a.ID)
	assert.Equal(t, Unverified, got, "the list alone")
	assert.Zero(t, h)
	assert.Equal(t, Outside, f.answers(absent))
	for _, id := range []string{"", "x", strings.ToUpper(absent), "urn:uuid:" + absent, strings.ReplaceAll(absent, "-", "")} {
		assert.Equal(t, Unknown, f.answers(id), "malformed: %q", id)
	}

	delete(f.answer, headPath(a.ID))
	_, signals = f.pass(t)
	assert.Empty(t, signals)
	h = f.member(t, a.ID)
	assert.Equal(t, a.Head.Entry, h.Status.HeadEntryDigest)
	assert.Equal(t, ac.OpReplaceRoot, h.Result.Op)
	assert.Equal(t, uint64(2), h.Result.Seq)
	assert.Equal(t, a.Head.Root, h.Result.ActiveRoot)
	assert.Equal(t, a.Status().Encode(), h.Status.Encode())
}

// Only a verified status decides who is in the set.
func TestTheVerifiedStateDecides(t *testing.T) {
	f := newFixture(t)
	disputed, erase, held, active, none := f.pending(t), f.active(t), f.pending(t), f.active(t), f.r.NewAccount(t)
	disputed.Publish(t, disputed.ReplaceRoot(t))
	erase.Publish(t, erase.Erase(t, ac.ActorUser))
	f.status[held.ID] = func(st *ac.Status) { st.Held, st.ActivationNotBeforeMs = 1, ac.ANBNever }
	f.accounts[none.ID] = none
	f.list(disputed.ID, erase.ID, held.ID, active.ID, none.ID)
	_, signals := f.pass(t)
	assert.Empty(t, signals)
	assert.Equal(t, ac.StateDisputed, f.member(t, disputed.ID).Status.State)
	assert.Empty(t, f.member(t, erase.ID).Result.PendingRoot)
	assert.Equal(t, Outside, f.answers(active.ID))
	assert.Equal(t, Outside, f.answers(none.ID))

	// A dispute and a hold have no activation time to pass.
	f.offset.Store(int64(20 * time.Minute))
	f.pass(t)
	assert.Equal(t, Unverified, f.answers(erase.ID), "control")
	f.member(t, disputed.ID)
	assert.Equal(t, uint64(1), f.member(t, held.ID).Status.Held)
}

// The list stopping to name an account only makes its head due.
func TestAnUnlistedAccountStaysUntilAStatusShowsThatItLeft(t *testing.T) {
	f := newFixture(t)
	a := f.pending(t)
	f.list(a.ID)
	f.pass(t)
	seen, _ := f.pass(t)
	assert.Equal(t, []string{listPath + "?after="}, seen, "control: a fresh Member is not read again")

	f.list()
	f.answer[headPath(a.ID)] = code(http.StatusInternalServerError)
	seen, _ = f.pass(t)
	assert.Contains(t, seen, headPath(a.ID))
	f.member(t, a.ID)

	delete(f.answer, headPath(a.ID))
	f.pass(t)
	f.member(t, a.ID) // still pending

	a.Publish(t, a.CancelByRoot(t))
	f.pass(t)
	assert.Equal(t, Outside, f.answers(a.ID))
}

// Past the activation time it holds, a head is unverified, never outside: the
// authority may have moved that time.
func TestActivation(t *testing.T) {
	f := newFixture(t)
	now := f.r.Clock.Ms
	f.r.Clock.Ms = now - 16*60*1000 // both changes activate 1 minute from now
	activated, extended := f.pending(t), f.pending(t)
	f.r.Clock.Ms = now
	f.list(activated.ID, extended.ID)
	f.pass(t)
	at := time.UnixMilli(int64(f.member(t, activated.ID).Status.ActivationNotBeforeMs)) // #nosec G115 -- a fixture's millisecond time
	f.m.now = func() time.Time { return at.Add(-time.Millisecond) }
	assert.Equal(t, Member, f.answers(activated.ID))
	f.m.now = func() time.Time { return at }
	assert.Equal(t, Unverified, f.answers(activated.ID))

	moved := extended.Status()
	moved.ActivationNotBeforeMs += 600_000
	f.status[extended.ID] = func(st *ac.Status) {
		moved.AsOfMs, moved.ValidUntilMs = st.AsOfMs, st.ValidUntilMs
		*st = moved
	}
	f.r.Clock.Ms = uint64(at.UnixMilli())
	_, signals := f.pass(t)
	assert.Empty(t, signals)
	assert.Equal(t, Outside, f.answers(activated.ID))
	f.member(t, extended.ID)
}

// Only a complete list that is at most 2 minutes old says Outside.
func TestOnlyACompleteRecentListSaysOutside(t *testing.T) {
	f := newFixture(t)
	first, second := f.pending(t).ID, f.pending(t).ID
	if first > second {
		first, second = second, first
	}
	f.pages = []ac.PendingHeads{{AccountIDs: []string{first}, Next: first}, {AccountIDs: []string{second}}}
	f.answer[listPath] = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") == first {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.serveList(w, r)
	}
	_, signals := f.pass(t)
	assert.Equal(t, []string{ClassRead}, signals)
	f.member(t, first) // what the list named before it failed is kept
	assert.Equal(t, Unknown, f.answers(second))
	assert.Equal(t, Unknown, f.answers(absent))

	var asked atomic.Int64
	f.answer[listPath] = func(w http.ResponseWriter, r *http.Request) {
		asked.CompareAndSwap(0, time.Now().UnixNano())
		f.serveList(w, r)
	}
	seen, _ := f.pass(t)
	assert.Equal(t, []string{listPath + "?after=", listPath + "?after=" + first, headPath(second)}, seen[:3])
	f.member(t, second)
	assert.Equal(t, Outside, f.answers(absent))

	listed := f.m.listed
	assert.LessOrEqual(t, listed.UnixNano(), asked.Load(), "its age counts from before the first page was read")
	f.m.now = func() time.Time { return listed.Add(listFresh) }
	assert.Equal(t, Outside, f.answers(absent))
	f.m.now = func() time.Time { return listed.Add(listFresh + time.Nanosecond) }
	assert.Equal(t, Unknown, f.answers(absent))
	f.answer[listPath] = code(http.StatusInternalServerError)
	seen, _ = f.pass(t)
	assert.Equal(t, []string{listPath + "?after="}, seen, "a failed list makes no member due")
	assert.Equal(t, Unknown, f.answers(absent), "a failed list does not count as one")
	f.member(t, first)
}

// A status older than the authority's answers can be is a replay: it shows
// neither who left the set, nor a member, nor a rollback.
func TestAReplayedStatusShowsNothing(t *testing.T) {
	f := newFixture(t)
	a := f.active(t)
	now, before := f.r.Clock.Ms, a.Status()
	f.m.now = func() time.Time { return time.UnixMilli(int64(now)) } // #nosec G115 -- a fixture's millisecond time
	a.Publish(t, a.ReplaceRoot(t))
	f.list(a.ID)
	replay := func(age uint64) {
		st := before
		st.AsOfMs, st.ValidUntilMs = st.AsOfMs-age, st.ValidUntilMs-age
		body := ac.Head{Status: f.r.SignStatus(t, st), DeviceStatus: []byte("unread"), LatestBundle: a.Bundles[0]}.Encode()
		f.answer[headPath(a.ID)] = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }
	}
	stale := []string{ClassRetry + " authority monitor: status_stale_tau"}

	replay(ac.EpsilonMs + 1)
	_, signals := f.pass(t)
	assert.Equal(t, stale, signals)
	assert.Equal(t, Unverified, f.answers(a.ID))
	replay(ac.EpsilonMs)
	_, signals = f.pass(t)
	assert.Empty(t, signals)
	assert.Equal(t, Outside, f.answers(a.ID), "control: at the limit")

	delete(f.answer, headPath(a.ID))
	f.pass(t)
	want := f.member(t, a.ID)
	f.list() // so every pass reads it
	replay(ac.EpsilonMs + 1)
	_, signals = f.pass(t)
	assert.Equal(t, stale, signals)
	replay(ac.EpsilonMs)
	_, signals = f.pass(t)
	assert.Equal(t, []string{"rollback " + want.Result.RequestID}, signals, "control: at the limit")
	assert.Equal(t, want, f.member(t, a.ID))
}

// A restored authority that moved on past the retained head is refused and not
// a rollback: the history that shows it is unsigned.
func TestADivergedAuthorityAheadIsRefused(t *testing.T) {
	f := newFixture(t)
	a := f.active(t)
	restored := *a
	restored.Bundles = slices.Clone(a.Bundles)
	a.Publish(t, a.ReplaceRoot(t))
	f.list(a.ID)
	f.pass(t)
	want := f.member(t, a.ID)
	restored.Publish(t, restored.ReplaceRoot(t))
	restored.Publish(t, restored.CancelByRoot(t))
	f.accounts[a.ID] = &restored
	f.list()
	_, signals := f.pass(t)
	assert.Equal(t, []string{"refused head_mismatch"}, signals)
	assert.Equal(t, want, f.member(t, a.ID))
}

// A named account is Unverified from the end of the list on, before its head
// is read and when the rest of the list fails.
func TestTheListIsPublishedBeforeTheHeadsAreRead(t *testing.T) {
	f := newFixture(t)
	f.list()
	f.pass(t)
	a := f.pending(t)
	require.Equal(t, Outside, f.answers(a.ID), "control: the last complete list")
	during := Unknown
	f.answer[headPath(a.ID)] = func(w http.ResponseWriter, _ *http.Request) {
		during = f.answers(a.ID)
		w.WriteHeader(http.StatusNotFound)
	}
	f.list(a.ID)
	f.pass(t)
	assert.Equal(t, Unverified, during)

	b := f.pending(t)
	f.pages = []ac.PendingHeads{{AccountIDs: []string{b.ID}, Next: b.ID}}
	f.answer[listPath] = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") != "" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		f.serveList(w, r)
	}
	require.Equal(t, Outside, f.answers(b.ID), "control")
	seen, _ := f.pass(t)
	assert.Len(t, seen, 2, "the pass ended with the list")
	assert.Equal(t, Unverified, f.answers(b.ID))
}

// Only an empty Next ends the list, not an empty page.
func TestAnEmptyPageDoesNotEndTheList(t *testing.T) {
	f := newFixture(t)
	a := f.pending(t)
	f.pages = []ac.PendingHeads{{Next: absent}, {AccountIDs: []string{a.ID}}}
	f.pass(t)
	f.member(t, a.ID)
}

// An authentic status that does not hold the retained head changes nothing and
// is reported with that head's request id.
func TestARollbackKeepsTheHead(t *testing.T) {
	f := newFixture(t)
	a := f.pending(t)
	f.list(a.ID)
	f.pass(t)
	want := f.member(t, a.ID)
	f.list() // so every pass reads it
	old := f.r.NewAccount(t)
	for name, change := range map[string]func(*ac.Status){
		"a lower sequence": func(st *ac.Status) { *st = old.Status(); st.AccountID = a.ID },
		"another entry":    func(st *ac.Status) { st.HeadEntryDigest = slices.Repeat([]byte{1}, 48) },
	} {
		f.status[a.ID] = change
		for range 2 {
			_, signals := f.pass(t)
			assert.Equal(t, []string{"rollback " + want.Result.RequestID}, signals, name)
			assert.Equal(t, want, f.member(t, a.ID), name)
		}
	}
	delete(f.status, a.ID)
	_, signals := f.pass(t)
	assert.Empty(t, signals, "control")

	// With no retained head there is nothing to roll back.
	b := f.pending(t)
	f.list(b.ID)
	f.status[b.ID] = func(st *ac.Status) { st.HeadEntryDigest = slices.Repeat([]byte{1}, 48) }
	f.status[a.ID] = nil
	_, signals = f.pass(t)
	assert.Equal(t, []string{"refused fork"}, signals)
	assert.Equal(t, Unverified, f.answers(b.ID))
}

// What does not verify is not taken, and says why. Only an honest cause is a
// retry.
func TestAHeadThatDoesNotVerifyIsNotTaken(t *testing.T) {
	f := newFixture(t)
	kept, other := f.pending(t), f.pending(t)
	f.list(kept.ID)
	f.pass(t)
	want := f.member(t, kept.ID)
	kept.Publish(t, kept.CancelByRoot(t))
	kept.Publish(t, kept.ReplaceRoot(t)) // two entries ahead: the history is read
	f.list()

	now := f.r.Clock.Ms
	history := "/v1/accounts/" + kept.ID + "/history"
	raw := func(b []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(b) }
	}
	head := func(change func(*ac.Signed)) http.HandlerFunc {
		sg, err := ac.DecodeSigned(f.r.SignStatus(t, kept.Status()))
		require.NoError(t, err)
		change(&sg)
		b := ac.Head{Status: sg.Encode(), DeviceStatus: []byte("unread")}.Encode()
		require.NotNil(t, b)
		return raw(b)
	}
	forged := slices.Clone(kept.Bundles)
	forged[2] = other.Bundles[1]
	for _, tc := range []struct {
		name   string
		status func(*ac.Status)
		path   string
		answer http.HandlerFunc
		want   string
	}{
		{"a bad signature", nil, headPath(kept.ID), head(func(sg *ac.Signed) { sg.SigA[95] ^= 1 }), "refused bad_signature"},
		{"not a head", nil, headPath(kept.ID), raw([]byte("{}")), "refused malformed"},
		{"not a signed status", nil, headPath(kept.ID), raw(ac.Head{Status: []byte("{}"), DeviceStatus: []byte("unread")}.Encode()), "refused malformed"},
		{"not a status", nil, headPath(kept.ID), head(func(sg *ac.Signed) { sg.Msg = sg.Msg[:len(sg.Msg)-1] }), "refused malformed"},
		{"over the cap", nil, headPath(kept.ID), raw(make([]byte, 1<<20)), "refused malformed"},
		{"the history of another account", nil, history, raw(ac.History{AccountID: other.ID, Bundles: [][]byte{}}.Encode()), "refused malformed"},
		{"another account's entry", nil, history, raw(ac.History{AccountID: kept.ID, Bundles: forged[2:]}.Encode()), "refused realm_mismatch"},
		{"another account's status", func(st *ac.Status) { st.AccountID = other.ID }, "", nil, "refused realm_mismatch"},
		{"another realm's status", func(st *ac.Status) { st.RealmID = other.ID }, "", nil, "refused realm_mismatch"},
		{"a field the chain contradicts", func(st *ac.Status) { st.RootRevoked = 1 }, "", nil, "refused field_mismatch"},
		{"a delegation not read yet", func(st *ac.Status) { st.DelegationSerial++ }, "", nil, ClassRetry + " authority monitor: delegation_unknown"},
		{"from the future", func(st *ac.Status) { st.AsOfMs, st.ValidUntilMs = now+600_000, now+700_000 }, "", nil, ClassRetry + " authority monitor: status_future"},
		{"expired", func(st *ac.Status) { st.AsOfMs, st.ValidUntilMs = now-700_000, now-600_000 }, "", nil, ClassRetry + " authority monitor: status_expired"},
		{"entries the history does not hold yet", nil, history, raw(ac.History{AccountID: kept.ID, Bundles: kept.Bundles[2:3]}.Encode()), ClassRetry + " authority monitor: chain_behind"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.status[kept.ID], f.answer[tc.path] = tc.status, tc.answer
			_, signals := f.pass(t)
			assert.Equal(t, []string{tc.want}, signals)
			assert.Equal(t, want, f.member(t, kept.ID), "the old head stays")
			f.answer[tc.path] = nil
		})
	}
	f.status[kept.ID] = nil
	_, signals := f.pass(t)
	assert.Empty(t, signals)
	assert.Equal(t, uint64(4), f.member(t, kept.ID).Result.Seq, "control: the same head, unchanged")
}

// A read asks for what its head needs and no more: nothing, the latest bundle,
// or one history page.
func TestAReadTakesAtMostOneHistoryPage(t *testing.T) {
	f := newFixture(t)
	a := f.active(t)
	for a.Head.Seq < maxEntries {
		if a.Head.State == ac.StatePending {
			a.Publish(t, a.CancelByRoot(t))
		} else {
			a.Publish(t, a.ReplaceRoot(t))
		}
	}
	require.Equal(t, ac.StatePending, a.Head.State)
	list, head, history := listPath+"?after=", headPath(a.ID), "/v1/accounts/"+a.ID+"/history?after_seq="
	f.list(a.ID)
	seen, signals := f.pass(t)
	assert.Equal(t, []string{list, head, history + "0"}, seen)
	assert.Empty(t, signals)
	assert.Equal(t, uint64(maxEntries), f.member(t, a.ID).Result.Seq, "at the limit")

	f.list()
	seen, _ = f.pass(t)
	assert.Equal(t, []string{list, head}, seen, "the head did not move")
	a.Publish(t, a.ReplaceRoot(t))
	seen, _ = f.pass(t)
	assert.Equal(t, []string{list, head}, seen, "one entry ahead")
	assert.Equal(t, uint64(maxEntries+1), f.member(t, a.ID).Result.Seq)

	// After a restart the same account is one entry past the limit.
	f.m.set = map[string]member{}
	f.list(a.ID)
	seen, signals = f.pass(t)
	assert.Equal(t, []string{list, head}, seen)
	assert.Equal(t, []string{ClassRetry + " authority monitor: chain_behind"}, signals)
	assert.Equal(t, Unverified, f.answers(a.ID))

	// Entries the history holds past the status are left for the next read.
	b := f.pending(t)
	st := b.Status()
	f.status[b.ID] = func(s *ac.Status) { *s = st }
	b.Publish(t, b.CancelByRoot(t))
	f.list(b.ID)
	_, signals = f.pass(t)
	assert.NotContains(t, strings.Join(signals, " "), "refused")
	assert.Equal(t, uint64(2), f.member(t, b.ID).Result.Seq)
}

// A renewal between two passes extends the head that was verified before it.
func TestARenewalExtendsTheHead(t *testing.T) {
	f := newFixture(t)
	a, b := f.pending(t), f.pending(t)
	f.list(a.ID)
	f.pass(t)
	require.Equal(t, uint64(1), f.member(t, a.ID).Result.DelegationSerial)

	n := f.r.Current
	n1 := f.r.NextDelegation(t)
	f.list(a.ID, b.ID)
	f.m.set[a.ID] = member{head: Head{}, chain: f.m.set[a.ID].chain} // due
	_, signals := f.pass(t)
	assert.Equal(t, slices.Repeat([]string{ClassRetry + " authority monitor: delegation_unknown"}, 2), signals, "N+1 is not read yet")

	f.writeTrust(t, n, n1)
	f.node.Runs(t, n1)
	f.follows(t, func() bool {
		_, _, r := f.live.VerifyHead(b.ID, nil, ac.ChainInput{Bundles: b.Bundles, Status: f.r.SignStatus(t, b.Status())})
		return r == ac.ReasonPendingFromActive
	})
	a.Publish(t, a.ReplaceRoot(t))
	_, signals = f.pass(t)
	assert.Empty(t, signals)
	assert.Equal(t, uint64(2), f.member(t, a.ID).Result.DelegationSerial, "N's entry, then N+1's")
	assert.Equal(t, uint64(1), f.member(t, b.ID).Result.DelegationSerial, "N's entry under N+1's status")

	f.list() // both are due
	f.status[a.ID] = func(st *ac.Status) { st.DelegationSerial-- }
	_, signals = f.pass(t)
	assert.Equal(t, []string{ClassRetry + " authority monitor: status_superseded"}, signals, "N's status after N+1")
}

// Without a published Trust a pass reads nothing and changes nothing.
func TestAHaltKeepsTheSetAndSendsNoRead(t *testing.T) {
	f := newFixture(t)
	a := f.pending(t)
	f.list(a.ID)
	f.pass(t)
	f.member(t, a.ID)
	f.writeTrust(t, authoritytest.NewRealm(t).Current)
	f.follows(t, func() bool { return !f.m.trusted() })
	f.list()
	seen, signals := f.pass(t)
	assert.Empty(t, seen)
	assert.Empty(t, signals)
	f.member(t, a.ID)
}

// An authority that is down ends the pass. One account's failure does not, and
// the accounts take turns.
func TestADownAuthorityEndsThePass(t *testing.T) {
	f := newFixture(t)
	a, b := f.pending(t), f.pending(t)
	f.list(a.ID, b.ID)
	f.answer[listPath] = code(http.StatusServiceUnavailable)
	seen, signals := f.pass(t)
	assert.Equal(t, []string{listPath + "?after="}, seen)
	assert.Equal(t, []string{ClassRead}, signals)
	delete(f.answer, listPath)

	for status, reads := range map[int]int{http.StatusServiceUnavailable: 1, http.StatusInternalServerError: 2} {
		f.answer[headPath(a.ID)], f.answer[headPath(b.ID)] = code(status), code(status)
		seen, _ = f.pass(t)
		assert.Len(t, seen, 1+reads, "%d", status)
	}
	for _, x := range []*authoritytest.Account{a, b} { // a history that cannot be read, too
		f.answer[headPath(x.ID)], f.answer["/v1/accounts/"+x.ID+"/history"] = nil, code(http.StatusServiceUnavailable)
	}
	seen, signals = f.pass(t)
	assert.Len(t, seen, 3, "the list, one head and its history")
	assert.Equal(t, []string{ClassRead}, signals)
	// a always fails, and does not hold b back.
	f.answer["/v1/accounts/"+b.ID+"/history"] = nil
	f.answer[headPath(a.ID)], f.answer[headPath(b.ID)] = code(http.StatusServiceUnavailable), nil
	f.pass(t)
	f.pass(t)
	f.member(t, b.ID)
	assert.Equal(t, Unverified, f.answers(a.ID))
}

func TestAStopReportsNothing(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	f.answer[listPath] = func(http.ResponseWriter, *http.Request) { cancel() }
	f.m.Pass(ctx)
	assert.Empty(t, f.signals)
	f.pass(t)
	assert.Equal(t, []string{ClassRead}, f.signals, "control: the same answer while the server runs")
}

// ids are n accounts that the authority lists and does not know.
func ids(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
	}
	return out
}

func TestTheSetHoldsAtMostMaxAccounts(t *testing.T) {
	f := newFixture(t)
	all := ids(maxAccounts + 1)
	last := all[maxAccounts]
	f.list(all[:maxAccounts]...)
	f.pass(t)
	assert.Len(t, f.m.set, maxAccounts)
	assert.Equal(t, Outside, f.answers(last), "control: the set is full and the list complete")

	f.list(all...)
	_, signals := f.pass(t)
	assert.Contains(t, signals, ClassIncomplete+" authority monitor: accounts")
	assert.Len(t, f.m.set, maxAccounts)
	assert.Equal(t, Unknown, f.answers(last), "the authority named it")
	assert.Equal(t, Unverified, f.answers(all[0]))
}

func TestAPassReadsAtMostMaxPages(t *testing.T) {
	f := newFixture(t)
	for i, id := range ids(maxPages) {
		f.pages = append(f.pages, ac.PendingHeads{AccountIDs: []string{id}, Next: id})
		if i == maxPages-1 {
			f.pages[i].Next = ""
		}
	}
	_, signals := f.pass(t)
	assert.NotContains(t, strings.Join(signals, " "), ClassIncomplete)
	assert.Equal(t, Outside, f.answers(absent), "at the limit")

	f.m.listed = time.Time{}
	f.pages[maxPages-1].Next = f.pages[maxPages-1].AccountIDs[0]
	f.pages = append(f.pages, ac.PendingHeads{AccountIDs: []string{absent}})
	seen, signals := f.pass(t)
	assert.Contains(t, signals, ClassIncomplete+" authority monitor: pages")
	assert.Equal(t, Unknown, f.answers(absent), "one past it")
	lists := slices.DeleteFunc(seen, func(p string) bool { return !strings.HasPrefix(p, listPath) })
	assert.Len(t, lists, maxPages)
}

// A pass reads the heads that waited longest, at most maxReads of them.
func TestAPassReadsTheLeastRecentlyTried(t *testing.T) {
	f := newFixture(t)
	all := ids(maxReads + 1)
	f.list(all...)
	first, _ := f.pass(t)
	assert.Len(t, first, 1+maxReads)
	second, _ := f.pass(t)
	require.Len(t, second, 1+maxReads)
	left := slices.DeleteFunc(slices.Clone(all), func(id string) bool { return slices.Contains(first, headPath(id)) })
	require.Len(t, left, 1)
	assert.Equal(t, headPath(left[0]), second[1], "the one that waited goes first")
	assert.Equal(t, first[1:maxReads], second[2:], "then in the order of the last pass")
}

// A head past the byte bound is not kept, and the chain that was is.
func TestTheChainsAreBounded(t *testing.T) {
	f := newFixture(t)
	a := f.pending(t)
	f.list(a.ID)
	f.pass(t)
	f.member(t, a.ID)
	e := f.m.set[a.ID]
	require.Equal(t, len(e.chain.Bytes()), e.size)

	f.list(a.ID, absent)
	for size, want := range map[int]Answer{maxChainBytes - e.size: Member, maxChainBytes - e.size + 1: Unverified} {
		f.m.set[absent] = member{size: size}
		f.m.set[a.ID] = member{chain: e.chain, size: e.size} // due
		_, signals := f.pass(t)
		full := slices.Contains(signals, ClassIncomplete+" authority monitor: bytes")
		assert.Equal(t, want, f.answers(a.ID), "%d", size)
		assert.Equal(t, want == Unverified, full, "%d", size)
		assert.Equal(t, want == Unverified, e.chain == f.m.set[a.ID].chain, "the old chain stays its high-water mark")
	}
}

// An old status is read again before the head is due for another cause.
func TestAnOldStatusIsReadAgain(t *testing.T) {
	f := newFixture(t)
	a := f.pending(t)
	a.Publish(t, a.ReplaceRoot(t)) // disputed: no activation time
	f.list(a.ID)
	f.pass(t)
	asOf := time.UnixMilli(int64(f.member(t, a.ID).Status.AsOfMs)) // #nosec G115 -- a fixture's millisecond time
	for after, reads := range map[time.Duration]int{staleMs * time.Millisecond: 0, (staleMs + 1) * time.Millisecond: 1} {
		f.m.now = func() time.Time { return asOf.Add(after) }
		seen, _ := f.pass(t)
		assert.Len(t, seen, 1+reads, "%s", after)
	}
}

func TestLookupDuringPasses(t *testing.T) {
	f := newFixture(t)
	a := f.pending(t)
	f.list(a.ID)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 5 {
			f.m.Pass(t.Context())
		}
	}()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
			if h, got := f.m.Lookup(a.ID); got == Member {
				assert.Len(t, h.Status.HeadEntryDigest, 48)
			}
		}
	}
	f.member(t, a.ID)
}
