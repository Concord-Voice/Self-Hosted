package authorityrelay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

const transactions = "/v1/transactions"

// fakeHeads is a HeadSource that answers what a test says.
type fakeHeads struct {
	cached func() (*ac.Result, bool)
	read   func() *ac.Result
}

func (h fakeHeads) Cached(string) (*ac.Result, bool)        { return h.cached() }
func (h fakeHeads) Read(context.Context, string) *ac.Result { return h.read() }

// fakes is a configuration that reaches nothing.
func fakes() Config {
	return Config{Live: &authorityclient.Live{}, Redis: &redis.Client{}, Heads: fakeHeads{},
		Post:   func(context.Context, []byte) (int, error) { return http.StatusOK, nil },
		Record: func(context.Context, []byte) error { return nil },
		Failed: func(string, error) {
			// Nothing is reported.
		}}
}

func TestNewRefusesAMissingField(t *testing.T) {
	_, err := New(fakes())
	require.NoError(t, err)
	for i := range reflect.TypeFor[Config]().NumField() {
		c := fakes()
		reflect.ValueOf(&c).Elem().Field(i).SetZero()
		r, err := New(c)
		require.Error(t, err, reflect.TypeFor[Config]().Field(i).Name)
		assert.Nil(t, r)
	}
}

// Every body gets the same bytes back, whatever it holds and whatever the
// relay can do with it: here every worker hangs and then the queue is full.
func TestEveryBodyGetsOneAnswer(t *testing.T) {
	a := newFixture().pending(t)
	hang, calls := make(chan struct{}), atomic.Int64{}
	c := fakes()
	c.Heads = fakeHeads{cached: func() (*ac.Result, bool) { calls.Add(1); <-hang; return nil, false }}
	r, err := New(c)
	require.NoError(t, err)

	want := http.Header{"Content-Type": {"application/json; charset=utf-8"}}
	post := func(body io.Reader) {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", body))
		require.Equal(t, http.StatusAccepted, w.Code)
		require.Equal(t, want, w.Header())
		require.Equal(t, `{"status":"accepted"}`, w.Body.String())
	}
	valid := cancel(t, a).Encode()
	for name, tc := range map[string]struct {
		body   io.Reader
		queued int
	}{
		"control: an authentic cancel": {bytes.NewReader(valid), 1},
		"the largest body":             {bytes.NewReader(make([]byte, maxBody)), 1},
		"one byte more":                {bytes.NewReader(make([]byte, maxBody+1)), 0},
		"no body":                      {http.NoBody, 1},
		"not JSON":                     {strings.NewReader("{"), 1},
		"an unreadable body":           {io.MultiReader(bytes.NewReader(valid), iotest.ErrReader(io.ErrUnexpectedEOF)), 0},
	} {
		before := len(r.queue)
		post(tc.body)
		assert.Equal(t, tc.queued, len(r.queue)-before, name)
	}
	for len(r.queue) > 0 {
		<-r.queue
	}
	large := bytes.NewReader(make([]byte, 1<<20))
	post(large)
	assert.Equal(t, 1<<20-(maxBody+1), large.Len(), "nothing is read past the cap")
	before := time.Now()
	post(bytes.NewReader(valid))
	after := time.Now()
	at := (<-r.queue).at
	assert.False(t, at.Before(before) || at.After(after), "the time is the receipt's, not a worker's")

	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	require.Eventually(t, func() bool {
		post(bytes.NewReader(valid))
		return calls.Load() == workers && len(r.queue) == maxQueued
	}, 10*time.Second, time.Millisecond)
	post(bytes.NewReader(valid))
	assert.Len(t, r.queue, maxQueued)

	select {
	case <-done:
		t.Fatal("Run returned while its workers ran")
	default:
	}
	stop()
	close(hang)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	assert.Equal(t, int64(workers), calls.Load(), "what is queued at the stop is not handled")
}

// The control is one authentic cancel of each kind of pending head. Whatever
// else is wrong with a body, nothing is sent, counted or reported.
func TestOnlyTheOwnersCancelIsForwarded(t *testing.T) {
	f := newFixture()
	pending, disputed, erased := f.pending(t), f.pending(t), f.active(t)
	disputed.Publish(t, disputed.ReplaceRoot(t))
	erased.Publish(t, erased.Erase(t, ac.ActorUser, ac.FactorPassword))
	now := f.r.Clock.Ms
	f.r.Clock.Ms = now - 18*60*1000 // it activated a minute ago
	activated := f.pending(t)
	f.r.Clock.Ms = now
	f.listed = append(f.listed, erased.ID)
	active := f.active(t)
	first, err := ac.DecodeBundle(pending.Bundles[0])
	require.NoError(t, err)
	f.start(t)

	signedBy := func(k *ecdsa.PrivateKey, role string) ac.Relay {
		rel := cancel(t, pending)
		rel.SigCurrentRoot = authoritytest.SignSig(t, k, role, ac.Digest(rel.Intent))
		return rel
	}
	older := func(in *ac.Intent) { in.ExpectedHeadDigest = ac.EntryDigest(first.Result) }
	pop := cancel(t, pending, older)
	pop.SigCurrentRoot, pop.LegacyPopSig, pop.LegacySPKI = nil, make([]byte, 512), authoritytest.FakeEKSPKI(t)
	_, err = ac.CheckRelay(pop.Encode())
	require.NoError(t, err, "the relay message allows this form")
	at := time.UnixMilli(time.Now().UnixMilli())
	expires := func(ms int64) ac.Relay {
		return cancel(t, pending, func(in *ac.Intent) { in.ExpiresAtMs = uint64(ms) }) // #nosec G115 -- a current time
	}
	for _, tc := range []struct {
		name  string
		a     *authoritytest.Account
		rel   ac.Relay
		sent  bool
		reads int
	}{
		{"control: a pending replacement", pending, cancel(t, pending), true, 0},
		{"control: a disputed one", disputed, cancel(t, disputed), true, 0},
		{"control: a pending erase", erased, cancel(t, erased), true, 0},
		{"control: 1 ms before its expiry", pending, expires(at.UnixMilli() + 1), true, 0},
		{"at its expiry", pending, expires(at.UnixMilli()), false, 0},
		{"control: the latest expiry the authority takes", pending, expires(at.UnixMilli() + 660_000), true, 0},
		{"1 ms later", pending, expires(at.UnixMilli() + 660_001), false, 0},
		{"another sequence", pending, cancel(t, pending, func(in *ac.Intent) { in.ExpectedSeq++ }), false, 0},
		{"another recovery generation", pending, cancel(t, pending, func(in *ac.Intent) { in.ExpectedRecoveryGen++ }), false, 0},
		{"no predecessor", pending, cancel(t, pending, func(in *ac.Intent) { in.PredecessorRootDigest = nil }), false, 0},
		{"another predecessor", pending, cancel(t, pending, func(in *ac.Intent) { in.PredecessorRootDigest = make([]byte, 48) }), false, 0},
		{"a position of another operation", pending, cancel(t, pending, func(in *ac.Intent) { in.EKBindingDigest = make([]byte, 48) }), false, 0},
		{"no pending change", active, cancel(t, active), false, 0},
		{"a change past its activation time", activated, cancel(t, activated), false, 0},
		// Before the next case, whose live read is reused for a second.
		{"the proof-of-possession form, for which nothing is read", pending, pop, false, 0},
		{"the digest of an older head", pending, cancel(t, pending, older), false, 1},
		{"another realm", pending, cancel(t, pending, func(in *ac.Intent) { in.RealmID = uuid.NewString() }), false, 0},
		{"another operation", pending, cancel(t, pending, func(in *ac.Intent) { in.Op = ac.OpRevokeRoot }), false, 0},
		{"another account's root", pending, signedBy(active.Root, ac.RoleCurrentRoot), false, 0},
		{"the candidate root", pending, signedBy(pending.Pending, ac.RoleCurrentRoot), false, 0},
		{"another role", pending, signedBy(pending.Root, ac.RoleCandidate), false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.redis.Del("ratelimit:authority-relay:" + tc.a.ID)
			f.relay.relay(t.Context(), job{body: tc.rel.Encode(), at: at})
			got := f.take()
			assert.Len(t, got.reads, tc.reads)
			assert.Zero(t, marked(f.relay))
			assert.Equal(t, tc.sent, f.redis.Exists("ratelimit:authority-relay:"+tc.a.ID))
			if !tc.sent {
				assert.Empty(t, got.sent)
				assert.Empty(t, got.failed)
				return
			}
			require.Len(t, got.sent, 1)
			sub, err := ac.DecodeSubmit(got.sent[0])
			require.NoError(t, err)
			assert.Equal(t, tc.rel.Intent, sub.Intent)
			assert.Equal(t, tc.rel.SigCurrentRoot, sub.SigCurrentRoot)
			authz, err := ac.DecodeCPAuthz(sub.CPAuthz)
			require.NoError(t, err)
			assert.Equal(t, uint64(at.UnixMilli()), authz.AssertedAtMs) // #nosec G115 -- a current time
			assert.Equal(t, []string{classRecord}, got.failed, "the database is down, and the cancel was sent")
		})
	}
	assert.Equal(t, 1, strings.Count(f.logged(), "authority_relay_"), "one line for the row that could not be stored")
	assert.Zero(t, f.events)

	// A stranger who names accounts costs the authority nothing.
	in, err := ac.DecodeIntent(cancel(t, pending).Intent)
	require.NoError(t, err)
	for range 1000 {
		in.AccountID = uuid.NewString()
		rel := ac.Relay{Intent: in.Encode(), SigCurrentRoot: make([]byte, 96)}
		_, err := ac.CheckRelay(rel.Encode())
		require.NoError(t, err)
		f.relay.relay(t.Context(), received(rel))
	}
	assert.Zero(t, f.take())
}

// The operation and the realm are the head's own: no head in the wild differs
// in them alone, so the test changes one.
func TestACancelMatchesItsHeadsOperationAndRealm(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.start(t)
	held, _ := f.relay.cfg.Heads.Cached(a.ID)
	require.NotNil(t, held)
	for name, tc := range map[string]struct {
		change func(*ac.Result)
		sent   int
	}{
		"control":           {func(*ac.Result) { /* the head as it is */ }, 1},
		"a pending recover": {func(h *ac.Result) { h.Op = ac.OpRecover }, 0},
		"another realm":     {func(h *ac.Result) { h.RealmID = uuid.NewString() }, 0},
		"no root":           {func(h *ac.Result) { h.ActiveRoot = nil }, 0},
		"a revoked root":    {func(h *ac.Result) { h.RootRevoked = 1 }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			head := *held
			tc.change(&head)
			require.NotNil(t, head.Encode())
			r := f.with(t, func(c *Config) {
				c.Heads = fakeHeads{cached: func() (*ac.Result, bool) { return &head, false }}
			})
			r.relay(t.Context(), received(cancel(t, a, func(in *ac.Intent) { in.ExpectedHeadDigest = ac.EntryDigest(head.Encode()) })))
			got := f.take()
			assert.Len(t, got.sent, tc.sent)
			assert.Len(t, got.failed, tc.sent, "a refusal is not reported")
		})
	}
}

// A head that moved since the last pass is found by one live read.
func TestAMovedHeadIsReadOnce(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.start(t)
	f.mu.Lock()
	a.Publish(t, a.ReplaceRoot(t))
	f.mu.Unlock()
	f.relay.relay(t.Context(), received(cancel(t, a)))
	got := f.take()
	assert.Equal(t, []string{a.ID}, got.reads)
	assert.Len(t, got.sent, 1)
}

// Without a list every account takes a live read, and an account's callers
// share it: a flood of bad cancels does not use up the owner's.
func TestAFloodSharesTheOwnersRead(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.listed = nil
	f.start(t)
	start := time.Now()
	for range 100 {
		f.relay.relay(t.Context(), received(cancel(t, a, func(in *ac.Intent) { in.ExpectedHeadDigest = make([]byte, 48) })))
	}
	f.relay.relay(t.Context(), received(cancel(t, a)))
	got := f.take()
	assert.Len(t, got.sent, 1)
	assert.LessOrEqual(t, len(got.reads), 1+int(time.Since(start)/time.Second))
}

// A stranger's cancel that waits for a live read holds up neither the owner's
// cancel nor the account's mark.
func TestAHangingReadDelaysNoCancel(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.start(t)
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once // a pass may read the head too
	f.answers(headPath(a.ID), func(http.ResponseWriter, *http.Request) { once.Do(func() { close(reached) }); <-release })
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.relay.relay(t.Context(), received(cancel(t, a, func(in *ac.Intent) { in.ExpectedHeadDigest = make([]byte, 48) })))
	}()
	<-reached
	f.relay.relay(t.Context(), received(cancel(t, a)))
	assert.Len(t, f.take().sent, 1)
	select {
	case <-done:
		assert.Fail(t, "the cancel left only after the read ended")
	default:
	}
	close(release)
	<-done
}

// Strangers' cancels that wait for live reads leave workers for a cancel that
// needs none.
func TestHangingReadsLeaveWorkers(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.start(t)
	bad := cancel(t, a, func(in *ac.Intent) { in.ExpectedHeadDigest = make([]byte, 48) })
	var waiting atomic.Int32
	release, sent := make(chan struct{}), make(chan struct{}, 1)
	r := f.with(t, func(c *Config) {
		heads := c.Heads
		c.Heads = fakeHeads{
			cached: func() (*ac.Result, bool) { return heads.Cached(a.ID) },
			read:   func() *ac.Result { waiting.Add(1); <-release; return nil },
		}
		c.Post = func(context.Context, []byte) (int, error) { sent <- struct{}{}; return http.StatusOK, nil }
	})
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { r.Run(ctx) })
	for range 2 * workers {
		r.queue <- received(bad)
	}
	wg.Go(func() { r.queue <- received(cancel(t, a)) })
	select {
	case <-sent:
	case <-time.After(10 * time.Second):
		assert.Fail(t, "the owner's cancel waits for the strangers' reads")
	}
	assert.EqualValues(t, maxReading, waiting.Load())
	close(release)
	stop()
	wg.Wait()
	assert.Empty(t, r.reading, "a read gives its slot back")
}

// An account has one send at a time, and its mark ends with the send.
func TestTheMarkCoversOneSend(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.start(t)
	owner := func(r *Relay) { r.relay(t.Context(), received(cancel(t, a))) }

	reached, release := make(chan struct{}), make(chan struct{})
	f.answers(transactions, func(http.ResponseWriter, *http.Request) { reached <- struct{}{}; <-release })
	var wg sync.WaitGroup
	wg.Go(func() { owner(f.relay) })
	<-reached
	assert.Equal(t, 1, marked(f.relay))
	owner(f.relay)
	assert.Len(t, f.take().sent, 1)
	close(release)
	wg.Wait()
	assert.Zero(t, marked(f.relay))
	f.answers(transactions, nil)

	// A row that hangs holds up nothing.
	recording, stored := make(chan struct{}), make(chan struct{})
	r := f.with(t, func(c *Config) {
		c.Record = func(context.Context, []byte) error { recording <- struct{}{}; <-stored; return nil }
	})
	for range 2 {
		wg.Go(func() { owner(r) })
		<-recording
		assert.Zero(t, marked(r))
	}
	close(stored)
	wg.Wait()
	assert.Len(t, f.take().sent, 2)

	// Nothing is signed while the fence is closed, and nothing is stored.
	closed := authoritytest.ClientRealm(t)
	env := closed.ClientEnv(t, "https://authority.invalid")
	cfg, err := authorityclient.LoadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	r = f.with(t, func(c *Config) {
		c.Live, err = authorityclient.NewLive(cfg)
		require.NoError(t, err)
	})
	owner(r)
	assert.Equal(t, seen{failed: []string{classSign}}, f.take())
	assert.Zero(t, marked(r))
}

// A request id that was used before does not use up the account's cancels: a
// thief who holds the root could otherwise block the owner with it.
func TestAConflictIsNeitherCountedNorStored(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.start(t)
	key := "ratelimit:authority-relay:" + a.ID
	for status, want := range map[int]string{http.StatusConflict: "29", http.StatusOK: "30"} {
		stored := false
		require.NoError(t, f.redis.Set(key, "29"))
		f.with(t, func(c *Config) {
			c.Post = func(context.Context, []byte) (int, error) { return status, nil }
			c.Record = func(context.Context, []byte) error { stored = true; return nil }
		}).relay(t.Context(), received(cancel(t, a)))
		got, err := f.redis.Get(key)
		require.NoError(t, err)
		assert.Equal(t, want, got, "%d", status)
		assert.Equal(t, status == http.StatusOK, stored, "%d", status)
	}
}

// A database that hangs past the time limit leaves workers for the owner.
func TestAHangingDatabaseLeavesWorkers(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.start(t)
	release := make(chan struct{})
	var sent atomic.Int32
	r := f.with(t, func(c *Config) {
		c.Post = func(context.Context, []byte) (int, error) { sent.Add(1); return http.StatusOK, nil }
		c.Record = func(context.Context, []byte) error { <-release; return nil }
	})
	var wg sync.WaitGroup
	for i := range maxRecording {
		wg.Go(func() { r.relay(t.Context(), received(cancel(t, a))) })
		require.Eventually(t, func() bool { return len(r.recording) == i+1 }, 10*time.Second, time.Millisecond)
	}
	assert.Empty(t, f.take().failed)
	r.relay(t.Context(), received(cancel(t, a))) // returns, though the database hangs
	assert.EqualValues(t, maxRecording+1, sent.Load())
	assert.Equal(t, []string{classRecord}, f.take().failed)
	close(release)
	wg.Wait()
	assert.Empty(t, r.recording, "a record gives its slot back")
}

// A body costs one signature check whether or not its account has a pending
// change, and the decoy's signature opens nothing.
func TestTheCheckTakesTheSameTimeForEveryAccount(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.start(t)
	head, _ := f.relay.cfg.Heads.Cached(a.ID)
	require.NotNil(t, head)
	bad := cancel(t, a)
	bad.SigCurrentRoot = authoritytest.SignSig(t, a.Pending, ac.RoleCurrentRoot, ac.Digest(bad.Intent))
	median := func(head *ac.Result) time.Duration {
		r := f.with(t, func(c *Config) {
			c.Heads = fakeHeads{cached: func() (*ac.Result, bool) { return head, false }}
		})
		var took [51]time.Duration
		for i := range took {
			j := received(bad)
			start := time.Now()
			r.relay(t.Context(), j)
			took[i] = time.Since(start)
		}
		slices.Sort(took[:])
		return took[len(took)/2]
	}
	assert.Greater(t, median(nil), median(head)/2)

	r := f.with(t, func(c *Config) {
		c.Heads = fakeHeads{cached: func() (*ac.Result, bool) { return nil, false }}
	})
	r.decoy = authoritytest.Point(a.Pending)
	r.relay(t.Context(), received(bad))
	assert.Zero(t, f.take())
}

func TestAnAccountHasThirtyCancelsAMinute(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.start(t)
	key := "ratelimit:authority-relay:" + a.ID
	sent := func() int {
		f.relay.relay(t.Context(), received(cancel(t, a)))
		assert.Zero(t, marked(f.relay))
		return len(f.take().sent)
	}
	assert.Equal(t, 1, sent())
	assert.Equal(t, time.Minute, f.redis.TTL(key))
	f.redis.FastForward(30 * time.Second)
	require.NoError(t, f.redis.Set(key, "29"))
	f.redis.SetTTL(key, 30*time.Second)
	assert.Equal(t, 1, sent(), "the 30th")
	assert.Zero(t, sent(), "the 31st")
	assert.Equal(t, 30*time.Second, f.redis.TTL(key), "a repeat does not extend the minute")
	f.redis.FastForward(30 * time.Second)
	assert.Equal(t, 1, sent())

	f.redis.Close()
	f.relay.relay(t.Context(), received(cancel(t, a)))
	got := f.take()
	assert.Len(t, got.sent, 1, "without Redis the signature is the gate")
	assert.Equal(t, []string{classLimit, classRecord}, got.failed)
}

// A whole run with every fault after the signature check writes one line a
// class, and none holds what the cancel names.
func TestALogLineNamesNoCancel(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.start(t)
	f.redis.Close()
	f.answers(transactions, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	rel := cancel(t, a)
	f.relay.relay(t.Context(), received(cancel(t, a, func(in *ac.Intent) { in.ExpectedHeadDigest = make([]byte, 48) })))
	f.relay.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", bytes.NewReader(rel.Encode())))
	var got seen
	require.Eventually(t, func() bool {
		s := f.take()
		got.sent, got.failed = append(got.sent, s.sent...), append(got.failed, s.failed...)
		return slices.Contains(got.failed, classRecord)
	}, 20*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{classLimit, classSend, classRecord}, got.failed)
	require.Len(t, got.sent, 3)
	assert.Equal(t, got.sent[0], got.sent[1])
	assert.Equal(t, got.sent[0], got.sent[2])
	assert.Zero(t, marked(f.relay))

	log := f.logged()
	for _, class := range got.failed {
		assert.Equal(t, 1, strings.Count(log, class), "control: the log holds the line of %s", class)
	}
	in, err := ac.DecodeIntent(rel.Intent)
	require.NoError(t, err)
	assert.NotContains(t, log, in.AccountID)
	assert.NotContains(t, log, in.RequestID)
	for _, b := range [][]byte{rel.Intent, rel.SigCurrentRoot, in.ExpectedHeadDigest, ac.Digest(rel.Intent), got.sent[0]} {
		assert.NotContains(t, log, string(b))
		assert.NotContains(t, log, hex.EncodeToString(b))
		assert.NotContains(t, log, base64.RawStdEncoding.EncodeToString(b))
		assert.NotContains(t, log, base64.RawURLEncoding.EncodeToString(b))
	}
}

// downRedis is a Redis that answers nothing. left is the time it was given.
type downRedis struct {
	redis.Cmdable
	left *time.Duration
}

func (d downRedis) TxPipelined(ctx context.Context, _ func(redis.Pipeliner) error) ([]redis.Cmder, error) {
	at, _ := ctx.Deadline()
	*d.left = time.Until(at)
	return nil, errors.New("down")
}

// Every step after the signature check has a limit of its own, a server that
// stops reports and stores nothing, and a panic ends one job.
func TestAJobEnds(t *testing.T) {
	f := newFixture()
	a := f.pending(t)
	f.start(t)
	var redisLeft, postLeft, recordLeft time.Duration
	f.with(t, func(c *Config) {
		c.Redis = downRedis{left: &redisLeft}
		c.Post = func(ctx context.Context, _ []byte) (int, error) {
			at, _ := ctx.Deadline()
			postLeft = time.Until(at)
			return http.StatusOK, nil
		}
		c.Record = func(ctx context.Context, _ []byte) error {
			at, _ := ctx.Deadline()
			recordLeft = time.Until(at)
			return nil
		}
	}).relay(t.Context(), received(cancel(t, a)))
	assert.InDelta(t, limitTimeout.Seconds(), redisLeft.Seconds(), 1)
	assert.InDelta(t, sendTimeout.Seconds(), postLeft.Seconds(), 1)
	assert.InDelta(t, recordTimeout.Seconds(), recordLeft.Seconds(), 1)
	f.take()

	ctx, stop := context.WithCancel(t.Context())
	f.with(t, func(c *Config) {
		c.Post = func(context.Context, []byte) (int, error) { stop(); return 0, context.Canceled }
		c.Record = func(context.Context, []byte) error { assert.Fail(t, "stored at the stop"); return nil }
	}).relay(ctx, received(cancel(t, a)))
	assert.Empty(t, f.take().failed)

	r := f.with(t, func(c *Config) {
		c.Post = func(context.Context, []byte) (int, error) { panic("do-not-log") }
	})
	assert.NotPanics(t, func() { r.relay(t.Context(), received(cancel(t, a))) })
	assert.Equal(t, []string{classPanic}, f.take().failed)
	assert.Zero(t, marked(r))
	assert.NotContains(t, f.logged(), "do-not-log")
}

// A send ends at an answer that a repeat cannot change, after three attempts,
// or after 30 s, and every attempt has the same bytes.
func TestSendRepeatsTheSameBytes(t *testing.T) {
	down := errors.New("down")
	type answer struct {
		status int
		err    error
		after  time.Duration
	}
	unreadable := func(status int) error { return &send.StatusError{Status: status, Code: "unreadable"} }
	for name, tc := range map[string]struct {
		answers []answer
		at      []time.Duration
		took    time.Duration
		want    error
	}{
		"200":                  {[]answer{{status: 200}}, []time.Duration{0}, 0, nil},
		"400":                  {[]answer{{status: 400}}, []time.Duration{0}, 0, nil},
		"409":                  {[]answer{{status: 409}}, []time.Duration{0}, 0, nil},
		"503 and then 200":     {[]answer{{status: 503}, {status: 200}}, []time.Duration{0, time.Second}, time.Second, nil},
		"an error and two 5xx": {[]answer{{err: down}, {status: 500}, {status: 502}}, []time.Duration{0, time.Second, 4 * time.Second}, 4 * time.Second, unreadable(502)},
		"three errors":         {[]answer{{status: 500}, {status: 500}, {err: down}}, []time.Duration{0, time.Second, 4 * time.Second}, 4 * time.Second, down},
		"no answer": {[]answer{{err: down, after: 20 * time.Second}, {err: down, after: 20 * time.Second}},
			[]time.Duration{0, 21 * time.Second}, 30 * time.Second, context.DeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start, body := time.Now(), []byte("signed")
				var at []time.Duration
				c := fakes()
				c.Post = func(ctx context.Context, got []byte) (int, error) {
					assert.Equal(t, "signed", string(got))
					at = append(at, time.Since(start))
					next := tc.answers[len(at)-1]
					select {
					case <-ctx.Done():
						return 0, ctx.Err()
					case <-time.After(next.after):
					}
					return next.status, next.err
				}
				r, err := New(c)
				require.NoError(t, err)
				status, err := r.send(t.Context(), body)
				assert.Equal(t, tc.want, err)
				if err == nil {
					assert.Equal(t, tc.answers[len(at)-1].status, status)
				}
				assert.Equal(t, tc.at, at)
				assert.Equal(t, tc.took, time.Since(start))
			})
		})
	}
}
