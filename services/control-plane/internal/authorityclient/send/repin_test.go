package send

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// aim points the client at one node, so a test can see which node a call
// reached and why another refused it. The tests that use it make no calls
// in parallel.
func aim(c *Client, n *node) {
	c.urls = []string{n.srv.URL}
	c.leader.Store(0)
}

// gate is a handler that blocks until release, then answers with then. It
// reports each request it holds on entered.
type gate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newGate(t *testing.T, slots int) *gate {
	t.Helper()
	g := &gate{entered: make(chan struct{}, slots), release: make(chan struct{})}
	// Unblock the handlers before the server's own cleanup waits on them, so
	// a failure fails the test instead of hanging it.
	t.Cleanup(g.open)
	return g
}

func (g *gate) open() { g.once.Do(func() { close(g.release) }) }

func (g *gate) handler(then http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g.entered <- struct{}{}
		<-g.release
		then(w, r)
	}
}

func (g *gate) wait(t *testing.T, n int) {
	t.Helper()
	for range n {
		select {
		case <-g.entered:
		case <-time.After(10 * time.Second):
			t.Fatal("the gated handler was not reached")
		}
	}
}

type result struct {
	status int
	body   []byte
	err    error
}

func postAsync(t *testing.T, c *Client, ln Lane, ep Endpoint) <-chan result {
	t.Helper()
	out := make(chan result, 1)
	go func() {
		status, body, err := c.Post(ctx(t), ln, ep, []byte("x"))
		out <- result{status, body, err}
	}()
	return out
}

func await(t *testing.T, ch <-chan result) result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(15 * time.Second):
		t.Fatal("the call did not return")
		return result{}
	}
}

// TestRepinNewCallsUseNewPoints pins that a call that starts after Repin pins
// only the new points: the new key is reached and the old one refused, even
// though the old key's connection is still in the retired pool's past.
func TestRepinNewCallsUseNewPoints(t *testing.T) {
	a := newNode(t, answer(http.StatusOK, okBody))
	b := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{a.srv.URL}, a)

	aim(c, a)
	status, _, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	aim(c, b)
	_, _, err = c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.ErrorIs(t, err, ErrCertificate, "before Repin, B is not pinned")
	require.Zero(t, b.hits.Load())

	require.NoError(t, c.Repin([][]byte{point(t, b.key)}))

	aim(c, b)
	status, _, err = c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, int64(1), b.hits.Load())
	aim(c, a)
	_, _, err = c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.ErrorIs(t, err, ErrCertificate, "after Repin, A is not pinned")
	assert.Equal(t, int64(1), a.hits.Load(), "A's connection from before Repin was not reused")
}

// TestRepinInFlightCallFinishes pins that a walk keeps the points it started
// with: the attempt in flight finishes, and so do the walk's later nodes.
func TestRepinInFlightCallFinishes(t *testing.T) {
	t.Run("the attempt in flight finishes", func(t *testing.T) {
		g := newGate(t, 1)
		a := newNode(t, g.handler(answer(http.StatusOK, okBody)))
		b := newNode(t, answer(http.StatusOK, okBody))
		c := newClient(t, []string{a.srv.URL}, a)

		ch := postAsync(t, c, LaneMain, EndpointTransactions)
		g.wait(t, 1)
		require.NoError(t, c.Repin([][]byte{point(t, b.key)}))
		g.open()

		r := await(t, ch)
		require.NoError(t, r.err)
		assert.Equal(t, http.StatusOK, r.status)
		assert.Equal(t, okBody, r.body)
		assert.Equal(t, int64(1), a.hits.Load())
	})
	t.Run("the walk's later nodes keep its points", func(t *testing.T) {
		// The first node holds the call, then answers not_leader, so the walk
		// moves on to A after the swap. The new points pin neither.
		g := newGate(t, 1)
		standby := newNode(t, g.handler(answer(http.StatusServiceUnavailable, errorEnvelope(t, ac.ErrorNotLeader))))
		a := newNode(t, answer(http.StatusOK, okBody))
		b := newNode(t, answer(http.StatusOK, okBody))
		c := newClient(t, []string{standby.srv.URL, a.srv.URL}, standby, a)

		ch := postAsync(t, c, LaneMain, EndpointTransactions)
		g.wait(t, 1)
		// Mutation: load the generation inside walk's node loop.
		require.NoError(t, c.Repin([][]byte{point(t, b.key)}))
		g.open()

		r := await(t, ch)
		require.NoError(t, r.err, "A is reached on the points the walk started with")
		assert.Equal(t, http.StatusOK, r.status)
		assert.Equal(t, int64(1), a.hits.Load())
		assert.Zero(t, b.hits.Load())
	})
}

// A repin covers every lane: it closes the lane's idle connection, and the
// lane's next call pins the new points.
func TestRepinCoversEveryLane(t *testing.T) {
	a, b := newNode(t, answer(http.StatusOK, okBody)), newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{a.srv.URL}, a)
	post := func(ln Lane) error {
		_, _, err := c.Post(ctx(t), ln, EndpointTransactions, []byte("x"))
		return err
	}
	for ln := range laneSlots {
		require.NoError(t, post(ln))
	}
	require.NoError(t, c.Repin([][]byte{point(t, b.key)}))
	assert.Eventually(t, func() bool { return a.closed.Load() == int64(len(laneSlots)) }, 5*time.Second, 10*time.Millisecond)
	for ln := range laneSlots {
		aim(c, a)
		require.ErrorIs(t, post(ln), ErrCertificate)
		aim(c, b)
		require.NoError(t, post(ln))
	}
}

// TestRepinKeepsRegistrationSlot pins that the slots live on the Client, not
// on a generation: a repin does not hand out a fresh reservation.
func TestRepinKeepsRegistrationSlot(t *testing.T) {
	g := newGate(t, registrationSlot)
	a := newNode(t, g.handler(answer(http.StatusOK, okBody)))
	other := p384(t)
	c := newClient(t, []string{a.srv.URL}, a)

	held := make([]<-chan result, 0, registrationSlot)
	for range registrationSlot {
		held = append(held, postAsync(t, c, LaneRegistration, EndpointDeviceTransactions))
	}
	g.wait(t, registrationSlot)

	// A stays pinned, so only the slot can stop the next call.
	require.NoError(t, c.Repin([][]byte{point(t, a.key), point(t, other)}))

	// Mutation: move the slots onto the generation.
	short, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, _, err := c.Post(short, LaneRegistration, EndpointDeviceTransactions, []byte("r"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, int64(registrationSlot), a.hits.Load(), "the third call never reached the node")

	g.open()
	for _, ch := range held {
		r := await(t, ch)
		require.NoError(t, r.err)
		assert.Equal(t, http.StatusOK, r.status)
	}
	// Control: with the slots free, a registration goes through on the new
	// generation.
	status, _, err := c.Post(ctx(t), LaneRegistration, EndpointDeviceTransactions, []byte("r"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
}

func TestRepinUnchangedSetIsANoop(t *testing.T) {
	a, b := p384(t), p384(t)
	c, err := New([]string{"https://authority.invalid"}, p384(t), [][]byte{point(t, a), point(t, b)})
	require.NoError(t, err)
	before := c.gen.Load()

	// Mutation: drop the set compare.
	for name, set := range map[string][][]byte{
		"the same points in another order": {point(t, b), point(t, a)},
		"a point given twice":              {point(t, b), point(t, a), point(t, b)},
	} {
		require.NoError(t, c.Repin(set), name)
		assert.Same(t, before, c.gen.Load(), name)
	}
	assert.Empty(t, c.retired, "nothing was retired")

	// Control: a changed set builds a new generation.
	require.NoError(t, c.Repin([][]byte{point(t, a)}))
	assert.NotSame(t, before, c.gen.Load())
	assert.Len(t, c.retired, 1)
}

// TestRepinCopiesThePoints pins that a caller that reuses its slice after
// Repin cannot change what the generation pins.
func TestRepinCopiesThePoints(t *testing.T) {
	a := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{a.srv.URL}, a)
	other := p384(t)
	points := [][]byte{point(t, a.key), point(t, other)}
	require.NoError(t, c.Repin(points))
	copy(points[0], point(t, other))

	status, _, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
}

func TestRepinRefusesBadPoints(t *testing.T) {
	a := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{a.srv.URL}, a)
	before := c.gen.Load()
	for name, set := range map[string][][]byte{
		"nil":         nil,
		"empty":       {},
		"not a point": {[]byte("not a point")},
		"one bad":     {point(t, a.key), make([]byte, 97)},
	} {
		require.Error(t, c.Repin(set), name)
		assert.Same(t, before, c.gen.Load(), "%s: the old generation stays", name)
	}
	assert.Empty(t, c.retired)
	status, _, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.NoError(t, err, "the old points still work")
	assert.Equal(t, http.StatusOK, status)
}

// TestCloseIdleLeavesInFlight pins stdlib check 1: CloseIdleConnections, which
// Repin calls on the old generation, closes only idle connections. On the Go
// version in go.mod, a connection that finishes its request after it is
// closed at once, not pooled, because the transport's closeIdle flag is set
// until its next request.
func TestCloseIdleLeavesInFlight(t *testing.T) {
	g := newGate(t, 1)
	a := newNode(t, g.handler(answer(http.StatusOK, okBody)))
	b := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{a.srv.URL}, a)

	ch := postAsync(t, c, LaneMain, EndpointTransactions)
	g.wait(t, 1)
	require.NoError(t, c.Repin([][]byte{point(t, b.key)}))
	assert.Zero(t, a.closed.Load(), "the active connection is still open after Repin")
	g.open()

	r := await(t, ch)
	require.NoError(t, r.err, "the active connection finished its request")
	assert.Equal(t, http.StatusOK, r.status)
	assert.Equal(t, int64(1), a.conns.Load())
	assert.Eventually(t, func() bool { return a.closed.Load() == 1 }, 5*time.Second, 10*time.Millisecond,
		"the finished connection is closed, not returned to the retired pool")
}

// TestRetiredConnNotReused pins stdlib check 2: a connection in a retired
// generation's pool is never used by a call on the new one, and CloseRetired
// closes it.
func TestRetiredConnNotReused(t *testing.T) {
	a := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{a.srv.URL}, a)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }

	status, _, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, int64(1), a.conns.Load())

	old := c.gen.Load()
	require.NoError(t, c.Repin([][]byte{point(t, a.key), point(t, p384(t))}))
	assert.Eventually(t, func() bool { return a.closed.Load() == 1 }, 5*time.Second, 10*time.Millisecond,
		"Repin closed the old generation's idle connection")

	// A walk that loaded the old generation before the swap can still start
	// a request on it. That request clears the old transport's closeIdle
	// flag, so its connection goes back to the old pool.
	req, err := http.NewRequestWithContext(ctx(t), http.MethodPost, a.srv.URL+string(EndpointTransactions), strings.NewReader("x"))
	require.NoError(t, err)
	resp, err := old.pools[LaneMain].Do(req)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, int64(2), a.conns.Load())

	// A call on the new generation opens its own connection.
	status, _, err = c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, int64(3), a.conns.Load(), "the new generation did not use the old pool's connection")
	assert.Equal(t, int64(1), a.closed.Load(), "the old pool's connection is still open")

	// Within WalkTimeout, CloseRetired closes the old pool again and keeps the
	// generation.
	now = now.Add(WalkTimeout)
	c.CloseRetired()
	assert.Eventually(t, func() bool { return a.closed.Load() == 2 }, 5*time.Second, 10*time.Millisecond,
		"CloseRetired closed the old pool's connection")
	assert.Len(t, c.retired, 1)

	// After WalkTimeout, it drops the generation.
	now = now.Add(time.Millisecond)
	c.CloseRetired()
	assert.Empty(t, c.retired)
	assert.Equal(t, int64(2), a.closed.Load(), "the new generation's connection is left open")
}
