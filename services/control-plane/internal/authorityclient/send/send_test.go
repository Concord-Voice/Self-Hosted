package send

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/store"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/tlspin"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

func p384(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	return k
}

func point(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	e, err := k.PublicKey.ECDH()
	require.NoError(t, err)
	return e.Bytes()
}

// node is one authority node under test: a TLS server on tlspin's server
// config, counting the requests, the connections it saw and the ones that
// closed.
type node struct {
	srv    *httptest.Server
	key    *ecdsa.PrivateKey
	hits   atomic.Int64
	conns  atomic.Int64
	closed atomic.Int64
}

func newNode(t *testing.T, h http.HandlerFunc) *node {
	t.Helper()
	n := &node{key: p384(t)}
	cert, err := tlspin.Mint(n.key, x509.ExtKeyUsageServerAuth)
	require.NoError(t, err)
	n.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.hits.Add(1)
		h(w, r)
	}))
	n.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			n.conns.Add(1)
		case http.StateClosed:
			n.closed.Add(1)
		}
	}
	n.srv.TLS = tlspin.ServerConfig(cert)
	n.srv.StartTLS()
	t.Cleanup(n.srv.Close)
	return n
}

// deadURL is an https URL on a loopback port nothing listens on.
func deadURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return "https://" + addr
}

// newClient pins every node's key, so only the node order differs between
// tests.
func newClient(t *testing.T, urls []string, nodes ...*node) *Client {
	t.Helper()
	points := make([][]byte, 0, len(nodes))
	for _, n := range nodes {
		points = append(points, point(t, n.key))
	}
	c, err := New(urls, p384(t), points)
	require.NoError(t, err)
	return c
}

func answer(status int, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}
}

// errorEnvelope is the authority's errOut body for code.
func errorEnvelope(t *testing.T, code ac.ErrorCode) []byte {
	t.Helper()
	b := ac.ErrorEnvelope{Code: string(code)}.Encode()
	require.NotNil(t, b)
	return b
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

var okBody = []byte(`["concord-account-authority",1,"ok"]`)

func TestTheLinkIsHybridPostQuantumTLS13OverHTTP11(t *testing.T) {
	var seen struct {
		sync.Mutex
		curve      tls.CurveID
		version    uint16
		alpn       string
		major, min int
		peerCerts  int
	}
	n := newNode(t, func(w http.ResponseWriter, r *http.Request) {
		seen.Lock()
		seen.curve, seen.version, seen.alpn = r.TLS.CurveID, r.TLS.Version, r.TLS.NegotiatedProtocol
		seen.major, seen.min, seen.peerCerts = r.ProtoMajor, r.ProtoMinor, len(r.TLS.PeerCertificates)
		seen.Unlock()
		_, _ = w.Write(okBody)
	})
	c := newClient(t, []string{n.srv.URL}, n)
	status, body, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, okBody, body)

	seen.Lock()
	defer seen.Unlock()
	assert.Equal(t, tls.SecP384r1MLKEM1024, seen.curve)
	assert.Equal(t, uint16(tls.VersionTLS13), seen.version)
	assert.Equal(t, "http/1.1", seen.alpn)
	assert.Equal(t, [2]int{1, 1}, [2]int{seen.major, seen.min}, "HTTP/1.1 only")
	assert.Equal(t, 1, seen.peerCerts, "the client presented its minted certificate")
}

// A node whose key the client did not pin is refused in the handshake, and
// the request never reaches it.
func TestAnUnpinnedNodeIsRefused(t *testing.T) {
	n := newNode(t, answer(http.StatusOK, okBody))
	c, err := New([]string{n.srv.URL}, p384(t), [][]byte{point(t, p384(t))})
	require.NoError(t, err)
	_, _, err = c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.ErrorIs(t, err, ErrNoAuthority)
	// Chain building against the pinned points' anchors refuses the leaf
	// before VerifyConnection's own pin check runs.
	var verify *tls.CertificateVerificationError
	assert.ErrorAs(t, err, &verify)
	assert.Zero(t, n.hits.Load())
	assert.NotContains(t, err.Error(), strings.TrimPrefix(n.srv.URL, "https://"), "the error names the node's position, not its address")
}

// A walk that ends at a node it cannot reach still says that an earlier node
// failed its certificate check, so the poll re-pins and reads again.
func TestTheWalkKeepsACertificateFailure(t *testing.T) {
	n := newNode(t, answer(http.StatusOK, okBody))
	c, err := New([]string{n.srv.URL, deadURL(t)}, p384(t), [][]byte{point(t, p384(t))})
	require.NoError(t, err)
	// Mutation: keep only the last node's error.
	_, err = c.Signer(ctx(t))
	require.ErrorIs(t, err, ErrNoAuthority)
	assert.ErrorIs(t, err, ErrCertificate, "the first node failed its certificate check")
	assert.Zero(t, n.hits.Load())
}

func TestTheWalkMovesPastNotLeaderAndCachesTheLeader(t *testing.T) {
	standby := newNode(t, answer(http.StatusServiceUnavailable, errorEnvelope(t, ac.ErrorNotLeader)))
	leader := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{standby.srv.URL, leader.srv.URL}, standby, leader)

	status, body, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, okBody, body)
	assert.Equal(t, [2]int64{1, 1}, [2]int64{standby.hits.Load(), leader.hits.Load()})

	// The next call starts at the cached leader, on either lane.
	_, _, err = c.Post(ctx(t), LaneRegistration, EndpointDeviceTransactions, []byte("y"))
	require.NoError(t, err)
	assert.Equal(t, [2]int64{1, 2}, [2]int64{standby.hits.Load(), leader.hits.Load()})
}

func TestTheWalkMovesPastANodeThatCannotBeReached(t *testing.T) {
	leader := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{deadURL(t), leader.srv.URL}, leader)
	status, _, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, int64(1), leader.hits.Load())
}

func TestTheWalkIsOnePassOverTheList(t *testing.T) {
	a := newNode(t, answer(http.StatusServiceUnavailable, errorEnvelope(t, ac.ErrorNotLeader)))
	b := newNode(t, answer(http.StatusServiceUnavailable, errorEnvelope(t, ac.ErrorNotLeader)))
	c := newClient(t, []string{a.srv.URL, deadURL(t), b.srv.URL}, a, b)
	_, _, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.ErrorIs(t, err, ErrNoAuthority)
	assert.ErrorIs(t, err, ErrNotLeader, "the last node's answer is kept")
	assert.Equal(t, [2]int64{1, 1}, [2]int64{a.hits.Load(), b.hits.Load()})
}

// Only 503 not_leader moves the walk. Any other answer, a 503 with another
// code or a not_leader code under another status, is the caller's to judge.
func TestOtherAnswersEndTheWalk(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"503 store":            answer(http.StatusServiceUnavailable, errorEnvelope(t, ac.ErrorStore)),
		"503 replication":      answer(http.StatusServiceUnavailable, errorEnvelope(t, ac.ErrorReplication)),
		"503 with no envelope": answer(http.StatusServiceUnavailable, []byte("not_leader")),
		"500 not_leader":       answer(http.StatusInternalServerError, errorEnvelope(t, ac.ErrorNotLeader)),
		"400 malformed":        answer(http.StatusBadRequest, errorEnvelope(t, ac.ErrorMalformed)),
		"307 redirect, not followed": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/v1/elsewhere", http.StatusTemporaryRedirect)
		},
	} {
		t.Run(name, func(t *testing.T) {
			first := newNode(t, h)
			second := newNode(t, answer(http.StatusOK, okBody))
			c := newClient(t, []string{first.srv.URL, second.srv.URL}, first, second)
			status, _, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
			require.NoError(t, err)
			assert.NotEqual(t, http.StatusOK, status)
			assert.Equal(t, [2]int64{1, 0}, [2]int64{first.hits.Load(), second.hits.Load()})
		})
	}
}

func TestAnOversizeRequestIsRefusedBeforeAnyIO(t *testing.T) {
	n := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{n.srv.URL}, n)
	_, _, err := c.Post(ctx(t), LaneMain, EndpointTransactions, make([]byte, RequestCap+1))
	require.ErrorIs(t, err, ErrRequestTooLarge)
	assert.Zero(t, n.conns.Load(), "no connection was opened")
	assert.Zero(t, n.hits.Load())

	// Control: a body exactly at the cap is sent.
	status, _, err := c.Post(ctx(t), LaneMain, EndpointTransactions, make([]byte, RequestCap))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, int64(1), n.hits.Load())
}

func TestAnOversizeDeviceRequestIsRefusedBeforeAnyIO(t *testing.T) {
	require.Equal(t, store.BodyCapDevice, DeviceRequestCap, "the device cap must equal the authority's")
	require.Less(t, DeviceRequestCap, RequestCap)
	n := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{n.srv.URL}, n)
	_, _, err := c.Post(ctx(t), LaneMain, EndpointDeviceTransactions, make([]byte, DeviceRequestCap+1))
	require.ErrorIs(t, err, ErrRequestTooLarge)
	assert.Zero(t, n.conns.Load(), "no connection was opened")

	// Control: a device body exactly at its cap is sent.
	status, _, err := c.Post(ctx(t), LaneMain, EndpointDeviceTransactions, make([]byte, DeviceRequestCap))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Zero(t, RequestCapFor("/v1/signer"))
}

func TestAnOversizeResponseIsRefused(t *testing.T) {
	// declared sends a Content-Length; the read stops at the cap either way.
	declared := func(size int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(size))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), size))
		}
	}
	// chunked sends no Content-Length, so only the bounded read can catch it.
	chunked := func(size int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			chunk := bytes.Repeat([]byte("a"), 1024)
			for left := size; left > 0; left -= len(chunk) {
				if _, err := w.Write(chunk[:min(left, len(chunk))]); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		}
	}
	for name, c := range map[string]struct {
		h  http.HandlerFunc
		ok bool
	}{
		"declared, one byte over": {declared(ResponseCap + 1), false},
		"chunked, one byte over":  {chunked(ResponseCap + 1), false},
		"chunked, far over":       {chunked(64 * ResponseCap), false},
		"declared, at the cap":    {declared(ResponseCap), true},
		"chunked, at the cap":     {chunked(ResponseCap), true},
	} {
		t.Run(name, func(t *testing.T) {
			first := newNode(t, c.h)
			second := newNode(t, answer(http.StatusOK, okBody))
			cl := newClient(t, []string{first.srv.URL, second.srv.URL}, first, second)
			_, body, err := cl.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
			if c.ok {
				require.NoError(t, err)
				assert.Len(t, body, ResponseCap)
				return
			}
			require.ErrorIs(t, err, ErrResponseTooLarge)
			assert.Zero(t, second.hits.Load(), "an oversize answer ends the walk")
		})
	}
}

// ResponseCap must hold the largest answer either endpoint gives, or the
// client would refuse a valid commit.
func TestResponseCapHoldsEveryAnswer(t *testing.T) {
	longest := ""
	for _, code := range []ac.Refusal{ac.RefusalInsufficientAuthorization, ac.RefusalRecoveryKeyUnbound, ac.RefusalExpiryOutOfRange} {
		if len(code) > len(longest) {
			longest = string(code)
		}
	}
	for name, b := range map[string][]byte{
		"committed": ac.Committed{Result: make([]byte, 4096), ResultSig: make([]byte, 96),
			DeviceResult: make([]byte, 1024), DeviceResultSig: make([]byte, 96)}.Encode(),
		"device-committed": ac.DeviceCommitted{DeviceBundle: make([]byte, 8192)}.Encode(),
		"refused":          ac.Refused{RequestID: uuid.NewString(), Code: longest}.Encode(),
		"error":            ac.ErrorEnvelope{Code: string(ac.ErrorRequestConflict)}.Encode(),
	} {
		require.NotNil(t, b, "%s: the maximal message does not encode", name)
		assert.LessOrEqual(t, len(b), ResponseCap, name)
	}
	// A field one byte over its maximum does not encode, so the messages
	// above are the largest.
	assert.Nil(t, ac.DeviceCommitted{DeviceBundle: make([]byte, 8193)}.Encode())
}

// maxSigner is a `signer` with every field at its largest.
func maxSigner(t *testing.T, role string) ac.Signer {
	t.Helper()
	layouts := make([]string, 8)
	for i := range layouts {
		layouts[i] = fmt.Sprintf("layout/%09d", i)
	}
	return ac.Signer{RealmID: uuid.NewString(), ProductRootGen: ac.MaxSafeInt, DelegationSerial: ac.MaxSafeInt,
		RestoreEpoch: ac.MaxSafeInt, Reconciled: 1, MaxCommitID: ac.MaxSafeInt, HeldCount: ac.MaxSafeInt, LegacySealed: 1,
		PopulationDigest: make([]byte, 48), TickAgeS: ac.MaxSafeInt, CancelUnavailableMs: ac.MaxSafeInt,
		ExtensionCapMs: ac.MaxSafeInt, NCancelMs: ac.MaxSafeInt, VMs: ac.MaxSafeInt, Role: role,
		RSKDigest: make([]byte, 48), DiskReady: 1, ReplicationRequired: 1, ReplicationReady: 1, ArchiveOK: 1,
		ClockSynced: 1, SubmitLayouts: layouts, Trust: make([]byte, ac.CapTrust)}
}

func TestSignerCapHoldsTheLargestSigner(t *testing.T) {
	b := maxSigner(t, "standby").Encode()
	require.NotNil(t, b, "the maximal signer does not encode")
	assert.LessOrEqual(t, len(b), signerCap)
	over := maxSigner(t, "standby")
	over.Trust = make([]byte, ac.CapTrust+1)
	assert.Nil(t, over.Encode(), "a trust field over CapTrust encodes, so the maximal signer above is not the largest")
}

func TestSignerReadsAnyNodeAndCachesOnlyALeader(t *testing.T) {
	signer := func(role string) http.HandlerFunc {
		s := maxSigner(t, role)
		s.Trust = []byte("trust")
		b := s.Encode()
		require.NotNil(t, b)
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == signerPath {
				_, _ = w.Write(b)
				return
			}
			_, _ = w.Write(okBody)
		}
	}
	t.Run("a standby answers and is not cached", func(t *testing.T) {
		standby := newNode(t, signer("standby"))
		other := newNode(t, signer("leader"))
		c := newClient(t, []string{deadURL(t), standby.srv.URL, other.srv.URL}, standby, other)
		s, err := c.Signer(ctx(t))
		require.NoError(t, err)
		assert.Equal(t, "standby", s.Role)
		assert.Zero(t, c.leader.Load(), "a standby's answer does not move the leader cache")
	})
	t.Run("a leader answers and is cached", func(t *testing.T) {
		leader := newNode(t, signer("leader"))
		c := newClient(t, []string{deadURL(t), leader.srv.URL}, leader)
		s, err := c.Signer(ctx(t))
		require.NoError(t, err)
		assert.Equal(t, "leader", s.Role)
		assert.Equal(t, int64(1), c.leader.Load())
		_, _, err = c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
		require.NoError(t, err)
		assert.Equal(t, int64(2), leader.hits.Load())
	})
	t.Run("an error answer is an error naming its code", func(t *testing.T) {
		n := newNode(t, answer(http.StatusServiceUnavailable, errorEnvelope(t, ac.ErrorStore)))
		c := newClient(t, []string{n.srv.URL}, n)
		_, err := c.Signer(ctx(t))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "answered 503 store")
	})
	t.Run("a body that is not a signer", func(t *testing.T) {
		n := newNode(t, answer(http.StatusOK, okBody))
		c := newClient(t, []string{n.srv.URL}, n)
		_, err := c.Signer(ctx(t))
		require.ErrorIs(t, err, ac.ErrMalformed)
	})
}

const headAccount = "6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f"

// maxHead is a `head` with every position at its largest.
func maxHead() ac.Head {
	return ac.Head{Status: make([]byte, ac.CapSigned), LatestBundle: make([]byte, ac.CapBundle), DeviceStatus: make([]byte, 2<<10)}
}

func TestHeadCapHoldsTheLargestHead(t *testing.T) {
	b := maxHead().Encode()
	require.NotNil(t, b, "the maximal head does not encode")
	assert.LessOrEqual(t, len(b), headCap)
	assert.Greater(t, len(b), ResponseCap, "a head needs a cap of its own")
	for name, over := range map[string]func(*ac.Head){
		"status":        func(h *ac.Head) { h.Status = append(h.Status, 0) },
		"latest_bundle": func(h *ac.Head) { h.LatestBundle = append(h.LatestBundle, 0) },
		"device_status": func(h *ac.Head) { h.DeviceStatus = append(h.DeviceStatus, 0) },
	} {
		h := maxHead()
		over(&h)
		assert.Nil(t, h.Encode(), "%s: the maximal head above is not the largest", name)
	}
}

func TestReadsRefuseANonCanonicalIDBeforeAnyIO(t *testing.T) {
	n := newNode(t, answer(http.StatusOK, maxHead().Encode()))
	c := newClient(t, []string{n.srv.URL}, n)
	for _, id := range []string{"", "x", strings.ToUpper(headAccount), strings.ReplaceAll(headAccount, "-", ""),
		"{" + headAccount + "}", "urn:uuid:" + headAccount, headAccount + "/../x", "../signer"} {
		_, err := c.Head(ctx(t), id)
		require.ErrorIs(t, err, errAccountID, "%q", id)
		_, err = c.History(ctx(t), LaneMain, id, 0)
		require.ErrorIs(t, err, errAccountID, "%q", id)
		if id != "" { // the start of the list
			_, err = c.PendingHeads(ctx(t), id)
			require.ErrorIs(t, err, errAccountID, "%q", id)
		}
	}
	assert.Zero(t, n.conns.Load(), "no connection was opened")
	_, err := c.Head(ctx(t), headAccount)
	require.NoError(t, err, "control: the canonical id is read")
}

// readCase is one read: its request with the query, its largest answer, encoded
// and decoded, and its cap.
type readCase struct {
	path string
	max  []byte
	cap  int
	read func(context.Context, *Client) (any, error)
	want any
}

// reads are the three reads that only the leader answers.
func reads() map[string]readCase {
	page := ac.History{AccountID: headAccount, Bundles: slices.Repeat([][]byte{make([]byte, ac.CapBundle)}, ac.HistoryPage)}
	list := ac.PendingHeads{Next: headAccount}
	for i := range ac.StatusBatch {
		list.AccountIDs = append(list.AccountIDs, fmt.Sprintf("00000000-0000-4000-8000-%012d", i))
	}
	return map[string]readCase{
		"head": {"/v1/accounts/" + headAccount + "/head", maxHead().Encode(), headCap,
			func(ctx context.Context, c *Client) (any, error) { return c.Head(ctx, headAccount) }, maxHead()},
		"history": {"/v1/accounts/" + headAccount + "/history?after_seq=7", page.Encode(), historyCap,
			func(ctx context.Context, c *Client) (any, error) { return c.History(ctx, LaneMain, headAccount, 7) }, page},
		"pending-heads": {"/v1/pending-heads?after=" + headAccount, list.Encode(), pendingHeadsCap,
			func(ctx context.Context, c *Client) (any, error) { return c.PendingHeads(ctx, headAccount) }, list},
	}
}

// Each read takes its largest answer from the leader, past a standby, and its
// cap is its own: one byte over it is refused.
func TestLeaderReads(t *testing.T) {
	for name, tc := range reads() {
		t.Run(name, func(t *testing.T) {
			require.NotNil(t, tc.max, "the largest answer does not encode")
			var uri atomic.Value
			standby := newNode(t, answer(http.StatusServiceUnavailable, errorEnvelope(t, ac.ErrorNotLeader)))
			leader := newNode(t, func(w http.ResponseWriter, r *http.Request) {
				uri.Store(r.Method + " " + r.RequestURI)
				_, _ = w.Write(tc.max)
			})
			c := newClient(t, []string{standby.srv.URL, leader.srv.URL}, standby, leader)
			for range 2 {
				got, err := tc.read(ctx(t), c)
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)
			}
			assert.Equal(t, "GET "+tc.path, uri.Load())
			assert.Equal(t, [2]int64{1, 2}, [2]int64{standby.hits.Load(), leader.hits.Load()})

			assert.Less(t, tc.cap-len(tc.max), 2*ac.CapAnchors, "the cap is close to the largest answer")
			for size, want := range map[int]error{tc.cap: ac.ErrMalformed, tc.cap + 1: ErrResponseTooLarge} {
				n := newNode(t, answer(http.StatusOK, bytes.Repeat([]byte("a"), size)))
				_, err := tc.read(ctx(t), newClient(t, []string{n.srv.URL}, n))
				require.ErrorIs(t, err, want)
			}
			busy := newNode(t, answer(http.StatusServiceUnavailable, errorEnvelope(t, ac.ErrorNotReady)))
			_, err := tc.read(ctx(t), newClient(t, []string{busy.srv.URL}, busy))
			var got *StatusError
			require.ErrorAs(t, err, &got)
			assert.Equal(t, &StatusError{503, "not_ready"}, got)
		})
	}
}

func TestPendingHeadsStartsAtTheFirstAccount(t *testing.T) {
	var uri atomic.Value
	n := newNode(t, func(w http.ResponseWriter, r *http.Request) {
		uri.Store(r.RequestURI)
		_, _ = w.Write(ac.PendingHeads{AccountIDs: []string{}}.Encode())
	})
	c := newClient(t, []string{n.srv.URL}, n)
	_, err := c.PendingHeads(ctx(t), "")
	require.NoError(t, err)
	assert.Equal(t, "/v1/pending-heads?after=", uri.Load())
}

func TestHistoryRefusesAnotherAccountAndAnUnknownLane(t *testing.T) {
	const other = "00000000-0000-4000-8000-000000000001"
	n := newNode(t, answer(http.StatusOK, ac.History{AccountID: other, Bundles: [][]byte{}}.Encode()))
	c := newClient(t, []string{n.srv.URL}, n)
	h, err := c.History(ctx(t), LaneMain, headAccount, 0)
	require.ErrorIs(t, err, ac.ErrMalformed)
	assert.Zero(t, h)
	_, err = c.History(ctx(t), LaneRegistration, other, 0)
	require.NoError(t, err, "control: the account that was asked for, on either lane")

	hits := n.hits.Load()
	_, err = c.History(ctx(t), Lane(0), other, 0)
	require.ErrorIs(t, err, errLane)
	assert.Equal(t, hits, n.hits.Load())
}

func TestDown(t *testing.T) {
	for err, want := range map[error]bool{
		nil: false,
		fmt.Errorf("%w: %w", ErrNoAuthority, ErrNotLeader):     true,
		fmt.Errorf("send: %w", &StatusError{503, "busy"}):      true,
		fmt.Errorf("send: %w", &StatusError{500, "store"}):     false,
		fmt.Errorf("authority URL 1: %w", ErrResponseTooLarge): false,
	} {
		assert.Equal(t, want, Down(err), "%v", err)
	}
}

func TestHeadAnswersThatAreNotAHead(t *testing.T) {
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		want *StatusError
		is   error
	}{
		"503 not_ready":    {h: answer(http.StatusServiceUnavailable, errorEnvelope(t, ac.ErrorNotReady)), want: &StatusError{503, "not_ready"}},
		"400 malformed":    {h: answer(http.StatusBadRequest, errorEnvelope(t, ac.ErrorMalformed)), want: &StatusError{400, "malformed"}},
		"404, no envelope": {h: answer(http.StatusNotFound, []byte("free text")), want: &StatusError{404, "unreadable"}},
		"not a head":       {h: answer(http.StatusOK, okBody), is: ac.ErrMalformed},
		"at the cap":       {h: answer(http.StatusOK, bytes.Repeat([]byte("a"), headCap)), is: ac.ErrMalformed},
		"one byte over":    {h: answer(http.StatusOK, bytes.Repeat([]byte("a"), headCap+1)), is: ErrResponseTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			first, second := newNode(t, tc.h), newNode(t, answer(http.StatusOK, maxHead().Encode()))
			c := newClient(t, []string{deadURL(t), first.srv.URL, second.srv.URL}, first, second)
			h, err := c.Head(ctx(t), headAccount)
			require.Error(t, err)
			assert.Zero(t, h)
			assert.NotContains(t, err.Error(), "free text")
			assert.NotContains(t, err.Error(), headAccount)
			if tc.want != nil {
				var got *StatusError
				require.ErrorAs(t, err, &got)
				assert.Equal(t, tc.want, got)
			} else {
				require.ErrorIs(t, err, tc.is)
			}
			assert.Zero(t, second.hits.Load(), "an answer ends the walk")
			assert.Zero(t, c.leader.Load(), "only a head moves the leader cache")
		})
	}
	t.Run("no node answers", func(t *testing.T) {
		_, err := newClient(t, []string{deadURL(t)}).Head(ctx(t), headAccount)
		require.ErrorIs(t, err, ErrNoAuthority)
	})
}

// The registration lane has slots of its own: with every main slot held, a
// registration still goes through, and a further main call waits for a slot
// rather than opening a ninth connection.
func TestTheRegistrationLaneIsNotStarvedByTheMainLane(t *testing.T) {
	var inFlight atomic.Int64
	held := make(chan struct{}, mainSlots)
	release := make(chan struct{})
	n := newNode(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == string(EndpointTransactions) {
			inFlight.Add(1)
			held <- struct{}{}
			<-release
		}
		_, _ = w.Write(okBody)
	})
	// Unblock the handlers before the server's own cleanup waits on them,
	// so a failure below fails the test instead of hanging it.
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	c := newClient(t, []string{n.srv.URL}, n)

	var wg sync.WaitGroup
	errs := make(chan error, mainSlots)
	for range mainSlots {
		wg.Go(func() {
			_, _, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
			errs <- err
		})
	}
	for range mainSlots {
		select {
		case <-held:
		case <-time.After(10 * time.Second):
			t.Fatal("the main lane did not fill")
		}
	}

	// Every main slot is held: a registration still completes.
	reg, cancelReg := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelReg()
	status, _, err := c.Post(reg, LaneRegistration, EndpointDeviceTransactions, []byte("r"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)

	// A ninth main call waits for a slot and never reaches the node.
	short, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	_, _, err = c.Post(short, LaneMain, EndpointTransactions, []byte("x"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, int64(mainSlots), inFlight.Load())

	unblock()
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
}

func TestPostRefusesAnUnknownEndpointOrLane(t *testing.T) {
	n := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{n.srv.URL}, n)
	_, _, err := c.Post(ctx(t), LaneMain, Endpoint("/v1/status"), []byte("x"))
	require.ErrorIs(t, err, errEndpoint)
	_, _, err = c.Post(ctx(t), Lane(0), EndpointTransactions, []byte("x"))
	require.ErrorIs(t, err, errLane)
	assert.Zero(t, n.conns.Load())
}

func TestNewRefusesWhatItCannotPin(t *testing.T) {
	_, err := New(nil, p384(t), [][]byte{point(t, p384(t))})
	require.Error(t, err)
	// WalkTimeout assumes at most MaxNodes nodes.
	four := []string{"https://a.test", "https://b.test", "https://c.test", "https://d.test"}
	_, err = New(four, p384(t), [][]byte{point(t, p384(t))})
	require.ErrorContains(t, err, "need 1 to 3 authority URLs")
	_, err = New(four[:MaxNodes], p384(t), [][]byte{point(t, p384(t))})
	require.NoError(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = New([]string{"https://a.test"}, p256, [][]byte{point(t, p384(t))})
	require.Error(t, err, "a P-256 client key is minted")
	_, err = New([]string{"https://a.test"}, p384(t), [][]byte{[]byte("not a point")})
	require.Error(t, err)
}

// quiet keeps the cause and drops the address.
func TestQuietDropsTheAddress(t *testing.T) {
	addr := "127.0.0.1:" + strconv.Itoa(1)
	err := quiet(fmt.Errorf("wrapped: %w", &net.OpError{Op: "dial", Net: "tcp",
		Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, Err: errors.New("connection refused")}))
	assert.Equal(t, "dial: connection refused", err.Error())
	assert.NotContains(t, err.Error(), addr)
}

// TestTheWalkMovesPastANodeThatNeverAnswers pins the per-attempt bound: a node
// that accepts the connection and then never answers costs one attempt, and
// the walk reaches the next node well inside the caller's deadline.
func TestTheWalkMovesPastANodeThatNeverAnswers(t *testing.T) {
	stuck := make(chan struct{})
	hung := newNode(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-stuck:
		case <-r.Context().Done():
		}
	})
	// Registered after newNode, so it runs before the server's Close, which
	// waits for the handler.
	t.Cleanup(func() { close(stuck) })
	leader := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{hung.srv.URL, leader.srv.URL}, hung, leader)
	// Long enough for a fresh hybrid TLS 1.3 handshake under -race on a loaded
	// runner, still well inside ctx(t)'s 10-second deadline.
	c.main.attempt = 2 * time.Second

	status, body, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
	require.NoError(t, err, "the hung node must cost one attempt, not the caller's deadline")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, okBody, body)
	assert.Equal(t, [2]int64{1, 1}, [2]int64{hung.hits.Load(), leader.hits.Load()})

	// The answering node is now the cached leader, so the next call skips the hung one.
	_, _, err = c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("y"))
	require.NoError(t, err)
	assert.Equal(t, [2]int64{1, 2}, [2]int64{hung.hits.Load(), leader.hits.Load()})
}

// A 101 answer hands the raw connection over, and no context ends a read of
// it. The walk must move past it like any other failed node.
func TestTheWalkMovesPastANodeThatSwitchesProtocols(t *testing.T) {
	hold := make(chan struct{})
	switched := newNode(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := http.NewResponseController(w).Hijack()
		if !assert.NoError(t, err) {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n")
		_ = buf.Flush()
		<-hold
	})
	// Registered after newNode, so it runs before the server's Close.
	t.Cleanup(func() { close(hold) })
	leader := newNode(t, answer(http.StatusOK, okBody))
	c := newClient(t, []string{switched.srv.URL, leader.srv.URL}, switched, leader)

	type result struct {
		body []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		_, body, err := c.Post(ctx(t), LaneMain, EndpointTransactions, []byte("x"))
		done <- result{body, err}
	}()
	select {
	case r := <-done:
		require.NoError(t, r.err)
		assert.Equal(t, okBody, r.body)
	case <-time.After(15 * time.Second):
		t.Fatal("the call is still blocked past its deadline")
	}
	assert.Equal(t, [2]int64{1, 1}, [2]int64{switched.hits.Load(), leader.hits.Load()})
}

// roundTripFunc is an http.RoundTripper made from a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestACancelAfterAFullAnswerKeepsTheAnswer pins that only a failed attempt is
// blamed on a cancelled ctx: an answer read in full is returned even when the
// caller cancelled just after it arrived.
func TestACancelAfterAFullAnswerKeepsTheAnswer(t *testing.T) {
	c := newClient(t, []string{"https://authority.invalid"})
	callCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.gen.Load().main.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		cancel() // the caller gives up after the node has answered
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(okBody)), Request: r}, nil
	})

	status, body, err := c.Post(callCtx, LaneMain, EndpointTransactions, []byte("x"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, okBody, body)
}

// TestQuietDropsCertificateText pins that a verification error's text, which
// carries names from the presented certificate, never reaches the caller,
// while tlspin's fixed reasons pass through.
func TestQuietDropsCertificateText(t *testing.T) {
	peer := &x509.Certificate{DNSNames: []string{"attacker-chosen.example"}}
	for name, in := range map[string]error{
		"hostname":     x509.HostnameError{Certificate: peer, Host: "authority"},
		"verification": &tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{peer}, Err: x509.UnknownAuthorityError{Cert: peer}},
		"invalid":      x509.CertificateInvalidError{Cert: peer, Reason: x509.Expired, Detail: "attacker-chosen detail"},
	} {
		t.Run(name, func(t *testing.T) {
			err := quiet(&url.Error{Op: "Post", URL: "https://10.0.0.1/transactions", Err: in})
			require.ErrorIs(t, err, ErrCertificate)
			assert.NotContains(t, err.Error(), "attacker-chosen")
			assert.NotContains(t, err.Error(), "10.0.0.1")
		})
	}
	err := quiet(&url.Error{Op: "Post", URL: "https://10.0.0.1/transactions", Err: tlspin.ReasonUnpinned})
	require.ErrorIs(t, err, tlspin.ReasonUnpinned)
}

func TestQuietDropsTheResolvedName(t *testing.T) {
	dns := &net.DNSError{Err: "no such host", Name: "node-b.internal.example", Server: "10.9.9.9:53", IsNotFound: true}
	err := quiet(&url.Error{Op: "Post", URL: "https://node-b.internal.example/v1/transactions",
		Err: &net.OpError{Op: "dial", Net: "tcp", Err: dns}})
	assert.NotContains(t, err.Error(), "node-b")
	assert.NotContains(t, err.Error(), "10.9.9.9")
	var got *net.DNSError
	require.ErrorAs(t, err, &got, "the cause stays reachable")
	assert.True(t, got.IsNotFound)
}
