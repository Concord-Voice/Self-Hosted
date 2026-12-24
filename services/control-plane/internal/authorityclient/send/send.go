// Package send is the control plane's transport to the account authority:
// HTTP/1.1 over tlspin's pinned mutual TLS, which offers only the hybrid
// post-quantum group, a walk over the configured nodes that follows the
// leader, and the contract's size caps on every body.
//
// It sends the bytes it is given and signs no authorization. It imports
// nothing under authorityclient/sign, so a retry can only resend the same
// bytes: the outbox's are stored before they are sent, the cancel relay's only
// after. The one signature it makes is its own TLS client certificate, minted
// by New. It starts no goroutine of its own and polls nothing: every connection is made
// by a caller's request. The authority TLS points it pins can be replaced
// while it runs (Repin).
package send

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/tlspin"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// Lane is a share of the client's connections. Each lane has its own pool
// and its own slots, so a burst on one cannot take the other's.
type Lane int

// The lanes. Registration has a small reservation of its own, so a backlog
// on the main lane never holds up a new account. The cancel relay has one
// connection for its cancels and another for the live reads that strangers can
// cause, so neither a backlog nor those reads hold up a cancel.
const (
	LaneMain Lane = iota + 1
	LaneRegistration
	LaneCancel
	LaneLiveRead
)

// Endpoint is an authority route Post may send to.
type Endpoint string

// The POST routes whose request is a signed submission and whose answer is a
// `committed`, `device-committed`, `refused` or `error` message.
const (
	EndpointTransactions       Endpoint = "/v1/transactions"
	EndpointDeviceTransactions Endpoint = "/v1/device-transactions"
)

// signerPath is the authority's state read. Every node answers it, leader or
// standby.
const signerPath = "/v1/signer"

const (
	dialTimeout      = 2 * time.Second
	handshakeTimeout = 5 * time.Second // the authority's own handshake bound
	idleTimeout      = 30 * time.Second
	// attemptTimeout bounds one request to one node, above the authority's
	// 8-second transaction deadline. A node that accepts a connection and
	// then never answers costs one attempt, not the caller's whole deadline.
	attemptTimeout   = 10 * time.Second
	mainSlots        = 8
	registrationSlot = 2
)

// laneSlots is each lane's share: its calls in flight, and its connections to
// one node. The authority design allows this server 16 in all.
var laneSlots = map[Lane]int{LaneMain: mainSlots, LaneRegistration: registrationSlot, LaneCancel: 1, LaneLiveRead: 1}

const (
	// MaxNodes is how many authority URLs a Client takes.
	MaxNodes = 3
	// WalkTimeout is the longest one call's walk takes when every node uses
	// its whole attempt. A caller deadline shorter than this can end the walk
	// at a node that never answers, before it reaches a healthy one.
	WalkTimeout = MaxNodes * attemptTimeout
)

// The body caps, all the contract's. RequestCap is a `submit`'s cap, the
// largest body either Endpoint takes. ResponseCap is a `bundle`'s cap, which
// holds the largest answer either Endpoint gives. signerCap holds the largest
// `signer`: its trust field at CapTrust bytes, base64-encoded, plus CapAnchors
// for the other fields, which together encode in well under 1 KiB.
//
// DeviceRequestCap is the device endpoint's smaller body cap: the authority
// answers a larger `device-submit` with 413, which no retry can change, so
// the client refuses one before it is stored or sent. The contract exports
// no constant for it; a test pins it to the authority's own value.
const (
	RequestCap       = ac.CapSubmit
	DeviceRequestCap = 16 << 10
	ResponseCap      = ac.CapBundle
)

// RequestCapFor is the largest body ep accepts, or 0 for an unknown endpoint.
func RequestCapFor(ep Endpoint) int {
	switch ep {
	case EndpointTransactions:
		return RequestCap
	case EndpointDeviceTransactions:
		return DeviceRequestCap
	}
	return 0
}

var signerCap = base64.StdEncoding.EncodedLen(ac.CapTrust) + ac.CapAnchors

// headCap holds the largest `head`: its signed status, its bundle and its
// device-status, base64-encoded, plus CapAnchors for the frame. The contract
// exports no constant for the device-status position's 2 KiB; a test pins
// the sum to the largest head that encodes.
var headCap = base64.StdEncoding.EncodedLen(ac.CapSigned) + base64.StdEncoding.EncodedLen(ac.CapBundle) +
	base64.StdEncoding.EncodedLen(2<<10) + ac.CapAnchors

// historyCap holds the largest `history`: a page of bundles, base64-encoded,
// each with its quotes and comma, plus CapAnchors for the frame.
var historyCap = ac.HistoryPage*(base64.StdEncoding.EncodedLen(ac.CapBundle)+3) + ac.CapAnchors

// pendingHeadsCap holds the largest `pending-heads`: a page of account ids,
// each with its quotes and comma, plus CapAnchors for the frame.
const pendingHeadsCap = ac.StatusBatch*(36+3) + ac.CapAnchors

var (
	// ErrRequestTooLarge is a body over RequestCap, refused before any I/O.
	ErrRequestTooLarge = errors.New("send: the request is larger than the contract's cap")
	// ErrResponseTooLarge is an answer over its cap; reading stops one byte
	// past it.
	ErrResponseTooLarge = errors.New("send: the response is larger than the contract's cap")
	// ErrNotLeader is a node's 503 not_leader.
	ErrNotLeader = errors.New("send: the node is not the leader")
	// ErrNoAuthority is a call that tried every node once and none answered.
	ErrNoAuthority = errors.New("send: no authority node answered")
	// ErrCertificate is a peer certificate that did not verify. The x509
	// error's own text, which carries names from the presented certificate,
	// is dropped.
	ErrCertificate = errors.New("send: the authority certificate did not verify")

	errAccountID = errors.New("send: the account id is not a canonical UUID")
	errEndpoint  = errors.New("send: unknown endpoint")
	errLane      = errors.New("send: unknown lane")
	errNoPoints  = errors.New("send: no authority TLS points")
	errSwitched  = errors.New("send: the node switched protocols")
)

// StatusError is a read answered with a status other than 200, or a relayed
// cancel's answer that a repeat may change. Code is the error envelope's code,
// an enum value and never free text, or "unreadable", as it always is for a
// cancel.
type StatusError struct {
	Status int
	Code   string
}

func (e *StatusError) Error() string { return fmt.Sprintf("the read answered %d %s", e.Status, e.Code) }

// Down reports a read's error that is likely the authority's and not one
// account's: no node answered, or the answer was a 503.
func Down(err error) bool {
	var answered *StatusError
	return errors.Is(err, ErrNoAuthority) ||
		(errors.As(err, &answered) && answered.Status == http.StatusServiceUnavailable)
}

// lane is the slots that bound the calls in flight on one share of the
// connections. The slots live on the Client, not on a generation, so a repin
// hands out no fresh reservation.
type lane struct {
	id    Lane
	slots chan struct{}
	// attempt bounds one request to one node; attemptTimeout outside tests.
	attempt time.Duration
}

// generation is one set of authority TLS points and the pools built for it, one
// a lane. It never changes once built: Repin builds a new one and swaps it in.
type generation struct {
	pools  map[Lane]*http.Client
	points [][]byte // sorted, without duplicates, owned by the generation
}

// retired is a generation Repin replaced, and when.
type retired struct {
	gen *generation
	at  time.Time
}

// Client is the transport. It is safe for concurrent use.
type Client struct {
	urls   []string
	leader atomic.Int64 // index into urls of the node that last answered as leader
	lanes  map[Lane]*lane
	cert   tls.Certificate // minted by New; every generation presents it
	gen    atomic.Pointer[generation]

	mu      sync.Mutex // serializes Repin and CloseRetired, and guards retired
	retired []retired
	now     func() time.Time
}

// New builds a Client for urls, each "https://host[:port]" as
// authorityclient's loader checked it. The client certificate is minted from
// cpTLSKey with the ClientAuth EKU, and the authority must present a leaf
// whose key is one of authorityPoints. New opens no connection.
func New(urls []string, cpTLSKey *ecdsa.PrivateKey, authorityPoints [][]byte) (*Client, error) {
	if len(urls) == 0 || len(urls) > MaxNodes {
		return nil, fmt.Errorf("send: need 1 to %d authority URLs", MaxNodes)
	}
	cert, err := tlspin.Mint(cpTLSKey, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return nil, err
	}
	c := &Client{urls: slices.Clone(urls), lanes: map[Lane]*lane{}, cert: cert, now: time.Now}
	for ln, slots := range laneSlots {
		c.lanes[ln] = &lane{id: ln, slots: make(chan struct{}, slots), attempt: attemptTimeout}
	}
	g, err := c.newGeneration(pointSet(authorityPoints))
	if err != nil {
		return nil, fmt.Errorf("send: the authority TLS points: %w", err)
	}
	c.gen.Store(g)
	return c, nil
}

// Repin makes authorityPoints the points every call that starts from now on
// pins. It builds a new generation of every pool from the certificate New
// minted, swaps it in, and closes the old generation's idle connections. A
// call already walking keeps the generation it started with, so it finishes
// on the points it started with. The same set, in any order, changes nothing.
// An empty or malformed set is refused, and the old generation stays.
func (c *Client) Repin(authorityPoints [][]byte) error {
	if len(authorityPoints) == 0 {
		return errNoPoints
	}
	pts := pointSet(authorityPoints)
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.gen.Load()
	if slices.EqualFunc(old.points, pts, bytes.Equal) {
		return nil
	}
	g, err := c.newGeneration(pts)
	if err != nil {
		return fmt.Errorf("send: the authority TLS points: %w", err)
	}
	c.gen.Store(g)
	old.closeIdle()
	c.retired = append(c.retired, retired{gen: old, at: c.now()})
	return nil
}

// CloseRetired closes the idle connections of every generation Repin
// replaced, and forgets each one replaced more than WalkTimeout ago, the
// longest a walk that loaded it can still run. A connection that a late walk
// returned to an old pool is closed here or by its idle timeout.
func (c *Client) CloseRetired() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	kept := c.retired[:0]
	for _, r := range c.retired {
		r.gen.closeIdle()
		if now.Sub(r.at) <= WalkTimeout {
			kept = append(kept, r)
		}
	}
	clear(c.retired[len(kept):])
	c.retired = kept
}

// pointSet is a sorted copy of points without duplicates, so two sets compare
// by their bytes and a caller's later change to its slice changes nothing.
func pointSet(points [][]byte) [][]byte {
	out := make([][]byte, 0, len(points))
	for _, p := range points {
		out = append(out, bytes.Clone(p))
	}
	slices.SortFunc(out, bytes.Compare)
	return slices.CompactFunc(out, bytes.Equal)
}

// newGeneration builds every lane's pool for pts, which pointSet made.
func (c *Client) newGeneration(pts [][]byte) (*generation, error) {
	tc, err := tlspin.ClientConfig(c.cert, pts)
	if err != nil {
		return nil, err
	}
	g := &generation{pools: map[Lane]*http.Client{}, points: pts}
	for ln, slots := range laneSlots {
		g.pools[ln] = newHTTPClient(tc, slots)
	}
	return g, nil
}

func (g *generation) closeIdle() {
	for _, hc := range g.pools {
		hc.CloseIdleConnections()
	}
}

// newHTTPClient is a pool of at most slots connections per node. HTTP/1.1
// only: TLSNextProto is empty and not nil, and ForceAttemptHTTP2 is false.
// Proxy is nil, so no proxy is used whatever the environment says;
// compression is off, so a body is read as sent; and redirects are returned,
// never followed.
func newHTTPClient(tc *tls.Config, slots int) *http.Client {
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: dialTimeout}).DialContext,
		TLSClientConfig:     tc.Clone(),
		TLSHandshakeTimeout: handshakeTimeout,
		// ResponseHeaderTimeout backs up once's per-attempt deadline.
		ResponseHeaderTimeout: attemptTimeout,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		ForceAttemptHTTP2:     false,
		DisableCompression:    true,
		MaxConnsPerHost:       slots,
		MaxIdleConnsPerHost:   slots,
		IdleConnTimeout:       idleTimeout,
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// acquire takes one of the lane's slots, or gives up with ctx.
func (l *lane) acquire(ctx context.Context) (release func(), err error) {
	select {
	case l.slots <- struct{}{}:
		return func() { <-l.slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// lane is the lane ln names.
func (c *Client) lane(ln Lane) (*lane, error) {
	if l := c.lanes[ln]; l != nil {
		return l, nil
	}
	return nil, errLane
}

// Post sends body to ep on ln's lane and returns the status and body of the
// first node that answers other than 503 not_leader. A body over RequestCap
// is refused before any I/O; an answer over ResponseCap is an error. The
// caller's ctx bounds the whole call, the walk included.
func (c *Client) Post(ctx context.Context, ln Lane, ep Endpoint, body []byte) (status int, respBody []byte, err error) {
	if ep != EndpointTransactions && ep != EndpointDeviceTransactions {
		return 0, nil, errEndpoint
	}
	if len(body) > RequestCapFor(ep) {
		return 0, nil, ErrRequestTooLarge
	}
	l, err := c.lane(ln)
	if err != nil {
		return 0, nil, err
	}
	idx, status, respBody, err := c.walk(ctx, l, ResponseCap, func(base string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+string(ep), bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, err
	})
	if err != nil {
		return 0, nil, err
	}
	c.leader.Store(int64(idx))
	return status, respBody, nil
}

// Signer is one read of GET /v1/signer on the main lane, decoded. Every node
// answers it, so the walk moves only past a node that cannot be reached, and
// the leader cache moves only to a node that reports itself leader.
func (c *Client) Signer(ctx context.Context) (ac.Signer, error) {
	idx, body, err := c.get(ctx, c.lanes[LaneMain], signerPath, signerCap)
	if err != nil {
		return ac.Signer{}, err
	}
	s, err := ac.DecodeSigner(body)
	if err != nil {
		return ac.Signer{}, fmt.Errorf("send: authority URL %d: the signer: %w", idx+1, err)
	}
	if s.Role == "leader" {
		c.leader.Store(int64(idx))
	}
	return s, nil
}

// Head is one read of GET /v1/accounts/{id}/head on ln's lane, decoded and not
// verified. Only the leader answers it, so the walk moves past a
// standby and the leader cache moves to the node that answered. An accountID
// that is not a canonical lowercase UUID is refused before any I/O.
func (c *Client) Head(ctx context.Context, ln Lane, accountID string) (ac.Head, error) {
	l, err := c.lane(ln)
	if err != nil {
		return ac.Head{}, err
	}
	if !canonicalID(accountID) {
		return ac.Head{}, errAccountID
	}
	return leaderRead(ctx, c, l, "/v1/accounts/"+accountID+"/head", headCap, ac.DecodeHead)
}

// History is one page of GET /v1/accounts/{id}/history on ln's lane: at most
// ac.HistoryPage published bundles after afterSeq, decoded and not verified.
// It is otherwise as Head. An answer that names another account is malformed.
func (c *Client) History(ctx context.Context, ln Lane, accountID string, afterSeq uint64) (ac.History, error) {
	l, err := c.lane(ln)
	if err != nil {
		return ac.History{}, err
	}
	if !canonicalID(accountID) {
		return ac.History{}, errAccountID
	}
	path := "/v1/accounts/" + accountID + "/history?after_seq=" + strconv.FormatUint(afterSeq, 10)
	h, err := leaderRead(ctx, c, l, path, historyCap, ac.DecodeHistory)
	if err == nil && h.AccountID != accountID {
		return ac.History{}, fmt.Errorf("send: the history names another account: %w", ac.ErrMalformed)
	}
	return h, err
}

// PendingHeads is one page of GET /v1/pending-heads on the main lane: the
// accounts after after, or from the first when after is "", whose head the
// authority says is pending or disputed. The answer is unsigned. It is
// otherwise as Head.
func (c *Client) PendingHeads(ctx context.Context, after string) (ac.PendingHeads, error) {
	if after != "" && !canonicalID(after) {
		return ac.PendingHeads{}, errAccountID
	}
	return leaderRead(ctx, c, c.lanes[LaneMain], "/v1/pending-heads?after="+after, pendingHeadsCap, ac.DecodePendingHeads)
}

func canonicalID(id string) bool {
	u, err := uuid.Parse(id)
	return err == nil && u.String() == id
}

// leaderRead reads path on l and decodes the answer. Only the leader answers
// these reads, so the leader cache moves to the node that did.
func leaderRead[T any](ctx context.Context, c *Client, l *lane, path string, limit int, decode func([]byte) (T, error)) (T, error) {
	var none T
	idx, body, err := c.get(ctx, l, path, limit)
	if err != nil {
		return none, err
	}
	m, err := decode(body)
	if err != nil {
		return none, fmt.Errorf("send: authority URL %d: the answer: %w", idx+1, err)
	}
	c.leader.Store(int64(idx))
	return m, nil
}

// get reads path on l, its answer up to limit, and returns the body of a 200
// with its node's index. Any other status is a *StatusError.
func (c *Client) get(ctx context.Context, l *lane, path string, limit int) (int, []byte, error) {
	idx, status, body, err := c.walk(ctx, l, limit, func(base string) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	})
	if err != nil {
		return 0, nil, err
	}
	if status != http.StatusOK {
		code := "unreadable"
		if e, derr := ac.DecodeErrorEnvelope(body); derr == nil {
			code = e.Code
		}
		return 0, nil, fmt.Errorf("send: authority URL %d: %w", idx+1, &StatusError{Status: status, Code: code})
	}
	return idx, body, nil
}

// walk holds one of l's slots and tries each node at most once, starting at
// the cached leader. It moves on after a node that could not be reached or
// that answered 503 not_leader, and returns the first other answer with its
// node's index. A cancelled ctx or an oversize answer ends the walk. A node
// that timed out or dropped the connection may still have committed the
// request; the next node is sent the same bytes under the same request id, so
// it answers not_leader or with the committed outcome.
//
// The walk loads one generation once it holds its slot and keeps it to the
// end, so a Repin during the walk changes only the calls that start after it.
func (c *Client) walk(ctx context.Context, l *lane, limit int, newReq func(base string) (*http.Request, error)) (idx, status int, body []byte, err error) {
	release, err := l.acquire(ctx)
	if err != nil {
		return 0, 0, nil, err
	}
	defer release()
	hc := c.gen.Load().pools[l.id]
	start := int(c.leader.Load())
	var last error
	// certFailed is a node that failed its certificate check. The final
	// error says so even when a later node failed another way, so a caller
	// can tell that its points may be out of date.
	certFailed := false
	for i := range c.urls {
		idx = (start + i) % len(c.urls)
		status, body, err = l.once(ctx, hc, newReq, c.urls[idx], limit)
		switch {
		case err != nil && ctx.Err() != nil:
			// The caller gave up. An answer already read in full is still
			// returned: only a failed attempt is blamed on the cancel.
			return 0, 0, nil, ctx.Err()
		case errors.Is(err, ErrResponseTooLarge):
			return 0, 0, nil, fmt.Errorf("authority URL %d: %w", idx+1, err)
		case err != nil:
			last = fmt.Errorf("authority URL %d: %w", idx+1, err)
			certFailed = certFailed || errors.Is(err, ErrCertificate)
		case notLeader(status, body):
			last = fmt.Errorf("authority URL %d: %w", idx+1, ErrNotLeader)
		default:
			return idx, status, body, nil
		}
	}
	if certFailed && !errors.Is(last, ErrCertificate) {
		return 0, 0, nil, fmt.Errorf("%w: %w: %w", ErrNoAuthority, ErrCertificate, last)
	}
	return 0, 0, nil, fmt.Errorf("%w: %w", ErrNoAuthority, last)
}

// once is one request to one node, its answer read up to limit, within
// attemptTimeout. An attempt that runs out of time while ctx is still live is
// an error like an unreachable node, so walk moves on to the next one.
func (l *lane) once(ctx context.Context, hc *http.Client, newReq func(base string) (*http.Request, error), base string, limit int) (int, []byte, error) {
	req, err := newReq(base)
	if err != nil {
		return 0, nil, errors.New("send: the request could not be built")
	}
	actx, cancel := context.WithTimeout(ctx, l.attempt)
	defer cancel()
	resp, err := hc.Do(req.WithContext(actx))
	if err != nil {
		return 0, nil, quiet(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// net/http hands a switched connection to its caller, so no context
		// and no timeout would end a read of this body. The authority never
		// sends a 101.
		return 0, nil, errSwitched
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return 0, nil, quiet(err)
	}
	if len(b) > limit {
		return 0, nil, ErrResponseTooLarge
	}
	return resp.StatusCode, b, nil
}

// notLeader is the authority's standby answer exactly: 503 with the `error`
// envelope whose code is not_leader.
func notLeader(status int, body []byte) bool {
	if status != http.StatusServiceUnavailable {
		return false
	}
	e, err := ac.DecodeErrorEnvelope(body)
	return err == nil && e.Code == string(ac.ErrorNotLeader)
}

// quiet drops the URL and the addresses net/http and net put in an error's
// text, keeping its cause for errors.Is: an error names the node by its
// position in the list, never by its address.
func quiet(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if certificateError(err) {
		return certError{cause: err}
	}
	// A DNS error's text names the looked-up host and the resolver.
	var de *net.DNSError
	if errors.As(err, &de) {
		return dnsError{cause: err}
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Err != nil {
		return fmt.Errorf("%s: %w", oe.Op, oe.Err)
	}
	return err
}

// certError reads as ErrCertificate and keeps its cause for errors.Is and
// errors.As, so a caller can still tell why without the peer's text being
// printed by default.
type certError struct{ cause error }

func (e certError) Error() string   { return ErrCertificate.Error() }
func (e certError) Unwrap() []error { return []error{ErrCertificate, e.cause} }

// dnsError reads as a fixed string and keeps its cause for errors.As.
type dnsError struct{ cause error }

func (e dnsError) Error() string { return "send: the authority name did not resolve" }
func (e dnsError) Unwrap() error { return e.cause }

// certificateError reports a verification failure whose text the peer chose:
// x509's errors name the presented certificate's subjects and SANs. tlspin's
// Reason values are fixed strings and pass through.
func certificateError(err error) bool {
	var (
		ve *tls.CertificateVerificationError
		he x509.HostnameError
		ue x509.UnknownAuthorityError
		ie x509.CertificateInvalidError
	)
	return errors.As(err, &ve) || errors.As(err, &he) || errors.As(err, &ue) || errors.As(err, &ie)
}
