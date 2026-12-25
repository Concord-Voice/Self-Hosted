// Package authorityrelay accepts a cancel of a pending root-key change from a
// client that may be signed out, and forwards it to the account authority.
//
// Anyone may call it. So it answers every body the same way before it looks at
// it, and it drops what it refuses without a trace: a line or an event could
// show which accounts have a pending change. This server signs and sends only
// what the current root of a verified pending or disputed head has signed.
//
// It has no database, so one that is down or hostile cannot stop a cancel. The
// outbox row is written after the send, through a function it is given.
package authorityrelay

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/send"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authorityclient/sign/relaysign"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// The bounds (spec § 7).
const (
	maxBody      = 8 << 10 // the largest valid relay is about 4.4 KB
	maxQueued    = 64
	workers      = 64
	maxReading   = workers / 2 // workers that may wait for a live read at once
	maxRecording = workers / 4 // workers that may wait for the database at once
	accountLimit = 30          // cancels an account signs a minute

	limitTimeout  = 2 * time.Second
	sendTimeout   = 30 * time.Second // all attempts of one cancel
	recordTimeout = 5 * time.Second
)

// pauses are the waits between the attempts of one send.
var pauses = [...]time.Duration{time.Second, 3 * time.Second}

// The classes given to Config.Failed. Each says that some authentic cancel met
// a fault, except classPanic, which is a bug that any body may have reached.
const (
	classLimit  = "authority_relay_limit"
	classSign   = "authority_relay_sign"
	classSend   = "authority_relay_send"
	classRecord = "authority_relay_record"
	classPanic  = "authority_relay_panic"
)

// HeadSource is the head monitor as the relay sees it. A nil head means that no
// verified pending or disputed head is known. Heads are shared: read only.
type HeadSource interface {
	// Cached answers from memory. ask is true when memory cannot answer.
	Cached(accountID string) (head *ac.Result, ask bool)
	// Read is one bounded live read.
	Read(ctx context.Context, accountID string) *ac.Result
}

// Config is what a Relay needs. Every field is required.
type Config struct {
	Live  *authorityclient.Live
	Heads HeadSource
	// Post sends a signed cancel on the connection reserved for it.
	Post func(ctx context.Context, body []byte) (status int, err error)
	// Record stores a sent cancel, for the outbox worker to repeat.
	Record func(ctx context.Context, body []byte) error
	Redis  redis.Cmdable
	// Failed reports a fault by class. The text of err is not for a log line.
	Failed func(class string, err error)
}

// job is one body and when it was received.
type job struct {
	body []byte
	at   time.Time
}

// Relay is the route's handler and its workers.
type Relay struct {
	cfg       Config
	queue     chan job
	reading   chan struct{} // a slot for each worker that waits for a live read
	recording chan struct{} // a slot for each worker that waits for the database
	marks     sync.Map      // the accounts whose cancel is being sent
	decoy     []byte        // a root that signs nothing (authentic)
}

// New builds a Relay. It handles nothing until Run.
func New(c Config) (*Relay, error) {
	if c.Live == nil || c.Heads == nil || c.Post == nil || c.Record == nil || c.Redis == nil || c.Failed == nil {
		return nil, errors.New("authorityrelay: the configuration is incomplete")
	}
	decoy, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Relay{cfg: c, queue: make(chan job, maxQueued), reading: make(chan struct{}, maxReading),
		recording: make(chan struct{}, maxRecording), decoy: decoy.PublicKey().Bytes()}, nil
}

// ServeHTTP queues the body and answers 202. The answer comes first and is
// always the same, because a later or another one would tell a stranger that
// the account has a pending change. The client repeats its cancel, which also
// repairs a full queue.
func (r *Relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	if err == nil && len(body) <= maxBody {
		select {
		case r.queue <- job{body: body, at: time.Now()}:
		default:
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusAccepted)
	_, _ = io.WriteString(w, `{"status":"accepted"}`)
}

// Run handles the queue until ctx ends, and returns when every worker stopped.
func (r *Relay) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for ctx.Err() == nil {
				select {
				case <-ctx.Done():
				case j := <-r.queue:
					r.relay(ctx, j)
				}
			}
		})
	}
	wg.Wait()
}

// relay checks, signs, sends and records one body. The body is a stranger's and
// no HTTP recovery covers a worker, so a panic ends the job and not the server.
func (r *Relay) relay(ctx context.Context, j job) {
	defer func() {
		if recover() != nil {
			r.cfg.Failed(classPanic, errors.New("authorityrelay: a worker panicked"))
		}
	}()
	rel, err := ac.CheckRelay(j.body)
	if err != nil || len(rel.SigCurrentRoot) == 0 {
		return
	}
	in, err := ac.DecodeIntent(rel.Intent)
	// The authority would record its refusal of a cancel that is expired, or
	// expires too late, as the final answer for the request id: also for a stored
	// copy that was in time, and for a repeat that will be.
	now := uint64(max(j.at.UnixMilli(), 0))
	if err != nil || in.ExpiresAtMs <= now || in.ExpiresAtMs > now+ac.IntentWindowMs || !r.authentic(ctx, in, rel) {
		return
	}
	signed := r.forward(ctx, in.AccountID, j)
	if signed == nil || ctx.Err() != nil {
		return
	}
	// A database that hangs can outlast the time limit, so it never holds every
	// worker.
	select {
	case r.recording <- struct{}{}:
		defer func() { <-r.recording }()
	default:
		r.failed(ctx, classRecord, errors.New("authorityrelay: too many cancels wait for the database"))
		return
	}
	rctx, cancel := context.WithTimeout(ctx, recordTimeout)
	defer cancel()
	if err := r.cfg.Record(rctx, signed); err != nil {
		r.failed(ctx, classRecord, err)
	}
}

// authentic reports whether the current root of the account's pending or
// disputed head signed rel for that head. The signature is checked here, before
// the account's mark and limit are touched: else a stranger could use them up.
// It is checked for every head and for none, because the time it takes would
// show who has a pending change.
func (r *Relay) authentic(ctx context.Context, in ac.Intent, rel ac.Relay) bool {
	head, ask := r.cfg.Heads.Cached(in.AccountID)
	if (head != nil || ask) && !names(in, head) { // the head may have moved
		head = r.read(ctx, in.AccountID)
	}
	root, ok := r.decoy, names(in, head) && cancels(in, head)
	if ok {
		root = head.ActiveRoot
	}
	return ac.VerifyP384(root, ac.Sig{Role: ac.RoleCurrentRoot, Digest: ac.Digest(rel.Intent)}.Encode(), rel.SigCurrentRoot) && ok
}

// read is one live read, or nil when enough workers wait for one already. A
// stranger can cause these reads, so they never hold every worker: a cancel of
// a head in memory needs none and still gets through.
func (r *Relay) read(ctx context.Context, accountID string) *ac.Result {
	select {
	case r.reading <- struct{}{}:
		defer func() { <-r.reading }()
		return r.cfg.Heads.Read(ctx, accountID)
	default:
		return nil
	}
}

// names reports whether in cancels head.
func names(in ac.Intent, head *ac.Result) bool {
	return head != nil && bytes.Equal(in.ExpectedHeadDigest, ac.EntryDigest(head.Encode()))
}

// cancels reports whether the authority can accept in for head, which it names.
// A holder of the root could sign cancels that it must refuse, and so use up
// the account's limit without cancelling. A root cannot cancel a recovery.
func cancels(in ac.Intent, head *ac.Result) bool {
	return head.Op != ac.OpRecover && head.RootRevoked == 0 && in.RealmID == head.RealmID &&
		in.ExpectedSeq == head.Seq && in.ExpectedRecoveryGen == head.RecoveryGen &&
		bytes.Equal(in.PredecessorRootDigest, ac.KeyDigest(head.ActiveRoot)) &&
		ac.IntentForOp(in, ac.ActorUser, false, true) == ""
}

// forward signs j's cancel and sends it, one at a time for an account, and
// returns the signed bytes to store, or nil when there are none.
func (r *Relay) forward(ctx context.Context, accountID string, j job) []byte {
	if _, busy := r.marks.LoadOrStore(accountID, nil); busy {
		return nil
	}
	defer r.marks.Delete(accountID)
	if r.count(ctx, accountID, 1) > accountLimit {
		return nil
	}
	signed, err := relaysign.RelayCancelSign(r.cfg.Live, j.body, j.at)
	if err != nil {
		r.failed(ctx, classSign, err)
		return nil
	}
	switch status, err := r.send(ctx, signed); {
	case err != nil:
		r.failed(ctx, classSend, err)
	case status == http.StatusConflict:
		// The request id was used before. Only the root's holder can sign that,
		// and it must not use up the owner's cancels. A stored copy would only
		// get the same answer.
		r.count(ctx, accountID, -1)
		return nil
	}
	return signed
}

// count adds by to the cancels of the account in this minute and returns their
// number. Without Redis it is 0, which admits: the signature is the gate.
func (r *Relay) count(ctx context.Context, accountID string, by int64) int64 {
	lctx, cancel := context.WithTimeout(ctx, limitTimeout)
	defer cancel()
	var n *redis.IntCmd
	_, err := r.cfg.Redis.TxPipelined(lctx, func(p redis.Pipeliner) error {
		key := "ratelimit:authority-relay:" + accountID
		n = p.IncrBy(lctx, key, by)
		p.ExpireNX(lctx, key, time.Minute)
		return nil
	})
	if err != nil {
		r.failed(ctx, classLimit, err)
		return 0
	}
	return n.Val()
}

// send posts signed until the authority gives an answer that a repeat cannot
// change, and returns its status, or the last attempt's error when none did.
func (r *Relay) send(ctx context.Context, signed []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	for attempt := 0; ; attempt++ {
		status, err := r.cfg.Post(ctx, signed)
		if err == nil {
			switch status {
			case http.StatusOK, http.StatusBadRequest, http.StatusConflict:
				return status, nil
			}
			err = &send.StatusError{Status: status, Code: "unreadable"}
		}
		if attempt == len(pauses) {
			return 0, err
		}
		select {
		case <-ctx.Done():
			return 0, err
		case <-time.After(pauses[attempt]):
		}
	}
}

// failed reports a fault, except one that the server's stop caused.
func (r *Relay) failed(ctx context.Context, class string, err error) {
	if ctx.Err() == nil {
		r.cfg.Failed(class, err)
	}
}
