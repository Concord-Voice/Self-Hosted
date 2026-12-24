// Package websocket provides WebSocket connection handling for real-time messaging.
package websocket

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/ingressbudget"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

const (
	// Time allowed to write a message to the peer
	writeWait = 10 * time.Second

	// Time allowed to read the next pong message from the peer
	pongWait = 60 * time.Second

	// Send pings to peer with this period (must be less than pongWait)
	pingPeriod = (pongWait * 9) / 10

	// Maximum message size allowed from peer
	maxMessageSize = 512 * 1024 // 512 KB
)

const (
	// Token bucket rate limit for chat messages per client.
	rateLimitBurst    = 10 // max burst
	rateLimitPerSec   = 5  // sustained rate (tokens per second)
	rateLimitInterval = time.Second / time.Duration(rateLimitPerSec)

	// Pace application frames separately so subscription replay keeps its order and chat quota.
	applicationFrameBurst    = rateLimitBurst
	applicationFrameInterval = 50 * time.Millisecond

	// Reconnect replacement work is bounded independently of the socket queue.
	// One slot is reserved for presence_snapshot; the rest cover Custom Status
	// replay plus base/Rich Presence deltas that arrive while it is rebuilt.
	clientBootstrapFrameLimit         = 256
	clientBootstrapBufferedFrameLimit = clientBootstrapFrameLimit - 1

	// voiceBootstrapFrameLimit bounds live voice deltas buffered per client while
	// voice_roster_snapshot and the initial RBAC-filtered server_voice_counts are
	// assembled. Independent of clientBootstrapFrameLimit so voice churn can never
	// fail the privacy-critical presence replacement bootstrap.
	voiceBootstrapFrameLimit = 256
)

var (
	errClientBootstrapInactive           = errors.New("client bootstrap is not active")
	errClientBootstrapCanceled           = errors.New("client bootstrap is canceled")
	errClientBootstrapOverflow           = errors.New("client bootstrap frame limit exceeded")
	errClientBootstrapPublicationMissing = errors.New("client bootstrap snapshot was not published")
)

type bootstrapBufferOutcome uint8

const (
	bootstrapBufferInactive bootstrapBufferOutcome = iota
	bootstrapBufferEnqueued
	bootstrapBufferOverflow
	bootstrapBufferCanceled
)

type voiceBootstrapBufferOutcome uint8

const (
	voiceBootstrapBufferInactive voiceBootstrapBufferOutcome = iota
	voiceBootstrapBufferEnqueued
	voiceBootstrapBufferCanceled
)

type dmMessageDeliveryEnqueueOutcome uint8

const (
	dmMessageDeliveryEnqueueDelivered dmMessageDeliveryEnqueueOutcome = iota
	dmMessageDeliveryEnqueueBusy
	dmMessageDeliveryEnqueueFailed
)

// Client represents a single WebSocket connection
type Client struct {
	// Unique client ID
	ID uuid.UUID

	// User ID from JWT token
	UserID uuid.UUID

	// presenceDispatchSeq is this client's REGISTRATION FRONTIER: the value of
	// Hub.presenceGenCounter at the moment the client was published into the hub
	// maps. A base-presence delta whose generation is at or below it was
	// dispatched before this client existed, so its content is already carried by
	// the bootstrap snapshot and delivering it would be an out-of-order write on
	// top of that snapshot.
	//
	// Written once, on the Run goroutine under Hub.mu, before publication; read
	// under Hub.mu.RLock in enqueuePresenceForAudience. Never mutated after.
	presenceDispatchSeq uint64

	// EXACTLY ONE of presenceSnapshotOmitted / presenceSnapshotCovered is populated
	// after publication, selected by whether the seed was truncated. Two sets rather
	// than one because the complement is only meaningful when the candidate list IS
	// the connected set: above presenceSnapshotConnectedLimit it is not, and a
	// sender dropped BY truncation never appears in the candidates to be subtracted
	// from — so a complement alone silently reports them covered. That is the >512
	// defect this field was introduced to fix, reintroduced by inverting it.
	//
	// Both exist because capturePresenceSnapshotSeed stops at
	// presenceSnapshotConnectedLimit (512) and omits the remainder fail-closed.
	// Without coverage the registration frontier would drop an omitted sender's
	// in-flight delta too, leaving the viewer rendering that friend offline until
	// some later transition — trading an ordering defect for a delivery one at
	// exactly the scale where it is hardest to notice.
	//
	// presenceSnapshotOmitted is the COMPLEMENT: senders that were snapshot
	// candidates but did NOT reach the published snapshot, whether dropped by
	// truncation at presenceSnapshotConnectedLimit or by authorization.
	//
	// Storing the complement rather than the coverage set is what keeps the common
	// case free. On an ordinary hub every candidate is published, so this is EMPTY
	// and stays nil. Retaining the coverage set instead allocated up to 512 UUIDs
	// per socket for its whole lifetime — O(N^2) aggregate — which is what the
	// round-3 fix accidentally introduced.
	//
	// Guarded by bootstrapMu. Nil until the snapshot is published, and nil
	// thereafter whenever nothing was omitted. Used only when NOT truncated.
	presenceSnapshotOmitted map[uuid.UUID]struct{}

	// presenceSnapshotCovered is the PUBLISHED set, populated only when the seed was
	// truncated — where the complement cannot be computed. Bounded by
	// presenceSnapshotConnectedLimit, and allocated only on a hub above it.
	// Guarded by bootstrapMu.
	presenceSnapshotCovered map[uuid.UUID]struct{}

	// presenceSnapshotPublished distinguishes "nothing omitted" from "no snapshot
	// yet", which two nil maps cannot. Guarded by bootstrapMu.
	presenceSnapshotPublished bool

	// Username from database (set at connection time)
	Username string

	// DisplayName from database (set at connection time)
	DisplayName *string

	// AvatarURL from database (set at connection time)
	AvatarURL *string

	// SessionID links this connection to a specific refresh token session
	// (for targeted session revocation). Empty if not provided.
	SessionID              string
	FamilyID               uuid.UUID
	securityTerminal       atomic.Bool
	securityCleanupOnce    sync.Once
	securityCloseConfirmed atomic.Bool // Failed closes remain retryable.
	securityCleanupReady   bool        // Run-owned; async work has joined.

	// CredEpoch is the credential-epoch claim captured at WS auth time (#2201).
	// Every message frame from this socket carries it so a ciphertext write can
	// be fenced against a destructive reset that advanced the epoch after connect.
	CredEpoch string
	// TokenExpiresAt is the socket's authority deadline: the exp of the access
	// token that authenticated it, moved later only by a validated in-band
	// renewal (token_renewal.go). Guarded by deadlineMu once the pumps run; read
	// it through tokenDeadline.
	TokenExpiresAt       time.Time
	deadlineMu           sync.Mutex
	tokenExpiryStopped   bool // guarded by deadlineMu
	tokenExpiryTimer     *time.Timer
	tokenExpiryCloseOnce sync.Once
	unregisterOnce       sync.Once

	// renewAuthority validates in-band token renewals; nil disables them.
	renewAuthority tokenValidator
	// lastRenewalAttempt and lastThrottleLog are read and written only on the
	// read goroutine.
	lastRenewalAttempt time.Time
	lastThrottleLog    time.Time

	// The WebSocket connection
	Conn *websocket.Conn

	// Hub that manages this client
	Hub *Hub

	// Buffered channel of outbound messages
	Send chan []byte

	releaseAdmission func()
	admissionOwners  atomic.Int32
	// activityRichPresenceCapable is declared explicitly on the authenticated
	// WebSocket upgrade. Older desktop builds accept activity-category clear frames
	// but misapply them to Custom Status, so live activity deltas remain disabled
	// until a client opts into the corrected contract.
	activityRichPresenceCapable bool
	// voiceRosterV2Capable is declared explicitly on the authenticated WebSocket
	// upgrade (?voice_roster_v2=1). Legacy clients reject unknown event types or
	// soft_disconnected actions, so v2-only voice frames are gated on this flag.
	voiceRosterV2Capable bool
	// richPresenceDelivered is the activity projection currently queued for this
	// connection. The active-category erasure terminal consults it before naming
	// a sender, so an opted-in client cannot observe clears for state it never
	// received. Direct delivery is serialized by sendMu; bootstrap replacements
	// stage their baseline and ordered live transitions under bootstrapMu, then
	// publish the resulting projection while holding both locks.
	richPresenceDelivered map[richPresenceDeliveryKey]struct{}
	// richPresenceStale holds badges whose clear was dropped by a full queue. No
	// clear is owed for them, but the sender hiding must still take them away.
	// Guarded by sendMu.
	richPresenceStale                map[richPresenceDeliveryKey]struct{}
	bootstrapRichPresenceSnapshot    map[richPresenceDeliveryKey]struct{}
	bootstrapRichPresenceSnapshotSet bool
	bootstrapRichPresenceLive        []richPresenceDeliveryTransition
	// sendMu serializes every production producer. Code that needs both client
	// locks acquires sendMu before bootstrapMu. The reconnect replacement
	// holds it across its full multi-frame flush so unrelated events cannot
	// consume reserved capacity or interleave between snapshot/replay/live.
	sendMu                sync.Mutex
	sendClosed            bool
	outboundWriteInFlight bool // Guarded by sendMu.
	// privacyClearThenClose is a terminal settings-revocation path. The writer
	// owns the socket, so it sends these clear frames ahead of queued ordinary
	// frames and then closes. This prevents a direct Conn.Close from dropping a
	// successful clear before the browser can remove its stale projection.
	privacyClearThenCloseMu        sync.Mutex
	privacyClearThenClose          [][]byte
	privacyClearThenCloseScheduled bool
	privacyClearThenCloseWake      chan struct{}

	// Channels the user is subscribed to
	Channels map[uuid.UUID]bool

	// Rate limiting: token bucket for chat messages
	rateTokens   int
	rateLastFill time.Time

	// asyncWg tracks in-flight async goroutines for this client
	asyncWg sync.WaitGroup

	// asyncCancel cancels the context passed to async registration goroutines
	asyncCancel context.CancelFunc

	// Ingress authority is independent of asynchronous bootstrap work. These
	// fields are initialized before publication and never rebound by renewal.
	ingressCtx    context.Context
	ingressCancel context.CancelFunc

	// Admission scheduling and advisory pacing belong to the read goroutine.
	// Authority and socket write deadlines always use actual time.
	eventAdmissionNow      func() time.Time
	eventAdmissionNewTimer func(time.Duration) eventAdmissionTimer
	eventHeartbeatBudget   *ingressbudget.Bucket
	// An explicit first-use bit also supports a clock starting at the zero instant.
	eventAdvisoryUsed bool
	eventAdvisoryAt   time.Time

	// bootstrapMu orders replacement construction against privacy-critical and
	// base-presence deltas. Delivery takes Hub.mu before this mutex; bootstrap
	// completion/cancellation never takes Hub.mu while holding it.
	bootstrapMu       sync.Mutex
	bootstrapActive   bool
	bootstrapCanceled bool
	bootstrapFailed   bool
	bootstrapReplay   [][]byte
	bootstrapLive     [][]byte

	// voiceBootstrapMu orders voice_roster_snapshot + initial server_voice_counts
	// ahead of live voice deltas (voice_state_update, dm_voice_state_update,
	// server_voice_counts). Completely independent of bootstrapMu /
	// failClientBootstrap. Lock order: sendMu -> voiceBootstrapMu. Never acquires
	// Hub.mu or bootstrapMu while holding voiceBootstrapMu.
	voiceBootstrapMu               sync.Mutex
	voiceBootstrapActive           bool
	voiceBootstrapCanceled         bool
	voiceBootstrapOverflowed       bool
	voiceBootstrapQueue            [][]byte
	voiceBootstrapServers          map[uuid.UUID]struct{}
	voiceBootstrapArmedAuthSnap    voiceAuthRevSnapshot
	hasVoiceBootstrapArmedAuthSnap bool

	// voiceSubGen increments whenever this client's serverSubscriptions set
	// changes (subscribe, unsubscribe, or eviction), fencing off-Run voice-count
	// workers and subscribe catch-ups so superseded results never overwrite or
	// zero out newly subscribed servers.
	voiceSubGen atomic.Uint64
}

// setPresenceSnapshotCoverage records the senders the client's snapshot ACTUALLY
// carried, taken from the finalized, re-authorized content rather than from the
// seed.
//
// The distinction is the whole point. seed.connectedIDs is a pre-authorization
// CANDIDATE list: capturePresenceSnapshotSeed enumerates connected users and
// stops at presenceSnapshotConnectedLimit, and authorizeBasePresenceCandidates
// then removes the ones this viewer may not see. Deriving coverage from the seed
// therefore marks senders as covered that the snapshot dropped — for truncation
// OR for authorization — and the registration frontier would discard their
// in-flight deltas too, leaving the viewer rendering them offline until an
// unrelated transition.
//
// Called on the bootstrap goroutine immediately before the snapshot is published,
// so it is in place before completeClientBootstrap flushes the buffered live
// frames that follow it.
func (c *Client) setPresenceSnapshotCoverage(omitted, covered map[uuid.UUID]struct{}) {
	c.bootstrapMu.Lock()
	defer c.bootstrapMu.Unlock()
	c.presenceSnapshotOmitted = omitted
	c.presenceSnapshotCovered = covered
	c.presenceSnapshotPublished = true
}

// snapshotCovered reports whether this client's snapshot carried senderID.
//
// A nil set — no snapshot published yet — reports TRUE, i.e. the frontier still
// filters. That preserves the ordering guarantee the frontier exists for during
// the bootstrap window; the alternative (fail open) would reopen the very defect
// being fixed for every delta racing the snapshot. It is safe in the direction
// that matters: over-filtering shows a stale-offline peer, never a frame to
// somebody unauthorized.
//
// Takes bootstrapMu, which introduces no new lock-ordering edge:
// enqueuePresenceForAudience already holds Hub.mu.RLock while
// enqueueBasePresence -> bufferBootstrapLive acquires this same mutex.
func (c *Client) snapshotCovered(senderID uuid.UUID) bool {
	c.bootstrapMu.Lock()
	defer c.bootstrapMu.Unlock()
	if !c.presenceSnapshotPublished {
		return true
	}
	if c.presenceSnapshotCovered != nil {
		// Truncated seed: the candidate list is not the connected set, so coverage
		// can only be proven by membership in what was actually published.
		_, covered := c.presenceSnapshotCovered[senderID]
		return covered
	}
	_, omitted := c.presenceSnapshotOmitted[senderID]
	return !omitted
}

func (c *Client) beginBootstrap() {
	c.bootstrapMu.Lock()
	defer c.bootstrapMu.Unlock()
	c.bootstrapActive = true
	c.bootstrapCanceled = false
	c.bootstrapFailed = false
	c.bootstrapReplay = nil
	c.bootstrapLive = nil
	c.bootstrapRichPresenceSnapshot = nil
	c.bootstrapRichPresenceSnapshotSet = false
	c.bootstrapRichPresenceLive = nil
}

func (c *Client) appendBootstrapReplay(data []byte) error {
	c.bootstrapMu.Lock()
	defer c.bootstrapMu.Unlock()
	if c.bootstrapCanceled {
		return errClientBootstrapCanceled
	}
	if !c.bootstrapActive {
		return errClientBootstrapInactive
	}
	if c.bootstrapFailed || len(c.bootstrapReplay)+len(c.bootstrapLive) >= clientBootstrapBufferedFrameLimit {
		c.bootstrapFailed = true
		return errClientBootstrapOverflow
	}
	c.bootstrapReplay = append(c.bootstrapReplay, append([]byte(nil), data...))
	return nil
}

func (c *Client) bufferBootstrapLive(data []byte) bootstrapBufferOutcome {
	return c.bufferBootstrapLiveChecked(context.Background(), data, nil)
}

func (c *Client) bufferBootstrapLiveChecked(ctx context.Context, data []byte, authority *outboundEventAuthority) bootstrapBufferOutcome {
	if c.securityTerminal.Load() {
		return bootstrapBufferCanceled
	}
	c.bootstrapMu.Lock()
	defer c.bootstrapMu.Unlock()
	if !authority.live(ctx, c) {
		return bootstrapBufferCanceled
	}
	if c.bootstrapCanceled {
		return bootstrapBufferCanceled
	}
	if !c.bootstrapActive {
		return bootstrapBufferInactive
	}
	if c.bootstrapFailed || len(c.bootstrapReplay)+len(c.bootstrapLive) >= clientBootstrapBufferedFrameLimit {
		c.bootstrapFailed = true
		return bootstrapBufferOverflow
	}
	c.bootstrapLive = append(c.bootstrapLive, append([]byte(nil), data...))
	return bootstrapBufferEnqueued
}

func (c *Client) cancelBootstrap() {
	c.bootstrapMu.Lock()
	defer c.bootstrapMu.Unlock()
	c.bootstrapActive = false
	c.bootstrapCanceled = true
	c.bootstrapReplay = nil
	c.bootstrapLive = nil
	c.bootstrapRichPresenceSnapshot = nil
	c.bootstrapRichPresenceSnapshotSet = false
	c.bootstrapRichPresenceLive = nil
}

func (c *Client) beginVoiceBootstrap() {
	var armedSnap voiceAuthRevSnapshot
	var hasArmedSnap bool
	if c.Hub != nil {
		armedSnap = c.Hub.captureVoiceAuthRevSnapshot(c.UserID, nil)
		hasArmedSnap = true
	}
	c.voiceBootstrapMu.Lock()
	defer c.voiceBootstrapMu.Unlock()
	c.voiceBootstrapActive = true
	c.voiceBootstrapCanceled = false
	c.voiceBootstrapOverflowed = false
	c.voiceBootstrapQueue = nil
	c.voiceBootstrapServers = nil
	c.voiceBootstrapArmedAuthSnap = armedSnap
	c.hasVoiceBootstrapArmedAuthSnap = hasArmedSnap
}

func (c *Client) cancelVoiceBootstrap() {
	c.voiceBootstrapMu.Lock()
	defer c.voiceBootstrapMu.Unlock()
	c.voiceBootstrapActive = false
	c.voiceBootstrapCanceled = true
	c.voiceBootstrapOverflowed = false
	c.voiceBootstrapQueue = nil
	c.voiceBootstrapServers = nil
	c.hasVoiceBootstrapArmedAuthSnap = false
}

func (c *Client) consumeVoiceBootstrapArmedAuthSnap() (voiceAuthRevSnapshot, bool) {
	c.voiceBootstrapMu.Lock()
	defer c.voiceBootstrapMu.Unlock()
	snap := c.voiceBootstrapArmedAuthSnap
	hasSnap := c.hasVoiceBootstrapArmedAuthSnap
	c.hasVoiceBootstrapArmedAuthSnap = false
	return snap, hasSnap
}

func (c *Client) resetVoiceBootstrapQueue() {
	c.voiceBootstrapMu.Lock()
	defer c.voiceBootstrapMu.Unlock()
	if c.voiceBootstrapActive && !c.voiceBootstrapCanceled {
		c.voiceBootstrapQueue = nil
		c.voiceBootstrapServers = nil
		c.voiceBootstrapOverflowed = false
	}
}

func (c *Client) bufferVoiceBootstrapFrame(serverIDs []uuid.UUID, data []byte) voiceBootstrapBufferOutcome {
	if c.securityTerminal.Load() {
		return voiceBootstrapBufferCanceled
	}
	c.voiceBootstrapMu.Lock()
	defer c.voiceBootstrapMu.Unlock()
	if c.voiceBootstrapCanceled {
		return voiceBootstrapBufferCanceled
	}
	if !c.voiceBootstrapActive {
		return voiceBootstrapBufferInactive
	}
	if c.voiceBootstrapOverflowed || len(c.voiceBootstrapQueue) >= voiceBootstrapFrameLimit {
		c.voiceBootstrapOverflowed = true
		return voiceBootstrapBufferCanceled
	}
	cloned := append([]byte(nil), data...)
	c.voiceBootstrapQueue = append(c.voiceBootstrapQueue, cloned)
	c.recordVoiceBootstrapServersLocked(serverIDs)
	return voiceBootstrapBufferEnqueued
}

func (c *Client) recordVoiceBootstrapServersLocked(serverIDs []uuid.UUID) {
	for _, serverID := range serverIDs {
		if serverID == uuid.Nil {
			continue
		}
		if c.voiceBootstrapServers == nil {
			c.voiceBootstrapServers = make(map[uuid.UUID]struct{})
		}
		c.voiceBootstrapServers[serverID] = struct{}{}
	}
}

// enqueueVoiceOutbound delivers voice_state_update, dm_voice_state_update, and
// server_voice_counts frames, buffering them in voiceBootstrapQueue while this
// client's voice bootstrap snapshot is still being constructed.
func (c *Client) enqueueVoiceOutbound(data []byte) bool {
	return c.enqueueVoiceOutboundForServers(nil, data)
}

func (c *Client) enqueueVoiceOutboundForServer(serverID uuid.UUID, data []byte) bool {
	if serverID == uuid.Nil {
		return c.enqueueVoiceOutboundForServers(nil, data)
	}
	return c.enqueueVoiceOutboundForServers([]uuid.UUID{serverID}, data)
}

func (c *Client) enqueueVoiceOutboundForServers(serverIDs []uuid.UUID, data []byte) bool {
	if c.securityTerminal.Load() {
		return false
	}
	switch c.bufferVoiceBootstrapFrame(serverIDs, data) {
	case voiceBootstrapBufferEnqueued:
		return true
	case voiceBootstrapBufferCanceled:
		return false
	case voiceBootstrapBufferInactive:
	}
	return c.enqueueOutbound(data)
}

// completeVoiceBootstrap atomically enqueues the initial voice_roster_snapshot
// (when non-nil), the initial RBAC-filtered server_voice_counts (when non-nil),
// and all buffered live voice deltas in strict FIFO order, then disarms
// voiceBootstrapActive. Holding sendMu across the flush guarantees no
// concurrent post-bootstrap producer can overtake the snapshot or queued deltas.
// Fails closed by canceling voice bootstrap and disconnecting the client when
// the voice bootstrap queue overflowed or c.Send lacks headroom for all frames.
func (c *Client) completeVoiceBootstrap(ctx context.Context, snapshotFrame, countsFrame []byte) bool {
	delivered, _ := c.completeVoiceBootstrapWithAuth(ctx, snapshotFrame, countsFrame, nil)
	return delivered
}

func (c *Client) completeVoiceBootstrapWithAuth(
	ctx context.Context,
	snapshotFrame, countsFrame []byte,
	checkAuth func(bufferedServers []uuid.UUID) bool,
) (delivered bool, authMismatch bool) {
	if c.securityTerminal.Load() {
		c.cancelVoiceBootstrap()
		return false, false
	}
	c.sendMu.Lock()
	c.bootstrapMu.Lock()
	bootstrapCanceled := c.bootstrapCanceled
	c.bootstrapMu.Unlock()

	c.voiceBootstrapMu.Lock()
	if bootstrapCanceled || c.voiceBootstrapCanceled ||
		c.securityTerminal.Load() || c.sendClosed || c.Send == nil {
		c.voiceBootstrapActive = false
		c.voiceBootstrapQueue = nil
		c.voiceBootstrapServers = nil
		c.hasVoiceBootstrapArmedAuthSnap = false
		c.voiceBootstrapMu.Unlock()
		c.sendMu.Unlock()
		return false, false
	}
	if ctx != nil && ctx.Err() != nil {
		c.failVoiceBootstrapFlushLocked()
		return false, false
	}
	if checkAuth != nil && !checkAuth(c.bufferedVoiceBootstrapServersLocked()) {
		// Discard pre-revocation buffered deltas before returning so a retry
		// cannot flush frames authorized before the revocation completed.
		c.voiceBootstrapQueue = nil
		c.voiceBootstrapServers = nil
		c.voiceBootstrapOverflowed = false
		c.voiceBootstrapMu.Unlock()
		c.sendMu.Unlock()
		return false, true
	}

	totalFrames := len(c.voiceBootstrapQueue)
	if snapshotFrame != nil {
		totalFrames++
	}
	if countsFrame != nil {
		totalFrames++
	}
	if c.voiceBootstrapOverflowed || cap(c.Send)-len(c.Send) < totalFrames {
		c.failVoiceBootstrapFlushLocked()
		return false, false
	}

	if !c.flushVoiceBootstrapFramesLocked(snapshotFrame, countsFrame) {
		c.failVoiceBootstrapFlushLocked()
		return false, false
	}
	c.voiceBootstrapActive = false
	c.voiceBootstrapOverflowed = false
	c.voiceBootstrapQueue = nil
	c.voiceBootstrapServers = nil
	c.hasVoiceBootstrapArmedAuthSnap = false
	c.voiceBootstrapMu.Unlock()
	c.sendMu.Unlock()
	return true, false
}

func (c *Client) bufferedVoiceBootstrapServersLocked() []uuid.UUID {
	if len(c.voiceBootstrapServers) == 0 {
		return nil
	}
	servers := make([]uuid.UUID, 0, len(c.voiceBootstrapServers))
	for serverID := range c.voiceBootstrapServers {
		servers = append(servers, serverID)
	}
	return servers
}

func (c *Client) flushVoiceBootstrapFramesLocked(snapshotFrame, countsFrame []byte) bool {
	if snapshotFrame != nil && !enqueueBootstrapFrame(c.Send, snapshotFrame) {
		return false
	}
	if countsFrame != nil && !enqueueBootstrapFrame(c.Send, countsFrame) {
		return false
	}
	for _, frame := range c.voiceBootstrapQueue {
		if !enqueueBootstrapFrame(c.Send, frame) {
			return false
		}
	}
	return true
}

// failVoiceBootstrapAndDisconnect cancels voice bootstrap and disconnects a
// still-connected client when voice bootstrap fails (for example, deadline
// exceeded during SQL/RBAC queries) so the client cleanly reconnects instead
// of remaining alive with voiceBootstrapCanceled permanently latched.
func (c *Client) failVoiceBootstrapAndDisconnect() {
	if c == nil {
		return
	}
	if c.securityTerminal.Load() {
		c.cancelVoiceBootstrap()
		return
	}
	c.sendMu.Lock()
	c.voiceBootstrapMu.Lock()
	if c.voiceBootstrapCanceled || c.sendClosed || c.securityTerminal.Load() {
		c.voiceBootstrapActive = false
		c.voiceBootstrapCanceled = true
		c.voiceBootstrapQueue = nil
		c.voiceBootstrapServers = nil
		c.hasVoiceBootstrapArmedAuthSnap = false
		c.voiceBootstrapMu.Unlock()
		c.sendMu.Unlock()
		return
	}
	c.failVoiceBootstrapFlushLocked()
}

// failVoiceBootstrapFlushLocked releases voiceBootstrapMu and sendMu before
// closing the socket so the client cleanly reconnects for a fresh voice roster
// snapshot instead of running silently with dropped roster frames. Callers must
// hold both sendMu and voiceBootstrapMu.
func (c *Client) failVoiceBootstrapFlushLocked() bool {
	c.voiceBootstrapActive = false
	c.voiceBootstrapCanceled = true
	c.voiceBootstrapOverflowed = true
	c.voiceBootstrapQueue = nil
	c.voiceBootstrapServers = nil
	c.hasVoiceBootstrapArmedAuthSnap = false
	c.voiceBootstrapMu.Unlock()
	c.sendMu.Unlock()
	if c.Hub != nil {
		if err := c.Hub.disconnectPrivacyCriticalClient(c); err != nil {
			log.Printf("[hub] voice bootstrap queue disconnect failed: %T", err)
		}
		return false
	}
	if c.Conn != nil {
		if err := c.Conn.Close(); err != nil && !alreadyDisconnected(err) {
			log.Printf("[hub] voice bootstrap queue disconnect failed: %T", err)
		}
	}
	return false
}

func (c *Client) enqueueOutbound(data []byte) bool {
	return c.enqueueOutboundChecked(context.Background(), data, nil)
}

func (c *Client) enqueueOutboundChecked(ctx context.Context, data []byte, authority *outboundEventAuthority) bool {
	if c.securityTerminal.Load() {
		return false
	}
	// While the reconnect replacement is active, ordinary producers append to
	// its live tail instead of waiting on sendMu. This keeps Hub.Run responsive
	// while the publication barrier waits on bounded DB/sender-gate work and
	// guarantees the frame cannot overtake snapshot and replay.
	switch c.bufferBootstrapLiveChecked(ctx, data, authority) {
	case bootstrapBufferEnqueued:
		return true
	case bootstrapBufferOverflow, bootstrapBufferCanceled:
		return false
	case bootstrapBufferInactive:
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if !authority.live(ctx, c) || c.securityTerminal.Load() || c.sendClosed || c.Send == nil {
		return false
	}
	select {
	case c.Send <- data:
		return true
	default:
		return false
	}
}

// tryEnqueueDMMessageDelivery keeps the visibility transaction from waiting on
// a socket producer. A busy client drops this delivery; a closed or full queue
// remains a real client failure for Run to unregister.
func (c *Client) tryEnqueueDMMessageDelivery(data []byte) dmMessageDeliveryEnqueueOutcome {
	if c.securityTerminal.Load() {
		return dmMessageDeliveryEnqueueFailed
	}
	if !c.bootstrapMu.TryLock() {
		return dmMessageDeliveryEnqueueBusy
	}
	if c.bootstrapActive || c.bootstrapCanceled {
		outcome := c.appendBootstrapLiveLocked(data)
		c.bootstrapMu.Unlock()
		return outcome
	}
	c.bootstrapMu.Unlock()

	if !c.sendMu.TryLock() {
		return dmMessageDeliveryEnqueueBusy
	}
	defer c.sendMu.Unlock()
	if !c.bootstrapMu.TryLock() {
		return dmMessageDeliveryEnqueueBusy
	}
	defer c.bootstrapMu.Unlock()
	if c.bootstrapCanceled {
		return dmMessageDeliveryEnqueueBusy
	}
	if c.bootstrapActive {
		return c.appendBootstrapLiveLocked(data)
	}
	if c.securityTerminal.Load() || c.sendClosed || c.Send == nil {
		return dmMessageDeliveryEnqueueFailed
	}
	select {
	case c.Send <- data:
		return dmMessageDeliveryEnqueueDelivered
	default:
		return dmMessageDeliveryEnqueueFailed
	}
}

// appendBootstrapLiveLocked buffers a live frame behind an active bootstrap,
// refusing a canceled, failed or full buffer. The caller holds bootstrapMu.
func (c *Client) appendBootstrapLiveLocked(data []byte) dmMessageDeliveryEnqueueOutcome {
	if c.bootstrapCanceled || c.bootstrapFailed || len(c.bootstrapReplay)+len(c.bootstrapLive) >= clientBootstrapBufferedFrameLimit {
		return dmMessageDeliveryEnqueueBusy
	}
	c.bootstrapLive = append(c.bootstrapLive, append([]byte(nil), data...))
	return dmMessageDeliveryEnqueueDelivered
}

// enqueueOutboundBootstrapSafe delivers a frame whose loss is tolerable and
// which must NEVER be able to fail a client's reconnect replacement.
//
// It deliberately does NOT call bufferBootstrapLive. Appending to that buffer is
// a disconnect primitive for any producer an unauthenticated peer can drive:
// overflow latches bootstrapFailed, and even a non-overflowing append inflates
// completeClientBootstrap's `cap(Send)-len(Send) < frameCount` preflight. Either
// route ends at failClientBootstrapFlushLocked -> disconnectPrivacyCriticalClient,
// so a caller that merely observes a false return still disconnected the client,
// asynchronously, on the client's own bootstrap goroutine.
//
// A client inside the replacement window therefore drops the frame outright. That
// is safe precisely for frames the pending snapshot already subsumes: an erasure
// clear retracts a sender the authorized snapshot will not contain in the first
// place. Do not reuse this for a frame the snapshot does not subsume.
//
// bootstrapCanceled is treated as bootstrapping so a frame is never written into
// a queue whose replacement is unwinding.
func (c *Client) enqueueOutboundBootstrapSafe(data []byte) bool {
	if c.securityTerminal.Load() {
		return false
	}
	// sendMu before bootstrapMu, matching enqueuePostBootstrap and
	// completeClientBootstrap. Holding sendMu across the check keeps a
	// replacement from starting between the check and the send, which would
	// otherwise consume the capacity the flush preflight is about to require.
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.bootstrapMu.Lock()
	bootstrapping := c.bootstrapActive || c.bootstrapCanceled
	c.bootstrapMu.Unlock()
	if bootstrapping {
		return false
	}
	if c.securityTerminal.Load() || c.sendClosed || c.Send == nil {
		return false
	}
	select {
	case c.Send <- data:
		return true
	default:
		return false
	}
}

func (c *Client) enqueueOutboundBlocking(data []byte) bool {
	if c.securityTerminal.Load() {
		return false
	}
	switch c.bufferBootstrapLive(data) {
	case bootstrapBufferEnqueued:
		return true
	case bootstrapBufferOverflow, bootstrapBufferCanceled:
		return false
	case bootstrapBufferInactive:
	}
	return c.enqueueOutboundBlockingImmediate(data)
}

// enqueueOutboundBlockingImmediate bypasses bootstrap ordering only for the
// initial connected acknowledgement, which is intentionally published before
// the replacement. All other blocking producers use enqueueOutboundBlocking.
func (c *Client) enqueueOutboundBlockingImmediate(data []byte) bool {
	if c.securityTerminal.Load() {
		return false
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.securityTerminal.Load() || c.sendClosed || c.Send == nil {
		return false
	}
	select {
	case c.Send <- data:
		return true
	default:
		// A required acknowledgement cannot wait for a writer that also needs sendMu.
		c.sendClosed = true
		close(c.Send)
		c.closeRevokedConnection()
		return false
	}
}

// enqueuePostBootstrap linearizes informational registration frames against
// unregister cancellation. If cancellation wins bootstrapMu, no late frame is
// allowed into the queue; if this send wins, unregister waits for it normally.
func (c *Client) enqueuePostBootstrap(ctx context.Context, data []byte) bool {
	if c.securityTerminal.Load() {
		return false
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.bootstrapMu.Lock()
	defer c.bootstrapMu.Unlock()
	if c.bootstrapCanceled || ctx.Err() != nil {
		return false
	}
	if c.securityTerminal.Load() || c.sendClosed || c.Send == nil {
		return false
	}
	select {
	case c.Send <- data:
		return true
	default:
		return false
	}
}

func (c *Client) closeOutbound() {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.sendClosed {
		return
	}
	c.sendClosed = true
	if c.Send != nil {
		close(c.Send)
	}
}

// forceRevoke closes the outbound queue while preserving a best-effort courtesy
// frame. It is safe to call before handleUnregister, which repeats the ordinary
// cancellation and close cleanup after it unpublishes the client.
func (c *Client) forceRevoke(data []byte) {
	c.cancelBootstrap()
	c.cancelVoiceBootstrap()
	// A pending privacy clear deliberately owns sendClosed while its writer drains
	// the ordered terminal frames. Auth/session revocation supersedes that
	// best-effort ordering: close the transport now, otherwise both this method
	// and handleUnregister's closeOutbound return without reaching the socket.
	if c.privacyClearThenClosePending() {
		c.closeRevokedConnection()
		return
	}
	// An in-flight writer may be sending a clear or an ordinary frame. A forced
	// auth/session revocation cannot wait for its write deadline.
	if !c.sendMu.TryLock() {
		c.closeRevokedConnection()
		return
	}
	defer c.sendMu.Unlock()
	// schedulePrivacyClearsThenClose can win after the first check and before
	// TryLock. Recheck while serializing producers so that state also closes now.
	if c.privacyClearThenClosePending() {
		c.closeRevokedConnection()
		return
	}
	if c.outboundWriteInFlight {
		c.closeRevokedConnection()
		return
	}
	if c.securityTerminal.Load() || c.sendClosed || c.Send == nil {
		return
	}
	if data != nil {
		select {
		case c.Send <- data:
		default:
		}
	}
	c.sendClosed = true
	close(c.Send)
}

func (c *Client) closeRevokedConnection() {
	if c.Conn == nil {
		return
	}
	if err := c.Conn.Close(); err != nil && !alreadyDisconnected(err) {
		log.Printf("Failed to close revoked WebSocket: %s", describeSocketFailure(err))
	}
}

// schedulePrivacyClearsThenClose terminates a settings-revoked connection on
// the writer goroutine. Queued ordinary frames must not flush first: they may
// contain the projection the committed policy change just revoked. If an
// ordinary frame already owns the writer, the caller closes the socket
// immediately: waiting for its write deadline would hold the Hub read lock
// while a stale projection remains in flight.
func (c *Client) schedulePrivacyClearsThenClose(frames [][]byte) bool {
	if c == nil || c.Conn == nil || c.privacyClearThenCloseWake == nil {
		return false
	}
	c.cancelBootstrap()
	c.cancelVoiceBootstrap()
	if !c.sendMu.TryLock() {
		return false
	}
	defer c.sendMu.Unlock()
	if c.outboundWriteInFlight {
		return false
	}
	c.privacyClearThenCloseMu.Lock()
	defer c.privacyClearThenCloseMu.Unlock()
	if c.privacyClearThenCloseScheduled {
		// The writer may already have copied the first clear batch. A second
		// revocation cannot be appended without racing that write, so terminate
		// rather than leave its projection visible until the write deadline.
		c.closeRevokedConnection()
		return true
	}
	if c.securityTerminal.Load() || c.sendClosed || c.Send == nil {
		return false
	}
	c.privacyClearThenClose = make([][]byte, len(frames))
	for index, frame := range frames {
		c.privacyClearThenClose[index] = append([]byte(nil), frame...)
	}
	c.privacyClearThenCloseScheduled = true
	c.sendClosed = true
	select {
	case c.privacyClearThenCloseWake <- struct{}{}:
	default:
	}
	return true
}

// rateLimitAllow checks the token bucket and returns true if the message is allowed.
func (c *Client) rateLimitAllow() bool {
	now := time.Now()
	if c.rateLastFill.IsZero() {
		c.rateTokens = rateLimitBurst
		c.rateLastFill = now
	}

	// Refill tokens based on elapsed time
	elapsed := now.Sub(c.rateLastFill)
	newTokens := int(elapsed / rateLimitInterval)
	if newTokens > 0 {
		c.rateTokens += newTokens
		if c.rateTokens > rateLimitBurst {
			c.rateTokens = rateLimitBurst
		}
		c.rateLastFill = now
	}

	if c.rateTokens > 0 {
		c.rateTokens--
		return true
	}
	return false
}

func (c *Client) tokenExpired() bool {
	deadline := c.tokenDeadline()
	return !deadline.IsZero() && !time.Now().Before(deadline)
}

func (c *Client) closeExpiredToken() {
	c.tokenExpiryCloseOnce.Do(func() {
		if err := c.Conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "Access token expired"), time.Now().Add(time.Second)); err != nil {
			log.Printf("WebSocket expiry close frame failed: %s", describeSocketFailure(err))
		}
		if err := c.Conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("WebSocket expiry transport close failed: %s", describeSocketFailure(err))
		}
	})
	c.cancelIngressLifecycle()
}

func (c *Client) requestUnregister() {
	c.unregisterOnce.Do(func() {
		select {
		case c.Hub.unregister <- c:
		case <-c.Hub.done:
		}
	})
}

func (c *Client) connectionDeadline(wait time.Duration) time.Time {
	deadline := time.Now().Add(wait)
	if tokenDeadline := c.tokenDeadline(); !tokenDeadline.IsZero() && tokenDeadline.Before(deadline) {
		return tokenDeadline
	}
	return deadline
}

// readPump pumps messages from the WebSocket connection to the hub
func (c *Client) readPump() {
	defer func() {
		c.stopTokenExpiry()
		if err := c.Conn.Close(); err != nil && !alreadyDisconnected(err) {
			log.Printf("WebSocket read transport close failed: %s", describeSocketFailure(err))
		}
		c.cancelIngressLifecycle()
		c.requestUnregister()
		c.releaseConnection()
	}()
	budget := ingressbudget.NewBucket(applicationFrameInterval, applicationFrameBurst)

	if err := c.Conn.SetReadDeadline(c.connectionDeadline(pongWait)); err != nil {
		log.Printf("WebSocket read deadline failed: %s", describeSocketFailure(err))
		return
	}
	c.Conn.SetReadLimit(maxMessageSize)
	c.Conn.SetPongHandler(func(string) error {
		return c.Conn.SetReadDeadline(c.connectionDeadline(pongWait))
	})

	for {
		_, message, err := c.Conn.ReadMessage()
		if !c.admitFrame(err, budget) || !c.dispatchFrame(message) {
			return
		}
	}
}

// admitFrame decides whether a read result may be dispatched; false ends the read pump.
func (c *Client) admitFrame(readErr error, budget *ingressbudget.Bucket) bool {
	if c.ingressStopped() {
		return false
	}
	if c.tokenExpired() {
		c.closeExpiredToken()
		return false
	}
	if readErr != nil {
		c.recordReadFailure(readErr)
		return false
	}
	// A received data frame proves the peer is live even while pacing delays its next Pong.
	if err := c.Conn.SetReadDeadline(c.connectionDeadline(pongWait)); err != nil {
		return false
	}
	// Meter even malformed and unknown frames before decoding or shared hub work.
	return c.awaitFrameBudget(budget)
}

// dispatchFrame decodes one metered frame and routes it; false ends the read pump.
func (c *Client) dispatchFrame(message []byte) bool {
	if c.ingressStopped() {
		return false
	}
	var msg IncomingMessage
	if err := json.Unmarshal(message, &msg); err != nil {
		log.Printf("Invalid message format: %v", err)
		return true
	}
	if c.ingressStopped() {
		return false
	}
	if c.Hub.eventBudgetConfig.Enabled {
		return c.dispatchBudgetedEvent(msg)
	}
	return c.dispatchLegacyEvent(msg)
}

// awaitFrameBudget paces until budget admits a frame or ingress is canceled.
func (c *Client) awaitFrameBudget(budget *ingressbudget.Bucket) bool {
	for {
		if c.ingressStopped() {
			return false
		}
		if budget.Allow() {
			return true
		}
		select {
		case <-time.After(applicationFrameInterval):
		case <-c.ingressDone():
			return false
		case <-c.Hub.done:
			return false
		}
	}
}

func (c *Client) recordReadFailure(err error) {
	// 1005 is a completed close without a reason; count only genuinely abnormal
	// transport exits. The counter has no close-code dimension for privacy.
	if !websocket.IsCloseError(err,
		websocket.CloseNormalClosure,
		websocket.CloseGoingAway,
		websocket.CloseNoStatusReceived,
	) {
		c.Hub.countWebSocketAbnormalClose()
	}
	// 1006 and transport errors need a trace even though IsUnexpectedCloseError
	// considers 1006 expected or does not classify a non-CloseError.
	if websocket.IsUnexpectedCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
		log.Printf("WebSocket error: %s", describeSocketFailure(err))
	} else {
		log.Printf("WebSocket closed: %s", describeSocketFailure(err))
	}
}

// writePump pumps messages from the hub to the WebSocket connection
// writePumpTickInterval is pingPeriod, indirected so a test can drive the ticker
// arm without waiting 54 s for a tick. Reassigned ONLY from _test.go.
var writePumpTickInterval = pingPeriod

func (c *Client) writePump() {
	ticker := time.NewTicker(writePumpTickInterval)
	// Idle gate for the unsolicited keepalive in the ticker arm below. A plain
	// bool owned by this goroutine -- writePump is the sole writer on this conn,
	// so no lock and no allocation. A healthy, chatty client therefore produces
	// ZERO extra frames; only a silent socket is kept alive.
	wroteSinceLastTick := false
	defer func() {
		ticker.Stop()
		if err := c.Conn.Close(); err != nil && !alreadyDisconnected(err) {
			log.Printf("WebSocket write transport close failed: %s", describeSocketFailure(err))
		}
		c.cancelIngressLifecycle()
		c.releaseConnection()
	}()

	for {
		if c.writePrivacyClearsThenClose() {
			return
		}
		select {
		case <-c.privacyClearThenCloseWake:
			if c.writePrivacyClearsThenClose() {
				return
			}

		case message, ok := <-c.Send:
			if c.writePumpMessage(message, ok) {
				return
			}
			wroteSinceLastTick = true

		case <-ticker.C:
			if c.writePumpTick(wroteSinceLastTick) {
				return
			}
			wroteSinceLastTick = false
		}
	}
}

func (c *Client) writePumpMessage(message []byte, ok bool) bool {
	if c.securityTerminal.Load() {
		return true
	}
	if c.tokenExpired() {
		c.closeExpiredToken()
		return true
	}
	if !c.claimOutboundWrite() {
		return c.writePrivacyClearsThenClose()
	}
	defer c.releaseOutboundWrite()
	if err := c.Conn.SetWriteDeadline(c.connectionDeadline(writeWait)); err != nil {
		log.Printf("WebSocket message write deadline failed: %s", describeSocketFailure(err))
		return true
	}
	if !ok {
		// Hub closed the channel. The empty close payload surfaces in browsers as
		// 1006, so retain this fixed server-side diagnostic.
		log.Print("WebSocket closed: hub closed the send channel")
		if err := c.Conn.WriteMessage(websocket.CloseMessage, []byte{}); err != nil {
			log.Printf("WebSocket hub close frame failed: %s", describeSocketFailure(err))
		}
		return true
	}
	return c.Conn.WriteMessage(websocket.TextMessage, message) != nil
}

func (c *Client) writePumpTick(wroteSinceLastTick bool) bool {
	if c.securityTerminal.Load() {
		return true
	}
	if c.tokenExpired() {
		c.closeExpiredToken()
		return true
	}
	if !c.claimOutboundWrite() {
		return c.writePrivacyClearsThenClose()
	}
	defer c.releaseOutboundWrite()
	if err := c.Conn.SetWriteDeadline(c.connectionDeadline(writeWait)); err != nil {
		log.Printf("WebSocket ping write deadline failed: %s", describeSocketFailure(err))
		return true
	}
	if c.Conn.WriteMessage(websocket.PingMessage, nil) != nil {
		return true
	}
	if wroteSinceLastTick {
		return false
	}
	// The application frame keeps Cloudflare's edge leg alive without treating
	// an origin-to-client write as user presence.
	if err := c.Conn.SetWriteDeadline(c.connectionDeadline(writeWait)); err != nil {
		log.Printf("WebSocket heartbeat write deadline failed: %s", describeSocketFailure(err))
		return true
	}
	return c.Conn.WriteMessage(websocket.TextMessage, heartbeatAckFrame) != nil
}

// claimOutboundWrite makes the scheduler's sendMu arbitration cover the gap
// between dequeuing a frame and completing its socket write without making Hub
// producers wait for that network I/O.
func (c *Client) claimOutboundWrite() bool {
	if c.securityTerminal.Load() {
		return false
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.securityTerminal.Load() || c.privacyClearThenClosePending() {
		return false
	}
	c.outboundWriteInFlight = true
	return true
}

func (c *Client) releaseOutboundWrite() {
	c.sendMu.Lock()
	c.outboundWriteInFlight = false
	c.sendMu.Unlock()
}

func (c *Client) privacyClearThenClosePending() bool {
	if c == nil {
		return false
	}
	c.privacyClearThenCloseMu.Lock()
	defer c.privacyClearThenCloseMu.Unlock()
	return c.privacyClearThenCloseScheduled
}

func (c *Client) writePrivacyClearsThenClose() bool {
	if c.securityTerminal.Load() {
		return true
	}
	if c.tokenExpired() {
		c.closeExpiredToken()
		return true
	}
	c.privacyClearThenCloseMu.Lock()
	if !c.privacyClearThenCloseScheduled {
		c.privacyClearThenCloseMu.Unlock()
		return false
	}
	frames := append([][]byte(nil), c.privacyClearThenClose...)
	c.privacyClearThenCloseMu.Unlock()
	for _, frame := range frames {
		if err := c.Conn.SetWriteDeadline(c.connectionDeadline(writeWait)); err != nil {
			log.Printf("WebSocket privacy-clear write deadline failed: %s", describeSocketFailure(err))
			return true
		}
		if err := c.Conn.WriteMessage(websocket.TextMessage, frame); err != nil {
			return true
		}
	}
	if err := c.Conn.SetWriteDeadline(c.connectionDeadline(writeWait)); err != nil {
		log.Printf("WebSocket privacy-close write deadline failed: %s", describeSocketFailure(err))
		return true
	}
	if err := c.Conn.WriteMessage(websocket.CloseMessage, []byte{}); err != nil {
		log.Printf("WebSocket privacy-close frame failed: %s", describeSocketFailure(err))
	}
	return true
}

// describeSocketFailure renders a socket death in a fixed shape that contains no
// bytes the peer or the network chose. Never log the raw error here.
//
// Two distinct leaks make `%v` wrong on this path, and only one of them is
// obvious:
//
//   - A *websocket.CloseError formats as "websocket: close <code> (<label>): <Text>",
//     and Text is the close frame's reason string -- chosen by the peer. Logging it
//     hands any client a write primitive into the log sink. sanitizeLogValue is not
//     applied on this path, so that includes CRLF log forging (CWE-117); even with
//     it, arbitrary attacker text in an operator's log is not something to keep.
//     The code is the whole diagnostic value, so the Text is simply dropped.
//
//   - A *net.OpError formats with the remote address, i.e. the client's IP. In a
//     product whose premise is that the operator learns as little as possible
//     about who is talking to whom, that does not belong in a disconnect log line
//     that fires on every dropped socket (CWE-532).
//
// %T is a Go type name, fixed at compile time, so it carries neither. Timeout is
// surfaced separately because it is the one distinction the type name loses that
// an operator actually needs -- an idle-client read deadline and a peer reset are
// the same *net.OpError.
func describeSocketFailure(err error) string {
	var closeErr *websocket.CloseError
	if errors.As(err, &closeErr) {
		// Text deliberately omitted: peer-controlled.
		return fmt.Sprintf("close code=%d", closeErr.Code)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Sprintf("type=%T timeout=true", err)
	}
	return fmt.Sprintf("type=%T", err)
}

// closeSecurityTransport is frame-free and independent of writer/timer locks.
func (c *Client) closeSecurityTransport() error {
	if c.Conn == nil {
		return errors.New("family transport missing")
	}
	if err := c.Conn.Close(); err != nil && !alreadyDisconnected(err) {
		return err
	}
	c.securityCloseConfirmed.Store(true)
	return nil
}
