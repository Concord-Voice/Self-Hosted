package websocket

import (
	"errors"
	"log"

	"github.com/google/uuid"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
)

// ClearSenderActiveCategory clears one sender/category only from local clients
// whose connection has previously been given that projection. It does not
// recompute an audience and never disconnects anyone.
//
// It is the active-category analogue of ClearErasedSenderCustomText, and it
// exists for the same reason. The alternative terminal -- a fleet-wide
// DISCONNECT via DisconnectAllRichPresenceClients -- makes the triggering
// mutation a denial-of-service primitive; the red-team PoCs on PR #2840 proved
// that for the Custom Status fan-out, and the exposure here is worse because the
// trigger is an ordinary authenticated group-DM deletion rather than a forged
// bus message, on a route bounded only by RateLimitByUser (5/min/user).
//
// A clear frame is PROPORTIONAL to the claim: the connection-local projection
// index admits only clients that actually received this sender/category state.
// This is also the privacy boundary: capability opt-in alone must not reveal a
// private-call participant identifier or its termination timing.
//
// The dropped-frame cost is bounded better here than for Custom Status. The
// caller deletes the source generation before calling this, so no new viewer can
// see the stale state and no republish can revive it; a viewer that drops the
// frame converges at its next presence_snapshot.
func (h *Hub) ClearSenderActiveCategory(senderID uuid.UUID, category presence.Category) {
	dropped := 0
	h.eachActiveCategoryClear(senderID, category, func(client *Client, data []byte, key richPresenceDeliveryKey) {
		if !activityRichPresenceClient(client) {
			return
		}
		// enqueueActiveCategoryClear never closes the client and never touches
		// the reconnect-replacement buffer.
		//
		// Plain enqueueOutbound is NOT used: its first act is
		// bufferBootstrapLive, so for a client inside its replacement window a
		// burst latches bootstrapFailed and the bootstrap path disconnects the
		// client on its own goroutine -- the same fleet-wide disconnect, moved
		// out of sight of a fan-out-only assertion.
		//
		// enqueuePrivacyCritical is NOT used either: its close-on-overflow arm
		// is correct only where the frame IS the authorization revocation.
		if eligible, delivered := client.enqueueActiveCategoryClear(data, key); eligible && !delivered {
			dropped++
		}
	})
	if dropped > 0 {
		// ONE aggregate line per fan-out, never one per client: per-client
		// logging would hand a flood O(clients) writes per message, re-creating
		// in the log the amplification just removed from the socket. Keep any
		// future edit free of sensitive field labels near a format verb -- the
		// AST guard in the log-emissions test rejects them.
		log.Printf("[hub] active-category clear frames dropped for %d client(s); resource_limit", dropped)
	}
}

// ClearHiddenSenderBadge is ClearSenderActiveCategory for a sender who hid, or
// whom nobody may see any more. A badge that outlives that is a privacy failure,
// so a holder that cannot take the clear (full queue, still loading its snapshot,
// or no live activity support) is disconnected and rebuilds from a fresh
// snapshot. Nobody else is closed.
func (h *Hub) ClearHiddenSenderBadge(senderID uuid.UUID, category presence.Category) error {
	return h.clearBadgeHolders(senderID, category, true)
}

// ClearEndedSenderBadge is ClearHiddenSenderBadge for a visible sender whose
// activity ended or moved. It leaves a stale badge alone: closing that viewer now
// would tell them when an activity they were never shown ended.
func (h *Hub) ClearEndedSenderBadge(senderID uuid.UUID, category presence.Category) error {
	return h.clearBadgeHolders(senderID, category, false)
}

func (h *Hub) clearBadgeHolders(senderID uuid.UUID, category presence.Category, includeStale bool) error {
	var disconnectErr error
	h.eachActiveCategoryClear(senderID, category, func(client *Client, data []byte, key richPresenceDeliveryKey) {
		dropped := false
		if activityRichPresenceClient(client) {
			eligible, delivered := client.enqueueActiveCategoryClear(data, key)
			if delivered {
				return
			}
			dropped = eligible
		}
		if dropped || client.holdsRichPresence(key, includeStale) {
			disconnectErr = errors.Join(disconnectErr, h.disconnectPrivacyCriticalClient(client))
		}
	})
	return disconnectErr
}

// eachActiveCategoryClear builds one clear frame and visits every local client
// under the hub read lock.
func (h *Hub) eachActiveCategoryClear(
	senderID uuid.UUID,
	category presence.Category,
	visit func(*Client, []byte, richPresenceDeliveryKey),
) {
	// Fail closed on a nil receiver rather than panicking, matching
	// ClearErasedSenderCustomText: a hub-less replica has no local clients to
	// clear, and a panic inside a reconciler goroutine would take the worker
	// down.
	if h == nil {
		return
	}
	// A nil payload selects the rich_presence_clear shape. No new wire type:
	// this is the same frame DeliverRichPresence sends to revoked viewers,
	// parameterised by category.
	data, err := marshalRichPresenceFrame(senderID, category, false, nil, 0)
	if err != nil {
		log.Printf("[hub] failed to marshal active-category clear: %T", err)
		return
	}

	h.mu.RLock()
	defer h.mu.RUnlock()
	key := richPresenceDeliveryKey{senderID: senderID, category: category}
	for _, client := range h.clients {
		if client != nil {
			visit(client, data, key)
		}
	}
}

// holdsRichPresence reports whether the client shows this badge, or will once
// the snapshot and updates it is still loading are applied. A stale badge counts
// only with includeStale.
func (c *Client) holdsRichPresence(key richPresenceDeliveryKey, includeStale bool) bool {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.sendClosed {
		return false // Already closing, possibly behind the clear itself.
	}
	c.bootstrapMu.Lock()
	defer c.bootstrapMu.Unlock()
	_, held := c.richPresenceDelivered[key]
	if _, stale := c.richPresenceStale[key]; stale && includeStale {
		held = true
	}
	if !c.bootstrapActive {
		return held
	}
	if c.bootstrapRichPresenceSnapshotSet {
		_, held = c.bootstrapRichPresenceSnapshot[key]
	}
	for _, transition := range c.bootstrapRichPresenceLive {
		if transition.key == key {
			held = transition.present
		}
	}
	return held
}

func (c *Client) enqueueActiveCategoryClear(
	data []byte,
	key richPresenceDeliveryKey,
) (eligible, delivered bool) {
	if c == nil || c.securityTerminal.Load() {
		return false, false
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.bootstrapMu.Lock()
	bootstrapping := c.bootstrapActive || c.bootstrapCanceled
	c.bootstrapMu.Unlock()
	if bootstrapping || c.securityTerminal.Load() || c.sendClosed || c.Send == nil {
		return false, false
	}
	if _, ok := c.richPresenceDelivered[key]; !ok {
		return false, false
	}
	// The receipt goes either way. A dropped clear leaves this viewer with
	// the stale badge it already shows, but its source generation is gone, so
	// no later clear for this key can belong to state the viewer holds; a kept
	// receipt would let an unrelated later clear disclose a call the viewer
	// never saw. A new update records the key again. Until then the badge is
	// stale, which ClearHiddenSenderBadge still counts.
	delete(c.richPresenceDelivered, key)
	select {
	case c.Send <- data:
		return true, true
	default:
		if c.richPresenceStale == nil {
			c.richPresenceStale = make(map[richPresenceDeliveryKey]struct{})
		}
		c.richPresenceStale[key] = struct{}{}
		return true, false
	}
}
