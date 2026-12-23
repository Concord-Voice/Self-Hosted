package websocket

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

var (
	// ErrRichPresenceDeliveryPlan identifies an invalid prepared delivery delta.
	ErrRichPresenceDeliveryPlan = errors.New("invalid rich-presence delivery plan")
	// ErrRichPresenceDeliveryMarshal identifies frame construction failures.
	ErrRichPresenceDeliveryMarshal = errors.New("rich-presence delivery marshal failed")
	errRichPresenceDeliveryQueue   = errors.New("invalid rich-presence delivery queue state")
)

type richPresenceFrameMarshaler func(
	uuid.UUID,
	presence.Category,
	bool,
	json.RawMessage,
	int64,
) ([]byte, error)

type richPresenceDeliveryKey struct {
	senderID uuid.UUID
	category presence.Category
}

type richPresenceDeliveryTransition struct {
	key     richPresenceDeliveryKey
	present bool
	frame   int // Index in bootstrapLive while the client is loading.
}

// DeliverRichPresence synchronously enqueues an authorized Rich Presence
// delta to every connected device, clearing revoked viewers before updates.
func (h *Hub) DeliverRichPresence(ctx context.Context, plan presence.DeliveryPlan) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateRichPresenceDeliveryPlan(plan); err != nil {
		return err
	}

	var clearData []byte
	var err error
	if privacyCriticalRecipientCount(plan.ClearRecipients) > 0 {
		clearData, err = h.marshalRichPresenceDeliveryFrame(
			plan.SenderID,
			plan.Category,
			false,
			nil,
			0,
		)
		if err != nil {
			return err
		}
	}

	var updateData []byte
	if privacyCriticalRecipientCount(plan.UpdateRecipients) > 0 {
		updateData, err = h.marshalRichPresenceDeliveryFrame(
			plan.SenderID,
			plan.Category,
			plan.Minimized,
			plan.Payload,
			plan.UpdatedAt,
		)
		if err != nil {
			return err
		}
	}

	disconnected := make(map[*Client]bool)
	if len(clearData) > 0 {
		if err := h.disconnectLegacyRichPresenceClients(ctx, plan); err != nil {
			return err
		}
		if err := h.deliverRichPresenceToUsers(
			ctx,
			plan.ClearRecipients,
			clearData,
			disconnected,
			richPresenceDeliveryTransition{
				key: richPresenceDeliveryKey{senderID: plan.SenderID, category: plan.Category},
			},
		); err != nil {
			return err
		}
	}
	if len(updateData) > 0 {
		if err := h.deliverRichPresenceToUsers(
			ctx,
			plan.UpdateRecipients,
			updateData,
			disconnected,
			richPresenceDeliveryTransition{
				key:     richPresenceDeliveryKey{senderID: plan.SenderID, category: plan.Category},
				present: true,
			},
		); err != nil {
			return err
		}
	}
	return nil
}

func (h *Hub) deliverRichPresenceToUsers(
	ctx context.Context,
	recipients map[uuid.UUID]bool,
	data []byte,
	disconnected map[*Client]bool,
	transition richPresenceDeliveryTransition,
) error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for userID, included := range recipients {
		if !included {
			continue
		}
		for clientID := range h.userClients[userID] {
			client, connected := h.clients[clientID]
			if !connected || disconnected[client] || !activityRichPresenceClient(client) {
				continue
			}
			wasDisconnected, err := h.deliverRichPresenceToClient(ctx, client, data, transition)
			if err != nil {
				return err
			}
			if wasDisconnected {
				disconnected[client] = true
			}
		}
	}
	return nil
}

func (h *Hub) deliverRichPresenceToClient(
	ctx context.Context,
	client *Client,
	data []byte,
	transition richPresenceDeliveryTransition,
) (bool, error) {
	if h.customTextDeliveryBeforeEnqueue != nil {
		h.customTextDeliveryBeforeEnqueue()
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	outcome, delivered := client.enqueueRichPresence(data, transition)
	switch outcome {
	case bootstrapBufferEnqueued:
		return false, nil
	case bootstrapBufferOverflow:
		if err := h.disconnectPrivacyCriticalClient(client); err != nil {
			return false, err
		}
		return true, nil
	case bootstrapBufferCanceled:
		return true, nil
	case bootstrapBufferInactive:
		if delivered {
			return false, nil
		}
		if err := h.disconnectPrivacyCriticalClient(client); err != nil {
			return false, err
		}
		return true, nil
	default:
		return false, errRichPresenceDeliveryQueue
	}
}

func (c *Client) enqueueRichPresence(
	data []byte,
	transition richPresenceDeliveryTransition,
) (bootstrapBufferOutcome, bool) {
	if c.securityTerminal.Load() {
		return bootstrapBufferCanceled, false
	}
	c.bootstrapMu.Lock()
	if c.bootstrapActive || c.bootstrapCanceled {
		outcome := c.appendBootstrapRichPresenceLocked(data, transition)
		c.bootstrapMu.Unlock()
		return outcome, outcome == bootstrapBufferEnqueued
	}
	c.bootstrapMu.Unlock()

	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.bootstrapMu.Lock()
	if c.bootstrapActive || c.bootstrapCanceled {
		outcome := c.appendBootstrapRichPresenceLocked(data, transition)
		c.bootstrapMu.Unlock()
		return outcome, outcome == bootstrapBufferEnqueued
	}
	c.bootstrapMu.Unlock()
	if c.securityTerminal.Load() || c.sendClosed || c.Send == nil {
		return bootstrapBufferInactive, false
	}
	if c.richPresenceClearUnneededLocked(transition) {
		return bootstrapBufferInactive, true
	}
	select {
	case c.Send <- data:
		c.applyRichPresenceTransitionLocked(transition)
		return bootstrapBufferInactive, true
	default:
		return bootstrapBufferInactive, false
	}
}

// richPresenceClearUnneededLocked reports a voice or call clear for a badge this
// connection was never given. Clear audiences are deliberately wide, so sending
// it would tell people outside the audience that the sender was in a call. The
// caller holds sendMu.
func (c *Client) richPresenceClearUnneededLocked(transition richPresenceDeliveryTransition) bool {
	if transition.present || !isVoiceOrCallCategory(transition.key.category) {
		return false
	}
	_, held := c.richPresenceDelivered[transition.key]
	return !held
}

func isVoiceOrCallCategory(category presence.Category) bool {
	return category == presence.CategoryServerVoice || category == presence.CategoryPrivateCall
}

// neededBootstrapLiveLocked is richPresenceClearUnneededLocked for clears
// buffered behind a snapshot. It returns bootstrapLive without the clears for a
// badge that neither the snapshot nor an earlier buffered update gives this
// connection. The caller holds sendMu and bootstrapMu.
func (c *Client) neededBootstrapLiveLocked() [][]byte {
	if !c.bootstrapRichPresenceSnapshotSet {
		return c.bootstrapLive
	}
	unneeded := make(map[int]bool)
	current := make(map[richPresenceDeliveryKey]bool)
	for _, transition := range c.bootstrapRichPresenceLive {
		held, changed := current[transition.key]
		if !changed {
			_, held = c.bootstrapRichPresenceSnapshot[transition.key]
		}
		if !transition.present && !held && isVoiceOrCallCategory(transition.key.category) {
			unneeded[transition.frame] = true
		}
		current[transition.key] = transition.present
	}
	frames := make([][]byte, 0, len(c.bootstrapLive))
	for index, frame := range c.bootstrapLive {
		if !unneeded[index] {
			frames = append(frames, frame)
		}
	}
	return frames
}

func (c *Client) appendBootstrapRichPresenceLocked(
	data []byte,
	transition richPresenceDeliveryTransition,
) bootstrapBufferOutcome {
	if c.bootstrapCanceled {
		return bootstrapBufferCanceled
	}
	if c.bootstrapFailed || len(c.bootstrapReplay)+len(c.bootstrapLive) >= clientBootstrapBufferedFrameLimit {
		c.bootstrapFailed = true
		return bootstrapBufferOverflow
	}
	transition.frame = len(c.bootstrapLive)
	c.bootstrapLive = append(c.bootstrapLive, append([]byte(nil), data...))
	c.bootstrapRichPresenceLive = append(c.bootstrapRichPresenceLive, transition)
	return bootstrapBufferEnqueued
}

func (c *Client) applyRichPresenceTransitionLocked(transition richPresenceDeliveryTransition) {
	delete(c.richPresenceStale, transition.key)
	if transition.present {
		if c.richPresenceDelivered == nil {
			c.richPresenceDelivered = make(map[richPresenceDeliveryKey]struct{})
		}
		c.richPresenceDelivered[transition.key] = struct{}{}
		return
	}
	delete(c.richPresenceDelivered, transition.key)
}

func (c *Client) setRichPresenceSnapshot(activity map[richPresenceDeliveryKey]struct{}) {
	c.bootstrapMu.Lock()
	defer c.bootstrapMu.Unlock()
	c.bootstrapRichPresenceSnapshot = activity
	c.bootstrapRichPresenceSnapshotSet = true
}

// applyBootstrapRichPresenceLocked publishes the snapshot baseline followed by
// every activity delta queued behind it. The caller holds sendMu and
// bootstrapMu, matching the frame order completeClientBootstrap just enqueued.
func (c *Client) applyBootstrapRichPresenceLocked() {
	if c.bootstrapRichPresenceSnapshotSet {
		c.richPresenceDelivered = c.bootstrapRichPresenceSnapshot
		c.richPresenceStale = nil
	}
	for _, transition := range c.bootstrapRichPresenceLive {
		c.applyRichPresenceTransitionLocked(transition)
	}
}

// Legacy clients can hold activity from bootstrap, but cannot consume its live
// clear. Reconnect only those devices in the revoked audience for a fresh snapshot.
// A loaded device that was never given the badge stays: a wide clear audience
// would otherwise tell it when the sender's activity ended.
func (h *Hub) disconnectLegacyRichPresenceClients(ctx context.Context, plan presence.DeliveryPlan) error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	var disconnectErr error
	for userID, included := range plan.ClearRecipients {
		if !included {
			continue
		}
		for clientID := range h.userClients[userID] {
			client := h.clients[clientID]
			if client == nil || activityRichPresenceClient(client) {
				continue
			}
			clears, loading := client.neededRichPresenceClears(userID, [][]byte{nil}, []presence.DeliveryPlan{plan})
			if loading || len(clears) > 0 {
				disconnectErr = errors.Join(disconnectErr, h.disconnectPrivacyCriticalClient(client))
			}
		}
	}
	return errors.Join(disconnectErr, ctx.Err())
}

// DeliverRichPresenceClearsThenDisconnect sends committed revocation clears
// through the writer before closing each affected client for its fresh
// snapshot. It is intentionally separate from DisconnectRichPresenceClients:
// ordinary revocations must close immediately so queued pre-revocation frames
// cannot reach the client.
func (h *Hub) DeliverRichPresenceClearsThenDisconnect(
	ctx context.Context,
	plans []presence.DeliveryPlan,
	recipients map[uuid.UUID]bool,
) error {
	frames, err := h.clearThenDisconnectFrames(plans)
	if err != nil {
		return err
	}

	// This remains the committed-revocation observation point for the audience
	// fence even though the settings path owns its socket close ordering.
	h.InvalidatePresenceAudiences()
	h.mu.RLock()
	defer h.mu.RUnlock()
	var deliveryErr error
	for userID, included := range recipients {
		if !included {
			continue
		}
		deliveryErr = errors.Join(deliveryErr, h.deliverClearsThenDisconnectUser(userID, frames, plans))
	}
	return errors.Join(deliveryErr, ctx.Err())
}

func (h *Hub) clearThenDisconnectFrames(plans []presence.DeliveryPlan) ([][]byte, error) {
	frames := make([][]byte, len(plans))
	for index, plan := range plans {
		if err := validateRichPresenceDeliveryPlan(plan); err != nil {
			return nil, err
		}
		if privacyCriticalRecipientCount(plan.ClearRecipients) == 0 ||
			privacyCriticalRecipientCount(plan.UpdateRecipients) != 0 {
			return nil, fmt.Errorf("%w: clear-then-disconnect delivery requires clear-only plans", ErrRichPresenceDeliveryPlan)
		}
		data, err := h.marshalRichPresenceDeliveryFrame(plan.SenderID, plan.Category, false, nil, 0)
		if err != nil {
			return nil, err
		}
		frames[index] = data
	}
	return frames, nil
}

func (h *Hub) deliverClearsThenDisconnectUser(
	userID uuid.UUID,
	frames [][]byte,
	plans []presence.DeliveryPlan,
) error {
	var deliveryErr error
	for clientID := range h.userClients[userID] {
		client, connected := h.clients[clientID]
		if !connected {
			continue
		}
		clears, loading := client.neededRichPresenceClears(userID, frames, plans)
		if !loading && (len(clears) == 0 ||
			(activityRichPresenceClient(client) && client.schedulePrivacyClearsThenClose(clears))) {
			continue
		}
		deliveryErr = errors.Join(deliveryErr, h.disconnectPrivacyCriticalClient(client))
	}
	return deliveryErr
}

// neededRichPresenceClears returns the clears for badges this connection shows. A
// connection that shows none is left alone, because the clear or the reconnect
// would tell it about an activity it was never shown. A connection still loading
// has shown nothing yet, so the caller closes it without a clear.
func (c *Client) neededRichPresenceClears(
	userID uuid.UUID,
	frames [][]byte,
	plans []presence.DeliveryPlan,
) (clears [][]byte, loading bool) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.bootstrapMu.Lock()
	loading = c.bootstrapActive
	c.bootstrapMu.Unlock()
	if loading {
		return nil, true
	}
	for index, plan := range plans {
		if plan.ClearRecipients[userID] && !c.richPresenceClearUnneededLocked(richPresenceDeliveryTransition{
			key: richPresenceDeliveryKey{senderID: plan.SenderID, category: plan.Category},
		}) {
			clears = append(clears, frames[index])
		}
	}
	return clears, false
}

func activityRichPresenceClient(client *Client) bool {
	return client != nil && client.activityRichPresenceCapable
}

// RichPresenceClientUserIDs snapshots every local user: even clients without
// live activity capability can hold a bootstrap projection and need a fresh
// snapshot after revocation. Cleanup intersects this set with fresh authorization
// in bounded batches, so offline members cannot exhaust its cap.
func (h *Hub) RichPresenceClientUserIDs() []uuid.UUID {
	h.mu.RLock()
	defer h.mu.RUnlock()
	users := make(map[uuid.UUID]bool)
	for _, client := range h.clients {
		if client != nil {
			users[client.UserID] = true
		}
	}
	userIDs := make([]uuid.UUID, 0, len(users))
	for userID := range users {
		userIDs = append(userIDs, userID)
	}
	return userIDs
}

// DisconnectRichPresenceClients closes every local device for the included
// users so reconnect can rebuild an authorized snapshot.
func (h *Hub) DisconnectRichPresenceClients(
	ctx context.Context,
	recipients map[uuid.UUID]bool,
) error {
	// This is the hub's one observation point for a revocation that has already
	// COMMITTED: the graph-presence and membership rails both dispatch here
	// post-commit, and the three relations a presence audience is built from
	// (friends, friends-of-friends, server peers) are exactly the ones those rails
	// hook. Bumping first, before any disconnect work, keeps the window this closes
	// as wide as it can be — an in-flight audience computed against the pre-revocation
	// graph is invalidated the moment we learn, not after the teardown loop (#2992).
	h.InvalidatePresenceAudiences()
	h.mu.RLock()
	defer h.mu.RUnlock()
	var disconnectErr error
	for userID, included := range recipients {
		if !included {
			continue
		}
		for clientID := range h.userClients[userID] {
			client, connected := h.clients[clientID]
			if !connected {
				continue
			}
			if err := h.disconnectPrivacyCriticalClient(client); err != nil {
				disconnectErr = errors.Join(disconnectErr, err)
			}
		}
	}
	return errors.Join(disconnectErr, ctx.Err())
}

// DisconnectAllRichPresenceClients closes every local client when the affected
// audience cannot be determined safely.
func (h *Hub) DisconnectAllRichPresenceClients(ctx context.Context) error {
	// The SECOND observation point for a committed revocation, and it must bump
	// too (#2992). This is the ESCALATION arm of the same rails that reach
	// DisconnectRichPresenceClients -- graphpresence's reconciler falls back here
	// when it cannot determine the affected audience -- so wiring only the
	// targeted method left every escalated revocation invisible to the fence.
	//
	// The a-fortiori argument: this path fires precisely when the audience is
	// UNKNOWN and the response is to close every local client. An in-flight
	// audience computed under the pre-escalation graph is even less trustworthy
	// here than on the targeted path, so if either one bumps, this one must.
	//
	// Found by Gitar on PR #2975, which filed it as a documentation gap in the
	// design's rail inventory. It was a functional gap: the doc was describing a
	// fence with a hole in it.
	h.InvalidatePresenceAudiences()
	return h.disconnectAllPrivacyCriticalClients(ctx)
}

func validateRichPresenceDeliveryPlan(plan presence.DeliveryPlan) error {
	if plan.SenderID == uuid.Nil {
		return fmt.Errorf("%w: sender is required", ErrRichPresenceDeliveryPlan)
	}
	switch plan.Category {
	case presence.CategoryServerVoice, presence.CategoryPrivateCall:
	default:
		return fmt.Errorf("%w: unsupported category", ErrRichPresenceDeliveryPlan)
	}
	if privacyCriticalRecipientCount(plan.UpdateRecipients) == 0 {
		return nil
	}
	payload := bytes.TrimSpace(plan.Payload)
	if plan.UpdatedAt <= 0 || plan.UpdatedAt > presence.MaxActivityUnixSeconds ||
		len(payload) < 2 || payload[0] != '{' ||
		payload[len(payload)-1] != '}' || !json.Valid(payload) {
		return fmt.Errorf("%w: update payload and timestamp are required", ErrRichPresenceDeliveryPlan)
	}
	return nil
}

func (h *Hub) marshalRichPresenceDeliveryFrame(
	senderID uuid.UUID,
	category presence.Category,
	minimized bool,
	payload json.RawMessage,
	updatedAt int64,
) ([]byte, error) {
	marshal := h.richPresenceFrameMarshaler
	if marshal == nil {
		marshal = marshalRichPresenceFrame
	}
	data, err := marshal(senderID, category, minimized, payload, updatedAt)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRichPresenceDeliveryMarshal, err)
	}
	return data, nil
}

func marshalRichPresenceFrame(
	senderID uuid.UUID,
	category presence.Category,
	minimized bool,
	payload json.RawMessage,
	updatedAt int64,
) ([]byte, error) {
	if payload == nil {
		return json.Marshal(OutgoingMessage{
			Type: "rich_presence_clear",
			Data: map[string]interface{}{
				keyUserID:  senderID.String(),
				"category": category,
			},
		})
	}
	return json.Marshal(OutgoingMessage{
		Type: "rich_presence_update",
		Data: map[string]interface{}{
			keyUserID:    senderID.String(),
			"category":   category,
			"minimized":  minimized,
			"payload":    payload,
			keyUpdatedAt: updatedAt,
		},
	})
}

// senderPresenceResolver answers the rich-presence policy's base-presence gate
// from the same Redis key the hub writes.
//
// It lives in this package rather than internal/presence for two reasons: the
// hub owns that key's lifecycle, and its failure logging must stay outside the
// activity core's AST log guards (internal/presence/activity_log_emissions_test.go).
type senderPresenceResolver struct {
	redis *redis.Client
	db    *sql.DB
	hub   *Hub
}

// NewSenderPresenceResolver builds the presence.SenderPresenceResolver consumed
// by both the activity service and the bootstrap snapshot service.
func NewSenderPresenceResolver(
	rdb *redis.Client,
	db *sql.DB,
	hub *Hub,
) presence.SenderPresenceResolver {
	return &senderPresenceResolver{redis: rdb, db: db, hub: hub}
}

// RichPresenceEmissionPermitted fails CLOSED on every uncertainty.
//
// It returns no error by contract: an error would reach failClosedGeneration and
// turn a transient Redis blip into a global Rich Presence disconnect (#2444).
// It is exactly RichPresenceEmissionState with the error absorbed, so the two
// can never disagree about whether emission is permitted — only about whether
// the answer was determined.
func (r *senderPresenceResolver) RichPresenceEmissionPermitted(
	ctx context.Context, senderID uuid.UUID,
) bool {
	permitted, err := r.RichPresenceEmissionState(ctx, senderID)
	return err == nil && permitted
}

// RichPresenceEmissionState is the same check with the indeterminate cases kept
// distinguishable, for the pre-mutation capture path only (see the contract on
// presence.SenderPresenceResolver).
//
// Every branch that returns an error is one where the resolver could not learn
// the sender's state, NOT one where it learned that emission is suppressed. A
// determined suppression — hub says no, no persisted status, an invisible or
// offline status, an active offline fence — returns (false, nil) exactly as
// before.
//
// Note the deliberate asymmetry with resolveSnapshotVisibleStatus, which treats
// a missing key as online. That path answers "what status do I display"; this
// one answers "may this user broadcast their location", so a missing key is
// offline and MUST suppress.
func (r *senderPresenceResolver) RichPresenceEmissionState(
	ctx context.Context, senderID uuid.UUID,
) (bool, error) {
	if r == nil || r.redis == nil {
		// A resolver with no transport cannot determine anything. Under the
		// bool form this was indistinguishable from a suppression; the capture
		// path needs it to be a refusal, not a silent empty audience.
		return false, errors.New("richpresence: resolver has no presence transport")
	}
	if !r.hub.richPresenceEmissionPermitted(senderID) {
		return false, nil // determined: the hub holds no emitting session
	}

	status, err := r.redis.Get(ctx, presence.StatusRedisKey(senderID)).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil // determined: no persisted visible status ever emits
	}
	if err != nil {
		log.Printf(
			"[richpresence] presence lookup failed for user %s; suppressing activity: %v",
			sanitizeLogValue(senderID.String()), err,
		)
		return false, fmt.Errorf("read persisted presence status: %w", err)
	}

	permitted := presence.EmissionPermittedForStatus(status)
	if !permitted && status != presence.StatusInvisible && status != presence.StatusOffline {
		// Invisible is the expected suppression; anything else reaching here is
		// a corrupt or unrecognised persisted value worth surfacing.
		log.Printf(
			"[richpresence] invalid persisted presence status for user %s: %q; suppressing activity",
			sanitizeLogValue(senderID.String()), sanitizeLogValue(status),
		)
	}
	if !permitted {
		return false, nil // determined: this status does not emit
	}
	if r.db == nil {
		return false, errors.New("richpresence: resolver has no fence database")
	}

	var fenced bool
	if err := r.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM presence_offline_fences WHERE user_id = $1)`, senderID,
	).Scan(&fenced); err != nil {
		log.Printf(
			"[richpresence] offline fence lookup failed for user %s; suppressing activity: %v",
			sanitizeLogValue(senderID.String()), err,
		)
		return false, fmt.Errorf("read presence offline fence: %w", err)
	}
	return !fenced, nil
}
