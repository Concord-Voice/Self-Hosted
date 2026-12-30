package channels

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmblock"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	// Each person added to a group asks for one unfenced rotation, so the budget
	// lets a group fill up in one window.
	dmRotateLimit  = dmlimits.MaxGroupParticipants
	dmRotateWindow = 24 * time.Hour

	errMsgInvalidConversationID    = "Invalid conversation ID"
	errMsgRotationNextEpoch        = "Key rotation must claim the next epoch"
	errMsgRotationNotHolder        = "You must hold the current key to rotate it"
	errMsgRotationIncomplete       = "Key rotation must wrap the key for every participant"
	errMsgRotationRecipientChanged = "A participant's encryption key changed; fetch their keys again"
	errMsgRotationGroupAdminOnly   = "Only the group's creator or an admin can rotate its key"

	errMsgRotationTemporarilyUnavailable = "Key rotation is temporarily unavailable"
)

var (
	// errDMEpochClaimStale: the batch names an epoch the conversation is not
	// at. Above current+1 would leave a gap no message references; below the
	// current epoch would write a NEW wrap under a superseded number. Either
	// way the refusal names the current epoch so the client can resync — a
	// claim at current+1 that finds current+1 already written is not stale
	// but a rewrap at that epoch, fenced by admitDMCurrentEpochWriteTx.
	errDMEpochClaimStale = errors.New("dm epoch claim is not the next epoch")
	// errDMEpochClaimNotHolder mirrors the channel rotator's admission: only a
	// holder of the current epoch may establish its successor, so a participant
	// who never received the key cannot re-key the conversation onto their own.
	// An epoch that no participant holds any more is the exception.
	errDMEpochClaimNotHolder = errors.New("dm epoch claim requires the current key")
	// errDMEpochClaimIncomplete: a successor batch that omits a participant
	// strands them at a revoked epoch the moment the claim commits — the prod
	// lockout of 2026-09-17 in miniature. Refuse the batch instead.
	errDMEpochClaimIncomplete = errors.New("dm epoch claim must wrap for every participant")
	// errDMEpochClaimStaleRecipient: a successor batch wrapped for a participant
	// against an identity key that has since rotated (#2420). Stored it would
	// be unusable; skipped it would strand them at the revoked epoch with no
	// way to claim out. The batch is refused so the caller refetches.
	errDMEpochClaimStaleRecipient = errors.New("dm epoch claim wrapped for a recipient whose key changed")
	// errDuplicateWrappedRecipient rejects two textual UUID aliases of one
	// recipient inside one map, whatever their values. Choosing either entry
	// would make a key-distribution request nondeterministic.
	errDuplicateWrappedRecipient = errors.New("wrapped-key request has duplicate recipient aliases")
)

// dmEpochClaimStaleError carries the epoch the conversation is actually at so
// the client can resynchronise; it Is errDMEpochClaimStale.
type dmEpochClaimStaleError struct{ current int }

func (e *dmEpochClaimStaleError) Error() string        { return errDMEpochClaimStale.Error() }
func (e *dmEpochClaimStaleError) Is(target error) bool { return target == errDMEpochClaimStale }

// dmEpochClaimIncompleteError counts the participants the batch left out; it
// Is errDMEpochClaimIncomplete. Ids are not carried — participants already know
// each other, but the count is all a client needs to refetch and retry.
type dmEpochClaimIncompleteError struct{ missing int }

func (e *dmEpochClaimIncompleteError) Error() string { return errDMEpochClaimIncomplete.Error() }
func (e *dmEpochClaimIncompleteError) Is(target error) bool {
	return target == errDMEpochClaimIncomplete
}

// dmEpochClaimStaleRecipientError counts the recipients whose identity key no
// longer matched; it Is errDMEpochClaimStaleRecipient.
type dmEpochClaimStaleRecipientError struct{ stale int }

func (e *dmEpochClaimStaleRecipientError) Error() string {
	return errDMEpochClaimStaleRecipient.Error()
}
func (e *dmEpochClaimStaleRecipientError) Is(target error) bool {
	return target == errDMEpochClaimStaleRecipient
}

// RotateDMKey is the manual seal-and-rotate for a DM conversation, and it is
// ATOMIC: the successor wraps for every current participant and the revocation
// of the current epoch commit in one transaction, or nothing does.
//
// Its predecessor in the dm package recorded the revocation first and answered
// "Key rotated" with no key material in the request at all, leaving the
// successor to the clients' rotation coordinator — which resolves members
// through a server a DM conversation does not have and returned silently. The
// only epoch anyone held was revoked, nobody could read or send, and no
// self-heal existed because the rewrap queue only serves a MISSING row, not a
// revoked one (prod, 2026-09-17). A body-less request is therefore refused: an
// old client that still speaks that contract fails its rotation rather than
// locking the thread.
//
// POST /dm/conversations/:id/rotate-key
func (h *Handler) RotateDMKey(c *gin.Context) {
	userID := c.GetString("user_id")
	convID := c.Param("id")

	parsedConvID, parseErr := uuid.Parse(convID)
	if parseErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidConversationID})
		return
	}
	// Canonicalize before the per-conversation limiter key is built — see
	// DistributeUnifiedKeys for why (#1218 red-team).
	convID = parsedConvID.String()

	isParticipant, err := h.dmParticipantExists(convID, userID)
	if err != nil {
		h.log.Error("dm key rotation: participant check failed",
			"conversation_id", sanitizeID(convID), "user_id", sanitizeID(userID), "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateKey})
		return
	}
	if !isParticipant {
		// Same not-found a non-participant gets from every unified key route:
		// no existence oracle.
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgContextNotFoundOrDenied})
		return
	}
	// The renderer offers the action to a group's creator only; the server
	// used to admit any participant, so a direct POST from any
	// member could re-key the group for everyone (CWE-602). Group authority
	// is the creator or an admin role — the same set that can change
	// membership. A 1:1 conversation has no hierarchy and either party may.
	allowed, err := h.dmRotationAuthority(convID, userID)
	if err != nil {
		h.log.Error("dm key rotation: authority check failed",
			"conversation_id", sanitizeID(convID), "user_id", sanitizeID(userID), "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateKey})
		return
	}
	if !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgRotationGroupAdminOnly})
		return
	}

	var req DistributeChannelKeysRequest
	if !bindStrictJSONBody(c, &req, maxDMWrappedKeysRequestBytes) {
		return
	}
	if len(req.WrappedKeys) == 0 || req.KeyVersion == nil || *req.KeyVersion <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	if len(req.WrappedKeys) > maxDMWrappedKeys || len(req.WrappedKeyVersions) > maxDMWrappedKeys {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTooManyWrappedKeys})
		return
	}
	// Refused before the budget reservation below, so a malformed map spends
	// no rotation budget.
	wrappedKeys, wrappedKeyVersions, ok := h.admitWrappedKeyMaps(c, req.WrappedKeys, req.WrappedKeyVersions)
	if !ok {
		return
	}
	req.WrappedKeys, req.WrappedKeyVersions = wrappedKeys, wrappedKeyVersions

	// The per-conversation budget (dmRotateLimit per 24 h) is shared with the unified
	// route and counts committed unfenced rotations only. A slot is reserved
	// atomically here, before the transaction, and returned unless an unfenced
	// rotation commits: a refusal, a rollback, or a fenced successor (one a
	// departure already named) spends nothing. If refusals spent it, one
	// member could exhaust it in seconds and block the owner's rotation for a
	// day. It sits after the body checks for the same reason.
	budget := h.reserveDMRotateBudget(c.Request.Context(), dmRotateBudgetKey(convID))
	outcome, rotErr := h.rotateDMKeyTx(c.Request.Context(), userID, middleware.TokenCredentialEpoch(c), convID, req, budget)
	if rotErr != nil || !outcome.unfencedRotation {
		h.releaseDMRotateBudget(budget)
	}
	if rotErr != nil {
		var exhausted *dmRotationBudgetExhaustedError
		if errors.As(rotErr, &exhausted) {
			middleware.RespondRateLimited(c, exhausted.retryAfter, dmRotateLimit)
			return
		}
		if status, body, known := keyDistributionErrorResponse(rotErr); known {
			c.JSON(status, body)
			return
		}
		if h.respondKeyDistributionTimeout(c, rotErr, convID, errMsgFailedRotateKey) {
			return
		}
		h.log.Error("dm key rotation failed", "error", rotErr, "conversation_id", sanitizeID(convID))
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateKey})
		return
	}

	h.log.Info("dm key rotated",
		"conversation_id", sanitizeID(convID), "user_id", sanitizeID(userID),
		"previous_version", outcome.previousVersion, "new_key_version", outcome.keyVersion)
	if outcome.previousVersion > 0 {
		// Every participant including the actor: BroadcastToUser reaches all
		// of a user's devices, and the actor's OTHER devices still hold the
		// revoked epoch in cache. The actor's own device re-checks and finds
		// the epoch already established (one GET).
		h.broadcastDMKeyRevocation(convID, outcome.previousVersion, outcome.keyVersion, "manual_rotation")
	}
	h.notifyDMKeyDistribution(convID, outcome.delivered)
	c.JSON(http.StatusOK, gin.H{"message": "Key rotated", "new_key_version": outcome.keyVersion})
}

// dmRotateBudgetKey is the per-conversation rotation budget key shared by
// both rotation routes.
func dmRotateBudgetKey(convID string) string {
	return fmt.Sprintf("ratelimit:dm_rotate:%s", convID)
}

// dmRotationAuthority reports whether userID may rotate convID's key: any party
// of a 1:1 conversation, and a group's creator or an admin-role participant.
func (h *Handler) dmRotationAuthority(convID, userID string) (bool, error) {
	return dmRotationAuthorityQuery(context.Background(), h.db, convID, userID)
}

func dmRotationAuthorityQuery(ctx context.Context, q dmKeyVersionQueryRower, convID, userID string) (bool, error) {
	var isGroup, isCreator bool
	var role sql.NullString
	err := q.QueryRowContext(ctx, `
		SELECT dc.is_group, COALESCE(dc.created_by = $2, FALSE), dp.role
		FROM dm_conversations dc
		JOIN dm_participants dp ON dp.conversation_id = dc.id AND dp.user_id = $2
		WHERE dc.id = $1
	`, convID, userID).Scan(&isGroup, &isCreator, &role)
	if err != nil {
		return false, fmt.Errorf("read dm rotation authority: %w", err)
	}
	return !isGroup || isCreator || (role.Valid && role.String == "admin"), nil
}

// dmRotationBudgetStatus is the state of one per-conversation rotation budget
// reservation. The zero value means "not reserved" and fails closed.
type dmRotationBudgetStatus int

const (
	dmRotationBudgetNotReserved dmRotationBudgetStatus = iota
	dmRotationBudgetReserved
	dmRotationBudgetExhausted
	dmRotationBudgetUnavailable
)

// dmRotationBudgetReservation is a slot taken (or refused) from the
// per-conversation budget before the rotation transaction opens. Only an
// unfenced rotation consults it; a fenced successor or a rewrap never does.
type dmRotationBudgetReservation struct {
	status     dmRotationBudgetStatus
	retryAfter time.Duration
	key        string
	// window names the budget window the slot came from. A refund applies
	// only while that window is still the current one.
	window string
}

var (
	// errDMRotationNotAuthorized: an unfenced group rotation by a participant
	// who is neither the creator nor an admin.
	errDMRotationNotAuthorized = errors.New("dm rotation requires the group creator or an admin")
	// errDMRotationBudgetExhausted: the conversation spent its unfenced
	// rotation budget. Use dmRotationBudgetExhaustedError for the retry time.
	errDMRotationBudgetExhausted = errors.New("dm rotation budget exhausted")
	// errDMRotationBudgetUnavailable: the budget could not be reserved, so an
	// unfenced rotation fails closed.
	errDMRotationBudgetUnavailable = errors.New("dm rotation budget unavailable")
)

// dmRotationBudgetExhaustedError carries the window's remaining time; it Is
// errDMRotationBudgetExhausted.
type dmRotationBudgetExhaustedError struct{ retryAfter time.Duration }

func (e *dmRotationBudgetExhaustedError) Error() string { return errDMRotationBudgetExhausted.Error() }
func (e *dmRotationBudgetExhaustedError) Is(target error) bool {
	return target == errDMRotationBudgetExhausted
}

// unfencedRotationErr is nil for a held slot, the exhausted error for a spent
// budget, and the unavailable error for everything else, the zero value
// included.
func (r dmRotationBudgetReservation) unfencedRotationErr() error {
	switch r.status {
	case dmRotationBudgetReserved:
		return nil
	case dmRotationBudgetExhausted:
		return &dmRotationBudgetExhaustedError{retryAfter: r.retryAfter}
	default:
		return errDMRotationBudgetUnavailable
	}
}

// reserveDMRotateBudgetScript takes one slot atomically. It returns
// {-1, window} for a reserved slot, or {seconds left, ""} when the budget is
// spent. A key without an expiry is re-armed, so a lost EXPIRE cannot block
// forever. KEYS[2] holds the window's id and expires with the counter: a new
// window (n == 1) takes the caller's ARGV[3], so a refund from a reservation
// of the previous window can be told apart and dropped.
var reserveDMRotateBudgetScript = redis.NewScript(`
local n = redis.call('INCR', KEYS[1])
local ttl = redis.call('TTL', KEYS[1])
local armed = false
if n == 1 or ttl < 0 then
  redis.call('EXPIRE', KEYS[1], ARGV[2])
  ttl = tonumber(ARGV[2])
  armed = true
end
-- PTTL reads 0 in the key's last millisecond, which PX refuses.
local pttl = math.max(redis.call('PTTL', KEYS[1]), 1)
if n == 1 or redis.call('EXISTS', KEYS[2]) == 0 then
  redis.call('SET', KEYS[2], ARGV[3], 'PX', pttl)
elseif armed then
  redis.call('PEXPIRE', KEYS[2], pttl)
end
if n > tonumber(ARGV[1]) then
  -- DECRBY, not DECR: the managed Redis ACL grants only DECRBY.
  redis.call('DECRBY', KEYS[1], 1)
  return {ttl, ''}
end
return {-1, redis.call('GET', KEYS[2])}
`)

// releaseDMRotateBudgetScript returns one slot, never below zero, and only
// while ARGV[1] is still the current window. A slot from an earlier window
// expired with it; taking one from the new window would drop the charge of a
// rotation that committed there.
var releaseDMRotateBudgetScript = redis.NewScript(`
if redis.call('GET', KEYS[2]) ~= ARGV[1] then
  return 0
end
local n = tonumber(redis.call('GET', KEYS[1]) or '0')
if n > 0 then
  -- DECRBY, not DECR: the managed Redis ACL grants only DECRBY.
  return redis.call('DECRBY', KEYS[1], 1)
end
return 0
`)

// dmRotateBudgetWindowKey holds the id of the counter's current window.
func dmRotateBudgetWindowKey(key string) string {
	return key + ":window"
}

// reserveDMRotateBudget takes one slot of the per-conversation rotation
// budget before the rotation transaction opens, so no Redis call runs
// between BEGIN and COMMIT. Two callers can never both take the last slot.
// Any Redis fault, a timeout or a nil client reports unavailable.
func (h *Handler) reserveDMRotateBudget(ctx context.Context, key string) dmRotationBudgetReservation {
	if h.redis == nil {
		return dmRotationBudgetReservation{status: dmRotationBudgetUnavailable, key: key}
	}
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	res, err := reserveDMRotateBudgetScript.Run(ctx, h.redis, []string{key, dmRotateBudgetWindowKey(key)},
		dmRotateLimit, int(dmRotateWindow/time.Second), uuid.NewString()).Slice()
	var ttl int64
	var window string
	if err == nil {
		ttl, window, err = parseDMRotateBudgetReply(res)
	}
	if err != nil {
		h.log.Warn("dm rotation budget unavailable", "error", err)
		return dmRotationBudgetReservation{status: dmRotationBudgetUnavailable, key: key}
	}
	if ttl >= 0 {
		retry := time.Duration(ttl) * time.Second
		if retry <= 0 {
			retry = time.Second
		}
		return dmRotationBudgetReservation{status: dmRotationBudgetExhausted, retryAfter: retry, key: key}
	}
	return dmRotationBudgetReservation{status: dmRotationBudgetReserved, key: key, window: window}
}

// parseDMRotateBudgetReply reads the reserve script's {ttl, window} reply.
func parseDMRotateBudgetReply(res []interface{}) (int64, string, error) {
	if len(res) != 2 {
		return 0, "", fmt.Errorf("dm rotation budget reply has %d fields", len(res))
	}
	ttl, ok := res[0].(int64)
	if !ok {
		return 0, "", fmt.Errorf("dm rotation budget reply ttl is %T", res[0])
	}
	window, ok := res[1].(string)
	if !ok {
		return 0, "", fmt.Errorf("dm rotation budget reply window is %T", res[1])
	}
	return ttl, window, nil
}

// releaseDMRotateBudget returns a reserved slot that no committed unfenced
// rotation used. It is a no-op for any other reservation. A failed release is
// logged and leaves the counter one high, which errs toward refusing.
func (h *Handler) releaseDMRotateBudget(r dmRotationBudgetReservation) {
	if r.status != dmRotationBudgetReserved || h.redis == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if err := releaseDMRotateBudgetScript.Run(ctx, h.redis, []string{r.key, dmRotateBudgetWindowKey(r.key)}, r.window).Err(); err != nil {
		h.log.Warn("dm rotation budget release failed", "error", err)
	}
}

func (h *Handler) rollbackDMRotationTx(tx *sql.Tx) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		h.log.Error("Failed to rollback dm rotation tx", "error", err)
	}
}

// rotateDMKeyTx runs the shared DM distribution transaction body as a successor
// claim; distributeDMKeysTx records the revocation of the epoch it supersedes
// in the same commit. The claim fences (next epoch only, current-key holder
// only while one remains, every participant wrapped, no stale recipient) live there so the
// unified route enforces them too; what this route adds is that a rotation
// must ADVANCE — a batch at the current epoch is a rewrap, not a rotation,
// and is refused here.
func (h *Handler) rotateDMKeyTx(ctx context.Context, actorID, tokenEpoch, convID string, req DistributeChannelKeysRequest, budget dmRotationBudgetReservation) (dmDistributionOutcome, error) {
	batch := dmDistributionBatch{
		actorID:             actorID,
		tokenEpoch:          tokenEpoch,
		conversationID:      convID,
		wrappedKeys:         req.WrappedKeys,
		wrappedKeyVersions:  req.WrappedKeyVersions,
		explicitVersion:     req.KeyVersion,
		reason:              "manual_rotation",
		budget:              budget,
		afterSuccessorAdmit: h.afterDMSuccessorAdmitHook,
	}
	for attempt := 0; attempt < dmDistributionTopologyAttempts; attempt++ {
		tx, err := h.db.BeginTx(ctx, nil)
		if err != nil {
			return dmDistributionOutcome{}, fmt.Errorf("begin dm rotation tx: %w", err)
		}
		defer h.rollbackDMRotationTx(tx)
		if err := setDistributionTimeouts(ctx, tx); err != nil {
			h.rollbackDMRotationTx(tx)
			return dmDistributionOutcome{}, err
		}
		outcome, err := distributeDMKeysTx(ctx, tx, batch)
		if err != nil {
			h.rollbackDMRotationTx(tx)
			if errors.Is(err, dmblock.ErrMembershipChanged) && attempt+1 < dmDistributionTopologyAttempts {
				continue
			}
			return dmDistributionOutcome{}, err
		}
		if outcome.keyVersion != outcome.previousVersion+1 {
			h.rollbackDMRotationTx(tx)
			return dmDistributionOutcome{}, &dmEpochClaimStaleError{current: outcome.previousVersion}
		}
		if err := tx.Commit(); err != nil {
			h.rollbackDMRotationTx(tx)
			return dmDistributionOutcome{}, fmt.Errorf("commit dm rotation tx: %w", err)
		}
		return outcome, nil
	}
	return dmDistributionOutcome{}, fmt.Errorf("retry dm rotation topology: %w", dmblock.ErrMembershipChanged)
}

// dmParticipantExists reports whether userID is a participant of an existing
// conversation — the same single query the unified distribute route runs.
func (h *Handler) dmParticipantExists(convID, userID string) (bool, error) {
	var exists bool
	err := h.db.QueryRow(`
		SELECT EXISTS(
			SELECT 1 FROM dm_conversations dc
			INNER JOIN dm_participants dp ON dp.conversation_id = dc.id AND dp.user_id = $2
			WHERE dc.id = $1
		)
	`, convID, userID).Scan(&exists)
	return exists, err
}

// broadcastDMKeyRevocation tells every participant, the actor included, that
// an epoch was revoked and which one succeeds it — the same key_revocation
// event the server-channel rotator emits, so the client's existing handler
// invalidates its cached key and runs the rotation coordinator. Post-commit
// only; a failed lookup drops the broadcast. The successor wraps are already
// committed, so a current-key fetch returns the successor, not REVOKED_EPOCH.
// A device that missed the event recovers on its next send at the revoked
// epoch: enforceDMEpoch refuses it with an epoch_revoked error, which the
// client handles the same way.
func (h *Handler) broadcastDMKeyRevocation(convID string, revokedEpoch, successorEpoch int, reason string) {
	h.broadcastToDMParticipants(convID, "", websocket.OutgoingMessage{
		Type: "key_revocation",
		Data: map[string]interface{}{
			"channel_id":    convID,
			"revoked_epoch": revokedEpoch,
			"new_epoch":     successorEpoch,
			"reason":        reason,
		},
	})
}

// notifyDMKeyNeeded pages every other participant to run its pending rewrap
// queue after requesterID enrolled a request on convID. The payload is the
// server-channel key_needed shape minus server_id, which a DM does not have;
// the client's handler reads only channel_ids. Non-holders fetch an empty
// queue — the pending-keys reader (pendingKeyRequestsPage) serves a DM row to
// current-epoch holders only.
func (h *Handler) notifyDMKeyNeeded(convID, requesterID string) {
	h.broadcastToDMParticipants(convID, requesterID, websocket.OutgoingMessage{
		Type: "key_needed",
		Data: map[string]interface{}{
			"user_id":     requesterID,
			"channel_ids": []string{convID},
		},
	})
}

// broadcastToDMParticipants sends msg to every participant of convID except
// excludeUserID (pass "" to include everyone). A participant lookup failure
// is logged and the send skipped: every caller is a best-effort push whose
// absence the client tolerates (a reconnect or the next key fetch re-cues it).
func (h *Handler) broadcastToDMParticipants(convID, excludeUserID string, msg websocket.OutgoingMessage) {
	if h.hub == nil {
		return
	}
	rows, err := h.db.Query(`SELECT user_id FROM dm_participants WHERE conversation_id = $1`, convID)
	if err != nil {
		h.log.Warn("dm participant broadcast: participant lookup failed",
			"conversation_id", sanitizeID(convID), "event", msg.Type, "error", err)
		return
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			h.log.Warn("dm participant broadcast: participant scan failed",
				"conversation_id", sanitizeID(convID), "event", msg.Type, "error", err)
			continue
		}
		if uid == excludeUserID {
			continue
		}
		if parsed, parseErr := uuid.Parse(uid); parseErr == nil {
			h.hub.BroadcastToUser(parsed, msg)
		}
	}
	if err := rows.Err(); err != nil {
		// Best-effort fan-out, but a truncated one must not be invisible: a
		// participant not reached learns of the epoch on their next fetch.
		h.log.Warn("dm participant broadcast: participant iteration failed",
			"conversation_id", sanitizeID(convID), "event", msg.Type, "error", err)
	}
}
