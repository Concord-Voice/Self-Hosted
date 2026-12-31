// Package messages provides handlers for managing chat messages.
package messages

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/age"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/klipy"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/opsmetrics"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/purge"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/reservationquota"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/serveractivity"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servertag"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
)

const (
	errMsgInvalidRequestBody     = "Invalid request body"
	errMsgInvalidMessageID       = "Invalid message ID"
	errMsgInsufficientPerms      = "Insufficient permissions"
	errMsgMessageNotFound        = "Message not found"
	errMsgFailedCheckPerms       = "Failed to check permissions"
	errMsgFailedFetchMessages    = "Failed to fetch messages"
	errMsgFailedSendMessage      = "Failed to send message"
	errMsgFailedUpdateMessage    = "Failed to update message"
	errMsgFailedDeleteMessage    = "Failed to delete message"
	errMsgFailedSuppressEmbeds   = "Failed to suppress embeds"
	errMsgInsufficientPermsLower = "insufficient permissions"
	errMsgNotMember              = "Not a member of this channel's server"
	errMsgFailedCheckMembership  = "Failed to check membership"
	errMsgInvalidCiphertext      = "Invalid ciphertext format for E2EE channel"
	errMsgInvalidKeyVersion      = "key_version is required and must be a positive integer"
	errMsgMemberTimedOut         = "Member is timed out"
	errMsgFailedVerifyKeyEpoch   = "Failed to verify key epoch"
	messageWriteTimeout          = 3 * time.Second
)

var errMessageDeleteGuardRejected = errors.New("message delete guard rejected")

// respondGuardTxError maps a credepoch.GuardTx failure onto the wire (#2201
// review), mirroring channels.respondKeyDistributionError: an epoch-fence
// rejection is the middleware-identical generic 401; any other failure (a
// store/lock read error, e.g. "credepoch: guard read") is a logged 500 —
// otherwise a transient DB error looks like "re-authenticate" to the client
// and leaves no log trail.
func (h *Handler) respondGuardTxError(c *gin.Context, err error, genericMsg string) {
	if errors.Is(err, credepoch.ErrEpochMismatch) || errors.Is(err, credepoch.ErrBlocked) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return
	}
	h.log.Error("credential-epoch guard read failed", "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": genericMsg})
}

// minCiphertextSize is the minimum base64-decoded size for a valid AES-GCM ciphertext:
// 12 bytes IV + 16 bytes auth tag = 28 bytes minimum (empty plaintext).
const minCiphertextSize = 28

// isValidCiphertext checks that content is valid base64 and meets the minimum
// size for an AES-256-GCM ciphertext (12-byte IV + 16-byte auth tag).
func isValidCiphertext(content string) bool {
	decoded, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		return false
	}
	return len(decoded) >= minCiphertextSize
}

// Handler handles message-related requests
type Handler struct {
	db           *sql.DB
	log          *logger.Logger
	hub          *websocket.Hub
	resolver     *rbac.Resolver
	purgeEngine  *purge.Engine // bulk message purge (#1352)
	ops          OpsCounter
	redis        *redis.Client                   // delete-rate soft-lock counter + its MFA confirmation's attempt budget (#3455)
	mfaVerifier  stepup.MFATxCodeVerifier        // step-up auth for the delete-rate soft-lock's MFA confirmation (#3455)
	serverTiers  entitlements.ServerTierResolver // server-axis tier resolver for sender server tags (#2477)
	instanceType string                          // deployment instance type (e.g. "selfhost", "hosted")

	// beforeSoftLockConfirmHook is a test-only ordering seam (the dm
	// afterCandidateReadHook precedent): it runs after the soft-lock's
	// unlocked population read and before the transaction that re-reads it
	// under lock, so a test can flip the server's enforcement in flight. Nil
	// in production: NewHandler never sets it and only export_test.go can.
	beforeSoftLockConfirmHook func()
}

// OpsCounter is the optional aggregate counter sink used after committed writes.
type OpsCounter interface {
	Increment(opsmetrics.MetricKey)
}

type epochQueryRower interface {
	QueryRowContext(context.Context, string, ...interface{}) *sql.Row
}

type messageChannelAuthorization struct {
	serverID   string
	channelID  string
	userID     string
	required   rbac.Permission
	genericMsg string
	// manageAllCoversOwn lets PermManageAllMessages satisfy a
	// PermManageOwnMessages requirement. Only delete sets it; edit must hold
	// ManageOwn itself, matching its preflight.
	manageAllCoversOwn bool
}

// NewHandler creates a new message handler. purgeEngine backs the bulk-purge
// endpoints (#1352); opsCounters stays variadic (main's #1689 shape) so it
// remains optional for callers that do not report aggregate metrics.
func NewHandler(db *sql.DB, log *logger.Logger, hub *websocket.Hub, resolver *rbac.Resolver, purgeEngine *purge.Engine, opsCounters ...OpsCounter) *Handler {
	handler := &Handler{
		db:          db,
		log:         log,
		hub:         hub,
		resolver:    resolver,
		purgeEngine: purgeEngine,
	}
	if len(opsCounters) > 0 {
		handler.ops = opsCounters[0]
	}
	return handler
}

// SetMFAVerifier wires the verifier that checks the delete-rate soft-lock's
// MFA confirmation (#3455). An unwired verifier fails closed (500 on every
// over-threshold delete), which is why the router boot guard asks
// HasMFAVerifier. Pattern mirrors servers.Handler's own SetMFAVerifier.
func (h *Handler) SetMFAVerifier(v stepup.MFATxCodeVerifier) { h.mfaVerifier = v }

// HasMFAVerifier reports whether SetMFAVerifier was called with a non-nil
// verifier. The router's boot guard interrogates the HANDLER through this.
func (h *Handler) HasMFAVerifier() bool { return h.mfaVerifier != nil }

// SetRedis wires the client behind the delete-rate soft-lock counter and its
// MFA confirmation's attempt budget (#3455). A nil client fails the soft-lock
// closed (503), which is safe but silent, so the boot guard asks HasRedis.
func (h *Handler) SetRedis(client *redis.Client) { h.redis = client }

// HasRedis reports whether SetRedis was called with a non-nil client.
func (h *Handler) HasRedis() bool { return h.redis != nil }

// SetServerTierResolver wires the server-axis tier resolver used to filter
// sender-worn server tags on channel messages (#2477).
func (h *Handler) SetServerTierResolver(r entitlements.ServerTierResolver) {
	h.serverTiers = r
}

// SetInstanceType sets the deployment instance type (e.g. "selfhost", "hosted")
// used for tier-gated custom emoji reaction checks.
func (h *Handler) SetInstanceType(instanceType string) {
	h.instanceType = instanceType
}

// SendMessageRequest represents a request to send a message.
// Max content length is 65536 bytes (64 KiB) of ciphertext — sized for a future
// 10,240-char paid-tier message under worst-case CJK UTF-8 (3 bytes/char) plus
// AES-GCM + base64 envelope, with ~60% headroom for envelope evolution.
type SendMessageRequest struct {
	ChannelID   string  `json:"channel_id" binding:"required,uuid"`
	Content     string  `json:"content" binding:"required,min=1,max=65536"`
	KeyVersion  int     `json:"key_version" binding:"required,min=1"`
	ReplyToID   *string `json:"reply_to_id,omitempty"`  // Optional: UUID of message being replied to (must be same channel)
	MentionMeta string  `json:"mention_meta,omitempty"` // Accepted but unused — mention routing is WebSocket-only. Field exists so REST clients don't get a 400 for including it.
	GifSlug     *string `json:"gif_slug,omitempty"`     // Optional: KLIPY GIF slug to embed in the message
}

// UpdateMessageRequest represents a request to update a message.
// Max content length is 65536 bytes (64 KiB) — matches SendMessageRequest.
// The embedded stepup.Fields confirm an edit of a message past the edit grace
// window when the delete-rate soft-lock has tripped.
type UpdateMessageRequest struct {
	Content    string `json:"content" binding:"required,min=1,max=65536"`
	KeyVersion int    `json:"key_version" binding:"required,min=1"`
	stepup.Fields
}

// isFKViolation returns true if the error is a PostgreSQL foreign key violation (23503).
func isFKViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23503"
}

// enforceChannelNSFWAccess fails closed when isNSFW is true and the user lacks
// both verified 18+ age status and account-level nsfw_access_enabled.
func (h *Handler) enforceChannelNSFWAccess(c *gin.Context, q age.QueryRower, userID string, isNSFW bool, genericErrMsg string) bool {
	if !isNSFW {
		return true
	}
	allowed, err := age.CanAccessNSFW(c.Request.Context(), q, userID)
	if err != nil {
		h.log.Error("Failed to verify NSFW access", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": genericErrMsg})
		return false
	}
	if !allowed {
		c.JSON(http.StatusForbidden, gin.H{
			"error": "NSFW access is required for this channel",
			"code":  "nsfw_access_required",
		})
		return false
	}
	return true
}

// checkChannelAccess validates channel ID, checks membership, and verifies both
// the channel type's view bit and PermReadMessageHistory on one resolved value.
// Returns (serverID, ok). On failure, writes the JSON error to c.
func (h *Handler) checkChannelAccess(c *gin.Context, channelID, userID string) (string, bool) {
	if _, err := uuid.Parse(channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid channel ID"})
		return "", false
	}

	var serverID, channelType string
	var isNSFW bool
	err := h.db.QueryRow(`
		SELECT c.server_id, c.type, c.is_nsfw FROM channels c
		INNER JOIN server_members sm ON c.server_id = sm.server_id
		WHERE c.id = $1 AND sm.user_id = $2
	`, channelID, userID).Scan(&serverID, &channelType, &isNSFW)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
		return "", false
	}
	if err != nil {
		h.log.Error(errMsgFailedCheckMembership, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchMessages})
		return "", false
	}

	perms, permErr := h.resolver.GetEffectivePermissions(c.Request.Context(), serverID, userID, channelID)
	if permErr != nil {
		if errors.Is(permErr, rbac.ErrNotMember) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
			return "", false
		}
		h.log.Error(errMsgFailedCheckPerms, "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchMessages})
		return "", false
	}
	if !rbac.CanReadChannelContent(perms, channelType) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return "", false
	}
	if !h.enforceChannelNSFWAccess(c, h.db, userID, isNSFW, errMsgFailedFetchMessages) {
		return "", false
	}

	return serverID, true
}

// parsePagination extracts and validates limit + before cursor from query params.
func parsePagination(c *gin.Context) (limit int, before string, ok bool) {
	limit = 50
	if limitParam := c.Query("limit"); limitParam != "" {
		if l, err := strconv.Atoi(limitParam); err == nil && l > 0 && l <= 100 {
			limit = l
		}
	}
	before = c.Query("before")
	if before != "" {
		if _, err := uuid.Parse(before); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid 'before' parameter"})
			return 0, "", false
		}
	}
	return limit, before, true
}

// parseBulkPagination is like parsePagination but with a higher default and max limit (200)
// for the search backfill bulk endpoint.
func parseBulkPagination(c *gin.Context) (limit int, before string, ok bool) {
	limit = 200
	if limitParam := c.Query("limit"); limitParam != "" {
		if l, err := strconv.Atoi(limitParam); err == nil && l > 0 && l <= 200 {
			limit = l
		}
	}
	before = c.Query("before")
	if before != "" {
		if _, err := uuid.Parse(before); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid 'before' parameter"})
			return 0, "", false
		}
	}
	return limit, before, true
}

// parseBulkSince reads the optional `since` lower bound (RFC 3339) a search
// chunk sends (#3875). A zero time means no bound. Only an absent parameter is
// unbounded: `?since=` sent empty is a value, and it is refused like any other
// that does not parse.
func parseBulkSince(c *gin.Context) (time.Time, bool) {
	raw, ok := c.GetQuery("since")
	if !ok {
		return time.Time{}, true
	}
	since, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid 'since' parameter"})
		return time.Time{}, false
	}
	return since, true
}

// GetMessagesBulk returns message history with a larger page size (200) for
// search. Search reads only id, author, time and ciphertext, so the bulk page
// skips the reaction, reply and attachment enrichment GetMessages runs (#3875).
func (h *Handler) GetMessagesBulk(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")

	if _, ok := h.checkChannelAccess(c, channelID, userID); !ok {
		return
	}

	limit, before, ok := parseBulkPagination(c)
	if !ok {
		return
	}

	since, ok := parseBulkSince(c)
	if !ok {
		return
	}

	messages, err := h.queryMessages(c.Request.Context(), channelID, userID, before, since, limit, false)
	if err != nil {
		h.log.Error("Failed to query messages (bulk)", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchMessages})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"messages": messages,
		"count":    len(messages),
	})
}

// enrichMessages batch-loads reactions and replied-to summaries onto messages (non-fatal on failure).
func (h *Handler) enrichMessages(messages []models.MessageWithUser, userID string) {
	if len(messages) == 0 {
		return
	}
	h.attachReactions(messages, userID)
	h.attachRepliedTo(messages, userID)
	h.attachAttachments(messages, userID)
}

// attachAttachments batch-loads and attaches file attachment summaries to messages.
func (h *Handler) attachAttachments(messages []models.MessageWithUser, userID string) {
	messageIDs := make([]string, len(messages))
	for i, m := range messages {
		messageIDs[i] = m.ID
	}
	attachmentMap, err := loadAttachmentsForMessages(h.db, messageIDs, userID)
	if err != nil {
		h.log.Error("Failed to load attachments", "error", err)
		return
	}
	for i := range messages {
		if attachments, ok := attachmentMap[messages[i].ID]; ok {
			messages[i].Attachments = attachments
		}
	}
}

// attachReactions batch-loads and attaches reaction summaries to messages.
func (h *Handler) attachReactions(messages []models.MessageWithUser, userID string) {
	messageIDs := make([]string, len(messages))
	for i, m := range messages {
		messageIDs[i] = m.ID
	}
	reactionMap, err := loadReactionsForMessages(h.db, messageIDs, userID)
	if err != nil {
		h.log.Error("Failed to load reactions", "error", err)
		return
	}
	for i := range messages {
		if reactions, ok := reactionMap[messages[i].ID]; ok {
			messages[i].Reactions = reactions
		}
	}
}

// attachRepliedTo batch-loads and attaches replied-to summaries to messages.
func (h *Handler) attachRepliedTo(messages []models.MessageWithUser, userID string) {
	replyMap, err := loadRepliedToForMessages(h.db, messages, userID)
	if err != nil {
		h.log.Error("Failed to load replied-to summaries", "error", err)
		return
	}
	if replyMap == nil {
		return
	}
	for i := range messages {
		if summary, ok := replyMap[messages[i].ID]; ok {
			messages[i].RepliedTo = summary
		}
	}
}

// GetMessages returns message history for a channel
func (h *Handler) GetMessages(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")

	if _, ok := h.checkChannelAccess(c, channelID, userID); !ok {
		return
	}
	reactionSummary, ok := ParseReactionSummary(c)
	if !ok {
		return
	}

	limit, before, ok := parsePagination(c)
	if !ok {
		return
	}

	messages, err := h.queryMessages(c.Request.Context(), channelID, userID, before, time.Time{}, limit, true)
	if err != nil {
		h.log.Error("Failed to query messages", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchMessages})
		return
	}

	if reactionSummary {
		if err := h.enrichNegotiatedMessages(c.Request.Context(), messages, userID); err != nil {
			h.log.Error("load reaction summaries", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchReactions})
			return
		}
	} else {
		h.enrichMessages(messages, userID)
	}

	c.JSON(http.StatusOK, gin.H{
		"messages": messages,
		"count":    len(messages),
	})
}

// queryMessages fetches messages for a channel, newest first, with optional
// cursor-based pagination and an optional lower time bound. Placeholders are
// fixed literals ($1 channel, $2 limit, $3 viewer, then the optional cursor
// and optional since bound in that order) — every value is parameterized (no
// interpolation). A zero since means no bound; the bound is inclusive.
//
// Both the order and the cursor are the pair (created_at, id), descending. id is
// the tie-breaker for messages that share a created_at (a bulk import, or two
// sends in the same microsecond): a strict `created_at < cursor` would skip every
// tied row for good, and ordering by created_at alone would let LIMIT cut a run
// of tied rows differently from one request to the next. The cursor is a row
// comparison against the cursor message's own (created_at, id), so a page ends
// and the next one resumes at exactly the same row. PostgreSQL derives a
// `created_at <=` bound from the leading column of that comparison, so the
// (channel_id, created_at) index range scan is kept without repeating the bound
// by hand.
func (h *Handler) queryMessages(ctx context.Context, channelID, userID, before string, since time.Time, limit int, includeServerTags bool) ([]models.MessageWithUser, error) {
	query := `
		SELECT m.id, m.channel_id, COALESCE(m.user_id::text,''), m.content, m.key_version, m.e2ee_format,
		       m.embeds_suppressed, CASE WHEN erasure_history_can_read('channel', m.reply_to_id, $3::uuid)
                THEN m.reply_to_id END, m.pinned_at, m.pinned_by, m.edited_at, m.expires_at, m.created_at, m.updated_at,
		       m.type, m.expiration_event_payload,
		       u.username, u.display_name, u.avatar_url,
		       erasure_history_departed('channel', m.id),
		       sm_badge.server_id, s_badge.tag_text, s_badge.tag_icon, s_badge.tag_color
		FROM messages m
		LEFT JOIN users u ON m.user_id = u.id AND NOT erasure_history_departed('channel', m.id)
		LEFT JOIN server_members sm_badge
		    ON sm_badge.server_id = u.badge_server_id AND sm_badge.user_id = u.id
		LEFT JOIN servers s_badge
		    ON s_badge.id = sm_badge.server_id
		WHERE m.channel_id = $1
		  AND erasure_history_can_read('channel', m.id, $3::uuid)
		  AND (u.id IS NOT NULL OR erasure_history_departed('channel', m.id))`
	args := []interface{}{channelID, limit, userID}

	if before != "" {
		// Scoped to $1 so a cursor naming another channel's message reads as
		// unknown rather than leaking its existence and timestamp: an unknown
		// cursor yields a NULL row, the comparison is NULL, and the page is empty.
		query += `
		  AND (m.created_at, m.id) < (SELECT c.created_at, c.id FROM messages c WHERE c.id = $4 AND c.channel_id = $1 AND erasure_history_can_read('channel', c.id, $3::uuid))`
		args = append(args, before)
	}
	if !since.IsZero() {
		// Fixed literals keep every value a parameter and keep the
		// (channel_id, created_at) index range scan.
		if before != "" {
			query += `
		  AND m.created_at >= $5`
		} else {
			query += `
		  AND m.created_at >= $4`
		}
		args = append(args, since)
	}
	query += `
		ORDER BY m.created_at DESC, m.id DESC
		LIMIT $2`

	rows, err := h.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	messages := []models.MessageWithUser{}
	var rawTags []servertag.RawTag
	for rows.Next() {
		var msg models.MessageWithUser
		// Scan through []byte so a NULL payload from ordinary messages remains
		// nil rather than failing conversion to json.RawMessage.
		var expirationEventRaw []byte
		var username, displayName, avatarURL sql.NullString
		var departed bool
		var badgeServerID, tagText, tagIcon, tagColor sql.NullString
		scanErr := rows.Scan(
			&msg.ID,
			&msg.ChannelID,
			&msg.UserID,
			&msg.Content,
			&msg.KeyVersion,
			&msg.E2EEFormat,
			&msg.EmbedsSuppressed,
			&msg.ReplyToID,
			&msg.PinnedAt,
			&msg.PinnedBy,
			&msg.EditedAt,
			&msg.ExpiresAt,
			&msg.CreatedAt,
			&msg.UpdatedAt,
			&msg.Type,
			&expirationEventRaw,
			&username,
			&displayName,
			&avatarURL,
			&departed,
			&badgeServerID,
			&tagText,
			&tagIcon,
			&tagColor,
		)
		// A skipped row would answer 200 with a gap the cursor then steps
		// over for good, and the search backfill would never index it.
		if scanErr != nil {
			return nil, fmt.Errorf("scan message row: %w", scanErr)
		}
		if len(expirationEventRaw) > 0 {
			msg.ExpirationEventPayload = json.RawMessage(expirationEventRaw)
		}
		applyMessageAuthorProjection(&msg, username, displayName, avatarURL, departed)
		messages = append(messages, msg)
		if includeServerTags {
			rawTags = append(rawTags, servertag.RawTag{
				ServerID: badgeServerID.String,
				Text:     tagText,
				Icon:     tagIcon,
				Color:    tagColor,
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if includeServerTags {
		filteredTags := servertag.BatchFilterForDisplay(ctx, h.serverTiers, rawTags)
		for i := range messages {
			messages[i].ServerTag = filteredTags[i]
		}
	}
	return messages, nil
}

// Only a verified identity-bound format can need an authentication input.
// Legacy presentation must not expose the departing account ID.
func applyMessageAuthorProjection(msg *models.MessageWithUser, username, displayName, avatarURL sql.NullString, departed bool) {
	if departed {
		msg.AuthorDeleted = true
		if msg.E2EEFormat == nil {
			msg.UserID = ""
		}
		msg.Username = "Deleted account"
		msg.DisplayName = nil
		msg.AvatarURL = nil
		return
	}
	msg.Username = username.String
	if displayName.Valid {
		msg.DisplayName = &displayName.String
	}
	if avatarURL.Valid {
		msg.AvatarURL = &avatarURL.String
	}
}

// validateReplyToID checks that a reply_to_id is a valid UUID referencing a message
// in the given channel. Returns the validated pointer and whether to continue.
// On validation failure, writes the appropriate JSON error to c.
func (h *Handler) validateReplyToID(c *gin.Context, replyToID *string, channelID string) (*string, bool) {
	if replyToID == nil || *replyToID == "" {
		return nil, true
	}
	if _, err := uuid.Parse(*replyToID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid reply_to_id"})
		return nil, false
	}
	var replyChannelUUID uuid.UUID
	err := h.db.QueryRow(`SELECT channel_id FROM messages WHERE id = $1`, *replyToID).Scan(&replyChannelUUID)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Reply target message not found"})
		return nil, false
	}
	if err != nil {
		h.log.Error("Failed to validate reply_to_id", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendMessage})
		return nil, false
	}
	parsedChannelID, _ := uuid.Parse(channelID)
	if replyChannelUUID != parsedChannelID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Reply target must be in the same channel"})
		return nil, false
	}
	return replyToID, true
}

// checkSendAccess validates membership, the channel's view bit, PermSendMessages, and fetches
// the embed policy. Returns (serverID, membershipIncarnation, allowEmbeds, ok). On failure,
// writes the JSON error to c.
func (h *Handler) checkSendAccess(c *gin.Context, channelID, userID string) (string, time.Time, bool, bool) {
	var serverID, channelType string
	var membershipIncarnation time.Time
	var serverAllowEmbeds, isNSFW bool
	var timedOutUntil sql.NullTime
	err := h.db.QueryRow(`
		SELECT c.server_id, c.type, c.is_nsfw, sm.joined_at, s.allow_embedded_content, sm.timed_out_until
		FROM channels c
		INNER JOIN server_members sm ON c.server_id = sm.server_id
		INNER JOIN servers s ON c.server_id = s.id
		WHERE c.id = $1 AND sm.user_id = $2
	`, channelID, userID).Scan(&serverID, &channelType, &isNSFW, &membershipIncarnation, &serverAllowEmbeds, &timedOutUntil)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
		return "", time.Time{}, false, false
	}
	if err != nil {
		h.log.Error(errMsgFailedCheckMembership, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendMessage})
		return "", time.Time{}, false, false
	}

	effectivePerms, permErr := h.resolver.ResolveEffectivePermissionsUncached(c.Request.Context(), serverID, userID, channelID)
	if errors.Is(permErr, rbac.ErrNotMember) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
		return "", time.Time{}, false, false
	}
	if permErr != nil {
		h.log.Error(errMsgFailedCheckPerms, "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendMessage})
		return "", time.Time{}, false, false
	}
	// Send alone is not enough: a channel is made private by denying its view bit while
	// Send stays granted by the base role, so both are required, as on the WebSocket path.
	if !rbac.CanViewChannel(effectivePerms, channelType) || !effectivePerms.Has(rbac.PermSendMessages) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return "", time.Time{}, false, false
	}
	if timedOutUntil.Valid && timedOutUntil.Time.After(time.Now().UTC()) {
		c.JSON(http.StatusForbidden, gin.H{
			"error":           errMsgMemberTimedOut,
			"code":            "member_timed_out",
			"timed_out_until": timedOutUntil.Time,
		})
		return "", time.Time{}, false, false
	}
	if !h.enforceChannelNSFWAccess(c, h.db, userID, isNSFW, errMsgFailedSendMessage) {
		return "", time.Time{}, false, false
	}

	return serverID, membershipIncarnation, serverAllowEmbeds, true
}

// enforceChannelEpoch rejects revoked key versions and reports the latest epoch
// from surviving keys or the authoritative revocation ledger.
func (h *Handler) enforceChannelEpoch(c *gin.Context, q epochQueryRower, channelID string, keyVersion int) bool {
	var epochRevoked bool
	if err := q.QueryRowContext(c.Request.Context(),
		`SELECT EXISTS(
			SELECT 1 FROM key_revocations WHERE channel_id = $1 AND revoked_epoch = $2
		)`,
		channelID, keyVersion,
	).Scan(&epochRevoked); err != nil {
		h.log.Error("Failed to check epoch revocation", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedVerifyKeyEpoch})
		return false
	}
	if !epochRevoked {
		return h.enforceIssuedChannelEpoch(c, q, channelID, keyVersion)
	}

	var currentEpoch int
	if err := q.QueryRowContext(c.Request.Context(),
		`SELECT GREATEST(
			COALESCE(MAX(successor_epoch), 1),
			COALESCE((SELECT MAX(key_version) FROM channel_keys WHERE channel_id = $1), 1)
		)
		FROM key_revocations
		WHERE channel_id = $1`,
		channelID,
	).Scan(&currentEpoch); err != nil {
		h.log.Error("Failed to resolve current key epoch", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedVerifyKeyEpoch})
		return false
	}
	c.JSON(http.StatusConflict, gin.H{
		"error":         "Key epoch has been revoked — re-encrypt with current epoch",
		"code":          "epoch_revoked",
		"current_epoch": currentEpoch,
		"channel_id":    channelID,
	})
	return false
}

// enforceIssuedChannelEpoch rejects a label above the channel's newest issued
// epoch. Such a ciphertext names a key nobody holds, and every reader that
// sees the label fetches a key that does not exist (#2822).
func (h *Handler) enforceIssuedChannelEpoch(c *gin.Context, q epochQueryRower, channelID string, keyVersion int) bool {
	issued, err := keyrotation.IssuedChannelEpoch(c.Request.Context(), q, channelID)
	if err != nil {
		h.log.Error("Failed to resolve issued key epoch", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedVerifyKeyEpoch})
		return false
	}
	if keyVersion > issued {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":         "Key epoch has not been issued",
			"code":          "epoch_unissued",
			"current_epoch": issued,
		})
		return false
	}
	return true
}

// enforceE2EE validates ciphertext shape and epoch revocation for the channel.
// All channels are encrypted under E2EE-everywhere (#201).
// Returns (keyVersion, ok). On failure, writes the JSON error to c.
func (h *Handler) enforceE2EE(c *gin.Context, channelID, content string, reqKeyVersion int) (int, bool) {
	if !isValidCiphertext(content) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidCiphertext})
		return 0, false
	}

	// #2832: the epoch is CLIENT-ATTESTED, never server-supplied. This previously read
	// `if keyVersion <= 0 { keyVersion = 1 }` — residue from the pre-#201 era, when an
	// unencrypted channel legitimately omitted the field. Left in place after #1042
	// removed the is_encrypted selector, it made enforceChannelEpoch below check
	// revocation against an epoch the sender never claimed.
	//
	// `binding:"required,min=1"` on SendMessageRequest.KeyVersion already rejects a
	// missing or non-positive value at the bind boundary. This guard is deliberate
	// defence-in-depth rather than redundancy: the defect being fixed here existed
	// precisely because one layer assumed another had enforced the invariant. Reject —
	// never substitute a default.
	keyVersion := reqKeyVersion
	if keyVersion < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidKeyVersion})
		return 0, false
	}

	if !h.enforceChannelEpoch(c, h.db, channelID, keyVersion) {
		return 0, false
	}

	return keyVersion, true
}

// lockMessageMembership serializes a message write with member removal and
// writes the matching HTTP failure response when the lock cannot be acquired.
func (h *Handler) lockMessageMembership(ctx context.Context, c *gin.Context, tx *sql.Tx, serverID, userID string, membershipIncarnation time.Time) bool {
	var timedOutUntil sql.NullTime
	var timedOut bool
	if err := tx.QueryRowContext(ctx,
		`SELECT timed_out_until, timed_out_until IS NOT NULL AND timed_out_until > clock_timestamp()
		 FROM server_members WHERE server_id = $1 AND user_id = $2 AND joined_at = $3 FOR SHARE`,
		serverID, userID, membershipIncarnation,
	).Scan(&timedOutUntil, &timedOut); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
			return false
		}
		h.log.Error("Failed to lock message membership", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendMessage})
		return false
	}
	if timedOut {
		c.JSON(http.StatusForbidden, gin.H{
			"error":           errMsgMemberTimedOut,
			"code":            "member_timed_out",
			"timed_out_until": timedOutUntil.Time,
		})
		return false
	}
	return true
}

// lockMessageChannelTx takes the channel parent lock before membership. This
// is the authority-writer order; callers then lock the exact member row and
// call authorizeMessageChannelTx with the type captured by this lock under the
// same transaction.
func (h *Handler) lockMessageChannelTx(
	ctx context.Context, c *gin.Context, tx *sql.Tx, authorization messageChannelAuthorization,
) (string, bool, bool) {
	var lockedChannelID, channelType string
	var isNSFW bool
	if err := tx.QueryRowContext(ctx,
		`SELECT id, type, is_nsfw FROM channels WHERE id = $1 AND server_id = $2 FOR SHARE`, authorization.channelID, authorization.serverID,
	).Scan(&lockedChannelID, &channelType, &isNSFW); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
			return "", false, false
		}
		h.log.Error("Failed to lock message channel", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": authorization.genericMsg})
		return "", false, false
	}
	return channelType, isNSFW, true
}

func (h *Handler) authorizeMessageChannelTx(
	ctx context.Context, c *gin.Context, tx *sql.Tx, authorization messageChannelAuthorization, channelType string,
) bool {
	perms, err := h.resolver.ResolveChannelPermissionsTx(ctx, tx, authorization.serverID, authorization.userID, authorization.channelID)
	if err != nil {
		if errors.Is(err, rbac.ErrNotMember) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
			return false
		}
		h.log.Error("Failed to resolve message permissions", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": authorization.genericMsg})
		return false
	}
	hasRequired := perms.Has(authorization.required)
	// Moderators may delete their own messages through ManageAll even when a
	// custom role removed ManageOwn; the delete preflight has always allowed
	// that. Edit does not opt in, so it requires ManageOwn strictly.
	if authorization.manageAllCoversOwn && authorization.required == rbac.PermManageOwnMessages {
		hasRequired = hasRequired || perms.Has(rbac.PermManageAllMessages)
	}
	if !rbac.CanViewChannel(perms, channelType) || !hasRequired {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermsLower})
		return false
	}
	return true
}

func (h *Handler) lockCurrentMessageMembership(ctx context.Context, c *gin.Context, tx *sql.Tx, serverID, userID, genericMsg string) bool {
	var timedOutUntil sql.NullTime
	var timedOut bool
	if err := tx.QueryRowContext(ctx,
		`SELECT timed_out_until, timed_out_until IS NOT NULL AND timed_out_until > clock_timestamp()
		 FROM server_members WHERE server_id = $1 AND user_id = $2 FOR SHARE`, serverID, userID,
	).Scan(&timedOutUntil, &timedOut); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMember})
			return false
		}
		h.log.Error("Failed to lock message membership", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": genericMsg})
		return false
	}
	if timedOut {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgMemberTimedOut, "code": "member_timed_out", "timed_out_until": timedOutUntil.Time})
		return false
	}
	return true
}

// SendMessage sends a new message to a channel
func (h *Handler) SendMessage(c *gin.Context) {
	userID := c.GetString("user_id")

	var req SendMessageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	channelID, err := requestid.Canonical(req.ChannelID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	req.ChannelID = channelID

	serverID, membershipIncarnation, serverAllowEmbeds, accessOK := h.checkSendAccess(c, req.ChannelID, userID)
	if !accessOK {
		return
	}

	keyVersion, e2eeOK := h.enforceE2EE(c, req.ChannelID, req.Content, req.KeyVersion)
	if !e2eeOK {
		return
	}

	// Validate reply_to_id if provided (must reference a message in the same channel)
	replyToID, replyOK := h.validateReplyToID(c, req.ReplyToID, req.ChannelID)
	if !replyOK {
		return
	}

	// Normalize empty/whitespace gif_slug to nil so an explicit `"gif_slug": ""`
	// or `"gif_slug": "   "` round-trips to a NULL column ("no GIF attached")
	// instead of being persisted as an empty string. The migration semantics
	// reserve NULL for "no GIF" — we never want a non-NULL empty value.
	gifSlug := klipy.NormalizeSlug(req.GifSlug)
	if !klipy.ValidateSlug(gifSlug) {
		c.JSON(http.StatusBadRequest, gin.H{"error": klipy.SlugValidationError(gifSlug)})
		return
	}

	// Create message — stamp embeds_suppressed based on server policy.
	// The server is the ONLY entity trusted to set this flag to false (allow).
	// If server policy is OFF (default), embeds_suppressed = true.
	embedsSuppressed := !serverAllowEmbeds

	h.persistMessage(c, serverID, membershipIncarnation, models.Message{
		ID:               uuid.New().String(),
		ChannelID:        req.ChannelID,
		UserID:           userID,
		Content:          req.Content,
		KeyVersion:       keyVersion,
		EmbedsSuppressed: embedsSuppressed,
		ReplyToID:        replyToID,
		GifSlug:          gifSlug,
	})
}

// persistMessage inserts a validated message and writes the matching HTTP response.
func (h *Handler) persistMessage(c *gin.Context, serverID string, membershipIncarnation time.Time, message models.Message) {
	insertQuery := `
		WITH timestamps AS (SELECT clock_timestamp() AS created_at)
		INSERT INTO messages (id, channel_id, user_id, content, key_version, embeds_suppressed, reply_to_id, gif_slug, created_at, updated_at, expires_at)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, timestamps.created_at, timestamps.created_at,
		       CASE WHEN $9::integer IS NULL THEN NULL ELSE timestamps.created_at + make_interval(secs => $9) END
		FROM timestamps
		RETURNING created_at, updated_at, expires_at
	`

	// #2201: an encrypted message write is key-material-coupled state — recheck
	// the sender's credential epoch inside the write transaction so a request
	// admitted before a destructive key reset cannot land ciphertext after it.
	ctx, cancel := context.WithTimeout(c.Request.Context(), messageWriteTimeout)
	defer cancel()
	tx, txErr := h.db.BeginTx(ctx, nil)
	if txErr != nil {
		h.log.Error("Failed to begin message tx", "error", txErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendMessage})
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && rbErr != sql.ErrTxDone {
			h.log.Error("Failed to rollback message tx", "error", rbErr)
		}
	}()
	// Serialize the message write with member removal. The preflight's immutable
	// joined_at value prevents a kicked sender from writing through a same-key rejoin.
	if guardErr := credepoch.GuardFamilyTx(ctx, tx, message.UserID, middleware.TokenCredentialEpoch(c)); guardErr != nil {
		h.respondGuardTxError(c, guardErr, errMsgFailedSendMessage)
		return
	}
	authorization := messageChannelAuthorization{
		serverID: serverID, channelID: message.ChannelID, userID: message.UserID,
		required: rbac.PermSendMessages, genericMsg: errMsgFailedSendMessage,
	}
	channelType, isNSFW, locked := h.lockMessageChannelTx(ctx, c, tx, authorization)
	if !locked {
		return
	}
	var windowSeconds sql.NullInt64
	if err := tx.QueryRowContext(ctx,
		`SELECT expiration_window_seconds FROM channels WHERE id = $1 FOR SHARE`, message.ChannelID,
	).Scan(&windowSeconds); err != nil {
		h.log.Error("Failed to read message expiration policy", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendMessage})
		return
	}
	if !h.lockMessageMembership(ctx, c, tx, serverID, message.UserID, membershipIncarnation) {
		return
	}
	if !h.authorizeMessageChannelTx(ctx, c, tx, authorization, channelType) {
		return
	}
	if !h.enforceChannelNSFWAccess(c, tx, message.UserID, isNSFW, errMsgFailedSendMessage) {
		return
	}
	// The initial epoch preflight can race a committed rotation while this
	// transaction waits for the channel parent. Re-read the ledger after that
	// lock, immediately before writing ciphertext.
	if !h.enforceChannelEpoch(c, tx, message.ChannelID, message.KeyVersion) {
		return
	}

	err := tx.QueryRowContext(ctx, insertQuery,
		message.ID, message.ChannelID, message.UserID, message.Content, message.KeyVersion,
		message.EmbedsSuppressed, message.ReplyToID, message.GifSlug, windowSeconds,
	).Scan(&message.CreatedAt, &message.UpdatedAt, &message.ExpiresAt)
	if err != nil {
		if isFKViolation(err) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Reply target message not found"})
			return
		}
		if reservationquota.IsExhausted(err) {
			h.log.Warn("Message ID issuance quota exhausted", "error", err)
			c.JSON(http.StatusInsufficientStorage, gin.H{
				"error": reservationquota.Message, "code": reservationquota.Code,
			})
			return
		}
		h.log.Error("Failed to create message", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendMessage})
		return
	}
	if err := serveractivity.RecordTx(ctx, tx, serverID, message.UserID, membershipIncarnation); err != nil {
		h.log.Error("Failed to record server member activity")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendMessage})
		return
	}
	if err := tx.Commit(); err != nil {
		h.log.Error("Failed to commit message tx", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSendMessage})
		return
	}
	if h.ops != nil {
		h.ops.Increment(opsmetrics.MetricChannelMessagesTotal)
	}

	h.log.Info("Message sent", "message_id", message.ID, "channel_id", message.ChannelID, "user_id", message.UserID)
	senderTag := h.loadSenderServerTag(c.Request.Context(), message.UserID)
	c.JSON(http.StatusCreated, gin.H{"message": sentMessageResponse{
		Message:   message,
		ServerTag: senderTag,
	}})
}

type sentMessageResponse struct {
	models.Message
	ServerTag *models.ServerTag `json:"server_tag,omitempty"`
}

func (h *Handler) loadSenderServerTag(ctx context.Context, userID string) *models.ServerTag {
	if h.serverTiers == nil {
		return nil
	}
	var badgeServerID, tagText, tagIcon, tagColor sql.NullString
	err := h.db.QueryRowContext(ctx, `
		SELECT sm_badge.server_id, s_badge.tag_text, s_badge.tag_icon, s_badge.tag_color
		FROM users u
		LEFT JOIN server_members sm_badge
			ON sm_badge.server_id = u.badge_server_id AND sm_badge.user_id = u.id
		LEFT JOIN servers s_badge
			ON s_badge.id = sm_badge.server_id
		WHERE u.id = $1
	`, userID).Scan(&badgeServerID, &tagText, &tagIcon, &tagColor)
	if err != nil || !badgeServerID.Valid {
		return nil
	}
	return servertag.FilterForDisplay(ctx, h.serverTiers, servertag.RawTag{
		ServerID: badgeServerID.String,
		Text:     tagText,
		Icon:     tagIcon,
		Color:    tagColor,
	})
}

// messageUpdatePreflight is UpdateMessage's unlocked row read: the message's
// placement plus the soft-lock's population inputs and whether the message is
// old enough to count against the delete-rate soft-lock.
type messageUpdatePreflight struct {
	channelID    string
	serverID     string
	enforcing    bool
	actorOwnRule bool
	pastGrace    bool
}

// editSoftLock carries UpdateMessage's soft-lock gate and hit verdict into
// updateMessageCiphertext.
type editSoftLock struct {
	gate    softLockGate
	verdict stepup.SoftLockVerdict
}

// updateTargetQuery joins servers for the enforcement flag and reads the
// actor's own-rule setting and whether the message is past the edit grace
// window. None of those inputs are consulted before the permission checks (I7).
const updateTargetQuery = `
	SELECT m.user_id, m.type, m.channel_id, c.server_id, c.is_nsfw,
	       s.enforce_mfa_dangerous_actions,
	       COALESCE((SELECT ps.require_auth_before_purge FROM privacy_settings ps WHERE ps.user_id = $2), TRUE),
	       m.created_at <= NOW() - make_interval(secs => $3)
	FROM messages m
	INNER JOIN channels c ON c.id = m.channel_id
	INNER JOIN servers s ON s.id = c.server_id
	WHERE m.id = $1`

// authorizeMessageUpdate resolves the message's channel and verifies that the
// caller may edit their own message. On failure it writes the HTTP response.
func (h *Handler) authorizeMessageUpdate(c *gin.Context, messageID, userID string) (messageUpdatePreflight, bool) {
	var authorID sql.NullString
	var messageType string
	var isNSFW bool
	var preflight messageUpdatePreflight
	graceSecs := int(stepup.EditSoftLockGraceWindow / time.Second)

	err := h.db.QueryRow(updateTargetQuery, messageID, userID, graceSecs).Scan(
		&authorID, &messageType, &preflight.channelID, &preflight.serverID, &isNSFW,
		&preflight.enforcing, &preflight.actorOwnRule, &preflight.pastGrace,
	)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgMessageNotFound})
		return messageUpdatePreflight{}, false
	} else if err != nil {
		h.log.Error("Failed to check message author", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateMessage})
		return messageUpdatePreflight{}, false
	}

	if !authorID.Valid || authorID.String != userID || messageType != "user" {
		c.JSON(http.StatusForbidden, gin.H{"error": "You can only edit your own messages"})
		return messageUpdatePreflight{}, false
	}

	hasManageOwn, permErr := h.resolver.HasPermission(
		c.Request.Context(), preflight.serverID, userID, preflight.channelID, rbac.PermManageOwnMessages,
	)
	if permErr != nil {
		h.log.Error("Failed to check PermManageOwnMessages", "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPerms})
		return messageUpdatePreflight{}, false
	}
	if !hasManageOwn {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermsLower})
		return messageUpdatePreflight{}, false
	}
	if !h.enforceChannelNSFWAccess(c, h.db, userID, isNSFW, errMsgFailedUpdateMessage) {
		return messageUpdatePreflight{}, false
	}

	return preflight, true
}

// lockOwnMessageForEditTx locks the message FOR SHARE in channelID and checks
// that userID wrote it. On failure it writes the HTTP response and returns
// false: 404 when the message is gone from that channel, 403 when someone
// else wrote it or the row is server-authored (type other than 'user'), 500
// when the read fails.
func (h *Handler) lockOwnMessageForEditTx(c *gin.Context, tx *sql.Tx, messageID, channelID, userID string) bool {
	var authorID sql.NullString
	var messageType string
	err := tx.QueryRowContext(c.Request.Context(),
		`SELECT user_id, type FROM messages WHERE id = $1 AND channel_id = $2 FOR SHARE`, messageID, channelID,
	).Scan(&authorID, &messageType)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgMessageNotFound})
		return false
	case err != nil:
		h.log.Error("Failed to lock message update", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateMessage})
		return false
	// System rows (type != 'user') are server-authored and never user-editable,
	// even though an expiration_event row records the acting user as user_id.
	case !authorID.Valid || authorID.String != userID || messageType != "user":
		c.JSON(http.StatusForbidden, gin.H{"error": "You can only edit your own messages"})
		return false
	}
	return true
}

// updateMessageCiphertext serializes the soft-lock confirmation (when over
// threshold), epoch check, and ciphertext update. On failure it writes the
// HTTP response and returns false.
func (h *Handler) updateMessageCiphertext(
	c *gin.Context,
	messageID, _, userID string,
	req UpdateMessageRequest,
	sl editSoftLock,
) (models.Message, bool) {
	ctx := c.Request.Context()
	// Serialize the ledger check and edit against every revocation insert.
	// READ COMMITTED gives the check below a fresh snapshot after a lock wait.
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.log.Error("Failed to begin message update", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateMessage})
		return models.Message{}, false
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && rbErr != sql.ErrTxDone {
			h.log.Error("Failed to rollback message update", "error", rbErr)
		}
	}()

	var confirmation softLockResult
	if sl.verdict.Over {
		// First, before lockChannelMessageMutationTx so lock order matches
		// DeleteMessage: users -> servers -> channels -> server_members -> messages.
		if confirmation, err = h.confirmSoftLockTx(ctx, tx, sl.gate); err != nil {
			if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
				h.log.Error("Failed to rollback message update", "error", rbErr)
			}
			h.refundBusyStepUp(ctx, err, &deleteAdmission{gate: sl.gate, mode: confirmOverThreshold})
			h.respondSoftLockError(c, err, sl.verdict.RetryAfter, errMsgMessageNotFound, errMsgFailedUpdateMessage)
			return models.Message{}, false
		}
	}

	// The shared fence takes the users row (credential guard) before the channel
	// parent, matching membership removal and preventing the user↔channel
	// deadlock cycle.
	lockedChannelID, _, _, authorized := h.lockChannelMessageMutationTx(c, tx, messageID, userID, rbac.PermManageOwnMessages, errMsgFailedUpdateMessage)
	if !authorized {
		return models.Message{}, false
	}
	channelID := lockedChannelID
	if !h.lockOwnMessageForEditTx(c, tx, messageID, channelID, userID) {
		return models.Message{}, false
	}
	if !h.enforceChannelEpoch(c, tx, channelID, req.KeyVersion) {
		return models.Message{}, false
	}

	// Update message
	updateQuery := `
		UPDATE messages
		SET content = $1, key_version = $2, edited_at = NOW(), updated_at = NOW()
		WHERE id = $3 AND channel_id = $4
		  AND NOT EXISTS (
		      SELECT 1 FROM key_revocations
		      WHERE channel_id = $4 AND revoked_epoch = $2
		  )
		RETURNING channel_id, key_version, e2ee_format, embeds_suppressed, edited_at, expires_at, created_at, updated_at
	`

	var message models.Message
	message.ID = messageID
	message.UserID = userID
	message.Content = req.Content

	err = tx.QueryRowContext(c.Request.Context(), updateQuery, req.Content, req.KeyVersion, messageID, channelID).Scan(
		&message.ChannelID,
		&message.KeyVersion,
		&message.E2EEFormat,
		&message.EmbedsSuppressed,
		&message.EditedAt,
		&message.ExpiresAt,
		&message.CreatedAt,
		&message.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		// Keep the conditional ledger guard as defense in depth. Re-read it to
		// return the recovery contract; otherwise the message disappeared
		// concurrently.
		if !h.enforceChannelEpoch(c, tx, channelID, req.KeyVersion) {
			return models.Message{}, false
		}
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgMessageNotFound})
		return models.Message{}, false
	} else if err != nil {
		h.log.Error("Failed to update message", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateMessage})
		return models.Message{}, false
	}
	if err = tx.Commit(); err != nil {
		h.log.Error("Failed to commit message update", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateMessage})
		return models.Message{}, false
	}
	if sl.verdict.Over {
		h.settleSoftLock(ctx, sl.gate, confirmation, true)
	}

	return message, true
}

// UpdateMessage updates a message's content
func (h *Handler) UpdateMessage(c *gin.Context) {
	userID := c.GetString("user_id")
	messageID := c.Param("id")
	ctx := c.Request.Context()

	// Validate message ID
	if _, err := uuid.Parse(messageID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidMessageID})
		return
	}

	var req UpdateMessageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	input, stepErr := req.Input()
	if stepErr != nil {
		stepErr.Write(c)
		return
	}

	preflight, authorized := h.authorizeMessageUpdate(c, messageID, userID)
	if !authorized {
		return
	}
	if !isValidCiphertext(req.Content) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidCiphertext})
		return
	}

	var sl editSoftLock
	if preflight.pastGrace {
		sl.gate = softLockGate{
			userID:    userID,
			serverID:  preflight.serverID,
			enforcing: preflight.enforcing,
			ownRule:   preflight.actorOwnRule,
			purpose:   stepup.PurposeMessageEdit,
			input:     input,
			epoch:     middleware.TokenCredentialEpoch(c),
		}
		var ok bool
		sl.verdict, ok = h.chargeMessageDelete(ctx, c, &sl.gate)
		if !ok {
			return
		}
		h.runBeforeSoftLockConfirmHook()
	}

	message, updated := h.updateMessageCiphertext(c, messageID, preflight.channelID, userID, req, sl)
	if !updated {
		return
	}

	h.log.Info(
		"Message updated",
		"message_id", sanitizeLogValue(messageID),
		"user_id", sanitizeLogValue(userID),
	)

	// Broadcast update to channel subscribers via WebSocket
	channelUUID, err := uuid.Parse(message.ChannelID)
	if err == nil {
		h.hub.BroadcastToChannelAuthorized(channelUUID, websocket.OutgoingMessage{
			Type: "message_update",
			Data: messageUpdatePayload(messageID, message),
		})
	}

	c.JSON(http.StatusOK, gin.H{"message": message})
}

// messageUpdatePayload builds the message_update broadcast. e2ee_format is
// passive read metadata and is omitted for legacy rows, matching the HTTP body.
func messageUpdatePayload(messageID string, message models.Message) map[string]interface{} {
	payload := map[string]interface{}{
		"id":                messageID,
		"channel_id":        message.ChannelID,
		"content":           message.Content,
		"key_version":       message.KeyVersion,
		"embeds_suppressed": message.EmbedsSuppressed,
		"edited_at":         message.EditedAt,
		"expires_at":        message.ExpiresAt,
		"updated_at":        message.UpdatedAt,
	}
	if message.E2EEFormat != nil {
		payload["e2ee_format"] = *message.E2EEFormat
	}
	return payload
}

// DeleteMessage deletes a message.
//
// Sequence (design spec §2.4): validate the id and the optional step-up body;
// preflight the row with the soft-lock's population inputs and the cached
// permission, refusing before anything population-derived (I7); then, for a
// population member only, count the attempt. The delete transaction then
// re-authorizes under #3142's locks (authorizeMessageDeleteTx). Under the
// threshold, or outside the population, that is all it does, and any step-up
// the body carried is ignored. Over it, the budget is charged when a factor
// is present and the delete-scope grace is read, confirmSoftLockTx confirms
// (by that grace or a factor) as the transaction's first statement, and a
// committed delete settles (settleSoftLock): a verified one resets the
// counters, clears the budget and grants grace, a grace-covered one only
// resets the counters.
func (h *Handler) DeleteMessage(c *gin.Context) {
	userID := c.GetString("user_id")
	messageID := c.Param("id")
	ctx := c.Request.Context()

	// Validate message ID
	if _, err := uuid.Parse(messageID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidMessageID})
		return
	}
	input, bodyErr := stepup.ReadOptionalStepUp(c)
	if bodyErr != nil {
		bodyErr.Write(c)
		return
	}

	preflight, authorized := h.preflightMessageDelete(c, messageID, userID)
	if !authorized {
		return
	}
	if h.purgeEngine == nil {
		h.log.Error(errMsgFailedDeleteMessage, "error", "purge engine unavailable")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteMessage})
		return
	}

	gate := preflight.softLockGate(userID, input, middleware.TokenCredentialEpoch(c))
	verdict, ok := h.chargeMessageDelete(ctx, c, &gate)
	if !ok {
		return
	}
	h.runBeforeSoftLockConfirmHook()

	var confirmation softLockResult
	var responseWritten bool
	locked := preflight
	err := h.purgeEngine.DeleteOne(ctx, messageID, purge.DeleteSpec{
		MessagesTable:    "messages",
		ScopeColumn:      "channel_id",
		ScopeID:          preflight.channelID,
		AttachmentsTable: "message_attachments",
		Guard: func(ctx context.Context, tx *sql.Tx) (err error) {
			if verdict.Over {
				// First, before #3142's channel and member locks: see
				// confirmSoftLockTx. Overwritten on every attempt, never
				// carried over: DeleteOne retries once on ErrMembershipChanged,
				// which no channel-delete guard returns today. On such a retry a
				// TOTP or backup code re-verifies after the rollback, while a
				// WebAuthn token was already spent, so the retry fails closed as
				// Invalid MFA code.
				if confirmation, err = h.confirmSoftLockTx(ctx, tx, gate); err != nil {
					return err
				}
			}
			if !h.authorizeMessageDeleteTx(c, tx, messageID, userID, &locked) {
				responseWritten = true
				return errMessageDeleteGuardRejected
			}
			return nil
		},
	})
	if responseWritten {
		return
	}
	if err != nil {
		// DeleteOne has ended the delete transaction, so the refund's Redis
		// call holds no connection. Only an over-threshold delete charged.
		if verdict.Over {
			h.refundBusyStepUp(ctx, err, &deleteAdmission{gate: gate, mode: confirmOverThreshold})
		}
		h.respondSoftLockError(c, err, verdict.RetryAfter, errMsgMessageNotFound, errMsgFailedDeleteMessage)
		return
	}
	h.settleSoftLock(ctx, gate, confirmation, true)

	h.log.Info("Message deleted", "message_id", messageID, "deleted_by", userID, "author", locked.authorID.String)

	// Broadcast deletion to channel subscribers via WebSocket
	channelUUID, err := uuid.Parse(locked.channelID)
	if err == nil {
		h.hub.BroadcastToChannelAuthorized(channelUUID, websocket.OutgoingMessage{
			Type: "message_delete",
			Data: map[string]interface{}{
				"id":         messageID,
				"channel_id": locked.channelID,
			},
		})
	}

	c.JSON(http.StatusOK, gin.H{"message": "Message deleted successfully"})
}

// authorizeMessageDeleteTx re-authorizes a delete inside its transaction so
// role or member changes cannot turn the cache-backed preflight into a stale
// privileged delete (#3142): the shared mutation fence (credential epoch,
// channel, membership, ManageOwn-or-ManageAll, the message FOR UPDATE), then
// the author, then ManageAll for someone else's message. It records the
// locked placement and author in locked. On a refusal it has written the
// response and returns false.
func (h *Handler) authorizeMessageDeleteTx(c *gin.Context, tx *sql.Tx, messageID, userID string, locked *messageDeletePreflight) bool {
	ctx := c.Request.Context()
	channelID, serverID, channelType, allowed := h.lockChannelMessageMutationWithOptionsTx(c, tx, messageID, userID, rbac.PermManageOwnMessages, errMsgFailedDeleteMessage, true)
	if !allowed {
		return false
	}
	locked.channelID, locked.serverID = channelID, serverID
	if err := tx.QueryRowContext(ctx, `SELECT user_id FROM messages WHERE id = $1 AND channel_id = $2 FOR SHARE`, messageID, channelID).Scan(&locked.authorID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": errMsgMessageNotFound})
		} else {
			h.log.Error("Failed to lock message delete", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteMessage})
		}
		return false
	}
	return (locked.authorID.Valid && locked.authorID.String == userID) || h.authorizeMessageChannelTx(ctx, c, tx, messageChannelAuthorization{
		serverID: serverID, channelID: channelID, userID: userID,
		required: rbac.PermManageAllMessages, genericMsg: errMsgFailedDeleteMessage,
	}, channelType)
}

// messageDeletePreflight is DeleteMessage's unlocked row read: the message's
// placement plus the two population inputs of the delete-rate soft-lock
// (#3455), read in the same statement so the population costs no round trip
// (design spec §2.2).
type messageDeletePreflight struct {
	authorID  sql.NullString
	channelID string
	serverID  string
	// enforcing is servers.enforce_mfa_dangerous_actions, read unlocked.
	enforcing bool
	// actorOwnRule is the ACTOR's require_auth_before_purge, a missing row
	// reading TRUE. It governs only when the actor is also the author.
	actorOwnRule bool
}

// softLockGate is the delete's soft-lock state for actor userID. The own rule
// applies only when the actor is also the author.
func (p messageDeletePreflight) softLockGate(userID string, input stepup.Input, epoch string) softLockGate {
	return softLockGate{
		userID:    userID,
		serverID:  p.serverID,
		enforcing: p.enforcing,
		ownRule:   p.authorID.Valid && p.authorID.String == userID && p.actorOwnRule,
		purpose:   stepup.PurposeMessageDelete,
		input:     input,
		epoch:     epoch,
	}
}

// deleteTargetQuery joins servers for the enforcement flag and reads the
// actor's own-rule setting. Neither input is consulted before the permission
// check (I7), and neither is ever logged (C7).
const deleteTargetQuery = `
	SELECT m.user_id, m.channel_id, c.server_id, c.is_nsfw, s.enforce_mfa_dangerous_actions,
	       COALESCE((SELECT ps.require_auth_before_purge FROM privacy_settings ps WHERE ps.user_id = $2), TRUE)
	FROM messages m
	INNER JOIN channels c ON m.channel_id = c.id
	INNER JOIN servers s ON s.id = c.server_id
	WHERE m.id = $1`

// preflightMessageDelete reads the message DeleteMessage acts on and checks
// the cached permission. On failure it has written the 404, 403 or 500.
func (h *Handler) preflightMessageDelete(c *gin.Context, messageID, userID string) (messageDeletePreflight, bool) {
	var preflight messageDeletePreflight
	var isNSFW bool
	err := h.db.QueryRow(deleteTargetQuery, messageID, userID).Scan(
		&preflight.authorID, &preflight.channelID, &preflight.serverID, &isNSFW, &preflight.enforcing, &preflight.actorOwnRule)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgMessageNotFound})
		return messageDeletePreflight{}, false
	} else if err != nil {
		h.log.Error("Failed to check message permissions", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteMessage})
		return messageDeletePreflight{}, false
	}

	// Author can edit/delete own messages (if they have PermManageOwnMessages).
	// Others need PermManageAllMessages to delete other people's messages or suppress embeds.
	canDelete := false
	if preflight.authorID.Valid && preflight.authorID.String == userID {
		has, permErr := h.resolver.HasPermission(c.Request.Context(), preflight.serverID, userID, preflight.channelID, rbac.PermManageOwnMessages)
		if permErr != nil {
			h.log.Error("Failed to check PermManageOwnMessages", "error", permErr)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPerms})
			return messageDeletePreflight{}, false
		}
		canDelete = has
	}
	if !canDelete {
		has, permErr := h.resolver.HasPermission(c.Request.Context(), preflight.serverID, userID, preflight.channelID, rbac.PermManageAllMessages)
		if permErr != nil {
			h.log.Error("Failed to check PermManageAllMessages", "error", permErr)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPerms})
			return messageDeletePreflight{}, false
		}
		canDelete = has
	}

	if !canDelete {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermsLower})
		return messageDeletePreflight{}, false
	}
	if !h.enforceChannelNSFWAccess(c, h.db, userID, isNSFW, errMsgFailedDeleteMessage) {
		return messageDeletePreflight{}, false
	}
	return preflight, true
}

// SuppressEmbeds suppresses embedded content on a message (one-way ratchet).
// Requires PermManageAllMessages. Can only set embeds_suppressed = true, never false.
// Once suppressed, only the server policy can allow embeds on NEW messages.
func (h *Handler) SuppressEmbeds(c *gin.Context) {
	userID := c.GetString("user_id")
	messageID := c.Param("id")

	// Validate message ID
	if _, err := uuid.Parse(messageID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidMessageID})
		return
	}

	ctx := c.Request.Context()

	// Resolve the message's scope ONLY. embeds_suppressed is deliberately not
	// read here: branching on it before the permission check told any caller
	// holding a message ID whether that message was suppressed.
	var channelID, serverID string
	var isNSFW bool
	err := h.db.QueryRowContext(ctx, `
		SELECT m.channel_id, c.server_id, c.is_nsfw
		FROM messages m
		INNER JOIN channels c ON m.channel_id = c.id
		WHERE m.id = $1
	`, messageID).Scan(&channelID, &serverID, &isNSFW)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgMessageNotFound})
		return
	} else if err != nil {
		h.log.Error("Failed to check message for embed suppression", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSuppressEmbeds})
		return
	}

	// Authorization precedes any state-dependent branch. A non-member resolves
	// to (false, nil) and lands here with a 403 like any unprivileged member.
	hasPerm, permErr := h.resolver.HasPermission(ctx, serverID, userID, channelID, rbac.PermManageAllMessages)
	if permErr != nil {
		h.log.Error(errMsgFailedCheckPerms, "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSuppressEmbeds})
		return
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return
	}
	if !h.enforceChannelNSFWAccess(c, h.db, userID, isNSFW, errMsgFailedSuppressEmbeds) {
		return
	}

	tx, err := h.db.BeginTx(c.Request.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		h.log.Error("Failed to begin embed suppression", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSuppressEmbeds})
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Failed to rollback embed suppression", "error", rbErr)
		}
	}()
	lockedChannelID, _, _, authorized := h.lockChannelMessageMutationTx(c, tx, messageID, userID, rbac.PermManageAllMessages, errMsgFailedSuppressEmbeds)
	if !authorized {
		return
	}
	channelID = lockedChannelID
	// One-way ratchet: suppress only (false → true). The row count, not a
	// prior read, decides whether this request changed anything.
	res, err := tx.ExecContext(
		c.Request.Context(),
		`UPDATE messages SET embeds_suppressed = TRUE, updated_at = NOW() WHERE id = $1 AND embeds_suppressed = FALSE`,
		messageID,
	)
	if err != nil {
		h.log.Error("Failed to suppress embeds", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSuppressEmbeds})
		return
	}
	n, err := res.RowsAffected()
	if err != nil {
		h.log.Error("Failed to read suppress-embeds row count", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSuppressEmbeds})
		return
	}
	if err = tx.Commit(); err != nil {
		h.log.Error("Failed to commit embed suppression", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSuppressEmbeds})
		return
	}
	if n == 0 {
		// Already suppressed by an authorized caller: success, and no second
		// broadcast for a change that did not happen.
		c.JSON(http.StatusOK, gin.H{"message": "Embeds already suppressed"})
		return
	}

	h.log.Info("Embeds suppressed", "message_id", messageID, "suppressed_by", userID)

	// Broadcast update to channel subscribers so clients hide the embeds
	channelUUID, parseErr := uuid.Parse(channelID)
	if parseErr == nil {
		h.hub.BroadcastToChannelAuthorized(channelUUID, websocket.OutgoingMessage{
			Type: "message_update",
			Data: map[string]interface{}{
				"id":                messageID,
				"channel_id":        channelID,
				"embeds_suppressed": true,
			},
		})
	}

	c.JSON(http.StatusOK, gin.H{"message": "Embeds suppressed successfully"})
}
