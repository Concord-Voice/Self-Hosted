package messages

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"time"
	"unicode"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/purge"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

const (
	errMsgInvalidEmoji   = "Invalid emoji"
	errMsgReactionFailed = "Failed to toggle reaction"
	errMsgFetchReactions = "Failed to fetch reactions"
)

var (
	errDMReactionNotParticipant = errors.New("dm reaction user is not a current participant")
	errCustomEmojiNotFound      = &reactionHTTPError{status: http.StatusNotFound, body: gin.H{"error": "Custom emoji not found", "code": "emoji_not_found"}}
	errCustomEmojiUnavailable   = &reactionHTTPError{status: http.StatusForbidden, body: gin.H{"error": "This custom emoji is currently unavailable due to server tier limits", "code": "emoji_unavailable"}}
	errExternalEmojiForbidden   = &reactionHTTPError{status: http.StatusForbidden, body: gin.H{"error": "You don't have permission to use external emojis in this channel", "code": "external_emoji_forbidden"}}
	errReactionLimit            = &reactionHTTPError{status: http.StatusConflict, body: gin.H{"error": "Collection limit reached", "code": "collection_limit", "collection": "reactions", "limit": collection.ReactionLimit}}
)

type reactionHTTPError struct {
	status int
	body   gin.H
}

func (e *reactionHTTPError) Error() string {
	if msg, ok := e.body["error"].(string); ok {
		return msg
	}
	return "reaction error"
}

const (
	messageReactionInsertSQL = `
		INSERT INTO message_reactions (id, message_id, user_id, emoji)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (message_id, user_id, emoji) DO NOTHING
	`
	messageReactionDeleteSQL = `
		DELETE FROM message_reactions
		WHERE message_id = $1 AND user_id = $2 AND emoji = $3
	`
	messageReactionSummarySQL = `
		SELECT mr.user_id, u.username, u.display_name
		FROM message_reactions mr
		INNER JOIN users u ON mr.user_id = u.id
		WHERE mr.message_id = $1 AND mr.emoji = $2
		  AND erasure_history_can_read('channel', mr.message_id, $3::uuid)
		ORDER BY mr.created_at ASC
	`
	messageReactionsByMessageSQL = `
		SELECT mr.emoji, mr.user_id, u.username, u.display_name
		FROM message_reactions mr
		INNER JOIN users u ON mr.user_id = u.id
		WHERE mr.message_id = $1
		  AND erasure_history_can_read('channel', mr.message_id, $2::uuid)
		ORDER BY mr.emoji, mr.created_at ASC
	`
	messageReactionsForMessagesSQL = `
		SELECT mr.message_id, mr.emoji, mr.user_id, u.username, u.display_name
		FROM message_reactions mr
		INNER JOIN users u ON mr.user_id = u.id
		WHERE mr.message_id = ANY($1::uuid[])
		  AND erasure_history_can_read('channel', mr.message_id, $2::uuid)
		ORDER BY mr.message_id, mr.emoji, mr.created_at ASC
	`
	messageReactionSummariesPageSQL = `
		SELECT mr.emoji, COUNT(*), BOOL_OR(mr.user_id = $2)
		FROM message_reactions mr
		WHERE mr.message_id = $1 AND ($3 = '' OR mr.emoji > $3)
		  AND erasure_history_can_read('channel', mr.message_id, $2::uuid)
		GROUP BY mr.emoji
		ORDER BY mr.emoji ASC
		LIMIT $4
	`
	messageReactionUsersPageSQL = `
		SELECT mr.user_id, u.username, u.display_name, mr.created_at, mr.id
		FROM message_reactions mr
		INNER JOIN users u ON u.id = mr.user_id
		WHERE mr.message_id = $1 AND mr.emoji = $2
	`
)

var (
	//nolint:gosec // HiddenRangeFilter has hardcoded alias and placeholder; values remain parameterized.
	dmMessageReactionInsertSQL = `
		INSERT INTO dm_message_reactions (id, message_id, user_id, emoji)
		SELECT $1, $2, $3, $4
		WHERE EXISTS (
			SELECT 1
			FROM dm_messages dm
			INNER JOIN dm_participants dp ON dp.conversation_id = dm.conversation_id AND dp.user_id = $3
			WHERE dm.id = $2
			  AND erasure_history_can_read('dm', dm.id, $3::uuid)
			` + purge.HiddenRangeFilter("dm", 3) + `)
		ON CONFLICT (message_id, user_id, emoji) DO NOTHING
	`
	//nolint:gosec // HiddenRangeFilter has hardcoded alias and placeholder; values remain parameterized.
	dmMessageReactionDeleteSQL = `
		DELETE FROM dm_message_reactions mr
		USING dm_messages dm, dm_participants dp
		WHERE mr.message_id = $1 AND mr.user_id = $2 AND mr.emoji = $3
			AND dm.id = mr.message_id
			AND dp.conversation_id = dm.conversation_id
			AND dp.user_id = $2
			AND erasure_history_can_read('dm', dm.id, $2::uuid)
			` + purge.HiddenRangeFilter("dm", 2) + `
	`
	// dmMessageReactionSummarySQL is mutable only to let the post-commit
	// failure test verify that a summary-read failure cannot roll back a
	// committed reaction.
	//nolint:gosec // HiddenRangeFilter has hardcoded alias and placeholder; values remain parameterized.
	dmMessageReactionSummarySQL = `
		SELECT mr.user_id, u.username, u.display_name
		FROM dm_message_reactions mr
		INNER JOIN users u ON mr.user_id = u.id
		INNER JOIN dm_messages dm ON dm.id = mr.message_id
		WHERE mr.message_id = $1 AND mr.emoji = $2
		  AND erasure_history_can_read('dm', dm.id, $3::uuid)
		` + purge.HiddenRangeFilter("dm", 3) + `
		ORDER BY mr.created_at ASC
	`
	//nolint:gosec // HiddenRangeFilter has hardcoded alias and placeholder; values remain parameterized.
	dmMessageReactionVisibleSQL = `
		SELECT dm.id
		FROM dm_messages dm
		WHERE dm.id = $1 AND dm.conversation_id = $2
		  AND erasure_history_can_read('dm', dm.id, $3::uuid)
		` + purge.HiddenRangeFilter("dm", 3) + `
        FOR UPDATE OF dm
	`
	//nolint:gosec // HiddenRangeFilter has hardcoded alias and placeholder; values remain parameterized.
	dmMessageReactionsByMessageSQL = `
		SELECT mr.emoji, mr.user_id, u.username, u.display_name
		FROM dm_message_reactions mr
		INNER JOIN users u ON mr.user_id = u.id
		INNER JOIN dm_messages dm ON dm.id = mr.message_id
		WHERE mr.message_id = $1
		  AND erasure_history_can_read('dm', dm.id, $2::uuid)
		` + purge.HiddenRangeFilter("dm", 2) + `
		ORDER BY mr.emoji, mr.created_at ASC
	`
	//nolint:gosec // HiddenRangeFilter has hardcoded alias and placeholder; values remain parameterized.
	dmMessageReactionsForMessagesSQL = `
		SELECT mr.message_id, mr.emoji, mr.user_id, u.username, u.display_name
		FROM dm_message_reactions mr
		INNER JOIN users u ON mr.user_id = u.id
		INNER JOIN dm_messages dm ON dm.id = mr.message_id
		WHERE mr.message_id = ANY($1::uuid[])
		  AND erasure_history_can_read('dm', dm.id, $2::uuid)
		` + purge.HiddenRangeFilter("dm", 2) + `
		ORDER BY mr.message_id, mr.emoji, mr.created_at ASC
	`
	//nolint:gosec // HiddenRangeFilter has hardcoded alias and placeholder; values remain parameterized.
	dmMessageReactionSummariesPageSQL = `
		SELECT mr.emoji, COUNT(*), BOOL_OR(mr.user_id = $2)
		FROM dm_message_reactions mr
		INNER JOIN dm_messages dm ON dm.id = mr.message_id
		WHERE mr.message_id = $1 AND ($3 = '' OR mr.emoji > $3)
		  AND erasure_history_can_read('dm', dm.id, $2::uuid)
		` + purge.HiddenRangeFilter("dm", 2) + `
		GROUP BY mr.emoji
		ORDER BY mr.emoji ASC
		LIMIT $4
	`
)

const dmMessageReactionBroadcastAggregateSQL = `
	SELECT mr.user_id, u.username, u.display_name
	FROM dm_message_reactions mr
	INNER JOIN users u ON mr.user_id = u.id
	WHERE mr.message_id = $1 AND mr.emoji = $2
	ORDER BY mr.created_at ASC
`

// ToggleReactionRequest is the request body for toggling a reaction.
type ToggleReactionRequest struct {
	Emoji string `json:"emoji" binding:"required"`
}

// isValidEmoji checks that the string is either a canonical custom emoji token
// ("custom:<lowercase-uuid>") or a plausible Unicode emoji sequence:
// non-empty, at most 32 bytes, no ASCII letters/digits, no control/whitespace,
// and contains at least one non-ASCII rune (standard emoji are non-ASCII).
func isValidEmoji(s string) bool {
	if _, ok := models.ParseCustomEmojiToken(s); ok {
		return true
	}
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	hasNonASCII := false
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return false
		}
		if r > 127 {
			hasNonASCII = true
		}
	}
	return hasNonASCII
}

// messageContext holds the resolved location of a message (server channel or DM)
// along with the authorization outcome for the requesting user.
type messageContext struct {
	channelID      string // server-channel messages
	serverID       string // server-channel messages
	channelType    string // server-channel messages
	isNSFW         bool   // server-channel messages
	conversationID string // DM messages
	isDM           bool
}

// lookupMessageContext resolves a message id to its channel/server (for server
// messages) or DM conversation (for DM messages) and verifies the user is a
// member of the containing server or a participant in the conversation.
//
// On failure it writes the appropriate JSON error to the Gin context and
// returns ok=false. Returns ok=true with a populated messageContext on success.
func (h *Handler) lookupMessageContext(c *gin.Context, messageID, userID string) (messageContext, bool) {
	var ctx messageContext

	// Try server-channel messages first.
	err := h.db.QueryRow(`
		SELECT m.channel_id, c.server_id, c.type, c.is_nsfw
		FROM messages m
		INNER JOIN channels c ON m.channel_id = c.id
		WHERE m.id = $1
		  AND erasure_history_can_read('channel', m.id, $2::uuid)
	`, messageID, userID).Scan(&ctx.channelID, &ctx.serverID, &ctx.channelType, &ctx.isNSFW)
	if err == nil {
		// Check server membership.
		var exists bool
		memErr := h.db.QueryRow(`
			SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)
		`, ctx.serverID, userID).Scan(&exists)
		if memErr != nil {
			h.log.Error("Failed to check server membership", "error", memErr, "server_id", ctx.serverID, "user_id", userID)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgReactionFailed})
			return messageContext{}, false
		}
		if !exists {
			c.JSON(http.StatusForbidden, gin.H{"error": "Not a member of this channel's server"})
			return messageContext{}, false
		}
		return ctx, true
	}
	if err != sql.ErrNoRows {
		h.log.Error("Failed to look up message", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgReactionFailed})
		return messageContext{}, false
	}

	// Fall back to a DM message visible to this participant. This request-time
	// check shapes the response; the mutation repeats it after its transaction
	// locks so a concurrent Clear cannot resurrect hidden history.
	dmErr := h.db.QueryRow(`
		SELECT dm.conversation_id
		FROM dm_messages dm
		INNER JOIN dm_participants dp ON dp.conversation_id = dm.conversation_id AND dp.user_id = $2
		WHERE dm.id = $1
		  AND erasure_history_can_read('dm', dm.id, $2::uuid)
		`+purge.HiddenRangeFilter("dm", 2)+`
	`, messageID, userID).Scan(&ctx.conversationID)
	if dmErr == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgMessageNotFound})
		return messageContext{}, false
	}
	if dmErr != nil {
		h.log.Error("Failed to look up DM message", "error", dmErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgReactionFailed})
		return messageContext{}, false
	}
	ctx.isDM = true
	return ctx, true
}

func (h *Handler) rejectActiveMemberTimeout(c *gin.Context, serverID, userID string) bool {
	var timedOutUntil sql.NullTime
	if err := h.db.QueryRow("SELECT timed_out_until FROM server_members WHERE server_id = $1 AND user_id = $2", serverID, userID).Scan(&timedOutUntil); err != nil {
		h.log.Error("Failed to check member timeout", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgReactionFailed})
		return true
	}
	if !timedOutUntil.Valid || !timedOutUntil.Time.After(time.Now().UTC()) {
		return false
	}

	c.JSON(http.StatusForbidden, gin.H{
		"error":           "Member is timed out",
		"code":            "member_timed_out",
		"timed_out_until": timedOutUntil.Time,
	})
	return true
}

// ToggleReaction adds or removes a reaction on a message.
func (h *Handler) ToggleReaction(c *gin.Context) {
	userID := c.GetString("user_id")
	messageID := c.Param("id")

	if _, err := uuid.Parse(messageID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidMessageID})
		return
	}

	var req ToggleReactionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	if !isValidEmoji(req.Emoji) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidEmoji})
		return
	}

	mctx, ok := h.lookupMessageContext(c, messageID, userID)
	if !ok {
		return
	}
	if mctx.isDM {
		h.toggleDMReaction(c, messageID, userID, req.Emoji, mctx.conversationID)
		return
	}
	negotiated, valid := ParseReactionSummary(c)
	if !valid {
		return
	}
	channelID, serverID := mctx.channelID, mctx.serverID

	// Check PermSendMessages (reacting is a form of communication)
	hasPerm, permErr := h.resolver.HasPermission(c.Request.Context(), serverID, userID, channelID, rbac.PermSendMessages)
	if permErr != nil {
		h.log.Error(errMsgFailedCheckPerms, "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgReactionFailed})
		return
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return
	}
	if !h.enforceChannelNSFWAccess(c, h.db, userID, mctx.isNSFW, errMsgReactionFailed) {
		return
	}

	if h.rejectActiveMemberTimeout(c, serverID, userID) {
		return
	}

	tx, err := h.db.BeginTx(c.Request.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgReactionFailed})
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Failed to rollback reaction transaction", "error", rbErr)
		}
	}()
	lockedChannelID, lockedServerID, _, allowed := h.lockChannelMessageMutationTx(c, tx, messageID, userID, rbac.PermSendMessages, errMsgReactionFailed)
	if !allowed {
		return
	}
	channelID = lockedChannelID
	action, err := h.toggleReactionRemoveFirstTx(c.Request.Context(), tx, toggleReactionTxParams{
		insertSQL:      messageReactionInsertSQL,
		deleteSQL:      messageReactionDeleteSQL,
		messageID:      messageID,
		userID:         userID,
		targetServerID: lockedServerID,
		emoji:          req.Emoji,
		isDM:           false,
	})
	if err != nil {
		var httpErr *reactionHTTPError
		if errors.As(err, &httpErr) {
			c.JSON(httpErr.status, httpErr.body)
			return
		}
		h.log.Error("Failed to toggle reaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgReactionFailed})
		return
	}
	if err := tx.Commit(); err != nil {
		h.log.Error("Failed to commit reaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgReactionFailed})
		return
	}

	summary := h.buildReactionSummary(messageID, req.Emoji, userID)
	h.broadcastReaction(channelID, messageID, req.Emoji, userID, action, summary)
	// Mixed-version WebSocket recipients still need the legacy snapshot.
	// Never mutate the summary that has already been queued for delivery.
	if negotiated {
		summary = negotiatedReactionSummary(summary)
	}
	writeToggleReactionResponse(c, action, summary)

}

type toggleReactionTxParams struct {
	insertSQL      string
	deleteSQL      string
	messageID      string
	userID         string
	targetServerID string
	emoji          string
	isDM           bool
}

func (h *Handler) toggleReactionRemoveFirstTx(ctx context.Context, tx *sql.Tx, p toggleReactionTxParams) (string, error) {
	result, err := tx.ExecContext(ctx, p.deleteSQL, p.messageID, p.userID, p.emoji)
	if err != nil {
		return "", err
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if rowsAffected > 0 {
		return "removed", nil
	}

	if customID, ok := models.ParseCustomEmojiToken(p.emoji); ok {
		if err := h.authorizeCustomEmojiReactionAddTx(ctx, tx, customID, p.userID, p.targetServerID, p.isDM); err != nil {
			return "", err
		}
	}

	if collection.Enforced(ctx) {
		if err := checkReactionCapacity(ctx, tx, p); err != nil {
			return "", err
		}
	}
	reactionID := uuid.New().String()
	if _, err := tx.ExecContext(ctx, p.insertSQL, reactionID, p.messageID, p.userID, p.emoji); err != nil {
		return "", err
	}
	return "added", nil
}

// The authorized message row is locked until commit. Check physical identities
// across all users, even when a viewer sees only a subset. Check the requested
// symbol independently so historical overflow can still receive reactions.
func checkReactionCapacity(ctx context.Context, tx *sql.Tx, p toggleReactionTxParams) error {
	const channelSQL = `SELECT EXISTS(SELECT 1 FROM message_reactions WHERE message_id=$1 AND emoji=$2)
        OR (SELECT count(*) FROM (SELECT DISTINCT emoji FROM message_reactions WHERE message_id=$1 LIMIT $3) AS symbols)<$3`
	const dmSQL = `SELECT EXISTS(SELECT 1 FROM dm_message_reactions WHERE message_id=$1 AND emoji=$2)
        OR (SELECT count(*) FROM (SELECT DISTINCT emoji FROM dm_message_reactions WHERE message_id=$1 LIMIT $3) AS symbols)<$3`
	query := channelSQL
	if p.isDM {
		query = dmSQL
	}
	var allowed bool
	if err := tx.QueryRowContext(ctx, query, p.messageID, p.emoji, collection.ReactionLimit).Scan(&allowed); err != nil {
		return fmt.Errorf("read reaction capacity: %w", err)
	}
	if !allowed {
		return errReactionLimit
	}
	return nil
}

func (h *Handler) authorizeCustomEmojiReactionAddTx(ctx context.Context, tx *sql.Tx, customID, userID, targetServerID string, isDM bool) error {
	var sourceServerID string
	var createdAt time.Time
	err := tx.QueryRowContext(ctx, `
		SELECT se.server_id, se.created_at
		FROM server_emojis se
		INNER JOIN server_members sm ON sm.server_id = se.server_id AND sm.user_id = $2
		WHERE se.id = $1
	`, customID, userID).Scan(&sourceServerID, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return errCustomEmojiNotFound
	}
	if err != nil {
		return fmt.Errorf("lookup custom emoji for reaction: %w", err)
	}

	tier, err := entitlements.ResolveServerTierForInstanceTx(ctx, tx, sourceServerID, h.instanceType)
	if err != nil {
		return fmt.Errorf("resolve custom emoji server tier: %w", err)
	}
	if limit := entitlements.ForServer(tier).MaxServerCustomEmoji; limit >= 0 {
		var rank int
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*)
			FROM server_emojis
			WHERE server_id = $1 AND (created_at, id) < ($2, $3::uuid)
		`, sourceServerID, createdAt, customID).Scan(&rank); err != nil {
			return fmt.Errorf("count custom emoji tier rank: %w", err)
		}
		if rank >= limit {
			return errCustomEmojiUnavailable
		}
	}

	if !isDM && sourceServerID != targetServerID {
		perms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, targetServerID, userID)
		if err != nil {
			return fmt.Errorf("resolve external emoji permissions: %w", err)
		}
		if !perms.Has(rbac.PermUseExternalEmoji) {
			return errExternalEmojiForbidden
		}
	}
	return nil
}

func (h *Handler) toggleDMReaction(c *gin.Context, messageID, userID, emoji, conversationID string) {
	negotiated, valid := ParseReactionSummary(c)
	if !valid {
		return
	}
	action, err := h.toggleDMReactionInConversation(c.Request.Context(), messageID, userID, middleware.TokenCredentialEpoch(c), emoji, conversationID)
	if err != nil {
		var httpErr *reactionHTTPError
		if errors.As(err, &httpErr) {
			c.JSON(httpErr.status, httpErr.body)
			return
		}
		if errors.Is(err, errDMReactionNotParticipant) {
			c.JSON(http.StatusNotFound, gin.H{"error": errMsgMessageNotFound})
			return
		}
		if respondDMMessageMutationGuardError(c, err) {
			return
		}
		if errors.Is(err, credepoch.ErrEpochMismatch) || errors.Is(err, credepoch.ErrBlocked) {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
			return
		}
		h.log.Error("Failed to toggle DM reaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgReactionFailed})
		return
	}

	var responseSummary *models.ReactionSummary
	if negotiated {
		responseSummary = h.buildNegotiatedDMReactionSummary(c.Request.Context(), messageID, emoji, userID)
	} else {
		responseSummary = h.buildDMReactionSummary(messageID, emoji, userID)
	}
	broadcastSummary := h.buildReactionSummaryWithQuery(dmMessageReactionBroadcastAggregateSQL, messageID, emoji, "")
	h.broadcastDMReaction(conversationID, messageID, emoji, userID, action, broadcastSummary)
	writeToggleReactionResponse(c, action, responseSummary)
}

func (h *Handler) toggleDMReactionInConversation(ctx context.Context, messageID, userID, credentialEpoch, emoji, conversationID string) (string, error) {
	var action string
	err := h.withDMMessageMutation(ctx, conversationID, userID, credentialEpoch, func(tx *sql.Tx) error {
		var visibleMessageID string
		if err := tx.QueryRowContext(ctx, dmMessageReactionVisibleSQL, messageID, conversationID, userID).Scan(&visibleMessageID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return errDMReactionNotParticipant
			}
			return err
		}
		var mutationErr error
		action, mutationErr = h.toggleReactionRemoveFirstTx(ctx, tx, toggleReactionTxParams{
			insertSQL: dmMessageReactionInsertSQL,
			deleteSQL: dmMessageReactionDeleteSQL,
			messageID: messageID,
			userID:    userID,
			emoji:     emoji,
			isDM:      true,
		})
		return mutationErr
	})
	if errors.Is(err, errDMMessageMutationNotParticipant) || errors.Is(err, errDMReactionNotParticipant) {
		return "", errDMReactionNotParticipant
	}
	return action, err
}

func (h *Handler) toggleReactionRow(insertSQL, deleteSQL, messageID, userID, emoji string) (string, error) {
	reactionID := uuid.New().String()
	result, err := h.db.Exec(insertSQL, reactionID, messageID, userID, emoji)
	if err != nil {
		return "", err
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if rowsAffected > 0 {
		return "added", nil
	}
	if _, err := h.db.Exec(deleteSQL, messageID, userID, emoji); err != nil {
		return "", err
	}
	return "removed", nil
}

func writeToggleReactionResponse(c *gin.Context, action string, summary *models.ReactionSummary) {
	response := gin.H{"action": action}
	if summary != nil {
		response["reaction"] = summary
	}
	c.JSON(http.StatusOK, response)
}

// buildReactionSummary queries the current state of a specific emoji reaction on a message.
// Returns nil if no reactions exist for this emoji.
func (h *Handler) buildReactionSummary(messageID, emoji, currentUserID string) *models.ReactionSummary {
	return h.buildReactionSummaryWithQuery(messageReactionSummarySQL, messageID, emoji, currentUserID)
}

func (h *Handler) buildDMReactionSummary(messageID, emoji, currentUserID string) *models.ReactionSummary {
	rows, err := h.db.Query(dmMessageReactionSummarySQL, messageID, emoji, currentUserID)
	if err != nil {
		h.log.Error("Failed to query DM reaction summary", "error", err)
		return nil
	}
	summary, err := scanSingleReactionSummary(rows, emoji, currentUserID)
	if err != nil {
		h.log.Error("Error iterating DM reaction summary rows", "error", err)
		return nil
	}
	hydrateReactionSummary(h.db, summary, h.log.Warn)
	return summary
}

func (h *Handler) buildReactionSummaryWithQuery(query, messageID, emoji, currentUserID string) *models.ReactionSummary {
	args := []any{messageID, emoji}
	// The DM broadcast aggregate has no viewer. The hub filters each
	// recipient against the persisted item before delivery.
	if currentUserID != "" {
		args = append(args, currentUserID)
	}
	rows, err := h.db.Query(query, args...)
	if err != nil {
		h.log.Error("Failed to query reaction summary", "error", err)
		return nil
	}
	summary, err := scanSingleReactionSummary(rows, emoji, currentUserID)
	if err != nil {
		h.log.Error("Error iterating reaction summary rows", "error", err)
		return nil
	}
	hydrateReactionSummary(h.db, summary, h.log.Warn)
	return summary
}

func scanSingleReactionSummary(rows *sql.Rows, emoji, currentUserID string) (summary *models.ReactionSummary, err error) {
	defer func() {
		if closeErr := rows.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()

	summary = newReactionSummary(emoji)
	for rows.Next() {
		var user models.ReactionUser
		if err := rows.Scan(&user.UserID, &user.Username, &user.DisplayName); err != nil {
			return nil, err
		}
		appendReactionUser(summary, user.UserID, user.Username, user.DisplayName, currentUserID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if summary.Count == 0 {
		return nil, nil
	}
	return summary, nil
}

func scanReactionSummaries(rows *sql.Rows, currentUserID string) (reactions []models.ReactionSummary, err error) {
	defer func() {
		if closeErr := rows.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()

	summaryMap := make(map[string]*models.ReactionSummary)
	var order []string
	for rows.Next() {
		var emoji, rUserID, username string
		var displayName *string
		if err := rows.Scan(&emoji, &rUserID, &username, &displayName); err != nil {
			return nil, err
		}
		s, exists := summaryMap[emoji]
		if !exists {
			s = newReactionSummary(emoji)
			summaryMap[emoji] = s
			order = append(order, emoji)
		}
		appendReactionUser(s, rUserID, username, displayName, currentUserID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return orderedReactionSummaries(summaryMap, order), nil
}

func newReactionSummary(emoji string) *models.ReactionSummary {
	return &models.ReactionSummary{Emoji: emoji, Users: []models.ReactionUser{}}
}

func appendReactionUser(summary *models.ReactionSummary, userID, username string, displayName *string, currentUserID string) {
	summary.Users = append(summary.Users, models.ReactionUser{
		UserID:      userID,
		Username:    username,
		DisplayName: displayName,
	})
	summary.Count++
	if userID == currentUserID {
		summary.Me = true
	}
}

func orderedReactionSummaries(summaryMap map[string]*models.ReactionSummary, order []string) []models.ReactionSummary {
	reactions := make([]models.ReactionSummary, 0, len(order))
	for _, emoji := range order {
		reactions = append(reactions, *summaryMap[emoji])
	}
	return reactions
}

// broadcastReaction sends a reaction event to authorized channel readers.
func (h *Handler) broadcastReaction(channelID, messageID, emoji, userID, action string, summary *models.ReactionSummary) {
	channelUUID, err := uuid.Parse(channelID)
	if err != nil {
		return
	}
	eventType, eventData := reactionEvent(messageID, emoji, userID, action, summary)
	eventData["channel_id"] = channelID
	h.hub.BroadcastChannelMessageMutation(channelUUID, messageID, websocket.OutgoingMessage{Type: eventType, Data: eventData})
}

func (h *Handler) broadcastDMReaction(conversationID, messageID, emoji, userID, action string, summary *models.ReactionSummary) {
	conversationUUID, err := uuid.Parse(conversationID)
	if err != nil {
		return
	}
	messageUUID, err := uuid.Parse(messageID)
	if err != nil {
		return
	}
	eventType, eventData := reactionEvent(messageID, emoji, userID, action, summary)
	eventData["conversation_id"] = conversationID
	eventData["channel_id"] = conversationID // Back-compat: renderer stores DMs by conversation id.
	h.hub.BroadcastToDMMessageRecipients(conversationUUID, messageUUID, websocket.OutgoingMessage{Type: eventType, Data: eventData})
}

func reactionEvent(messageID, emoji, userID, action string, summary *models.ReactionSummary) (string, map[string]interface{}) {
	eventType := "message_reaction_added"
	if action == "removed" {
		eventType = "message_reaction_removed"
	}
	eventData := map[string]interface{}{"message_id": messageID, "emoji": emoji, "user_id": userID}
	if summary != nil {
		eventData["reaction_summary"] = summary
	}
	return eventType, eventData
}

// GetReactions returns all reactions for a message, grouped by emoji.
func (h *Handler) GetReactions(c *gin.Context) {
	userID := c.GetString("user_id")
	messageID := c.Param("id")

	if _, err := uuid.Parse(messageID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidMessageID})
		return
	}

	mctx, ok := h.lookupMessageContext(c, messageID, userID)
	if !ok {
		return
	}
	page, usersView, valid := reactionPage(c, userID, messageID)
	if !valid {
		return
	}
	if mctx.isDM {
		if page.Enabled {
			h.writeNegotiatedReactionResponse(c, page, usersView, true, messageID, userID)
			return
		}
		h.getDMReactions(c, messageID, userID)
		return
	}
	channelID, serverID := mctx.channelID, mctx.serverID

	// Require both the channel type's view bit and PermReadMessageHistory.
	perms, permErr := h.resolver.GetEffectivePermissions(c.Request.Context(), serverID, userID, channelID)
	if permErr != nil {
		if errors.Is(permErr, rbac.ErrNotMember) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
			return
		}
		h.log.Error(errMsgFailedCheckPerms, "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchReactions})
		return
	}
	if !rbac.CanReadChannelContent(perms, mctx.channelType) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return
	}
	if !h.enforceChannelNSFWAccess(c, h.db, userID, mctx.isNSFW, errMsgFetchReactions) {
		return
	}
	if page.Enabled {
		h.writeNegotiatedReactionResponse(c, page, usersView, false, messageID, userID)
		return
	}

	h.writeReactionsResponse(c, messageReactionsByMessageSQL, messageID, userID)

}

func (h *Handler) getDMReactions(c *gin.Context, messageID, userID string) {
	rows, err := h.db.Query(dmMessageReactionsByMessageSQL, messageID, userID)
	h.writeReactionRowsResponse(
		c,
		rows,
		err,
		userID,
		"Failed to query DM reactions",
		"Error iterating DM reaction rows",
	)
}

func (h *Handler) writeReactionsResponse(c *gin.Context, query, messageID, userID string) {
	rows, err := h.db.Query(query, messageID, userID)
	h.writeReactionRowsResponse(c, rows, err, userID, "Failed to query reactions", "Error iterating reaction rows")
}

func (h *Handler) writeReactionRowsResponse(
	c *gin.Context,
	rows *sql.Rows,
	err error,
	userID, queryError, iterationError string,
) {
	if err != nil {
		h.log.Error(queryError, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchReactions})
		return
	}
	reactions, err := scanReactionSummaries(rows, userID)
	if err != nil {
		h.log.Error(iterationError, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchReactions})
		return
	}
	hydrateReactionSummaries(h.db, reactions, h.log.Warn)
	c.JSON(http.StatusOK, gin.H{"reactions": reactions})
}

// loadReactionsForMessages batch-loads reaction summaries for a set of messages.
// Returns a map from message ID to its reaction summaries. Avoids N+1 queries.
func loadReactionsForMessages(db *sql.DB, messageIDs []string, currentUserID string) (map[string][]models.ReactionSummary, error) {
	return loadReactionsForMessagesWithQuery(db, messageReactionsForMessagesSQL, messageIDs, currentUserID)
}

// LoadDMReactionsForMessages batch-loads reaction summaries for DM messages.
func LoadDMReactionsForMessages(db *sql.DB, messageIDs []string, currentUserID string) (map[string][]models.ReactionSummary, error) {
	return loadReactionsForMessagesWithQuery(db, dmMessageReactionsForMessagesSQL, messageIDs, currentUserID)
}

func loadReactionsForMessagesWithQuery(db *sql.DB, query string, messageIDs []string, currentUserID string) (map[string][]models.ReactionSummary, error) {
	if len(messageIDs) == 0 {
		return nil, nil
	}
	rows, err := db.Query(query, pq.Array(messageIDs), currentUserID)
	if err != nil {
		return nil, err
	}
	result, err := scanReactionsForMessages(rows, currentUserID)
	if err != nil {
		return nil, err
	}
	hydrateReactionMap(db, result)
	return result, nil
}

func hydrateCustomEmojiMap(db *sql.DB, ids []string) (result map[string]*models.CustomEmojiSummary, err error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(ids))
	unique := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	if len(unique) == 0 {
		return nil, nil
	}

	rows, err := db.Query(`
		SELECT id, server_id, name, is_animated
		FROM server_emojis
		WHERE id = ANY($1::uuid[])
	`, pq.Array(unique))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()

	result = make(map[string]*models.CustomEmojiSummary, len(unique))
	for rows.Next() {
		var s models.CustomEmojiSummary
		if err := rows.Scan(&s.ID, &s.ServerID, &s.Name, &s.IsAnimated); err != nil {
			return nil, err
		}
		s.URL = models.EmojiMediaURL(s.ServerID, s.ID)
		result[s.ID] = &s
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func hydrateReactionSummary(db *sql.DB, summary *models.ReactionSummary, warn func(string, ...any)) {
	if summary == nil {
		return
	}
	customID, ok := models.ParseCustomEmojiToken(summary.Emoji)
	if !ok {
		return
	}
	emojiMap, err := hydrateCustomEmojiMap(db, []string{customID})
	if err != nil {
		warn("Failed to hydrate custom emoji reaction", "error", err, "emoji_id", customID)
		return
	}
	summary.CustomEmoji = emojiMap[customID]
}

func hydrateReactionSummaries(db *sql.DB, summaries []models.ReactionSummary, warn func(string, ...any)) {
	var ids []string
	for i := range summaries {
		if customID, ok := models.ParseCustomEmojiToken(summaries[i].Emoji); ok {
			ids = append(ids, customID)
		}
	}
	if len(ids) == 0 {
		return
	}
	emojiMap, err := hydrateCustomEmojiMap(db, ids)
	if err != nil {
		warn("Failed to hydrate custom emoji reactions", "error", err)
		return
	}
	for i := range summaries {
		if customID, ok := models.ParseCustomEmojiToken(summaries[i].Emoji); ok {
			summaries[i].CustomEmoji = emojiMap[customID]
		}
	}
}

func hydrateReactionMap(db *sql.DB, reactionMap map[string][]models.ReactionSummary) {
	var ids []string
	for _, list := range reactionMap {
		for i := range list {
			if customID, ok := models.ParseCustomEmojiToken(list[i].Emoji); ok {
				ids = append(ids, customID)
			}
		}
	}
	if len(ids) == 0 {
		return
	}
	emojiMap, err := hydrateCustomEmojiMap(db, ids)
	if err != nil {
		slog.Warn("Failed to hydrate custom emoji reactions", "error", err)
		return
	}
	for msgID, list := range reactionMap {
		for i := range list {
			if customID, ok := models.ParseCustomEmojiToken(list[i].Emoji); ok {
				list[i].CustomEmoji = emojiMap[customID]
			}
		}
		reactionMap[msgID] = list
	}
}

func scanReactionsForMessages(rows *sql.Rows, currentUserID string) (result map[string][]models.ReactionSummary, err error) {
	defer func() {
		if closeErr := rows.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()

	type key struct{ msgID, emoji string }
	summaries := make(map[key]*models.ReactionSummary)
	orderByMsg := make(map[string][]string)
	for rows.Next() {
		var msgID, emoji, rUserID, username string
		var displayName *string
		if err := rows.Scan(&msgID, &emoji, &rUserID, &username, &displayName); err != nil {
			return nil, err
		}

		k := key{msgID, emoji}
		s, exists := summaries[k]
		if !exists {
			s = newReactionSummary(emoji)
			summaries[k] = s
			orderByMsg[msgID] = append(orderByMsg[msgID], emoji)
		}
		appendReactionUser(s, rUserID, username, displayName, currentUserID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	result = make(map[string][]models.ReactionSummary, len(orderByMsg))
	for msgID, emojis := range orderByMsg {
		reactionList := make([]models.ReactionSummary, 0, len(emojis))
		for _, emoji := range emojis {
			reactionList = append(reactionList, *summaries[key{msgID, emoji}])
		}
		result[msgID] = reactionList
	}
	return result, nil
}

// collectReplyToIDs returns the distinct reply_to_id values from a slice of messages.
func collectReplyToIDs(messages []models.MessageWithUser) []string {
	seen := make(map[string]bool)
	var ids []string
	for _, m := range messages {
		if m.ReplyToID != nil && !seen[*m.ReplyToID] {
			ids = append(ids, *m.ReplyToID)
			seen[*m.ReplyToID] = true
		}
	}
	return ids
}

func setReplyAuthor(s *models.RepliedToSummary, username, displayName sql.NullString, departed bool) {
	if departed {
		s.AuthorDeleted = true
		if s.E2EEFormat == nil {
			s.UserID = ""
		}
		s.Username = "Deleted account"
		s.DisplayName = nil
	} else {
		s.Username = username.String
		if displayName.Valid {
			s.DisplayName = &displayName.String
		}
	}
}

// loadRepliedToForMessages batch-loads reply-to summaries for messages that have reply_to_id set.
// Returns a map from the reply message's ID to its replied-to summary. Avoids N+1 queries.
// Replies whose reply_to_id is nil are ignored. If a replied-to message cannot be found
// (e.g. it no longer exists or a load error occurred), that reply will not have an entry
// in the returned map.
func loadRepliedToForMessages(db *sql.DB, messages []models.MessageWithUser, viewerID string) (map[string]*models.RepliedToSummary, error) {
	replyIDs := collectReplyToIDs(messages)
	if len(replyIDs) == 0 {
		return nil, nil
	}

	rows, err := db.Query(`
		SELECT m.id, COALESCE(m.user_id::text,''), u.username, u.display_name, m.content, m.key_version, m.e2ee_format,
		       erasure_history_departed('channel', m.id)
		FROM messages m
		LEFT JOIN users u ON m.user_id = u.id AND NOT erasure_history_departed('channel', m.id)
		WHERE m.id = ANY($1::uuid[])
		  AND erasure_history_can_read('channel', m.id, $2::uuid)
		  AND (u.id IS NOT NULL OR erasure_history_departed('channel', m.id))
	`, pq.Array(replyIDs), viewerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	summaries := make(map[string]*models.RepliedToSummary)
	for rows.Next() {
		var s models.RepliedToSummary
		var username, displayName sql.NullString
		var departed bool
		if err := rows.Scan(&s.ID, &s.UserID, &username, &displayName, &s.Content, &s.KeyVersion, &s.E2EEFormat, &departed); err != nil {
			log.Printf("Failed to scan replied-to summary row: %v", err)
			continue
		}
		setReplyAuthor(&s, username, displayName, departed)
		summaries[s.ID] = &s
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Map from the reply message's ID → its replied-to summary
	result := make(map[string]*models.RepliedToSummary)
	for _, m := range messages {
		if m.ReplyToID != nil {
			if s, ok := summaries[*m.ReplyToID]; ok {
				result[m.ID] = s
			}
		}
	}

	return result, nil
}
