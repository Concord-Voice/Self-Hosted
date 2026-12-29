package messages

import (
	"database/sql"
	"net/http"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/gin-gonic/gin"
)

const (
	// Keep both channel-user page queries static. Message ID, emoji, viewer, cursor,
	// and limit are supplied only as bound query parameters.
	messageReactionUsersPageAfterSQL = `
        SELECT mr.user_id, u.username, u.display_name, mr.created_at, mr.id
        FROM message_reactions mr
        INNER JOIN users u ON u.id = mr.user_id
        WHERE mr.message_id = $1 AND mr.emoji = $2
          AND erasure_history_can_read('channel', mr.message_id, $3::uuid)
          AND (mr.created_at, mr.id) > ($4, $5::uuid)
        ORDER BY mr.created_at ASC, mr.id ASC
        LIMIT $6
    `
	messageReactionUsersPageFirstSQL = `
        SELECT mr.user_id, u.username, u.display_name, mr.created_at, mr.id
        FROM message_reactions mr
        INNER JOIN users u ON u.id = mr.user_id
        WHERE mr.message_id = $1 AND mr.emoji = $2
          AND erasure_history_can_read('channel', mr.message_id, $3::uuid)
        ORDER BY mr.created_at ASC, mr.id ASC
        LIMIT $4
    `
)

func reactionPage(c *gin.Context, viewer, messageID string) (collection.Page, bool, bool) {
	query := c.Request.URL.Query()
	if len(query["view"]) > 1 || len(query["emoji"]) > 1 {
		collection.BadRequest(c)
		return collection.Page{}, false, false
	}
	if !query.Has("page") {
		page, err := collection.Parse(c, collection.Reactions, viewer, messageID, "")
		if err != nil {
			collection.BadRequest(c)
			return collection.Page{}, false, false
		}
		return page, false, true
	}
	if query.Has("view") {
		emoji := query.Get("emoji")
		if query.Get("view") != "users" || !query.Has("emoji") || !validReactionLookupEmoji(emoji) {
			collection.BadRequest(c)
			return collection.Page{}, false, false
		}
		page, err := collection.Parse(c, collection.Reactors, viewer, messageID, "view=users&emoji="+emoji)
		if err != nil {
			collection.BadRequest(c)
			return collection.Page{}, false, false
		}
		return page, true, true
	}
	if query.Has("emoji") {
		collection.BadRequest(c)
		return collection.Page{}, false, false
	}
	page, err := collection.Parse(c, collection.Reactions, viewer, messageID, "")
	if err != nil {
		collection.BadRequest(c)
		return collection.Page{}, false, false
	}
	return page, false, true
}

func validReactionLookupEmoji(emoji string) bool {
	if _, ok := models.ParseCustomEmojiToken(emoji); ok {
		return true
	}
	if emoji == "" || len(emoji) > 64*utf8.UTFMax || !utf8.ValidString(emoji) || utf8.RuneCountInString(emoji) > 64 {
		return false
	}
	for _, r := range emoji {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func (h *Handler) writeNegotiatedReactionResponse(c *gin.Context, page collection.Page, usersView, dm bool, messageID, userID string) {
	if usersView {
		h.writeReactionUsersPage(c, page, messageID, c.Query("emoji"), userID, dm)
		return
	}
	summaryQuery := messageReactionSummariesPageSQL
	if dm {
		summaryQuery = dmMessageReactionSummariesPageSQL
	}
	after := ""
	if page.After != nil {
		after = page.After.Emoji
	}
	rows, err := h.db.QueryContext(c.Request.Context(), summaryQuery, messageID, userID, after, page.Limit+1)
	if err != nil {
		h.log.Error("query negotiated reactions", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchReactions})
		return
	}
	reactions, err := scanNegotiatedReactionSummaries(rows)
	if err != nil {
		h.log.Error("scan negotiated reactions", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchReactions})
		return
	}
	hydrateReactionSummaries(h.db, reactions, h.log.Warn)
	items := make([]collection.Item, 0, len(reactions))
	for _, reaction := range reactions {
		items = append(items, collection.Item{Key: collection.Key{Emoji: reaction.Emoji}, Value: reaction})
	}
	if err := page.Render(c, "reactions", gin.H{}, items); err != nil {
		h.log.Error("render negotiated reactions", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchReactions})
	}
}

func scanNegotiatedReactionSummaries(rows *sql.Rows) (reactions []models.ReactionSummary, err error) {
	defer func() {
		if closeErr := rows.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var reaction models.ReactionSummary
		if err := rows.Scan(&reaction.Emoji, &reaction.Count, &reaction.Me); err != nil {
			return nil, err
		}
		reactions = append(reactions, reaction)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return reactions, nil
}

func (h *Handler) writeReactionUsersPage(c *gin.Context, page collection.Page, messageID, emoji, viewer string, dm bool) {
	ctx := c.Request.Context()
	var rows *sql.Rows
	var err error
	switch {
	case dm && page.After == nil:
		rows, err = h.db.QueryContext(ctx, dmReactionUsersPageFirstSQL, messageID, emoji, viewer, page.Limit+1)
	case dm:
		rows, err = h.db.QueryContext(ctx, dmReactionUsersPageAfterSQL, messageID, emoji, viewer, page.After.Time, page.After.ID, page.Limit+1)
	case page.After == nil:
		rows, err = h.db.QueryContext(ctx, messageReactionUsersPageFirstSQL, messageID, emoji, viewer, page.Limit+1)
	default:
		rows, err = h.db.QueryContext(ctx, messageReactionUsersPageAfterSQL, messageID, emoji, viewer, page.After.Time, page.After.ID, page.Limit+1)
	}
	if err != nil {
		h.log.Error("query reaction users", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchReactions})
		return
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			h.log.Error("close reaction users", "error", closeErr)
		}
	}()
	items := make([]collection.Item, 0, page.Limit+1)
	for rows.Next() {
		var user models.ReactionUser
		var createdAt time.Time
		var reactionID string
		if err := rows.Scan(&user.UserID, &user.Username, &user.DisplayName, &createdAt, &reactionID); err != nil {
			h.log.Error("scan reaction user", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchReactions})
			return
		}
		items = append(items, collection.Item{Key: collection.Key{ID: reactionID, Time: &createdAt}, Value: user})
	}
	if err := rows.Err(); err != nil {
		h.log.Error("iterate reaction users", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchReactions})
		return
	}
	if err := page.Render(c, "users", gin.H{}, items); err != nil {
		h.log.Error("render reaction users", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFetchReactions})
	}
}
