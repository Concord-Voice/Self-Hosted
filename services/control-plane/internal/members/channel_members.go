package members

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servertag"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

const (
	errMsgInvalidChannelID        = "Invalid channel ID"
	errMsgChannelNotFoundOrDenied = "Channel not found or access denied"
)

// ListChannelMembers returns the server members who currently have permission
// to view the requested channel. Missing channels, non-members, unknown channel
// types, and members lacking view permission all return the same 404 body so
// the endpoint cannot be used as a private-channel existence oracle.
func (h *Handler) ListChannelMembers(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")

	if _, err := uuid.Parse(channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}

	ctx := c.Request.Context()
	var serverID string
	err := h.db.QueryRowContext(ctx, `SELECT server_id FROM channels WHERE id = $1`, channelID).Scan(&serverID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFoundOrDenied})
		return
	}
	if err != nil {
		h.log.Error("Failed to query channel for member list", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchMembers})
		return
	}

	callerVisible, err := h.resolver.FilterVisibleUserIDsForChannelFresh(ctx, serverID, channelID, []string{userID})
	if err != nil {
		h.log.Error("Failed to verify channel view permission", "error", err, "server_id", serverID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchMembers})
		return
	}
	if len(callerVisible) != 1 {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFoundOrDenied})
		return
	}

	viewerIDs, err := h.resolver.AllVisibleUserIDsForChannelFresh(ctx, serverID, channelID)
	if err != nil {
		h.log.Error("Failed to resolve channel viewers", "error", err, "server_id", serverID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchMembers})
		return
	}
	if !slices.Contains(viewerIDs, userID) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFoundOrDenied})
		return
	}

	members, err := h.queryChannelMembers(ctx, serverID, viewerIDs)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchMembers})
		return
	}

	h.populateLastSeen(userID, members)
	if err := h.populateRBAcRoles(serverID, members); err != nil {
		h.log.Error("Failed to fetch channel member roles", "server_id", serverID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchMembers})
		return
	}
	h.ensureRolesNotNil(members)
	h.maskOwnerRole(userID, members)

	c.JSON(http.StatusOK, gin.H{"members": members})
}

func (h *Handler) queryChannelMembers(ctx context.Context, serverID string, viewerIDs []string) ([]MemberWithUser, error) {
	if len(viewerIDs) == 0 {
		return []MemberWithUser{}, nil
	}

	query := `
		SELECT sm.user_id, u.username, u.display_name, u.bio, u.avatar_url, u.header_image_url, u.color_scheme,
		       sm.role, sm.joined_at, sm.server_muted, sm.server_deafened, sm.timed_out_until,
		       sm_badge.server_id, s_badge.tag_text, s_badge.tag_icon, s_badge.tag_color
		FROM server_members sm
		INNER JOIN users u ON sm.user_id = u.id
		LEFT JOIN server_members sm_badge
		    ON sm_badge.server_id = u.badge_server_id AND sm_badge.user_id = u.id
		LEFT JOIN servers s_badge
		    ON s_badge.id = sm_badge.server_id
		WHERE sm.server_id = $1 AND sm.user_id = ANY($2::uuid[])
		ORDER BY sm.joined_at ASC
	`

	rows, err := h.db.QueryContext(ctx, query, serverID, pq.Array(viewerIDs))
	if err != nil {
		h.log.Error("Failed to query channel members", "error", err)
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	members := []MemberWithUser{}
	var rawTags []servertag.RawTag
	for rows.Next() {
		var member MemberWithUser
		var timedOutUntil sql.NullTime
		var badgeServerID, tagText, tagIcon, tagColor sql.NullString
		err := rows.Scan(
			&member.UserID,
			&member.Username,
			&member.DisplayName,
			&member.Bio,
			&member.AvatarURL,
			&member.HeaderImageURL,
			&member.ColorScheme,
			&member.Role,
			&member.JoinedAt,
			&member.ServerMuted,
			&member.ServerDeafened,
			&timedOutUntil,
			&badgeServerID,
			&tagText,
			&tagIcon,
			&tagColor,
		)
		if err != nil {
			h.log.Error("Failed to scan channel member", "error", err)
			return nil, err
		}
		if timedOutUntil.Valid {
			t := timedOutUntil.Time
			member.TimedOutUntil = &t
		}
		members = append(members, member)
		rawTags = append(rawTags, servertag.RawTag{
			ServerID: badgeServerID.String,
			Text:     tagText,
			Icon:     tagIcon,
			Color:    tagColor,
		})
	}
	if err := rows.Err(); err != nil {
		h.log.Error("Error iterating channel members", "error", err)
		return nil, err
	}
	filteredTags := servertag.BatchFilterForDisplay(ctx, h.serverTiers, rawTags)
	for i := range members {
		members[i].ServerTag = filteredTags[i]
	}
	return members, nil
}
