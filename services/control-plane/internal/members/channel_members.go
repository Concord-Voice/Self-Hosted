package members

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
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
	return h.queryServerMembersFiltered(ctx, serverID, viewerIDs)
}
