package rbac

import (
	"context"
	"database/sql"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/google/uuid"
)

var (
	linkedChatIDsLookup           = LinkedChatIDs
	visibleChannelsLookup         = channelperm.VisibleChannels
	serverSubscriberUserIDsLookup = func(hub *websocket.Hub, serverID uuid.UUID) ([]string, bool) {
		return hub.ServerSubscriberUserIDs(serverID)
	}
	broadcastChannelListFn = func(hub *websocket.Hub, ctx context.Context, serverID uuid.UUID, event websocket.ChannelListEvent) bool {
		return hub.BroadcastChannelListToViewers(ctx, serverID, event)
	}
	broadcastToUserFn = func(hub *websocket.Hub, ctx context.Context, userID uuid.UUID, msg websocket.OutgoingMessage) bool {
		return hub.BroadcastToUserContext(ctx, userID, msg)
	}
)

// AnnounceChannelPermissionsUpdated dispatches a viewer-projected
// channel_permissions_updated event for channelIDs (plus any linked voice
// chats) off the caller's request path. Each connected server subscriber
// receives only the channel IDs they can currently view; non-viewers receive
// no frame.
func (h *Handler) AnnounceChannelPermissionsUpdated(ctx context.Context, serverID string, channelIDs []string) {
	if h == nil || h.hub == nil || len(channelIDs) == 0 {
		return
	}
	serverUUID, err := uuid.Parse(serverID)
	if err != nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	idsCopy := append([]string(nil), channelIDs...)
	baseCtx := context.WithoutCancel(ctx)
	go func() {
		defer func() {
			if r := recover(); r != nil && h.log != nil {
				h.log.Error(
					"panic in channel permissions announcement",
					"panic", r,
					"failure_class", "channel_permissions_announce_panic",
					"server_id", serverUUID.String(),
				)
			}
		}()
		safeCtx, cancel := context.WithTimeout(baseCtx, 10*time.Second)
		defer cancel()
		h.announceChannelPermissionsUpdatedSync(safeCtx, serverUUID, idsCopy)
	}()
}

func (h *Handler) announceChannelPermissionsUpdatedSync(ctx context.Context, serverUUID uuid.UUID, channelIDs []string) {
	expandedIDs := h.expandChannelIDsWithLinkedChats(ctx, serverUUID.String(), channelIDs)
	entries := make([]websocket.ChannelListEntry, 0, len(expandedIDs))
	seen := make(map[uuid.UUID]struct{}, len(expandedIDs))
	for _, rawID := range expandedIDs {
		chUUID, parseErr := uuid.Parse(rawID)
		if parseErr != nil {
			continue
		}
		if _, dup := seen[chUUID]; dup {
			continue
		}
		seen[chUUID] = struct{}{}
		entries = append(entries, websocket.ChannelListEntry{
			ChannelID: chUUID,
			Value:     chUUID.String(),
		})
	}
	if len(entries) == 0 {
		return
	}
	broadcastChannelListFn(h.hub, ctx, serverUUID, websocket.ChannelListEvent{
		Type:    "channel_permissions_updated",
		Data:    map[string]interface{}{"server_id": serverUUID.String()},
		ListKey: "channel_ids",
		Entries: entries,
	})
}

func (h *Handler) expandChannelIDsWithLinkedChats(ctx context.Context, serverID string, channelIDs []string) []string {
	result := make([]string, 0, len(channelIDs))
	seen := make(map[string]struct{}, len(channelIDs))
	for _, rawID := range channelIDs {
		canonical, err := requestid.Canonical(rawID)
		if err != nil {
			continue
		}
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	if h.db == nil || len(result) == 0 {
		return result
	}
	chatIDs, err := linkedChatIDsLookup(ctx, h.db, serverID, result)
	if err != nil {
		if h.log != nil {
			h.log.Error("list linked chats for channel permissions event", "error", err, "failure_class", "linked_chat_lookup", "server_id", serverID)
		}
		return result
	}
	for _, chatID := range chatIDs {
		if _, dup := seen[chatID]; !dup {
			seen[chatID] = struct{}{}
			result = append(result, chatID)
		}
	}
	return result
}

// ConnectedChannelViewers holds connected server subscribers who could view
// each affected channel before an authority mutation committed.
type ConnectedChannelViewers struct {
	channelIDs []string
	userIDs    []string
	before     map[string]map[string]struct{}
}

// CaptureConnectedChannelViewersTx snapshots which currently connected server
// subscribers can view channelIDs inside tx, before the mutation writes. Used
// to emit directed channel_access_revoked even when a channel has no key
// rotations (e.g. keyless or voice channels).
func (h *Handler) CaptureConnectedChannelViewersTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID string,
	channelIDs []string,
) (ConnectedChannelViewers, error) {
	if h == nil || h.hub == nil || len(channelIDs) == 0 {
		return ConnectedChannelViewers{}, nil
	}
	serverUUID, err := uuid.Parse(serverID)
	if err != nil {
		return ConnectedChannelViewers{}, nil //nolint:nilerr // invalid serverID leaves connected-viewer snapshot empty; caller validates serverID
	}
	userIDs, ok := serverSubscriberUserIDsLookup(h.hub, serverUUID)
	if !ok {
		if h.log != nil {
			h.log.Error(
				"capture connected channel viewers: hub subscriber snapshot unavailable",
				"failure_class", "connected_viewer_snapshot",
				"server_id", serverUUID.String(),
			)
		}
		return ConnectedChannelViewers{}, nil
	}
	if len(userIDs) == 0 {
		return ConnectedChannelViewers{}, nil
	}
	visibleByUser, err := visibleChannelsLookup(ctx, tx, serverUUID.String(), userIDs, channelIDs)
	if err != nil {
		return ConnectedChannelViewers{}, err
	}
	before := make(map[string]map[string]struct{}, len(channelIDs))
	for userID, chIDs := range visibleByUser {
		for _, chID := range chIDs {
			set := before[chID]
			if set == nil {
				set = make(map[string]struct{})
				before[chID] = set
			}
			set[userID] = struct{}{}
		}
	}
	if len(before) == 0 {
		return ConnectedChannelViewers{}, nil
	}
	return ConnectedChannelViewers{
		channelIDs: channelIDs,
		userIDs:    userIDs,
		before:     before,
	}, nil
}

// MergeLostConnectedViewersTx re-evaluates snapshot.userIDs against
// snapshot.channelIDs after the mutation writes inside tx, and merges any user
// who lost VIEW access into deniedByChannel (deduplicated).
func (h *Handler) MergeLostConnectedViewersTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID string,
	snapshot ConnectedChannelViewers,
	deniedByChannel map[string][]string,
) (map[string][]string, error) {
	if len(snapshot.before) == 0 || len(snapshot.userIDs) == 0 {
		return deniedByChannel, nil
	}
	visibleByUser, err := visibleChannelsLookup(ctx, tx, serverID, snapshot.userIDs, snapshot.channelIDs)
	if err != nil {
		return deniedByChannel, err
	}
	if deniedByChannel == nil {
		deniedByChannel = make(map[string][]string)
	}
	for channelID, priorViewers := range snapshot.before {
		existing := make(map[string]struct{}, len(deniedByChannel[channelID]))
		for _, uid := range deniedByChannel[channelID] {
			existing[uid] = struct{}{}
		}
		for userID := range priorViewers {
			if containsString(visibleByUser[userID], channelID) {
				continue
			}
			if _, dup := existing[userID]; dup {
				continue
			}
			existing[userID] = struct{}{}
			deniedByChannel[channelID] = append(deniedByChannel[channelID], userID)
		}
	}
	return deniedByChannel, nil
}

func containsString(haystack []string, needle string) bool {
	for _, item := range haystack {
		if item == needle {
			return true
		}
	}
	return false
}
