package websocket

import (
	"context"
	"encoding/json"
	"log"

	"github.com/google/uuid"
)

// ChannelReadersChecker resolves the subset of candidate users who can view a
// channel and hold ReadMessageHistory in one fresh database query.
type ChannelReadersChecker interface {
	FilterReadableUserIDsForChannelFresh(ctx context.Context, serverID, channelID string, candidates []string) ([]string, error)
}

// ChannelListVisibilityChecker resolves, for each candidate user in a server,
// the subset of channel IDs that user can view in one fresh query.
type ChannelListVisibilityChecker interface {
	VisibleChannelIDsForUsersFresh(ctx context.Context, serverID string, userIDs, channelIDs []string) (map[string][]string, error)
}

// ChannelListEntry pairs one channel ID with its serialized entry value in a
// per-recipient list event (channels_reordered or key_needed).
type ChannelListEntry struct {
	ChannelID uuid.UUID
	Value     interface{}
}

// ChannelListEvent describes a server-scoped list event whose Entries are
// projected independently for each recipient's visible channel set.
type ChannelListEvent struct {
	Type    string
	Data    map[string]interface{}
	ListKey string
	Entries []ChannelListEntry
}

// BroadcastChannelEventToViewers delivers msg for one channel only to current
// server subscribers who can VIEW channelID at delivery time. exemptUserIDs
// bypass the VIEW check when (and only when) they remain current server
// subscribers at delivery time. Returns queue admission only.
func (h *Hub) BroadcastChannelEventToViewers(
	ctx context.Context,
	serverID, channelID uuid.UUID,
	msg OutgoingMessage,
	exemptUserIDs ...uuid.UUID,
) bool {
	if ctx == nil || serverID == uuid.Nil || channelID == uuid.Nil || ctx.Err() != nil {
		return false
	}
	var exempt map[uuid.UUID]struct{}
	if len(exemptUserIDs) > 0 {
		exempt = make(map[uuid.UUID]struct{}, len(exemptUserIDs))
		for _, id := range exemptUserIDs {
			if id != uuid.Nil {
				exempt[id] = struct{}{}
			}
		}
	}
	serverMessage := ServerBroadcastMessage{
		ServerID:                                    serverID,
		ChannelID:                                   channelID,
		RequireChannelViewAuth:                      true,
		serverSubscribersOnly:                       true,
		exemptUserIDs:                               exempt,
		serverVoiceRetryOnAuthorizationInvalidation: true,
		Data:                                        msg,
	}
	return h.enqueueServerVoiceBroadcast(ctx, serverMessage)
}

// BroadcastChannelEventToSnapshot delivers msg for a deleted channel only to
// current server subscribers whose user ID is present in viewerIDs (captured
// inside the deleting transaction). It runs on the same (serverID, channelID)
// lane as BroadcastChannelEventToViewers so updates precede deletes.
func (h *Hub) BroadcastChannelEventToSnapshot(
	ctx context.Context,
	serverID, channelID uuid.UUID,
	viewerIDs []uuid.UUID,
	msg OutgoingMessage,
) bool {
	if ctx == nil || serverID == uuid.Nil || channelID == uuid.Nil || ctx.Err() != nil {
		return false
	}
	if len(viewerIDs) == 0 {
		return true
	}
	snapshot := make(map[uuid.UUID]struct{}, len(viewerIDs))
	for _, id := range viewerIDs {
		if id != uuid.Nil {
			snapshot[id] = struct{}{}
		}
	}
	if len(snapshot) == 0 {
		return true
	}
	serverMessage := ServerBroadcastMessage{
		ServerID:              serverID,
		ChannelID:             channelID,
		snapshotMode:          true,
		snapshotViewerIDs:     snapshot,
		serverSubscribersOnly: true,
		Data:                  msg,
	}
	return h.enqueueServerVoiceBroadcast(ctx, serverMessage)
}

// BroadcastChannelListToViewers delivers one frame per current server
// subscriber, projecting event.Entries to the channels that subscriber can
// VIEW while preserving entry order. Recipients with zero visible entries
// receive no frame. It runs on the (serverID, uuid.Nil) lane.
func (h *Hub) BroadcastChannelListToViewers(
	ctx context.Context,
	serverID uuid.UUID,
	event ChannelListEvent,
) bool {
	if ctx == nil || serverID == uuid.Nil || event.Type == "" || event.ListKey == "" || ctx.Err() != nil {
		return false
	}
	if len(event.Entries) == 0 {
		return true
	}
	dataCopy := make(map[string]interface{}, len(event.Data))
	for k, v := range event.Data {
		dataCopy[k] = v
	}
	entriesCopy := make([]ChannelListEntry, len(event.Entries))
	copy(entriesCopy, event.Entries)
	serverMessage := ServerBroadcastMessage{
		ServerID:              serverID,
		ChannelID:             uuid.Nil,
		channelListEvent:      &ChannelListEvent{Type: event.Type, Data: dataCopy, ListKey: event.ListKey, Entries: entriesCopy},
		serverSubscribersOnly: true,
		Data:                  OutgoingMessage{Type: event.Type, Data: dataCopy},
	}
	return h.enqueueServerVoiceBroadcast(ctx, serverMessage)
}

func (h *Hub) enqueueServerVoiceBroadcast(ctx context.Context, msg ServerBroadcastMessage) bool {
	select {
	case <-h.done:
		return false
	default:
	}
	if ctx.Err() != nil {
		return false
	}
	select {
	case h.serverVoiceBroadcast <- msg:
		return true
	case <-ctx.Done():
		return false
	case <-h.done:
		return false
	}
}

func (h *Hub) checkSnapshotDeliveryRecipients(req channelDeliveryRequest) []channelDeliveryDecision {
	decisions := make([]channelDeliveryDecision, 0, len(req.recipients))
	for _, recipient := range req.recipients {
		_, allowed := req.snapshotViewerIDs[recipient.userID]
		decisions = append(decisions, channelDeliveryDecision{
			clientID:   recipient.clientID,
			userID:     recipient.userID,
			allowed:    allowed,
			definitive: false,
		})
	}
	return decisions
}

func (h *Hub) checkChannelListDeliveryRecipients(
	ctx context.Context,
	req channelDeliveryRequest,
	checker ChannelPermissionChecker,
) ([]channelDeliveryDecision, bool) {
	listChecker, ok := checker.(ChannelListVisibilityChecker)
	if !ok || listChecker == nil {
		log.Printf("Channel list visibility checker not configured")
		return nil, false
	}
	event := req.channelListEvent
	if event == nil || len(event.Entries) == 0 || len(req.recipients) == 0 {
		return []channelDeliveryDecision{}, false
	}

	userIDs := uniqueRecipientUserIDs(req.recipients)
	channelIDs := uniqueEntryChannelIDs(event.Entries)
	queryCtx, cancel := context.WithTimeout(ctx, channelAuthCtxTimeout)
	visibleByUser, err := listChecker.VisibleChannelIDsForUsersFresh(queryCtx, req.serverID.String(), userIDs, channelIDs)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("Failed to resolve channel list visibility: %v", err)
		}
		return nil, ctx.Err() == nil
	}
	payloadByUser := projectChannelListPayloads(event, req.recipients, visibleByUser)
	decisions := make([]channelDeliveryDecision, 0, len(req.recipients))
	for _, r := range req.recipients {
		payload, hasPayload := payloadByUser[r.userID]
		decisions = append(decisions, channelDeliveryDecision{
			clientID:   r.clientID,
			userID:     r.userID,
			allowed:    hasPayload,
			definitive: false,
			data:       payload,
		})
	}
	return decisions, false
}

func uniqueRecipientUserIDs(recipients []channelDeliveryRecipient) []string {
	userIDs := make([]string, 0, len(recipients))
	seen := make(map[uuid.UUID]struct{}, len(recipients))
	for _, r := range recipients {
		if _, exists := seen[r.userID]; !exists {
			seen[r.userID] = struct{}{}
			userIDs = append(userIDs, r.userID.String())
		}
	}
	return userIDs
}

func uniqueEntryChannelIDs(entries []ChannelListEntry) []string {
	channelIDs := make([]string, 0, len(entries))
	seen := make(map[uuid.UUID]struct{}, len(entries))
	for _, entry := range entries {
		if _, exists := seen[entry.ChannelID]; !exists {
			seen[entry.ChannelID] = struct{}{}
			channelIDs = append(channelIDs, entry.ChannelID.String())
		}
	}
	return channelIDs
}

func projectChannelListPayloads(
	event *ChannelListEvent,
	recipients []channelDeliveryRecipient,
	visibleByUser map[string][]string,
) map[uuid.UUID][]byte {
	payloadByUser := make(map[uuid.UUID][]byte, len(recipients))
	seen := make(map[uuid.UUID]struct{}, len(recipients))
	for _, r := range recipients {
		if _, done := seen[r.userID]; done {
			continue
		}
		seen[r.userID] = struct{}{}
		raw, ok := marshalProjectedChannelList(event, visibleByUser[r.userID.String()])
		if ok {
			payloadByUser[r.userID] = raw
		}
	}
	return payloadByUser
}

func marshalProjectedChannelList(event *ChannelListEvent, visibleIDs []string) ([]byte, bool) {
	if len(visibleIDs) == 0 {
		return nil, false
	}
	visibleSet := make(map[string]struct{}, len(visibleIDs))
	for _, cid := range visibleIDs {
		visibleSet[cid] = struct{}{}
	}
	projected := make([]interface{}, 0, len(visibleSet))
	for _, entry := range event.Entries {
		if _, canView := visibleSet[entry.ChannelID.String()]; canView {
			projected = append(projected, entry.Value)
		}
	}
	if len(projected) == 0 {
		return nil, false
	}
	data := make(map[string]interface{}, len(event.Data)+1)
	for k, v := range event.Data {
		data[k] = v
	}
	data[event.ListKey] = projected
	raw, err := json.Marshal(OutgoingMessage{Type: event.Type, Data: data})
	if err != nil {
		log.Printf("Failed to marshal projected channel list event: %v", err)
		return nil, false
	}
	return raw, true
}

func (h *Hub) checkViewDeliveryWithExempt(
	ctx context.Context,
	req channelDeliveryRequest,
	audience ChannelAudiencePermissionChecker,
) ([]channelDeliveryDecision, bool) {
	if len(req.exemptUserIDs) == 0 {
		return h.checkPurgeDeliveryRecipients(ctx, req, audience)
	}
	nonExempt := make([]channelDeliveryRecipient, 0, len(req.recipients))
	for _, r := range req.recipients {
		if _, isExempt := req.exemptUserIDs[r.userID]; !isExempt {
			nonExempt = append(nonExempt, r)
		}
	}
	allowed := make(map[uuid.UUID]struct{}, len(req.exemptUserIDs)+len(nonExempt))
	for id := range req.exemptUserIDs {
		allowed[id] = struct{}{}
	}
	if len(nonExempt) > 0 {
		subReq := req
		subReq.recipients = nonExempt
		subDecisions, hadFailure := h.checkPurgeDeliveryRecipients(ctx, subReq, audience)
		if hadFailure {
			return nil, true
		}
		for _, d := range subDecisions {
			if d.allowed {
				allowed[d.userID] = struct{}{}
			}
		}
	}
	decisions := make([]channelDeliveryDecision, 0, len(req.recipients))
	for _, r := range req.recipients {
		_, ok := allowed[r.userID]
		decisions = append(decisions, channelDeliveryDecision{
			clientID:   r.clientID,
			userID:     r.userID,
			allowed:    ok,
			definitive: false,
		})
	}
	return decisions, false
}
