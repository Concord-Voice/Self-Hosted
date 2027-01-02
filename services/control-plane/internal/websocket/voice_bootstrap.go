package websocket

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	defaultVoiceCountCoalesceDelay = 250 * time.Millisecond
	voiceCountWorkerSlotLimit      = 1
	voiceCountWorkerTimeout        = 5 * time.Second
	dmVoiceCallLeaseKeyPrefix      = "dm_voice_call_lease:"
)

type voiceRosterParticipant struct {
	UserID              string  `json:"user_id"`
	Username            string  `json:"username"`
	DisplayName         *string `json:"display_name,omitempty"`
	AvatarURL           *string `json:"avatar_url,omitempty"`
	IsMuted             bool    `json:"is_muted"`
	IsDeafened          bool    `json:"is_deafened"`
	IsVideoOn           bool    `json:"is_video_on"`
	IsScreenSharing     bool    `json:"is_screen_sharing"`
	ServerMuted         bool    `json:"server_muted"`
	ServerDeafened      bool    `json:"server_deafened"`
	JoinedAt            string  `json:"joined_at"`
	ConnectionState     string  `json:"connection_state"`
	DisconnectedAt      *string `json:"disconnected_at"`
	DisconnectExpiresAt *string `json:"disconnect_expires_at"`
	EventTsUs           int64   `json:"event_ts_us"`
}

type voiceRosterServerChannel struct {
	ServerID     string                   `json:"server_id"`
	Participants []voiceRosterParticipant `json:"participants"`
}

type voiceRosterDMCall struct {
	CallID       *string                  `json:"call_id"`
	IsGroup      bool                     `json:"is_group"`
	Participants []voiceRosterParticipant `json:"participants"`
}

type selfSoftDisconnectServerChannel struct {
	Scope               string `json:"scope"`
	ServerID            string `json:"server_id"`
	ServerName          string `json:"server_name"`
	ChannelID           string `json:"channel_id"`
	ChannelName         string `json:"channel_name"`
	DisconnectedAt      string `json:"disconnected_at"`
	DisconnectExpiresAt string `json:"disconnect_expires_at"`
}

type selfSoftDisconnectDMCall struct {
	Scope               string  `json:"scope"`
	ConversationID      string  `json:"conversation_id"`
	ConversationName    *string `json:"conversation_name"`
	IsGroup             bool    `json:"is_group"`
	CallID              *string `json:"call_id"`
	DisconnectedAt      string  `json:"disconnected_at"`
	DisconnectExpiresAt string  `json:"disconnect_expires_at"`
}

type serverVoiceRosterRow struct {
	serverID           string
	serverName         string
	channelID          string
	channelName        string
	participant        voiceRosterParticipant
	disconnectedAtTime time.Time
	hasSelfSoftDisconn bool
}

type dmVoiceRosterRow struct {
	conversationID     string
	isGroup            bool
	conversationName   string
	participant        voiceRosterParticipant
	disconnectedAtTime time.Time
	hasSelfSoftDisconn bool
}

type voiceChannelOccupancy struct {
	serverID  uuid.UUID
	channelID uuid.UUID
	count     int
	isNSFW    bool
}

type voiceAuthRevSnapshot struct {
	globalRev          uint64
	presenceAuthzState uint64
	userID             uuid.UUID
	userRev            uint64
	serverRevs         map[uuid.UUID]uint64
}

type voiceCountClientTarget struct {
	client            *Client
	userID            uuid.UUID
	subGen            uint64
	userAuthRev       uint64
	subscribedServers []uuid.UUID
}

type voiceCountBroadcastSnapshot struct {
	targets           []voiceCountClientTarget
	serverSubscribers map[uuid.UUID][]uuid.UUID
	dispatchGen       uint64
	authSnap          voiceAuthRevSnapshot
}

const maxVoiceBootstrapAuthRetries = 3

func (h *Hub) bumpGlobalVoiceAuthRevision() {
	if h == nil {
		return
	}
	h.voiceGlobalAuthRev.Add(1)
}

func (h *Hub) bumpUserVoiceAuthRevision(userID uuid.UUID) {
	if h == nil || userID == uuid.Nil {
		return
	}
	h.voiceAuthRevMu.Lock()
	if h.voiceUserAuthRev == nil {
		h.voiceUserAuthRev = make(map[uuid.UUID]uint64)
	}
	h.voiceUserAuthRev[userID]++
	h.voiceAuthRevMu.Unlock()
}

func (h *Hub) bumpServerVoiceAuthRevision(serverID uuid.UUID) {
	if h == nil || serverID == uuid.Nil {
		return
	}
	h.voiceAuthRevMu.Lock()
	if h.voiceServerAuthRev == nil {
		h.voiceServerAuthRev = make(map[uuid.UUID]uint64)
	}
	h.voiceServerAuthRev[serverID]++
	h.voiceAuthRevMu.Unlock()
}

func (h *Hub) currentUserVoiceAuthRevision(userID uuid.UUID) uint64 {
	if h == nil || userID == uuid.Nil {
		return 0
	}
	h.voiceAuthRevMu.RLock()
	rev := h.voiceUserAuthRev[userID]
	h.voiceAuthRevMu.RUnlock()
	return rev
}

func (h *Hub) presenceAuthzBracketClean(startState uint64) bool {
	if h == nil {
		return true
	}
	current := h.presenceAuthzState.Load()
	return current&presenceAuthzOpenMask == 0 && current == startState
}

func (h *Hub) captureVoiceAuthRevSnapshot(userID uuid.UUID, serverIDs []uuid.UUID) voiceAuthRevSnapshot {
	if h == nil {
		return voiceAuthRevSnapshot{}
	}
	snap := voiceAuthRevSnapshot{
		globalRev:          h.voiceGlobalAuthRev.Load(),
		presenceAuthzState: h.presenceAuthzState.Load(),
		userID:             userID,
	}
	h.voiceAuthRevMu.RLock()
	if userID != uuid.Nil {
		snap.userRev = h.voiceUserAuthRev[userID]
	}
	if serverIDs != nil {
		snap.serverRevs = make(map[uuid.UUID]uint64, len(serverIDs))
		for _, sid := range serverIDs {
			snap.serverRevs[sid] = h.voiceServerAuthRev[sid]
		}
	} else if len(h.voiceServerAuthRev) > 0 {
		snap.serverRevs = make(map[uuid.UUID]uint64, len(h.voiceServerAuthRev))
		for sid, rev := range h.voiceServerAuthRev {
			snap.serverRevs[sid] = rev
		}
	}
	h.voiceAuthRevMu.RUnlock()
	return snap
}

func (h *Hub) voiceAuthSnapshotMatches(snap voiceAuthRevSnapshot, serverIDs []uuid.UUID) bool {
	if h == nil {
		return true
	}
	if h.voiceGlobalAuthRev.Load() != snap.globalRev || !h.presenceAuthzBracketClean(snap.presenceAuthzState) {
		return false
	}
	h.voiceAuthRevMu.RLock()
	defer h.voiceAuthRevMu.RUnlock()
	if snap.userID != uuid.Nil && h.voiceUserAuthRev[snap.userID] != snap.userRev {
		return false
	}
	for _, sid := range serverIDs {
		if h.voiceServerAuthRev[sid] != snap.serverRevs[sid] {
			return false
		}
	}
	return true
}

func (h *Hub) voiceCountTargetAuthMatches(target voiceCountClientTarget, authSnap voiceAuthRevSnapshot) bool {
	if h == nil {
		return true
	}
	if h.voiceGlobalAuthRev.Load() != authSnap.globalRev || !h.presenceAuthzBracketClean(authSnap.presenceAuthzState) {
		return false
	}
	h.voiceAuthRevMu.RLock()
	defer h.voiceAuthRevMu.RUnlock()
	if h.voiceUserAuthRev[target.userID] != target.userAuthRev {
		return false
	}
	for _, sid := range target.subscribedServers {
		if h.voiceServerAuthRev[sid] != authSnap.serverRevs[sid] {
			return false
		}
	}
	return true
}

func collectBootstrapObservedServers(rows []serverVoiceRosterRow) []uuid.UUID {
	if len(rows) == 0 {
		return nil
	}
	seen := make(map[uuid.UUID]struct{}, len(rows))
	servers := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		sid, err := uuid.Parse(row.serverID)
		if err != nil {
			continue
		}
		if _, ok := seen[sid]; ok {
			continue
		}
		seen[sid] = struct{}{}
		servers = append(servers, sid)
	}
	return servers
}

func isVoiceBootstrapBufferedEventType(eventType string) bool {
	switch eventType {
	case "voice_state_update", "dm_voice_state_update", "server_voice_counts":
		return true
	default:
		return false
	}
}

func isVoiceCountInvalidatingServerEvent(eventType string) bool {
	switch eventType {
	case "role_updated", "role_deleted", "role_assigned", "role_unassigned",
		"permissions_changed", "server_permissions_changed",
		"channel_permissions_updated",
		"ownership_transferred", "ownership_transfer_reversed",
		"member_removed", "channel_deleted":
		return true
	default:
		return false
	}
}

func nullableNonEmptyString(raw string) *string {
	if raw == "" {
		return nil
	}
	v := raw
	return &v
}

func nullableTrimmedString(raw string) *string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func formatVoiceTimestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

type voiceRosterParticipantInput struct {
	userID              string
	username            string
	displayName         string
	avatarURL           string
	isMuted             bool
	isDeafened          bool
	isVideoOn           bool
	isScreenSharing     bool
	serverMuted         bool
	serverDeafened      bool
	joinedAt            time.Time
	disconnectedAt      sql.NullTime
	disconnectExpiresAt sql.NullTime
	lifecycleEventAt    time.Time
}

func buildVoiceRosterParticipant(in voiceRosterParticipantInput) voiceRosterParticipant {
	p := voiceRosterParticipant{
		UserID:          in.userID,
		Username:        in.username,
		DisplayName:     nullableNonEmptyString(in.displayName),
		AvatarURL:       nullableNonEmptyString(in.avatarURL),
		IsMuted:         in.isMuted,
		IsDeafened:      in.isDeafened,
		IsVideoOn:       in.isVideoOn,
		IsScreenSharing: in.isScreenSharing,
		ServerMuted:     in.serverMuted,
		ServerDeafened:  in.serverDeafened,
		JoinedAt:        formatVoiceTimestamp(in.joinedAt),
		ConnectionState: "connected",
	}
	if in.disconnectedAt.Valid {
		p.ConnectionState = "soft_disconnected"
		discStr := formatVoiceTimestamp(in.disconnectedAt.Time)
		p.DisconnectedAt = &discStr
		if in.disconnectExpiresAt.Valid {
			expStr := formatVoiceTimestamp(in.disconnectExpiresAt.Time)
			p.DisconnectExpiresAt = &expStr
		}
	}
	eventAt := in.lifecycleEventAt
	if eventAt.IsZero() {
		eventAt = in.joinedAt
	}
	if !eventAt.IsZero() {
		if tsUs := eventAt.UTC().UnixMicro(); tsUs > 0 {
			p.EventTsUs = tsUs
		}
	}
	return p
}

func (h *Hub) voiceVisibilityChecker() VoiceVisibilityChecker {
	if h == nil || h.channelPermissionChecker == nil {
		return nil
	}
	checker, ok := h.channelPermissionChecker.(VoiceVisibilityChecker)
	if !ok {
		return nil
	}
	return checker
}

func (h *Hub) voiceCountDelay() time.Duration {
	if h != nil && h.voiceCountCoalesceDelay > 0 {
		return h.voiceCountCoalesceDelay
	}
	return defaultVoiceCountCoalesceDelay
}

func (h *Hub) workerContext() context.Context {
	if h != nil && h.ingressCtx != nil {
		return h.ingressCtx
	}
	return context.Background()
}

type serverVoiceBootstrapSummary struct {
	channels             map[string]voiceRosterServerChannel
	counts               map[string]int
	selfSoft             *selfSoftDisconnectServerChannel
	selfDisconnectedTime time.Time
}

type dmVoiceBootstrapSummary struct {
	calls                map[string]voiceRosterDMCall
	selfSoft             *selfSoftDisconnectDMCall
	selfDisconnectedTime time.Time
	selfIsGroup          bool
	selfConvName         string
}

func summarizeBootstrapServerVoiceRows(
	serverRows []serverVoiceRosterRow,
	visibleChannels map[string]bool,
) serverVoiceBootstrapSummary {
	summary := serverVoiceBootstrapSummary{
		channels: make(map[string]voiceRosterServerChannel),
		counts:   make(map[string]int),
	}
	for _, row := range serverRows {
		if !visibleChannels[row.channelID] {
			continue
		}
		entry, exists := summary.channels[row.channelID]
		if !exists {
			entry = voiceRosterServerChannel{
				ServerID:     row.serverID,
				Participants: []voiceRosterParticipant{},
			}
		}
		entry.Participants = append(entry.Participants, row.participant)
		summary.channels[row.channelID] = entry
		summary.counts[row.serverID]++
		updateSelfServerSoftDisconnect(&summary, row)
	}
	return summary
}

func updateSelfServerSoftDisconnect(summary *serverVoiceBootstrapSummary, row serverVoiceRosterRow) {
	if !row.hasSelfSoftDisconn || row.participant.DisconnectedAt == nil || row.participant.DisconnectExpiresAt == nil {
		return
	}
	if summary.selfSoft != nil && !row.disconnectedAtTime.After(summary.selfDisconnectedTime) {
		return
	}
	summary.selfDisconnectedTime = row.disconnectedAtTime
	summary.selfSoft = &selfSoftDisconnectServerChannel{
		Scope:               "server_channel",
		ServerID:            row.serverID,
		ServerName:          row.serverName,
		ChannelID:           row.channelID,
		ChannelName:         row.channelName,
		DisconnectedAt:      *row.participant.DisconnectedAt,
		DisconnectExpiresAt: *row.participant.DisconnectExpiresAt,
	}
}

func summarizeBootstrapDMVoiceRows(
	dmRows []dmVoiceRosterRow,
	callIDs map[string]*string,
) dmVoiceBootstrapSummary {
	summary := dmVoiceBootstrapSummary{
		calls: make(map[string]voiceRosterDMCall, len(callIDs)),
	}
	for _, row := range dmRows {
		entry, exists := summary.calls[row.conversationID]
		if !exists {
			entry = voiceRosterDMCall{
				CallID:       callIDs[row.conversationID],
				IsGroup:      row.isGroup,
				Participants: []voiceRosterParticipant{},
			}
		}
		entry.Participants = append(entry.Participants, row.participant)
		summary.calls[row.conversationID] = entry
		updateSelfDMSoftDisconnect(&summary, row, callIDs[row.conversationID])
	}
	return summary
}

func updateSelfDMSoftDisconnect(
	summary *dmVoiceBootstrapSummary,
	row dmVoiceRosterRow,
	callID *string,
) {
	if !row.hasSelfSoftDisconn || row.participant.DisconnectedAt == nil || row.participant.DisconnectExpiresAt == nil {
		return
	}
	if summary.selfSoft != nil && !row.disconnectedAtTime.After(summary.selfDisconnectedTime) {
		return
	}
	summary.selfDisconnectedTime = row.disconnectedAtTime
	summary.selfIsGroup = row.isGroup
	summary.selfConvName = row.conversationName
	summary.selfSoft = &selfSoftDisconnectDMCall{
		Scope:               "dm_call",
		ConversationID:      row.conversationID,
		IsGroup:             row.isGroup,
		CallID:              callID,
		DisconnectedAt:      *row.participant.DisconnectedAt,
		DisconnectExpiresAt: *row.participant.DisconnectExpiresAt,
	}
}

func (h *Hub) resolveBootstrapSelfSoftDisconnect(
	ctx context.Context,
	viewerID uuid.UUID,
	srv serverVoiceBootstrapSummary,
	dm dmVoiceBootstrapSummary,
) interface{} {
	if srv.selfSoft == nil && dm.selfSoft == nil {
		return nil
	}
	if dm.selfSoft != nil && (srv.selfSoft == nil || dm.selfDisconnectedTime.After(srv.selfDisconnectedTime)) {
		dm.selfSoft.ConversationName = h.resolveDMSoftDisconnectName(
			ctx, viewerID, dm.selfSoft.ConversationID, dm.selfIsGroup, dm.selfConvName,
		)
		return dm.selfSoft
	}
	return srv.selfSoft
}

func (h *Hub) buildVoiceRosterSnapshotFrame(
	ctx context.Context,
	viewerID uuid.UUID,
	srv serverVoiceBootstrapSummary,
) (frame []byte, ctxCanceled bool, ok bool) {
	dmRows, distinctConvIDs, dmErr := h.queryBootstrapDMVoiceRows(ctx, viewerID)
	if dmErr != nil {
		if ctx.Err() != nil {
			return nil, true, false
		}
		log.Printf("[hub] failed to query DM voice bootstrap rows: %T", dmErr)
		// Fail closed on DM roster error: omit DM calls rather than leaking partial data.
		dmRows = nil
		distinctConvIDs = nil
	}
	callIDs := h.lookupDMVoiceCallIDs(ctx, distinctConvIDs)
	dmSummary := summarizeBootstrapDMVoiceRows(dmRows, callIDs)
	selfSoft := h.resolveBootstrapSelfSoftDisconnect(ctx, viewerID, srv, dmSummary)

	snapshotTsUs := time.Now().UTC().UnixMicro()
	if snapshotTsUs < 0 {
		snapshotTsUs = 0
	}
	snapshotBytes, err := json.Marshal(OutgoingMessage{
		Type: "voice_roster_snapshot",
		Data: map[string]interface{}{
			"snapshot_ts_us":       snapshotTsUs,
			"server_channels":      srv.channels,
			"dm_calls":             dmSummary.calls,
			"self_soft_disconnect": selfSoft,
		},
	})
	if err != nil {
		log.Printf("[hub] failed to marshal voice_roster_snapshot: %T", err)
		return nil, false, false
	}
	return snapshotBytes, false, true
}

// sendVoiceBootstrapSnapshots builds the RBAC-filtered server voice roster,
// authorized DM voice calls, privacy-filtered self_soft_disconnect, and derived
// server_voice_counts inside the bounded client bootstrap worker (off Hub.Run),
// then atomically flushes [voice_roster_snapshot (v2-only), server_voice_counts,
// ...voiceBootstrapQueue] and disarms voiceBootstrapActive.
//
// Captures viewer/server/global authorization revisions BEFORE querying and
// verifies them atomically under sendMu + voiceBootstrapMu before delivery.
// On a mid-flight authorization revocation affecting this viewer or its observed
// servers, retries up to maxVoiceBootstrapAuthRetries times with fresh DB/RBAC
// state before failing closed and disconnecting the client.
func (h *Hub) sendVoiceBootstrapSnapshots(ctx context.Context, client *Client) {
	if client == nil {
		return
	}
	if client.securityTerminal.Load() {
		client.cancelVoiceBootstrap()
		return
	}
	if ctx.Err() != nil {
		client.failVoiceBootstrapAndDisconnect()
		return
	}
	if h.db == nil {
		h.finishVoiceBootstrapFallback(ctx, client, h.prepareVoiceBootstrapAttemptAuth(client, false), nil)
		return
	}
	for attempt := 0; attempt < maxVoiceBootstrapAuthRetries; attempt++ {
		if ctx.Err() != nil || !h.waitForServerVoiceAuthorizationClear(ctx.Done()) {
			client.failVoiceBootstrapAndDisconnect()
			return
		}
		delivered, authMismatch := h.attemptVoiceBootstrapSnapshot(ctx, client, attempt > 0)
		if delivered || !authMismatch {
			return
		}
	}
	client.failVoiceBootstrapAndDisconnect()
}

func (h *Hub) finishVoiceBootstrapFallback(
	ctx context.Context,
	client *Client,
	startAuthSnap voiceAuthRevSnapshot,
	observedServers []uuid.UUID,
) {
	_, authMismatch := client.completeVoiceBootstrapWithAuth(ctx, nil, nil, func(bufferedServers []uuid.UUID) bool {
		return h.voiceAuthSnapshotMatches(startAuthSnap, observedServers) &&
			h.voiceAuthSnapshotMatches(startAuthSnap, bufferedServers)
	})
	if authMismatch {
		client.failVoiceBootstrapAndDisconnect()
	}
}

func (h *Hub) prepareVoiceBootstrapAttemptAuth(client *Client, isRetry bool) voiceAuthRevSnapshot {
	if isRetry {
		snap := h.captureVoiceAuthRevSnapshot(client.UserID, nil)
		client.resetVoiceBootstrapQueue()
		return snap
	}
	if armedSnap, ok := client.consumeVoiceBootstrapArmedAuthSnap(); ok {
		return armedSnap
	}
	return h.captureVoiceAuthRevSnapshot(client.UserID, nil)
}

func (h *Hub) attemptVoiceBootstrapSnapshot(ctx context.Context, client *Client, isRetry bool) (bool, bool) {
	startAuthSnap := h.prepareVoiceBootstrapAttemptAuth(client, isRetry)
	serverRows, distinctChannelIDs, err := h.queryBootstrapServerVoiceRows(ctx, client.UserID)
	if err != nil {
		if ctx.Err() != nil {
			client.failVoiceBootstrapAndDisconnect()
			return false, false
		}
		log.Printf("[hub] failed to query server voice bootstrap rows: %T", err)
		h.finishVoiceBootstrapFallback(ctx, client, startAuthSnap, nil)
		return false, false
	}

	observedServers := collectBootstrapObservedServers(serverRows)
	visibleChannels := h.filterVisibleBootstrapServerChannels(ctx, client.UserID, distinctChannelIDs)
	srvSummary := summarizeBootstrapServerVoiceRows(serverRows, visibleChannels)

	var snapshotBytes []byte
	if client.voiceRosterV2Capable {
		var canceled, built bool
		snapshotBytes, canceled, built = h.buildVoiceRosterSnapshotFrame(ctx, client.UserID, srvSummary)
		if canceled {
			client.failVoiceBootstrapAndDisconnect()
			return false, false
		}
		if !built {
			h.finishVoiceBootstrapFallback(ctx, client, startAuthSnap, observedServers)
			return false, false
		}
	}

	countsBytes, err := json.Marshal(OutgoingMessage{
		Type: "server_voice_counts",
		Data: map[string]interface{}{
			keyCounts: srvSummary.counts,
		},
	})
	if err != nil {
		log.Printf("[hub] failed to marshal server_voice_counts bootstrap frame: %T", err)
		h.finishVoiceBootstrapFallback(ctx, client, startAuthSnap, observedServers)
		return false, false
	}

	return client.completeVoiceBootstrapWithAuth(ctx, snapshotBytes, countsBytes, func(bufferedServers []uuid.UUID) bool {
		return h.voiceAuthSnapshotMatches(startAuthSnap, observedServers) &&
			h.voiceAuthSnapshotMatches(startAuthSnap, bufferedServers)
	})
}

func (h *Hub) queryBootstrapServerVoiceRows(
	ctx context.Context,
	viewerID uuid.UUID,
) (result []serverVoiceRosterRow, distinctChannelIDs []string, returnErr error) {
	rows, err := h.db.QueryContext(ctx, `
		SELECT c.server_id,
		       s.name,
		       c.id,
		       c.name,
		       vp.user_id,
		       u.username,
		       COALESCE(u.display_name, ''),
		       COALESCE(u.avatar_url, ''),
		       vp.is_muted,
		       vp.is_deafened,
		       vp.is_video_on,
		       vp.is_screen_sharing,
		       COALESCE(sm_p.server_muted, FALSE),
		       COALESCE(sm_p.server_deafened, FALSE),
		       vp.joined_at,
		       vp.disconnected_at,
		       vp.disconnect_expires_at,
		       vp.lifecycle_event_at
		FROM voice_participants vp
		INNER JOIN channels c ON c.id = vp.channel_id
		INNER JOIN servers s ON s.id = c.server_id
		INNER JOIN server_members sm_viewer
		        ON sm_viewer.server_id = c.server_id
		       AND sm_viewer.user_id = $1
		INNER JOIN users u ON u.id = vp.user_id
		INNER JOIN server_members sm_p
		        ON sm_p.server_id = c.server_id
		       AND sm_p.user_id = vp.user_id
		WHERE c.type = 'voice'
		  AND c.linked_voice_channel_id IS NULL
		  AND (vp.disconnected_at IS NULL OR vp.disconnect_expires_at > clock_timestamp())
		  AND (
		    NOT c.is_nsfw OR EXISTS (
		      SELECT 1
		      FROM age_verification_records a
		      INNER JOIN privacy_settings ps ON ps.user_id = a.user_id
		      WHERE a.user_id = $1
		        AND a.valid_age = TRUE
		        AND a.nsfw_auth = TRUE
		        AND ps.nsfw_access_enabled = TRUE
		    )
		  )
		ORDER BY c.id ASC, vp.joined_at ASC, vp.user_id ASC
	`, viewerID)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			result = nil
			distinctChannelIDs = nil
			returnErr = errors.Join(returnErr, closeErr)
		}
	}()

	seenChannels := make(map[string]struct{})
	viewerIDStr := viewerID.String()
	for rows.Next() {
		var (
			serverID            string
			serverName          string
			channelID           string
			channelName         string
			userID              string
			username            string
			displayName         string
			avatarURL           string
			isMuted             bool
			isDeafened          bool
			isVideoOn           bool
			isScreenSharing     bool
			serverMuted         bool
			serverDeafened      bool
			joinedAt            time.Time
			disconnectedAt      sql.NullTime
			disconnectExpiresAt sql.NullTime
			lifecycleEventAt    time.Time
		)
		if err := rows.Scan(
			&serverID, &serverName, &channelID, &channelName,
			&userID, &username, &displayName, &avatarURL,
			&isMuted, &isDeafened, &isVideoOn, &isScreenSharing,
			&serverMuted, &serverDeafened,
			&joinedAt, &disconnectedAt, &disconnectExpiresAt, &lifecycleEventAt,
		); err != nil {
			return nil, nil, err
		}
		participant := buildVoiceRosterParticipant(voiceRosterParticipantInput{
			userID:              userID,
			username:            username,
			displayName:         displayName,
			avatarURL:           avatarURL,
			isMuted:             isMuted,
			isDeafened:          isDeafened,
			isVideoOn:           isVideoOn,
			isScreenSharing:     isScreenSharing,
			serverMuted:         serverMuted,
			serverDeafened:      serverDeafened,
			joinedAt:            joinedAt,
			disconnectedAt:      disconnectedAt,
			disconnectExpiresAt: disconnectExpiresAt,
			lifecycleEventAt:    lifecycleEventAt,
		})
		row := serverVoiceRosterRow{
			serverID:           serverID,
			serverName:         serverName,
			channelID:          channelID,
			channelName:        channelName,
			participant:        participant,
			hasSelfSoftDisconn: userID == viewerIDStr && disconnectedAt.Valid && disconnectExpiresAt.Valid,
		}
		if disconnectedAt.Valid {
			row.disconnectedAtTime = disconnectedAt.Time.UTC()
		}
		result = append(result, row)
		if _, exists := seenChannels[channelID]; !exists {
			seenChannels[channelID] = struct{}{}
			distinctChannelIDs = append(distinctChannelIDs, channelID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return result, distinctChannelIDs, nil
}

// filterVisibleBootstrapServerChannels enforces PermViewVoiceChannels via
// VoiceVisibilityChecker. Fast-path skips RBAC when no channels are occupied.
// Fails closed (empty set) when checker is nil or returns an error.
func (h *Hub) filterVisibleBootstrapServerChannels(
	ctx context.Context,
	viewerID uuid.UUID,
	distinctChannelIDs []string,
) map[string]bool {
	visible := make(map[string]bool, len(distinctChannelIDs))
	if len(distinctChannelIDs) == 0 {
		return visible
	}
	checker := h.voiceVisibilityChecker()
	if checker == nil {
		log.Printf("[hub] voice visibility checker unavailable; omitting server voice bootstrap channels fail-closed")
		return visible
	}
	allowedIDs, err := checker.FilterVisibleChannelIDsForUser(ctx, viewerID.String(), distinctChannelIDs)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[hub] voice visibility lookup failed during bootstrap; omitting server voice channels fail-closed: %T", err)
		}
		return visible
	}
	for _, id := range allowedIDs {
		visible[id] = true
	}
	return visible
}

func (h *Hub) queryBootstrapDMVoiceRows(
	ctx context.Context,
	viewerID uuid.UUID,
) (result []dmVoiceRosterRow, distinctConvIDs []string, returnErr error) {
	rows, err := h.db.QueryContext(ctx, `
		SELECT dvp.conversation_id,
		       dc.is_group,
		       COALESCE(dc.name, ''),
		       dvp.user_id,
		       u.username,
		       COALESCE(u.display_name, ''),
		       COALESCE(u.avatar_url, ''),
		       dvp.is_muted,
		       dvp.is_deafened,
		       dvp.is_video_on,
		       dvp.is_screen_sharing,
		       dvp.joined_at,
		       dvp.disconnected_at,
		       dvp.disconnect_expires_at,
		       dvp.lifecycle_event_at
		FROM dm_voice_participants dvp
		INNER JOIN dm_conversations dc ON dc.id = dvp.conversation_id
		INNER JOIN dm_participants dp_viewer
		        ON dp_viewer.conversation_id = dvp.conversation_id
		       AND dp_viewer.user_id = $1
		INNER JOIN dm_participants dp_p
		        ON dp_p.conversation_id = dvp.conversation_id
		       AND dp_p.user_id = dvp.user_id
		INNER JOIN users u ON u.id = dvp.user_id
		WHERE (dvp.disconnected_at IS NULL OR dvp.disconnect_expires_at > clock_timestamp())
		  AND (
		      dc.is_group = TRUE
		      OR dvp.user_id = $1
		      OR (
		          u.disabled = FALSE
		          AND NOT EXISTS (
		              SELECT 1
		              FROM friendships f
		              WHERE f.status = 'blocked'
		                AND (
		                    (f.requester_id = $1 AND f.addressee_id = dvp.user_id)
		                    OR (f.requester_id = dvp.user_id AND f.addressee_id = $1)
		                )
		          )
		      )
		  )
		ORDER BY dvp.conversation_id ASC, dvp.joined_at ASC, dvp.user_id ASC
	`, viewerID)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			result = nil
			distinctConvIDs = nil
			returnErr = errors.Join(returnErr, closeErr)
		}
	}()

	seenConvs := make(map[string]struct{})
	viewerIDStr := viewerID.String()
	for rows.Next() {
		var (
			conversationID      string
			isGroup             bool
			conversationName    string
			userID              string
			username            string
			displayName         string
			avatarURL           string
			isMuted             bool
			isDeafened          bool
			isVideoOn           bool
			isScreenSharing     bool
			joinedAt            time.Time
			disconnectedAt      sql.NullTime
			disconnectExpiresAt sql.NullTime
			lifecycleEventAt    time.Time
		)
		if err := rows.Scan(
			&conversationID, &isGroup, &conversationName,
			&userID, &username, &displayName, &avatarURL,
			&isMuted, &isDeafened, &isVideoOn, &isScreenSharing,
			&joinedAt, &disconnectedAt, &disconnectExpiresAt, &lifecycleEventAt,
		); err != nil {
			return nil, nil, err
		}
		participant := buildVoiceRosterParticipant(voiceRosterParticipantInput{
			userID:              userID,
			username:            username,
			displayName:         displayName,
			avatarURL:           avatarURL,
			isMuted:             isMuted,
			isDeafened:          isDeafened,
			isVideoOn:           isVideoOn,
			isScreenSharing:     isScreenSharing,
			joinedAt:            joinedAt,
			disconnectedAt:      disconnectedAt,
			disconnectExpiresAt: disconnectExpiresAt,
			lifecycleEventAt:    lifecycleEventAt,
		})
		row := dmVoiceRosterRow{
			conversationID:     conversationID,
			isGroup:            isGroup,
			conversationName:   conversationName,
			participant:        participant,
			hasSelfSoftDisconn: userID == viewerIDStr && disconnectedAt.Valid && disconnectExpiresAt.Valid,
		}
		if disconnectedAt.Valid {
			row.disconnectedAtTime = disconnectedAt.Time.UTC()
		}
		result = append(result, row)
		if _, exists := seenConvs[conversationID]; !exists {
			seenConvs[conversationID] = struct{}{}
			distinctConvIDs = append(distinctConvIDs, conversationID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return result, distinctConvIDs, nil
}

func (h *Hub) lookupDMVoiceCallIDs(ctx context.Context, conversationIDs []string) map[string]*string {
	result := make(map[string]*string, len(conversationIDs))
	if h.redis == nil || len(conversationIDs) == 0 {
		return result
	}
	pipe := h.redis.Pipeline()
	cmds := make(map[string]*redis.StringCmd, len(conversationIDs))
	for _, convID := range conversationIDs {
		cmds[convID] = pipe.HGet(ctx, dmVoiceCallLeaseKeyPrefix+convID, "call_id")
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return result
	}
	for convID, cmd := range cmds {
		raw, err := cmd.Result()
		if err != nil || raw == "" {
			continue
		}
		parsed, parseErr := uuid.Parse(raw)
		if parseErr != nil || parsed == uuid.Nil {
			continue
		}
		canonical := parsed.String()
		result[convID] = &canonical
	}
	return result
}

// resolveDMSoftDisconnectName enforces E-2 privacy rules for DM self_soft_disconnect:
//   - Group DM: nullable dm_conversations.name (nil when unset/blank).
//   - 1:1 DM: active co-participant's display_name (falling back to username) ONLY
//     when the peer still exists in dm_participants, is not erased/disabled, and
//     neither user has blocked the other in friendships; else nil (fail closed).
//
// Never logs name strings.
func (h *Hub) resolveDMSoftDisconnectName(
	ctx context.Context,
	viewerID uuid.UUID,
	conversationID string,
	isGroup bool,
	groupName string,
) *string {
	if isGroup {
		return nullableTrimmedString(groupName)
	}
	if h.db == nil {
		return nil
	}
	var peerName sql.NullString
	err := h.db.QueryRowContext(ctx, `
		SELECT COALESCE(NULLIF(BTRIM(u.display_name), ''), u.username)
		FROM dm_participants dp
		INNER JOIN users u ON u.id = dp.user_id
		WHERE dp.conversation_id = $1
		  AND dp.user_id <> $2
		  AND u.disabled = FALSE
		  AND NOT EXISTS (
		      SELECT 1
		      FROM friendships f
		      WHERE f.status = 'blocked'
		        AND (
		            (f.requester_id = $2 AND f.addressee_id = dp.user_id)
		            OR (f.requester_id = dp.user_id AND f.addressee_id = $2)
		        )
		  )
		ORDER BY dp.user_id ASC
		LIMIT 1
	`, conversationID, viewerID).Scan(&peerName)
	if err != nil || !peerName.Valid {
		return nil
	}
	return nullableTrimmedString(peerName.String)
}

// queryVoiceChannelOccupancy returns current active + unexpired soft-disconnected
// voice participant counts grouped by (server_id, channel_id).
func (h *Hub) queryVoiceChannelOccupancy(ctx context.Context) (occupancy map[uuid.UUID][]voiceChannelOccupancy, returnErr error) {
	if h.db == nil {
		return map[uuid.UUID][]voiceChannelOccupancy{}, nil
	}
	rows, err := h.db.QueryContext(ctx, `
		SELECT c.server_id, vp.channel_id, COUNT(vp.id), c.is_nsfw
		FROM voice_participants vp
		INNER JOIN channels c ON c.id = vp.channel_id
		INNER JOIN server_members sm_p
		        ON sm_p.server_id = c.server_id
		       AND sm_p.user_id = vp.user_id
		WHERE c.type = 'voice'
		  AND c.linked_voice_channel_id IS NULL
		  AND (vp.disconnected_at IS NULL OR vp.disconnect_expires_at > clock_timestamp())
		GROUP BY c.server_id, vp.channel_id, c.is_nsfw
	`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			occupancy = nil
			returnErr = errors.Join(returnErr, fmt.Errorf("close voice channel occupancy rows: %w", closeErr))
		}
	}()

	occupancy = make(map[uuid.UUID][]voiceChannelOccupancy)
	for rows.Next() {
		var (
			serverIDStr  string
			channelIDStr string
			count        int
			isNSFW       bool
		)
		if err := rows.Scan(&serverIDStr, &channelIDStr, &count, &isNSFW); err != nil {
			return nil, fmt.Errorf("scan voice channel occupancy: %w", err)
		}
		serverID, err := uuid.Parse(serverIDStr)
		if err != nil {
			return nil, fmt.Errorf("parse voice occupancy server_id: %w", err)
		}
		channelID, err := uuid.Parse(channelIDStr)
		if err != nil {
			return nil, fmt.Errorf("parse voice occupancy channel_id: %w", err)
		}
		occupancy[serverID] = append(occupancy[serverID], voiceChannelOccupancy{
			serverID:  serverID,
			channelID: channelID,
			count:     count,
			isNSFW:    isNSFW,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate voice channel occupancy: %w", err)
	}
	return occupancy, nil
}

// snapshotServerVoiceCountTargets copies subscriber membership in memory on Hub.Run
// so off-Run workers never touch Hub-owned maps.
func recordVoiceCountSubscriber(
	perClient map[uuid.UUID]*voiceCountClientTarget,
	serverUserSets map[uuid.UUID]map[uuid.UUID]struct{},
	serverID uuid.UUID,
	client *Client,
) {
	target := perClient[client.ID]
	if target == nil {
		target = &voiceCountClientTarget{
			client: client,
			userID: client.UserID,
			subGen: client.voiceSubGen.Load(),
		}
		perClient[client.ID] = target
	}
	target.subscribedServers = append(target.subscribedServers, serverID)

	userSet := serverUserSets[serverID]
	if userSet == nil {
		userSet = make(map[uuid.UUID]struct{})
		serverUserSets[serverID] = userSet
	}
	userSet[client.UserID] = struct{}{}
}

func (h *Hub) snapshotServerVoiceCountTargets() voiceCountBroadcastSnapshot {
	perClient := make(map[uuid.UUID]*voiceCountClientTarget)
	serverUserSets := make(map[uuid.UUID]map[uuid.UUID]struct{})

	for serverID, subs := range h.serverSubscriptions {
		for clientID := range subs {
			if client, ok := h.clients[clientID]; ok {
				recordVoiceCountSubscriber(perClient, serverUserSets, serverID, client)
			}
		}
	}

	targets := make([]voiceCountClientTarget, 0, len(perClient))
	for _, target := range perClient {
		target.userAuthRev = h.currentUserVoiceAuthRevision(target.userID)
		targets = append(targets, *target)
	}
	serverSubscribers := make(map[uuid.UUID][]uuid.UUID, len(serverUserSets))
	subscribedServerIDs := make([]uuid.UUID, 0, len(serverUserSets))
	for serverID, userSet := range serverUserSets {
		subscribedServerIDs = append(subscribedServerIDs, serverID)
		users := make([]uuid.UUID, 0, len(userSet))
		for userID := range userSet {
			users = append(users, userID)
		}
		serverSubscribers[serverID] = users
	}

	return voiceCountBroadcastSnapshot{
		targets:           targets,
		serverSubscribers: serverSubscribers,
		dispatchGen:       h.voiceCountDispatchGen.Add(1),
		authSnap:          h.captureVoiceAuthRevSnapshot(uuid.Nil, subscribedServerIDs),
	}
}

// scheduleVoiceCountBroadcast runs on Hub.Run when h.voiceCountSignal fires.
// It arms a single coalesce timer (250ms default) to collapse burst churn.
func (h *Hub) scheduleVoiceCountBroadcast() {
	if h.voiceCountTimer == nil {
		h.voiceCountTimer = time.NewTimer(h.voiceCountDelay())
	}
}

// fireVoiceCountBroadcastTimer runs on Hub.Run when the 250ms coalesce timer
// expires. It snapshots subscribers in memory and dispatches onto the
// serialized voiceCountSlots (1) worker semaphore. If busy, it marks
// voiceCountPending so the latest state is dispatched as soon as the slot frees.
func (h *Hub) fireVoiceCountBroadcastTimer() {
	h.voiceCountTimer = nil
	h.tryDispatchVoiceCountBroadcast()
}

// onVoiceCountSlotFreed runs on Hub.Run when a voice-count worker releases its slot.
func (h *Hub) onVoiceCountSlotFreed() {
	if h.voiceCountPending && h.voiceCountTimer == nil {
		h.tryDispatchVoiceCountBroadcast()
	}
}

func (h *Hub) tryDispatchVoiceCountBroadcast() {
	if h.voiceCountSlots == nil {
		h.voiceCountPending = false
		return
	}
	select {
	case h.voiceCountSlots <- struct{}{}:
		h.voiceCountPending = false
		snapshot := h.snapshotServerVoiceCountTargets()
		if len(snapshot.targets) == 0 || h.db == nil {
			<-h.voiceCountSlots
			return
		}
		h.voiceCountWg.Add(1)
		go func() {
			defer h.voiceCountWg.Done()
			defer func() {
				<-h.voiceCountSlots
				if h.voiceCountSlotFreed != nil {
					select {
					case h.voiceCountSlotFreed <- struct{}{}:
					case <-h.done:
					default:
					}
				}
			}()
			ctx, cancel := context.WithTimeout(h.workerContext(), voiceCountWorkerTimeout)
			defer cancel()
			h.runServerVoiceCountWorker(ctx, snapshot)
		}()
	default:
		// Worker slot is occupied; retain dirty flag so the next freed slot
		// dispatches a fresh snapshot without losing the latest state.
		h.voiceCountPending = true
	}
}

func (h *Hub) computeVisibleCountsForServer(
	ctx context.Context,
	checker VoiceVisibilityChecker,
	serverID uuid.UUID,
	channels []voiceChannelOccupancy,
	subscribers []uuid.UUID,
) (map[uuid.UUID]int, bool) {
	if checker == nil {
		log.Printf("[hub] voice visibility checker unavailable; omitting occupied server count fail-closed")
		return nil, false
	}
	channelIDs := make([]string, 0, len(channels))
	countByChannel := make(map[string]int, len(channels))
	for _, ch := range channels {
		chStr := ch.channelID.String()
		channelIDs = append(channelIDs, chStr)
		countByChannel[chStr] = ch.count
	}
	candidateUserIDs := make([]string, 0, len(subscribers))
	for _, uid := range subscribers {
		candidateUserIDs = append(candidateUserIDs, uid.String())
	}

	visibleByChannel, rbacErr := checker.FilterVisibleUsersForChannelsFresh(
		ctx, serverID.String(), channelIDs, candidateUserIDs,
	)
	if rbacErr != nil {
		if ctx.Err() == nil {
			log.Printf("[hub] voice visibility RBAC lookup failed; omitting server count fail-closed: %T", rbacErr)
		}
		return nil, false
	}
	visibleByChannel, ok := h.filterNSFWVisibleCounts(ctx, channels, candidateUserIDs, visibleByChannel)
	if !ok {
		return nil, false
	}

	return tallyVisibleUserCounts(visibleByChannel, countByChannel, len(subscribers)), true
}

func tallyVisibleUserCounts(
	visibleByChannel map[string][]string,
	countByChannel map[string]int,
	capacity int,
) map[uuid.UUID]int {
	perUser := make(map[uuid.UUID]int, capacity)
	for chID, userIDs := range visibleByChannel {
		chCount := countByChannel[chID]
		if chCount <= 0 {
			continue
		}
		for _, userIDStr := range userIDs {
			if uid, parseErr := uuid.Parse(userIDStr); parseErr == nil {
				perUser[uid] += chCount
			}
		}
	}
	return perUser
}

func (h *Hub) resolveVisibleServerVoiceCounts(
	ctx context.Context,
	occupancyByServer map[uuid.UUID][]voiceChannelOccupancy,
	serverSubscribers map[uuid.UUID][]uuid.UUID,
) (map[uuid.UUID]map[uuid.UUID]int, map[uuid.UUID]bool) {
	checker := h.voiceVisibilityChecker()
	visibleCountsByServer := make(map[uuid.UUID]map[uuid.UUID]int, len(occupancyByServer))
	failedServers := make(map[uuid.UUID]bool)

	for serverID, channels := range occupancyByServer {
		subscribers := serverSubscribers[serverID]
		if len(channels) == 0 || len(subscribers) == 0 {
			continue
		}
		perUser, ok := h.computeVisibleCountsForServer(ctx, checker, serverID, channels, subscribers)
		if !ok {
			failedServers[serverID] = true
			continue
		}
		visibleCountsByServer[serverID] = perUser
	}
	return visibleCountsByServer, failedServers
}

func marshalFilteredServerVoiceCounts(
	target voiceCountClientTarget,
	visibleCountsByServer map[uuid.UUID]map[uuid.UUID]int,
	failedServers map[uuid.UUID]bool,
	payloadCache map[string][]byte,
) ([]byte, bool) {
	filtered := make(map[string]int, len(target.subscribedServers))
	for _, serverID := range target.subscribedServers {
		if failedServers[serverID] {
			continue
		}
		filtered[serverID.String()] = visibleCountsByServer[serverID][target.userID]
	}
	key := voiceCountPayloadKey(filtered)
	if data, cached := payloadCache[key]; cached {
		return data, true
	}
	data, err := json.Marshal(OutgoingMessage{
		Type: "server_voice_counts",
		Data: map[string]interface{}{keyCounts: filtered},
	})
	if err != nil {
		return nil, false
	}
	payloadCache[key] = data
	return data, true
}

func (h *Hub) publishServerVoiceCountTargets(
	snapshot voiceCountBroadcastSnapshot,
	authSnap voiceAuthRevSnapshot,
	visibleCountsByServer map[uuid.UUID]map[uuid.UUID]int,
	failedServers map[uuid.UUID]bool,
) {
	h.voiceCountPublishMu.Lock()
	if snapshot.dispatchGen > 0 && snapshot.dispatchGen < h.voiceCountLastGen {
		h.voiceCountPublishMu.Unlock()
		return
	}
	if h.voiceGlobalAuthRev.Load() != authSnap.globalRev || !h.presenceAuthzBracketClean(authSnap.presenceAuthzState) {
		h.voiceCountPublishMu.Unlock()
		h.BroadcastServerVoiceCounts()
		return
	}
	if snapshot.dispatchGen > h.voiceCountLastGen {
		h.voiceCountLastGen = snapshot.dispatchGen
	}

	payloadCache := make(map[string][]byte, len(snapshot.targets))
	needsReschedule := false
	for _, target := range snapshot.targets {
		if !h.voiceCountTargetAuthMatches(target, authSnap) {
			needsReschedule = true
			continue
		}
		if target.client.voiceSubGen.Load() != target.subGen {
			continue
		}
		if data, ok := marshalFilteredServerVoiceCounts(target, visibleCountsByServer, failedServers, payloadCache); ok {
			target.client.enqueueVoiceOutboundForServers(target.subscribedServers, data)
		}
	}
	h.voiceCountPublishMu.Unlock()
	if needsReschedule {
		h.BroadcastServerVoiceCounts()
	}
}

// runServerVoiceCountWorker executes off Hub.Run:
//  1. Runs 1 occupancy query for active + unexpired soft-disconnected voice rows.
//  2. For each occupied server with subscribers, runs 1 fresh batched RBAC check
//     (FilterVisibleUsersForChannelsFresh) against PermViewVoiceChannels.
//  3. Fails closed: omits any occupied server whose RBAC lookup is unavailable
//     or errored.
//  4. Verifies dispatch generation, scoped authorization revisions, and
//     per-client subscription generation before enqueueing deduplicated JSON.
func (h *Hub) runServerVoiceCountWorker(ctx context.Context, snapshot voiceCountBroadcastSnapshot) {
	if h.db == nil || len(snapshot.targets) == 0 {
		return
	}
	authSnap := snapshot.authSnap
	if snapshot.dispatchGen == 0 {
		authSnap = h.captureVoiceAuthRevSnapshot(uuid.Nil, nil)
	}
	occupancyByServer, err := h.queryVoiceChannelOccupancy(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[hub] failed to query server voice channel occupancy: %T", err)
		}
		return
	}
	visibleCountsByServer, failedServers := h.resolveVisibleServerVoiceCounts(
		ctx, occupancyByServer, snapshot.serverSubscribers,
	)
	h.publishServerVoiceCountTargets(snapshot, authSnap, visibleCountsByServer, failedServers)
}

// broadcastServerVoiceCounts executes one RBAC-filtered voice-count broadcast
// synchronously for callers/tests driving the hub without Run().
func (h *Hub) broadcastServerVoiceCounts() {
	snapshot := h.snapshotServerVoiceCountTargets()
	h.runServerVoiceCountWorker(context.Background(), snapshot)
}

// voiceCountSFKey is the singleflight key for the on-subscribe catch-up query.
// The raw channel occupancy map is immutable and shared read-only across
// concurrent subscribers before each subscriber applies its own RBAC filter.
const voiceCountSFKey = "voice-counts"

func collectSubscribedOccupiedChannels(
	subscribedServers []uuid.UUID,
	occupancyByServer map[uuid.UUID][]voiceChannelOccupancy,
) ([]string, map[string]voiceChannelOccupancy, map[uuid.UUID]bool) {
	var occupiedChannelIDs []string
	channelMeta := make(map[string]voiceChannelOccupancy)
	occupiedServers := make(map[uuid.UUID]bool)
	for _, serverID := range subscribedServers {
		for _, ch := range occupancyByServer[serverID] {
			chStr := ch.channelID.String()
			occupiedChannelIDs = append(occupiedChannelIDs, chStr)
			channelMeta[chStr] = ch
			occupiedServers[serverID] = true
		}
	}
	return occupiedChannelIDs, channelMeta, occupiedServers
}

func failClosedOccupiedServers(occupiedServers map[uuid.UUID]bool) map[string]bool {
	failed := make(map[string]bool, len(occupiedServers))
	for serverID := range occupiedServers {
		failed[serverID.String()] = true
	}
	return failed
}

func (h *Hub) filterSubscribedVoiceCounts(
	ctx context.Context,
	userID uuid.UUID,
	subscribedServers []uuid.UUID,
	occupancyByServer map[uuid.UUID][]voiceChannelOccupancy,
) (map[string]int, map[string]bool) {
	occupiedChannelIDs, channelMeta, occupiedServers := collectSubscribedOccupiedChannels(
		subscribedServers, occupancyByServer,
	)
	counts := make(map[string]int, len(subscribedServers))
	if len(occupiedChannelIDs) == 0 {
		return counts, nil
	}
	checker := h.voiceVisibilityChecker()
	if checker == nil {
		return counts, failClosedOccupiedServers(occupiedServers)
	}
	allowedIDs, rbacErr := checker.FilterVisibleChannelIDsForUser(ctx, userID.String(), occupiedChannelIDs)
	if rbacErr != nil {
		if ctx.Err() == nil {
			log.Printf("[hub] voice visibility lookup failed on subscribe; omitting occupied servers fail-closed: %T", rbacErr)
		}
		return counts, failClosedOccupiedServers(occupiedServers)
	}
	allowedIDs, ok := h.filterNSFWSubscribedVoiceChannels(ctx, userID, allowedIDs, channelMeta)
	if !ok {
		return counts, failClosedOccupiedServers(occupiedServers)
	}
	for _, chStr := range allowedIDs {
		if ch, ok := channelMeta[chStr]; ok {
			counts[ch.serverID.String()] += ch.count
		}
	}
	return counts, nil
}

// dispatchSubscribedVoiceCounts queries channel-level voice occupancy off Hub.Run
// (coalescing reconnect storms via singleflight), filters occupied channels in
// subscribedServers against PermViewVoiceChannels via FilterVisibleChannelIDsForUser
// (failing closed on nil checker or error), and returns the per-server counts
// to Hub.Run via voiceCountCatchupResults.
func (h *Hub) dispatchSubscribedVoiceCounts(clientID, userID uuid.UUID, subscribedServers []uuid.UUID) {
	var subGen uint64
	h.mu.RLock()
	if client, ok := h.clients[clientID]; ok {
		subGen = client.voiceSubGen.Load()
	}
	h.mu.RUnlock()
	h.dispatchSubscribedVoiceCountsWithGen(clientID, userID, subscribedServers, subGen)
}

func (h *Hub) dispatchSubscribedVoiceCountsWithGen(
	clientID, userID uuid.UUID,
	subscribedServers []uuid.UUID,
	subGen uint64,
) {
	results := h.voiceCountCatchupResults
	if results == nil || h.db == nil {
		return
	}
	done := h.done
	startAuthSnap := h.captureVoiceAuthRevSnapshot(userID, subscribedServers)
	h.voiceCountWg.Add(1)
	go func() {
		defer h.voiceCountWg.Done()
		ctx, cancel := context.WithTimeout(h.workerContext(), voiceCountWorkerTimeout)
		defer cancel()

		v, err, _ := h.voiceCountSF.Do(voiceCountSFKey, func() (interface{}, error) {
			return h.queryVoiceChannelOccupancy(ctx)
		})
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("[hub] failed to query voice counts on subscribe: %T", err)
			}
			return
		}
		occupancyByServer, _ := v.(map[uuid.UUID][]voiceChannelOccupancy)
		counts, failedServers := h.filterSubscribedVoiceCounts(ctx, userID, subscribedServers, occupancyByServer)
		if !h.voiceAuthSnapshotMatches(startAuthSnap, subscribedServers) {
			h.BroadcastServerVoiceCounts()
			return
		}

		select {
		case results <- voiceCountCatchup{
			clientID:      clientID,
			counts:        counts,
			failedServers: failedServers,
			subGen:        subGen,
			authSnap:      startAuthSnap,
		}:
		case <-done:
		}
	}()
}

func (h *Hub) clientSubscribedServers(clientID uuid.UUID) []uuid.UUID {
	var servers []uuid.UUID
	for serverID, subs := range h.serverSubscriptions {
		if subs[clientID] {
			servers = append(servers, serverID)
		}
	}
	return servers
}

// applyVoiceCountCatchup delivers the RBAC-filtered voice-count catch-up to the
// subscribing client, scoped to its current server subscriptions (omitting any
// server whose RBAC visibility check failed). Runs on Hub.Run.
func (h *Hub) applyVoiceCountCatchup(c voiceCountCatchup) {
	client, ok := h.clients[c.clientID]
	if !ok {
		return // client disconnected before the query returned
	}
	if client.voiceSubGen.Load() != c.subGen {
		return // superseded by a newer subscribe/unsubscribe
	}
	currentServers := h.clientSubscribedServers(c.clientID)
	if !h.voiceAuthSnapshotMatches(c.authSnap, currentServers) {
		h.BroadcastServerVoiceCounts()
		return
	}

	counts := make(map[string]int)
	for _, serverID := range currentServers {
		sid := serverID.String()
		if c.failedServers != nil && c.failedServers[sid] {
			continue
		}
		counts[sid] = c.counts[sid]
	}
	if len(counts) == 0 && len(c.failedServers) == 0 {
		return
	}

	msg := OutgoingMessage{
		Type: "server_voice_counts",
		Data: map[string]interface{}{keyCounts: counts},
	}
	data, err := json.Marshal(msg)
	if err != nil {
		log.Printf("[hub] failed to marshal server voice-count catch-up: %T", err)
		return
	}
	client.enqueueVoiceOutboundForServers(currentServers, data)
}
