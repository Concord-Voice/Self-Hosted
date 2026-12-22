package websocket

import (
	"context"
	"database/sql"
	"errors"
	"log"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/age"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

const errMsgNSFWAccessRequired = "nsfw_access_required"

func (h *Hub) canUserAccessNSFW(ctx context.Context, userID uuid.UUID) (bool, error) {
	if h.db == nil {
		return false, errors.New("database not configured")
	}
	queryCtx, cancel := context.WithTimeout(ctx, channelAuthCtxTimeout)
	defer cancel()
	return age.CanAccessNSFW(queryCtx, h.db, userID.String())
}

func (h *Hub) authorizeChannelNSFWAccess(msg IncomingMessage, userID uuid.UUID, chCtx *channelContext) bool {
	if chCtx == nil || !chCtx.isNSFW {
		return true
	}
	allowed, err := h.canUserAccessNSFW(context.Background(), userID)
	if err != nil {
		log.Printf("Failed to verify NSFW channel access: %v", err)
		h.sendError(msg.ClientID, "Failed to verify channel access")
		return false
	}
	if !allowed {
		h.sendError(msg.ClientID, errMsgNSFWAccessRequired)
		return false
	}
	return true
}

func enforcePersistNSFWAccessTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID, isNSFW bool) string {
	if !isNSFW {
		return ""
	}
	allowed, err := age.CanAccessNSFW(ctx, tx, userID.String())
	if err != nil {
		log.Printf("Failed to verify NSFW channel access in persist tx: %v", err)
		return errMsgFailedSaveMessage
	}
	if !allowed {
		return errMsgNSFWAccessRequired
	}
	return ""
}

type nsfwDeliveryDecision struct {
	allowed bool
	failed  bool
}

func (h *Hub) lookupNSFWDeliveryDecision(
	ctx context.Context,
	userID uuid.UUID,
	cache map[uuid.UUID]nsfwDeliveryDecision,
) (nsfwDeliveryDecision, bool) {
	if entry, ok := cache[userID]; ok {
		return entry, true
	}
	allowed, err := h.canUserAccessNSFW(ctx, userID)
	if err != nil {
		if ctx.Err() != nil {
			return nsfwDeliveryDecision{}, false
		}
		log.Printf("Failed to verify NSFW delivery access: %v", err)
		entry := nsfwDeliveryDecision{allowed: false, failed: true}
		cache[userID] = entry
		return entry, true
	}
	entry := nsfwDeliveryDecision{allowed: allowed}
	cache[userID] = entry
	return entry, true
}

func (h *Hub) applyNSFWDeliveryFilter(ctx context.Context, req channelDeliveryRequest, decisions []channelDeliveryDecision) ([]channelDeliveryDecision, bool) {
	if !req.isNSFW {
		return decisions, false
	}
	cache := make(map[uuid.UUID]nsfwDeliveryDecision, len(decisions))
	hadFailure := false
	for i := range decisions {
		if !decisions[i].allowed {
			continue
		}
		if ctx.Err() != nil {
			return decisions, hadFailure
		}
		entry, ok := h.lookupNSFWDeliveryDecision(ctx, decisions[i].userID, cache)
		if !ok {
			return decisions, hadFailure
		}
		if entry.failed {
			hadFailure = true
			decisions[i].allowed = false
			decisions[i].definitive = false
			continue
		}
		if !entry.allowed {
			decisions[i].allowed = false
			decisions[i].definitive = true
		}
	}
	return decisions, hadFailure
}

func (h *Hub) queryNSFWEligibleUserIDs(ctx context.Context, userIDs []string) (map[string]struct{}, error) {
	if h.db == nil {
		return nil, errors.New("database not configured")
	}
	queryCtx, cancel := context.WithTimeout(ctx, channelAuthCtxTimeout)
	defer cancel()
	rows, err := h.db.QueryContext(queryCtx, `
		SELECT a.user_id::text
		FROM age_verification_records a
		INNER JOIN privacy_settings ps ON ps.user_id = a.user_id
		WHERE a.user_id = ANY($1::uuid[])
		  AND a.valid_age = TRUE
		  AND a.nsfw_auth = TRUE
		  AND ps.nsfw_access_enabled = TRUE
	`, pq.Array(userIDs))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	eligible := make(map[string]struct{}, len(userIDs))
	for rows.Next() {
		var uid string
		if scanErr := rows.Scan(&uid); scanErr != nil {
			return nil, scanErr
		}
		eligible[uid] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return eligible, nil
}

func (h *Hub) filterNSFWVisibleCounts(
	ctx context.Context,
	channels []voiceChannelOccupancy,
	candidateUserIDs []string,
	visibleByChannel map[string][]string,
) (map[string][]string, bool) {
	nsfwChannels := make(map[string]bool)
	for _, ch := range channels {
		if ch.isNSFW {
			nsfwChannels[ch.channelID.String()] = true
		}
	}
	if len(nsfwChannels) == 0 || len(candidateUserIDs) == 0 {
		return visibleByChannel, true
	}
	eligible, err := h.queryNSFWEligibleUserIDs(ctx, candidateUserIDs)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[hub] NSFW voice count lookup failed; omitting server count fail-closed: %T", err)
		}
		return nil, false
	}
	filtered := make(map[string][]string, len(visibleByChannel))
	for chID, userIDs := range visibleByChannel {
		if !nsfwChannels[chID] {
			filtered[chID] = userIDs
			continue
		}
		allowed := make([]string, 0, len(userIDs))
		for _, uid := range userIDs {
			if _, ok := eligible[uid]; ok {
				allowed = append(allowed, uid)
			}
		}
		filtered[chID] = allowed
	}
	return filtered, true
}

func (h *Hub) filterNSFWSubscribedVoiceChannels(
	ctx context.Context,
	userID uuid.UUID,
	allowedIDs []string,
	channelMeta map[string]voiceChannelOccupancy,
) ([]string, bool) {
	hasNSFW := false
	for _, chStr := range allowedIDs {
		if channelMeta[chStr].isNSFW {
			hasNSFW = true
			break
		}
	}
	if !hasNSFW {
		return allowedIDs, true
	}
	canNSFW, err := h.canUserAccessNSFW(ctx, userID)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[hub] NSFW voice subscribe count lookup failed; omitting occupied servers fail-closed: %T", err)
		}
		return nil, false
	}
	if canNSFW {
		return allowedIDs, true
	}
	filtered := make([]string, 0, len(allowedIDs))
	for _, chStr := range allowedIDs {
		if !channelMeta[chStr].isNSFW {
			filtered = append(filtered, chStr)
		}
	}
	return filtered, true
}
