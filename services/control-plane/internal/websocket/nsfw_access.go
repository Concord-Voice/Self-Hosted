package websocket

import (
	"context"
	"database/sql"
	"errors"
	"log"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/age"
	"github.com/google/uuid"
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

func (h *Hub) applyNSFWDeliveryFilter(ctx context.Context, req channelDeliveryRequest, decisions []channelDeliveryDecision) ([]channelDeliveryDecision, bool) {
	if !req.isNSFW {
		return decisions, false
	}
	type nsfwDecision struct {
		allowed bool
		failed  bool
	}
	cache := make(map[uuid.UUID]nsfwDecision, len(decisions))
	hadFailure := false
	for i := range decisions {
		if !decisions[i].allowed {
			continue
		}
		if ctx.Err() != nil {
			return decisions, hadFailure
		}
		entry, ok := cache[decisions[i].userID]
		if !ok {
			allowed, err := h.canUserAccessNSFW(ctx, decisions[i].userID)
			if err != nil {
				if ctx.Err() != nil {
					return decisions, hadFailure
				}
				log.Printf("Failed to verify NSFW delivery access: %v", err)
				entry = nsfwDecision{allowed: false, failed: true}
			} else {
				entry = nsfwDecision{allowed: allowed}
			}
			cache[decisions[i].userID] = entry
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
