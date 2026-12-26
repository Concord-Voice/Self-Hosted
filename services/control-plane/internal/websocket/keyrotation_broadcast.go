package websocket

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/google/uuid"
)

var errKeyRevocationBroadcastUnavailable = errors.New("key revocation broadcast unavailable")

// KeyRevocationBroadcaster adapts a Hub to keyrotation's committed-event hook.
func KeyRevocationBroadcaster(hub *Hub) keyrotation.Broadcaster {
	return func(rotation keyrotation.Rotation) {
		if hub == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), channelAuthCtxTimeout)
		defer cancel()
		if err := dispatchKeyRotationBroadcast(ctx, hub, rotation); err != nil {
			log.Printf("key rotation broadcast failed for server %s: %v", sanitizeLogValue(rotation.ServerID), err)
		}
	}
}

// KeyRevocationContextBroadcaster adapts a Hub to bounded key-rotation delivery.
func KeyRevocationContextBroadcaster(hub *Hub) keyrotation.ContextBroadcaster {
	return func(ctx context.Context, rotation keyrotation.Rotation) error {
		if hub == nil {
			return errKeyRevocationBroadcastUnavailable
		}
		return dispatchKeyRotationBroadcast(ctx, hub, rotation)
	}
}

func dispatchKeyRotationBroadcast(ctx context.Context, hub *Hub, rotation keyrotation.Rotation) error {
	serverUUID, err := uuid.Parse(rotation.ServerID)
	if err != nil {
		return fmt.Errorf("parse key revocation server id: %w", err)
	}
	if len(rotation.DeletedChannelIDs) > 0 {
		return dispatchDeletedChannelSnapshots(ctx, hub, serverUUID, rotation)
	}
	channelUUID, err := uuid.Parse(rotation.ChannelID)
	if err != nil {
		return fmt.Errorf("parse key revocation channel id: %w", err)
	}
	var exempt []uuid.UUID
	if removedUUID, parseErr := uuid.Parse(rotation.RemovedUserID); rotation.RemovedUserID != "" && parseErr == nil && removedUUID != uuid.Nil {
		exempt = []uuid.UUID{removedUUID}
	}
	for _, message := range keyRevocationMessages(rotation) {
		if !hub.BroadcastChannelEventToViewers(ctx, serverUUID, channelUUID, message, exempt...) {
			return errKeyRevocationBroadcastUnavailable
		}
	}
	return nil
}

func dispatchDeletedChannelSnapshots(ctx context.Context, hub *Hub, serverUUID uuid.UUID, rotation keyrotation.Rotation) error {
	for _, channelID := range rotation.DeletedChannelIDs {
		channelUUID, parseErr := uuid.Parse(channelID)
		if parseErr != nil {
			continue
		}
		viewers := parseUUIDStrings(rotation.DeletedChannelViewers[channelID])
		if len(viewers) == 0 {
			continue
		}
		msg := OutgoingMessage{
			Type: "channel_deleted",
			Data: map[string]interface{}{"channel_id": channelID, "server_id": rotation.ServerID},
		}
		if !hub.BroadcastChannelEventToSnapshot(ctx, serverUUID, channelUUID, viewers, msg) {
			return errKeyRevocationBroadcastUnavailable
		}
	}
	return nil
}

func parseUUIDStrings(raw []string) []uuid.UUID {
	if len(raw) == 0 {
		return nil
	}
	out := make([]uuid.UUID, 0, len(raw))
	for _, item := range raw {
		if parsed, err := uuid.Parse(item); err == nil && parsed != uuid.Nil {
			out = append(out, parsed)
		}
	}
	return out
}

func keyRevocationMessages(rotation keyrotation.Rotation) []OutgoingMessage {
	if len(rotation.DeletedChannelIDs) > 0 {
		messages := make([]OutgoingMessage, 0, len(rotation.DeletedChannelIDs))
		for _, channelID := range rotation.DeletedChannelIDs {
			messages = append(messages, OutgoingMessage{
				Type: "channel_deleted",
				Data: map[string]interface{}{"channel_id": channelID, "server_id": rotation.ServerID},
			})
		}
		return messages
	}
	data := map[string]interface{}{
		"channel_id": rotation.ChannelID, "server_id": rotation.ServerID,
		"revoked_epoch": rotation.RevokedEpoch, "new_epoch": rotation.SuccessorEpoch,
		"reason": rotation.Reason,
	}
	if rotation.RemovedUserID != "" {
		data["removed_user_id"] = rotation.RemovedUserID
	}
	return []OutgoingMessage{{Type: "key_revocation", Data: data}}
}
