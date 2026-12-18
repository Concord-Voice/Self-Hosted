package channels

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

var errLinkedChannelNSFWManaged = errors.New("linked voice text channel inherits is_nsfw from its voice channel")

// ServerNSFWRatio summarizes top-level (non-linked) channel NSFW counts for a server.
type ServerNSFWRatio struct {
	NSFWCount  int
	TotalCount int
	AutoNSFW   bool
}

// NSFWRatioChangeHook is invoked inside the channel mutation transaction after
// a channel create, top-level is_nsfw update, or channel delete.
type NSFWRatioChangeHook func(ctx context.Context, tx *sql.Tx, serverID string, ratio ServerNSFWRatio) error

// ShouldAutoTagNSFW returns true when totalCount > 0 and at least 1/3 of
// top-level channels are marked NSFW (exact integer arithmetic: nsfw*3 >= total).
func ShouldAutoTagNSFW(nsfwCount, totalCount int) bool {
	return totalCount > 0 && nsfwCount*3 >= totalCount
}

// ComputeServerNSFWRatioTx computes the server's top-level channel NSFW ratio
// inside tx, excluding hidden voice-linked text channels.
func ComputeServerNSFWRatioTx(ctx context.Context, tx *sql.Tx, serverID string) (ServerNSFWRatio, error) {
	var nsfwCount, totalCount int
	err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(COUNT(*) FILTER (WHERE is_nsfw), 0)::int, COUNT(*)::int
		FROM channels
		WHERE server_id = $1 AND linked_voice_channel_id IS NULL
	`, serverID).Scan(&nsfwCount, &totalCount)
	if err != nil {
		return ServerNSFWRatio{}, fmt.Errorf("compute server nsfw ratio: %w", err)
	}
	return ServerNSFWRatio{
		NSFWCount:  nsfwCount,
		TotalCount: totalCount,
		AutoNSFW:   ShouldAutoTagNSFW(nsfwCount, totalCount),
	}, nil
}

// SetNSFWRatioHook registers an optional transactional hook invoked when a
// server's top-level channel NSFW ratio may have changed.
func (h *Handler) SetNSFWRatioHook(hook NSFWRatioChangeHook) {
	h.nsfwRatioHook = hook
}

func (h *Handler) notifyNSFWRatioTx(ctx context.Context, tx *sql.Tx, serverID string) error {
	if h.nsfwRatioHook == nil {
		return nil
	}
	ratio, err := ComputeServerNSFWRatioTx(ctx, tx, serverID)
	if err != nil {
		return err
	}
	return h.nsfwRatioHook(ctx, tx, serverID, ratio)
}

func resolveNextNSFW(prior bool, req *bool) bool {
	if req != nil {
		return *req
	}
	return prior
}

func validateChannelNSFWUpdate(locked channelAuthorityState, req *bool) (bool, error) {
	nextNSFW := resolveNextNSFW(locked.IsNSFW, req)
	if locked.LinkedVoiceChannelID != nil && nextNSFW != locked.IsNSFW {
		return locked.IsNSFW, errLinkedChannelNSFWManaged
	}
	return nextNSFW, nil
}

// syncChannelNSFWUpdateTx keeps a voice channel's linked text channels aligned
// with its updated is_nsfw flag and notifies the server ratio hook when a
// top-level channel changed its NSFW state.
func (h *Handler) syncChannelNSFWUpdateTx(ctx context.Context, tx *sql.Tx, serverID, channelID string, prior channelAuthorityState, updatedIsNSFW bool) error {
	if updatedIsNSFW == prior.IsNSFW {
		return nil
	}
	if prior.isVoice() {
		if _, err := tx.ExecContext(ctx, `
			UPDATE channels
			SET is_nsfw = $1, updated_at = NOW()
			WHERE linked_voice_channel_id = $2 AND server_id = $3
		`, updatedIsNSFW, channelID, serverID); err != nil {
			return fmt.Errorf("sync linked text channel nsfw: %w", err)
		}
	}
	if prior.LinkedVoiceChannelID == nil {
		return h.notifyNSFWRatioTx(ctx, tx, serverID)
	}
	return nil
}

func (h *Handler) broadcastLinkedChannelNSFWUpdates(serverID, voiceChannelID string) {
	if h.hub == nil {
		return
	}
	rows, err := h.db.Query(`
		SELECT id, server_id, name, type, is_nsfw, description, emoji, audio_quality_tier, group_id, linked_voice_channel_id, sync_permissions, position,
		       expiration_window_seconds, expiration_updated_at, expiration_revision, expiration_backfill_mode IS NOT NULL,
		       expiration_window_seconds IS NOT NULL AND expiration_include_pinned, created_at, updated_at
		FROM channels
		WHERE linked_voice_channel_id = $1 AND server_id = $2
	`, voiceChannelID, serverID)
	if err != nil {
		return
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		ch, scanErr := scanChannel(rows)
		if scanErr != nil {
			continue
		}
		h.broadcastChannelUpdated(ch)
	}
	if err := rows.Err(); err != nil && h.log != nil {
		h.log.Warn("Error iterating linked channels for NSFW broadcast", "error", err)
	}
}
