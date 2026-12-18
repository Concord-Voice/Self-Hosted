package channels

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/age"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/google/uuid"
	"github.com/lib/pq"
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

// SetVoiceEnforcer registers the voice permission enforcer used to evict
// ineligible live voice participants when a voice channel becomes NSFW (#718).
func (h *Handler) SetVoiceEnforcer(e rbac.VoiceEnforcer) {
	h.voiceEnforcer = e
}

func (h *Handler) recheckNSFWVoiceChannel(serverID, channelID string, isVoice bool) {
	if !isVoice || h.voiceEnforcer == nil {
		return
	}
	h.voiceEnforcer.RecheckChannel(serverID, channelID)
}

func (h *Handler) disconnectIneligibleNSFWVoicePresence(ctx context.Context, serverID, channelID string, isVoice bool) {
	if !isVoice || h.hub == nil || h.db == nil {
		return
	}
	var occupied bool
	if err := h.db.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM voice_participants
			WHERE channel_id = $1 AND disconnected_at IS NULL
		)
	`, channelID).Scan(&occupied); err != nil {
		if h.log != nil {
			h.log.Warn("Failed to check voice occupancy for NSFW rich-presence clear", "error", err)
		}
		return
	}
	if !occupied {
		return
	}
	rows, err := h.db.QueryContext(ctx, `
		SELECT sm.user_id
		FROM server_members sm
		LEFT JOIN age_verification_records a ON a.user_id = sm.user_id
		LEFT JOIN privacy_settings ps ON ps.user_id = sm.user_id
		WHERE sm.server_id = $1
		  AND NOT (
			COALESCE(a.valid_age, FALSE)
			AND COALESCE(a.nsfw_auth, FALSE)
			AND COALESCE(ps.nsfw_access_enabled, FALSE)
		  )
	`, serverID)
	if err != nil {
		if h.log != nil {
			h.log.Warn("Failed to query ineligible members for NSFW rich-presence clear", "error", err)
		}
		return
	}
	defer func() { _ = rows.Close() }()
	recipients := make(map[uuid.UUID]bool)
	for rows.Next() {
		var uid uuid.UUID
		if scanErr := rows.Scan(&uid); scanErr == nil {
			recipients[uid] = true
		}
	}
	if err := rows.Err(); err != nil && h.log != nil {
		h.log.Warn("Error iterating ineligible members for NSFW rich-presence clear", "error", err)
	}
	if len(recipients) == 0 {
		return
	}
	disconnectCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := h.hub.DisconnectRichPresenceClients(disconnectCtx, recipients); err != nil && h.log != nil {
		h.log.Warn("Failed to clear rich-presence projections on NSFW voice channel flip", "error", err)
	}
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
		if ch.IsNSFW {
			h.revalidateNSFWChannelSubscriptions(ch.ServerID, ch.ID)
		}
	}
	if err := rows.Err(); err != nil && h.log != nil {
		h.log.Warn("Error iterating linked channels for NSFW broadcast", "error", err)
	}
}

func (h *Handler) revalidateNSFWChannelSubscriptions(serverID, channelID string) {
	if h.hub == nil {
		return
	}
	serverUUID, err := uuid.Parse(serverID)
	if err != nil {
		return
	}
	channelUUID, err := uuid.Parse(channelID)
	if err != nil {
		return
	}
	h.hub.RevalidateChannelSubscriptions(serverUUID, channelUUID)
}

func canAccessChannelKeyNSFW(ctx context.Context, q age.QueryRower, channelID, userID string) (bool, error) {
	var isNSFW bool
	err := q.QueryRowContext(ctx, `SELECT is_nsfw FROM channels WHERE id = $1`, channelID).Scan(&isNSFW)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check channel key nsfw flag: %w", err)
	}
	if !isNSFW {
		return true, nil
	}
	return age.CanAccessNSFW(ctx, q, userID)
}

func filterNSFWKeyRecipientsTx(ctx context.Context, tx *sql.Tx, channelID string, candidates []string) ([]string, error) {
	if len(candidates) == 0 {
		return candidates, nil
	}
	var isNSFW bool
	if err := tx.QueryRowContext(ctx, `SELECT is_nsfw FROM channels WHERE id = $1`, channelID).Scan(&isNSFW); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return []string{}, nil
		}
		return nil, fmt.Errorf("check channel nsfw for key recipients: %w", err)
	}
	if !isNSFW {
		return candidates, nil
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT u.user_id::text
		FROM unnest($1::uuid[]) AS u(user_id)
		INNER JOIN age_verification_records avr
		  ON avr.user_id = u.user_id AND avr.valid_age = TRUE AND avr.nsfw_auth = TRUE
		INNER JOIN privacy_settings ps
		  ON ps.user_id = u.user_id AND ps.nsfw_access_enabled = TRUE
		ORDER BY u.user_id
	`, pq.Array(candidates))
	if err != nil {
		return nil, fmt.Errorf("filter nsfw key recipients: %w", err)
	}
	return scanKeyDistributionUserIDs(rows, "nsfw key recipients")
}
