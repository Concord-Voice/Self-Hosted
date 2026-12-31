//nolint:revive // "api" is the established package name shared with router.go; renaming is out of scope for this PR.
package api

import (
	"context"
	"database/sql"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/email"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasureclear"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/privacy"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
)

// erasureClearWiring is the #2447 erasure capture and cross-replica clear
// publisher: the graph-presence capture, the NATS client, and the secret the
// clear envelope key derives from.
type erasureClearWiring struct {
	capture presencecapture.GraphPresenceCapture
	nats    *natsclient.Client
	secret  string
}

// erasureStepUpWiring is what account erasure needs to judge a fresh proof:
// the MFA code verifier, and the sender of the email confirmation link.
type erasureStepUpWiring struct {
	mfaVerifier stepup.MFATxCodeVerifier
	emailSender *email.Service
	// emailDisabled means this deployment sends no email at all.
	emailDisabled bool
}

// buildPrivacyHandler constructs the privacy handler wired to the
// account-deletion service. Telemetry-related wiring was removed in #758 (sub-epic G);
// the handler now exposes only the account-erasure POST and its owned-server preview.
//
// It also returns the AccountService itself (#2447). The service is constructed
// here rather than in NewRouter, so returning it is what lets the boot guard
// interrogate its wiring directly instead of trusting that the two setter calls
// below still exist.
func buildPrivacyHandler(
	db *sql.DB,
	redisClient *redis.Client,
	log *logger.Logger,
	activityCleanup *users.Handler,
	hub *websocket.Hub,
	stepUp erasureStepUpWiring,
	erasure erasureClearWiring,
) (*privacy.Handler, *users.AccountService) {
	account := users.NewAccountService(db, log)
	account.SetRedis(redisClient)
	account.SetMFAVerifier(stepUp.mfaVerifier)
	account.SetActivitySettingsCleanupHandler(activityCleanup)
	// #2447: the erasure capture and the cross-replica clear publisher. Returned
	// alongside the handler so the router's boot guard can interrogate the
	// service itself rather than trusting that this line still exists.
	account.SetGraphPresenceCapture(erasure.capture)
	account.SetNATS(erasure.nats)
	account.SetErasureClearKey(erasureclear.DeriveKey(erasure.secret))
	// #2992: the erasure transaction brackets the presence-audience fence, so an
	// audience computed against the pre-erasure graph cannot be delivered. Returned
	// alongside the handler so the router's boot guard can interrogate the service
	// itself rather than trusting that this line still exists.
	account.SetAudienceFence(hub)
	if hub != nil {
		// The erasure's DM fences use the key_revocation shape the block
		// reconciler sends (dmblock_wiring.go), after the commit.
		account.SetDMKeyRevocationBroadcaster(erasureDMKeyRevocationBroadcaster(hub, log))
		account.SetChannelDeletedBroadcaster(erasureChannelDeletedBroadcaster(hub, log))
	}
	handler := privacy.NewHandler(account, redisClient, log)
	if stepUp.emailSender != nil { // a nil *email.Service in the interface would not read as nil
		handler.SetErasureEmailSender(stepUp.emailSender)
	}
	handler.SetEmailDisabled(stepUp.emailDisabled)
	handler.SetOwnedServersDB(db)
	return handler, account
}

// erasureDMKeyRevocationBroadcaster sends the key_revocation cue for a DM key
// fence an erasure committed, to the conversation's remaining participants.
func erasureDMKeyRevocationBroadcaster(hub *websocket.Hub, log *logger.Logger) users.DMKeyRevocationBroadcaster {
	return func(ctx context.Context, conversationID string, revokedEpoch int, reason string) {
		conversation, err := uuid.Parse(conversationID)
		if err != nil {
			return
		}
		if !hub.BroadcastToDMParticipantsExceptContext(ctx, conversation, nil, websocket.OutgoingMessage{
			Type: "key_revocation",
			Data: map[string]interface{}{
				"channel_id":    conversationID,
				"revoked_epoch": revokedEpoch,
				"new_epoch":     revokedEpoch + 1,
				"reason":        reason,
			},
		}) && log != nil {
			log.Error("erase-account: DM key revocation delivery failed", "failure_class", "key_revocation_delivery")
		}
	}
}

const erasureChannelDeletedTimeout = 3 * time.Second

// erasureChannelDeletedBroadcaster sends channel_deleted for an incomplete
// channel an erasure deleted, only to members who could view the channel when
// it was deleted.
func erasureChannelDeletedBroadcaster(hub *websocket.Hub, log *logger.Logger) users.ChannelDeletedBroadcaster {
	return func(serverID, channelID string, viewerIDs []string) {
		serverUUID, channelUUID, viewers, ok := parseErasureChannelDeletedTarget(serverID, channelID, viewerIDs, log)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), erasureChannelDeletedTimeout)
		defer cancel()
		if !hub.BroadcastChannelEventToSnapshot(ctx, serverUUID, channelUUID, viewers, websocket.OutgoingMessage{
			Type: "channel_deleted",
			Data: map[string]interface{}{"channel_id": channelID, "server_id": serverID},
		}) && log != nil {
			log.Error("erase-account: channel_deleted delivery failed", "failure_class", "channel_deleted_delivery")
		}
	}
}

func parseErasureChannelDeletedTarget(serverID, channelID string, viewerIDs []string, log *logger.Logger) (uuid.UUID, uuid.UUID, []uuid.UUID, bool) {
	serverUUID, err := uuid.Parse(serverID)
	if err != nil {
		logInvalidErasureChannelField(log, "erase-account: invalid deleted channel server", err)
		return uuid.Nil, uuid.Nil, nil, false
	}
	channelUUID, err := uuid.Parse(channelID)
	if err != nil {
		logInvalidErasureChannelField(log, "erase-account: invalid deleted channel id", err)
		return uuid.Nil, uuid.Nil, nil, false
	}
	viewers := parseNonNilUUIDs(viewerIDs)
	if len(viewers) == 0 {
		return uuid.Nil, uuid.Nil, nil, false
	}
	return serverUUID, channelUUID, viewers, true
}

func logInvalidErasureChannelField(log *logger.Logger, msg string, err error) {
	if log != nil {
		log.Error(msg, "error", err)
	}
}

func parseNonNilUUIDs(rawIDs []string) []uuid.UUID {
	parsed := make([]uuid.UUID, 0, len(rawIDs))
	for _, raw := range rawIDs {
		if id, err := uuid.Parse(raw); err == nil && id != uuid.Nil {
			parsed = append(parsed, id)
		}
	}
	return parsed
}
