// Package channels provides handlers for managing server channels.
package channels

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/age"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmblock"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/dmlimits"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/expiration"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac/channelperm"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/e2eekeys"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
)

const (
	maxChannelWrappedKeys             = 500
	maxChannelWrappedKeysRequestBytes = 512 * 1_024
	maxDMWrappedKeys                  = dmlimits.MaxGroupParticipants
	// One recipient costs about 770 bytes: a 684-character RSA-4096 wrap and
	// its id in both maps.
	maxDMWrappedKeysRequestBytes = maxDMWrappedKeys*1_024 + 4_096
	// A changed participant snapshot restarts the complete lock prefix; further
	// churn fails closed rather than admitting stale topology.
	dmDistributionTopologyAttempts = 2
	// Per-conversation ceiling on DM key distribution (#1218). Sized by
	// legitimate peer-fulfillment fan-out, not by attacker modelling:
	// the pending-keys reader shows every key holder every non-self DM pending
	// row, and a holder answers all of a conversation's rows with ONE POST per
	// sweep. A full group (dmlimits.MaxGroupParticipants = 25) therefore emits
	// at most 24 POSTs per sweep, one from each holder. 40 is about 1.6x that.
	// A Desktop released before that batching sends one POST per recipient, so
	// a large group it serves recovers over several windows instead of one.
	// Rotation claims spend from the same bucket, so Desktop spreads a full
	// group's claims over five seconds and most see the winner first. The
	// window matches the client's own retry cadence (PENDING_KEY_RETRY_DELAY_MS
	// = 60s) so a false trip self-heals on the next natural attempt rather than
	// stranding key delivery.
	//
	// This bounds the MULTI-ACCOUNT aggregate, not a single actor: the route
	// already caps one user at 10/min, so 40 is deliberately above any one
	// caller's reach. A limit tight enough to bite a single attacker would
	// break legitimate multi-holder recovery in a full group DM.
	dmKeyDistributeLimit           = 40
	dmKeyDistributeWindow          = time.Minute
	maxEpochValidationEntries      = 500
	maxEpochValidationRequestBytes = 32 * 1_024
	errMsgRequestBodyTooLarge      = "Request body too large"
	errMsgTooManyWrappedKeys       = "Too many wrapped keys"
	errMsgTooManyEpochs            = "Too many epochs"
	errMsgInvalidServerID          = "Invalid server ID"
	errMsgInvalidChannelID         = "Invalid channel ID"
	errMsgInvalidRequestBody       = "Invalid request body"
	errMsgInsufficientPerms        = "insufficient permissions"
	errMsgForeignGroup             = "group_id does not belong to this server"
	errMsgNotMemberOfServer        = "Not a member of this server"
	errMsgChannelNotFound          = "Channel not found"
	errMsgChannelNotFoundOrDenied  = "Channel not found or access denied"
	errMsgFailedFetchChannel       = "Failed to fetch channel"
	errMsgFailedFetchChannels      = "Failed to fetch channels"
	errMsgFailedCreateChannel      = "Failed to create channel"
	errMsgFailedUpdateChannel      = "Failed to update channel"
	errMsgFailedDeleteChannel      = "Failed to delete channel"
	errMsgFailedCheckMembership    = "Failed to check membership"
	errMsgFailedFetchKeys          = "Failed to fetch keys"
	// errMsgInvalidVersion answers a ?version= that is not a positive integer.
	// Shared by all three key-fetch surfaces so they cannot drift apart -- a
	// client that special-cased one wording would silently mishandle another.
	errMsgInvalidVersion             = "Invalid version parameter"
	errMsgFailedFetchPendingKeys     = "Failed to fetch pending key requests"
	errMsgFailedFetchUnreadCounts    = "Failed to fetch unread counts"
	errMsgFailedMarkServerRead       = "Failed to mark server read"
	errMsgFailedMarkChannelRead      = "Failed to mark channel read"
	errMsgFailedResolveVisible       = "Failed to resolve visible channels"
	errMsgFailedFetchServerUnread    = "Failed to fetch server unread status"
	errMsgNoEncryptionKey            = "No encryption key available yet"
	errMsgFailedDistributeKeys       = "Failed to distribute keys"
	errMsgFailedStoreEncryptionKeys  = "Failed to store encryption keys"
	errMsgFailedRotateKey            = "Failed to rotate key"
	errMsgInitialKeyDistributionOnly = "Initial channel key distribution is restricted to the channel creator"
	errMsgInitialKeyDistributionBusy = "Initial channel key distribution is incomplete"
	// errMsgAuthRequired matches the middleware's generic auth-failure body so
	// an epoch-fence rejection inside a handler is indistinguishable from the
	// middleware's own rejection (#2201).
	errMsgAuthRequired            = "Authentication required"
	errMsgInvalidContextID        = "Invalid context ID"
	errMsgValidateEpochsFailed    = "Failed to validate epochs"
	errMsgFailedProcessRewrap     = "Failed to process rewrap request"
	errMsgFailedEnrollRewrap      = "Failed to enroll rewrap request"
	errMsgContextNotFound         = "Context not found"
	errMsgContextNotFoundOrDenied = "Context not found or access denied"
	errMsgNotMemberOrParticipant  = "Not a member or participant"
	logMsgFailedCheckPermissions  = "Failed to check permissions"
	pgRevokedChannelKeyEpoch      = "CV001"
)

var (
	errInitialKeyDistributionCreator         = errors.New("initial channel key distribution requires creator")
	errInitialKeyDistributionBusy            = errors.New("initial channel key distribution is incomplete")
	errInitialCreatorKeyMissing              = errors.New("creator initial key missing")
	errUnissuedChannelKeyVersion             = errors.New("channel key version was not issued for rotation")
	errRotationDistributor                   = errors.New("channel key rotation already has a distributor")
	errChannelKeyDistributorAccess           = errors.New("channel key distributor no longer has access")
	errNoChannelKeyRecipients                = errors.New("channel key distribution has no eligible recipients")
	errManualRotationRateLimited             = errors.New("manual channel rotation rate limited")
	errDMKeyDistributorNotParticipant        = errors.New("dm key distributor is no longer a participant")
	errDMKeyFetchNotParticipant              = errors.New("dm key fetch caller is no longer a participant")
	errManageChannelsDenied                  = errors.New("current actor lacks manage channels")
	errChannelAuthorityUnavailable           = errors.New("channel authority coordinator unavailable")
	errChannelAuthoritySetChanged            = errors.New("channel authority set changed")
	errChannelDeletedDuringAuthorityRotation = errors.New("channel deleted during authority rotation")
	// errChannelTypeChangeRefused is the update's refusal of any type change
	// (#452, decision of 2026-11-29): a channel keeps the type it was created
	// with, and a different type is deleted and recreated instead.
	errChannelTypeChangeRefused = errors.New("channel type cannot be changed")
)

// Handler handles channel-related requests
type Handler struct {
	db          *sql.DB
	log         *logger.Logger
	hub         *websocket.Hub
	resolver    *rbac.Resolver
	redis       *redis.Client
	serverTiers entitlements.ServerTierResolver
	authority   *rbac.Handler
	// mfaVerifier confirms #3454's dangerous-action gates. Wired via
	// SetMFAVerifier (mfa_wiring.go); nil fails every gate closed with a 500.
	mfaVerifier stepup.MFATxCodeVerifier
	// pinnedExpirer deletes already-due pinned messages when a policy stops
	// keeping pins (#3459 §8). Wired via SetPinnedExpirer (pinned_expiry.go).
	pinnedExpirer *expiration.ContextExpirer
	// responseBudget overrides expiration.ResponseBudget for the expiration
	// PATCH; zero means the default. Only tests set it.
	responseBudget time.Duration
	// pendingCursors seals the pending-keys next_cursor (pending_keys_page.go).
	pendingCursors pendingCursorCodec
	// afterDMSuccessorAdmitHook runs inside the DM distribution transaction
	// right after a successor claim is admitted. Nil in production.
	afterDMSuccessorAdmitHook func(*sql.Tx)
	// afterWrappedKeyMapsAdmitted runs on a wrap route right after its request
	// maps pass validateWrappedKeyVersions, before any transaction opens. Nil
	// in production.
	afterWrappedKeyMapsAdmitted func()
	// nsfwRatioHook runs inside channel create/update/delete transactions when
	// a server's top-level NSFW channel ratio may have changed (#718).
	nsfwRatioHook NSFWRatioChangeHook
	// voiceEnforcer rechecks live voice sessions when a voice channel becomes NSFW.
	voiceEnforcer rbac.VoiceEnforcer
}

// SetAuthorityHandler wires the RBAC authority coordinator used only for
// synchronized category topology changes. It is set during router assembly;
// refusing a synced move without it is safer than changing durable authority
// without the required capture and post-commit revalidation.
func (h *Handler) SetAuthorityHandler(authority *rbac.Handler) {
	h.authority = authority
}

// NewHandler creates a new channel handler
func NewHandler(db *sql.DB, log *logger.Logger, hub *websocket.Hub, resolver *rbac.Resolver, redis *redis.Client, serverTiers ...entitlements.ServerTierResolver) *Handler {
	var st entitlements.ServerTierResolver
	if len(serverTiers) > 0 {
		st = serverTiers[0]
	}
	// A codec without a key refuses every cursor and fails any page that
	// needs one, so this degrades to errors, never to an unsealed cursor.
	cursors, err := newPendingCursorCodec()
	if err != nil {
		log.Error("Pending key request cursors are unavailable", "error", err)
	}
	return &Handler{
		db:             db,
		log:            log,
		hub:            hub,
		resolver:       resolver,
		redis:          redis,
		serverTiers:    st,
		pendingCursors: cursors,
	}
}

func (h *Handler) serverTier(ctx context.Context, serverID string) string {
	if h.serverTiers != nil {
		return h.serverTiers.GetServerTier(ctx, serverID)
	}
	return entitlements.ResolveServerTier(ctx, h.db, serverID)
}

// CreateChannelRequest represents a request to create a channel
type CreateChannelRequest struct {
	ServerID    string            `json:"server_id" binding:"required,uuid"`
	Name        string            `json:"name" binding:"required,min=3,max=100"`
	Type        string            `json:"type" binding:"required,oneof=text voice bulletin"`
	IsNSFW      bool              `json:"is_nsfw"`
	Emoji       *string           `json:"emoji,omitempty"`        // Optional custom emoji
	GroupID     *string           `json:"group_id,omitempty"`     // Channel group (category); nil = uncategorized
	WrappedKeys map[string]string `json:"wrapped_keys,omitempty"` // user_id → wrapped CSK (required for all channels)
	// WrappedKeyVersions carries the public_keys.key_version each initial-member
	// CSK was wrapped against (#2420). Required: it must name exactly the
	// WrappedKeys recipients, each at version 1 or higher
	// (validateWrappedKeyVersions). Guards the creator's initial wrap against a
	// concurrent recipient key reset, same as the distribution path.
	WrappedKeyVersions map[string]int `json:"wrapped_key_versions,omitempty"`
}

const maxChannelsPerServer = 500

// UpdateChannelRequest represents a request to update a channel
type UpdateChannelRequest struct {
	Name             string  `json:"name" binding:"required,min=3,max=100"`
	Type             string  `json:"type" binding:"required,oneof=text voice bulletin"`
	IsNSFW           *bool   `json:"is_nsfw,omitempty"`
	Emoji            *string `json:"emoji,omitempty"`
	AudioQualityTier *string `json:"audio_quality_tier,omitempty"`
	GroupID          *string `json:"group_id"` // pointer: nil=unchanged, ""=uncategorized, "uuid"=set group
}

// Valid audio quality tier values
var validAudioQualityTiers = map[string]bool{
	"minimum": true, "low": true, "moderate": true, "standard": true, "high": true, "hifi": true, "studio": true,
}

// ListChannels returns all channels in a server that the user has permission to view.
func (h *Handler) ListChannels(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	var isMember bool
	err := h.db.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		serverID, userID,
	).Scan(&isMember)
	if err != nil {
		h.log.Error(errMsgFailedCheckMembership, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchChannels})
		return
	}
	if !isMember {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMemberOfServer})
		return
	}

	if h.serveChannelPage(c, serverID, userID) {
		return
	}

	visibleIDs, err := h.resolver.GetVisibleChannelIDs(c.Request.Context(), serverID, userID)
	if err != nil {
		h.log.Error(errMsgFailedResolveVisible, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchChannels})
		return
	}

	visibleSet := make(map[string]bool, len(visibleIDs))
	for _, id := range visibleIDs {
		visibleSet[id] = true
	}

	channels, err := h.queryVisibleChannels(serverID, visibleSet)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchChannels})
		return
	}

	groups, err := h.queryChannelGroups(serverID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchChannels})
		return
	}

	c.JSON(http.StatusOK, gin.H{"channels": channels, "channel_groups": groups})
}

func (h *Handler) queryVisibleChannels(serverID string, visibleSet map[string]bool) ([]models.Channel, error) {
	rows, err := h.db.Query(
		`SELECT id, server_id, name, type, is_nsfw, description, emoji, audio_quality_tier, group_id, linked_voice_channel_id, sync_permissions, position,
		        expiration_window_seconds, expiration_updated_at, expiration_revision, expiration_backfill_mode IS NOT NULL,
		          expiration_window_seconds IS NOT NULL AND expiration_include_pinned, created_at, updated_at
		FROM channels
		WHERE server_id = $1
		ORDER BY position ASC, created_at ASC`,
		serverID,
	)
	if err != nil {
		h.log.Error("Failed to query channels", "error", err)
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var channels []models.Channel
	for rows.Next() {
		ch, scanErr := scanChannel(rows)
		if scanErr != nil {
			h.log.Error("Failed to scan channel", "error", scanErr)
			continue
		}
		if visibleSet[ch.ID] {
			channels = append(channels, ch)
		}
	}
	if err := rows.Err(); err != nil {
		h.log.Error("Error iterating channels", "error", err)
		return nil, err
	}
	if channels == nil {
		channels = []models.Channel{}
	}
	return channels, nil
}

func scanChannel(rows *sql.Rows) (models.Channel, error) {
	var ch models.Channel
	err := rows.Scan(
		&ch.ID, &ch.ServerID, &ch.Name, &ch.Type, &ch.IsNSFW, &ch.Description,
		&ch.Emoji, &ch.AudioQualityTier, &ch.GroupID,
		&ch.LinkedVoiceChannelID, &ch.SyncPermissions, &ch.Position,
		&ch.ExpirationWindowSeconds, &ch.ExpirationUpdatedAt, &ch.ExpirationRevision, &ch.ExpirationBackfillPending, &ch.ExpirationIncludePinned,
		&ch.CreatedAt, &ch.UpdatedAt,
	)
	return ch, err
}

func (h *Handler) queryChannelGroups(serverID string) ([]models.ChannelGroup, error) {
	groupRows, err := h.db.Query(
		`SELECT id, server_id, name, position, created_at, updated_at
		 FROM channel_groups
		 WHERE server_id = $1
		 ORDER BY position ASC, created_at ASC`,
		serverID,
	)
	if err != nil {
		h.log.Error("Failed to query channel groups", "error", err)
		return nil, err
	}
	defer func() { _ = groupRows.Close() }()

	var groups []models.ChannelGroup
	for groupRows.Next() {
		var g models.ChannelGroup
		if err := groupRows.Scan(&g.ID, &g.ServerID, &g.Name, &g.Position, &g.CreatedAt, &g.UpdatedAt); err != nil {
			h.log.Error("Failed to scan channel group", "error", err)
			continue
		}
		groups = append(groups, g)
	}
	if err := groupRows.Err(); err != nil {
		h.log.Error("Error iterating channel groups", "error", err)
		return nil, err
	}
	if groups == nil {
		groups = []models.ChannelGroup{}
	}
	return groups, nil
}

// CreateChannel creates a new channel in a server
// admitCreateChannelRequest runs CreateChannel's pre-transaction gates:
// PermManageChannels, the CV-CAN-010 foreign-group rejection (binding a new
// channel to another server's category would let the permission-sync cascade
// copy that server's category overrides in by group_id), and the
// E2EE-everywhere (#201) wrapped-keys requirement. On failure the HTTP
// response is written and false is returned.
func (h *Handler) admitCreateChannelRequest(c *gin.Context, req CreateChannelRequest, userID string) bool {
	hasPerm, err := h.resolver.HasPermission(c.Request.Context(), req.ServerID, userID, "", rbac.PermManageChannels)
	if err != nil {
		h.log.Error(logMsgFailedCheckPermissions, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		return false
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	viewPerm, ok := rbac.ViewPermissionForChannelType(req.Type)
	if !ok {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	viewPerms := []rbac.Permission{viewPerm}
	if req.Type == "voice" {
		viewPerms = append(viewPerms, rbac.PermViewTextChannels)
	}
	for _, viewPerm := range viewPerms {
		canView, err := h.resolver.HasPermission(c.Request.Context(), req.ServerID, userID, "", viewPerm)
		if err != nil {
			h.log.Error(logMsgFailedCheckPermissions, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
			return false
		}
		if !canView {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
			return false
		}
	}

	groupOK, groupErr := h.groupBelongsToServer(c.Request.Context(), req.GroupID, req.ServerID)
	if groupErr != nil {
		h.log.Error("Failed to validate channel group ownership", "error", groupErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		return false
	}
	if !groupOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgForeignGroup})
		return false
	}

	if len(req.WrappedKeys) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Encrypted channels require wrapped keys for all members"})
		return false
	}
	// #2843: presence of a map entry is not presence of key material. Only the
	// map length was checked, so `{"<uuid>": ""}` created a channel whose
	// channel_keys rows held empty strings — a channel nobody can decrypt,
	// indistinguishable at the schema level from a correctly wrapped one.
	for recipient, wrapped := range req.WrappedKeys {
		if strings.TrimSpace(wrapped) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Wrapped key must not be empty"})
			h.log.Warn("Rejected empty wrapped key", "recipient_user_id", recipient)
			return false
		}
	}
	return true
}

// bindStrictJSONBody consumes and validates one complete, bounded JSON document.
func bindStrictJSONBody(c *gin.Context, target any, maxBytes int64) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
	if err := c.ShouldBindBodyWithJSON(target); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": errMsgRequestBodyTooLarge})
			return false
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return false
	}
	body, ok := c.Get(gin.BodyBytesKey)
	bodyBytes, bodyIsBytes := body.([]byte)
	if !ok || !bodyIsBytes || !json.Valid(bodyBytes) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return false
	}
	return true
}

func (h *Handler) respondCreateChannelGuardError(c *gin.Context, guardErr error) {
	h.respondChannelGuardError(c, guardErr, errMsgFailedCreateChannel)
}

// respondChannelGuardError answers a credepoch.GuardTx failure: a stale or
// blocked credential epoch is a 401, and anything else is the calling route's
// own 500, failMsg.
func (h *Handler) respondChannelGuardError(c *gin.Context, guardErr error, failMsg string) {
	if errors.Is(guardErr, credepoch.ErrEpochMismatch) || errors.Is(guardErr, credepoch.ErrBlocked) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgAuthRequired})
		return
	}
	h.log.Error("credential-epoch guard read failed", "error", guardErr)
	c.JSON(http.StatusInternalServerError, gin.H{"error": failMsg})
}

type createChannelResult struct {
	channel                    models.Channel
	linkedTextChannel          *models.Channel
	initialDistributionPending bool
	linkedDistributionPending  bool
}

func (h *Handler) storeInitialChannelKeys(c *gin.Context, tx *sql.Tx, req CreateChannelRequest, channelID, userID string, linked bool) bool {
	recipients, err := h.initialKeyRecipients(c.Request.Context(), tx, req.ServerID, channelID)
	if err != nil {
		logMessage := "Failed to resolve initial key recipients"
		if linked {
			logMessage = "Failed to resolve linked-text initial key recipients"
		}
		h.log.Error(logMessage, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to resolve encryption key recipients"})
		return false
	}
	recipients[userID] = struct{}{}
	if err := h.storeWrappedKeys(c.Request.Context(), tx, channelID, req.WrappedKeys, req.WrappedKeyVersions, recipients); err != nil {
		if status, body, known := wrappedKeyVersionsResponse(err); known {
			c.JSON(status, body)
			return false
		}
		h.log.Error("Failed to store initial channel encryption keys",
			"failure_class", "initial_channel_key_store", "linked", linked, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStoreEncryptionKeys})
		return false
	}
	if err := ensureInitialCreatorKey(c.Request.Context(), tx, channelID, userID); err != nil {
		h.respondInitialCreatorKeyError(c, err)
		return false
	}
	return true
}

func (h *Handler) startCreatedChannelKeyDistributions(c *gin.Context, tx *sql.Tx, req CreateChannelRequest, channelID, userID string, linkedTextChannel *models.Channel) (initialPending, linkedPending, ok bool) {
	initialPending, err := h.startInitialKeyDistribution(c.Request.Context(), tx, req.ServerID, channelID, userID)
	if err != nil {
		h.log.Error("Failed to start initial channel key distribution", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		return false, false, false
	}
	if linkedTextChannel == nil {
		return initialPending, false, true
	}
	linkedPending, err = h.startInitialKeyDistribution(c.Request.Context(), tx, req.ServerID, linkedTextChannel.ID, userID)
	if err != nil {
		h.log.Error("Failed to start linked-text initial channel key distribution", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		return false, false, false
	}
	return initialPending, linkedPending, true
}

func (h *Handler) createChannelTx(c *gin.Context, tx *sql.Tx, req CreateChannelRequest, userID string, preflightMembers []string) (createChannelResult, bool) {
	var result createChannelResult
	if err := rbac.LockServerVisibilityCapture(c.Request.Context(), tx, req.ServerID); err != nil {
		h.log.Error("Failed to lock channel creation visibility", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		return result, false
	}
	if err := rbac.LockAuthorityPrincipalsTx(c.Request.Context(), tx, preflightMembers); err != nil {
		h.log.Error("Lock channel creation principals", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		return result, false
	}
	if guardErr := credepoch.GuardFamilyTx(c.Request.Context(), tx, userID, middleware.TokenCredentialEpoch(c)); guardErr != nil {
		h.respondCreateChannelGuardError(c, guardErr)
		return result, false
	}
	var lockedServerID string
	if err := tx.QueryRowContext(c.Request.Context(), `SELECT id FROM servers WHERE id = $1 FOR UPDATE`, req.ServerID).Scan(&lockedServerID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Server not found"})
		} else {
			h.log.Error("Failed to lock channel creation server", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		}
		return result, false
	}
	currentMembers, err := channelCreationMemberIDsTx(c.Request.Context(), tx, req.ServerID, userID)
	if err != nil || !sameChannelIDSet(preflightMembers, currentMembers) {
		if err != nil {
			h.log.Error("Re-read channel creation members", "error", err)
		}
		c.JSON(http.StatusConflict, gin.H{"error": "Server membership changed; retry channel creation"})
		return result, false
	}
	if !h.authorizeCreateChannelTx(c, tx, req, userID) {
		return result, false
	}
	// The visibility advisory lock serializes creators with server-wide authority
	// rewrites and with each other. Count under it so a voice channel's linked
	// text companion consumes its second slot atomically.
	var channelCount int
	if err := tx.QueryRowContext(c.Request.Context(),
		`SELECT COUNT(*) FROM channels WHERE server_id = $1`, req.ServerID,
	).Scan(&channelCount); err != nil {
		h.log.Error("Failed to count server channels", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		return result, false
	}
	needed := 1
	if req.Type == "voice" {
		needed = 2
	}
	if channelCount+needed > maxChannelsPerServer {
		c.JSON(http.StatusConflict, gin.H{"error": "Server channel limit reached"})
		return result, false
	}

	nextPos := h.computeNextPosition(tx, req.ServerID, req.GroupID)
	channelID := uuid.New().String()
	channel, err := h.insertChannel(tx, channelID, req, nextPos)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		return result, false
	}
	if !h.storeInitialChannelKeys(c, tx, req, channelID, userID, false) {
		return result, false
	}

	linkedTextChannel, err := h.maybeCreateLinkedTextChannel(c.Request.Context(), tx, req, channelID, nextPos)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create linked text channel"})
		return result, false
	}
	if linkedTextChannel != nil && !h.storeInitialChannelKeys(c, tx, req, linkedTextChannel.ID, userID, true) {
		return result, false
	}

	initialPending, linkedPending, ok := h.startCreatedChannelKeyDistributions(c, tx, req, channelID, userID, linkedTextChannel)
	if !ok {
		return result, false
	}
	if err := h.notifyNSFWRatioTx(c.Request.Context(), tx, req.ServerID); err != nil {
		h.log.Error("Failed to notify NSFW ratio on channel create", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		return result, false
	}
	result.channel = channel
	result.linkedTextChannel = linkedTextChannel
	result.initialDistributionPending = initialPending
	result.linkedDistributionPending = linkedPending
	return result, true
}

func channelCreationMemberIDsTx(ctx context.Context, tx *sql.Tx, serverID, creatorID string) (ids []string, returnErr error) {
	rows, err := tx.QueryContext(ctx, `SELECT user_id FROM server_members WHERE server_id = $1 ORDER BY user_id LIMIT 501`, serverID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			ids = nil
			returnErr = errors.Join(returnErr, fmt.Errorf("close channel creation members: %w", closeErr))
		}
	}()
	ids = make([]string, 0, maxChannelWrappedKeys)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) > maxChannelWrappedKeys {
		return nil, rbac.ErrChannelAuthorityChannelLimit
	}
	if !containsChannelUser(ids, creatorID) {
		ids = append(ids, creatorID)
		sort.Strings(ids)
	}
	return ids, nil
}

// authorizeCreateChannelTx repeats every preflight authority predicate after
// the parent fence and credential guard. The request-time checks only avoid
// needless work; this is the write authority.
func (h *Handler) authorizeCreateChannelTx(c *gin.Context, tx *sql.Tx, req CreateChannelRequest, userID string) bool {
	var lockedMember string
	if err := tx.QueryRowContext(c.Request.Context(),
		`SELECT user_id FROM server_members WHERE server_id = $1 AND user_id = $2 FOR SHARE`, req.ServerID, userID,
	).Scan(&lockedMember); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		} else {
			h.log.Error("Failed to lock channel creator membership", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		}
		return false
	}
	perms, err := h.resolver.ResolveServerPermissionsTx(c.Request.Context(), tx, req.ServerID, userID)
	if err != nil {
		if errors.Is(err, rbac.ErrNotMember) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		} else {
			h.log.Error("Failed to resolve channel creator permissions", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		}
		return false
	}
	if !perms.Has(rbac.PermManageChannels) || !rbac.CanViewChannel(perms, req.Type) || (req.Type == "voice" && !perms.Has(rbac.PermViewTextChannels)) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	if groupID := resolveGroupIDParam(req.GroupID); groupID != nil {
		var lockedGroup string
		if err := tx.QueryRowContext(c.Request.Context(),
			`SELECT id FROM channel_groups WHERE id = $1 AND server_id = $2 FOR KEY SHARE`, groupID, req.ServerID,
		).Scan(&lockedGroup); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				c.JSON(http.StatusBadRequest, gin.H{"error": errMsgForeignGroup})
			} else {
				h.log.Error("Failed to lock channel group", "error", err)
				c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
			}
			return false
		}
	}
	return true
}

func (h *Handler) finishCreateChannel(c *gin.Context, serverID, userID string, result createChannelResult) {
	h.log.Info("Channel created", "channel_id", result.channel.ID, "server_id", serverID, "user_id", userID)
	h.broadcastChannelCreated(serverID, result.channel, result.linkedTextChannel)
	if result.initialDistributionPending {
		h.notifyInitialKeyDistribution(userID, serverID, result.channel.ID)
	}
	if result.linkedDistributionPending {
		h.notifyInitialKeyDistribution(userID, serverID, result.linkedTextChannel.ID)
	}

	response := gin.H{"channel": result.channel}
	if result.linkedTextChannel != nil {
		response["linked_text_channel"] = result.linkedTextChannel
	}
	c.JSON(http.StatusCreated, response)
}

// CreateChannel creates a channel (plus a linked text channel for voice) and
// stores the E2EE-everywhere wrapped keys inside one epoch-guarded transaction.
func (h *Handler) CreateChannel(c *gin.Context) {
	userID := c.GetString("user_id")

	var req CreateChannelRequest
	if !bindStrictJSONBody(c, &req, maxChannelWrappedKeysRequestBytes) {
		return
	}
	if len(req.WrappedKeys) > maxChannelWrappedKeys || len(req.WrappedKeyVersions) > maxChannelWrappedKeys {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTooManyWrappedKeys})
		return
	}
	// The map check reads only the body, so answering it ahead of the
	// authorization checks discloses nothing about the server.
	wrappedKeys, wrappedKeyVersions, ok := h.admitWrappedKeyMaps(c, req.WrappedKeys, req.WrappedKeyVersions)
	if !ok {
		return
	}
	req.WrappedKeys, req.WrappedKeyVersions = wrappedKeys, wrappedKeyVersions

	if !h.admitCreateChannelRequest(c, req, userID) {
		return
	}
	memberIDs, err := h.channelCreationMemberIDs(c.Request.Context(), req.ServerID, userID)
	if err != nil {
		if errors.Is(err, rbac.ErrChannelAuthorityChannelLimit) {
			c.JSON(http.StatusConflict, gin.H{"error": "Server channel key recipients exceed 500"})
		} else {
			h.log.Error("Preflight channel creation members", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		}
		return
	}

	// Start transaction for channel + keys
	tx, err := h.db.Begin()
	if err != nil {
		h.log.Error("Failed to start transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		return
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && rbErr != sql.ErrTxDone {
			h.log.Error("Failed to rollback transaction", "error", rbErr)
		}
	}()

	// #2201: every key-material-coupled write stays inside this transaction,
	// behind the creator's credential-epoch guard.
	result, ok := h.createChannelTx(c, tx, req, userID, memberIDs)
	if !ok {
		return
	}

	if err := tx.Commit(); err != nil {
		h.log.Error("Failed to commit transaction", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateChannel})
		return
	}

	h.finishCreateChannel(c, req.ServerID, userID, result)
}

func (h *Handler) channelCreationMemberIDs(ctx context.Context, serverID, creatorID string) (ids []string, returnErr error) {
	rows, err := h.db.QueryContext(ctx, `SELECT user_id FROM server_members WHERE server_id = $1 ORDER BY user_id LIMIT 501`, serverID)
	if err != nil {
		return nil, fmt.Errorf("list channel creation members: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			ids = nil
			returnErr = errors.Join(returnErr, fmt.Errorf("close channel creation members: %w", closeErr))
		}
	}()
	ids = make([]string, 0, maxChannelWrappedKeys)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan channel creation member: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate channel creation members: %w", err)
	}
	if len(ids) > maxChannelWrappedKeys {
		return nil, rbac.ErrChannelAuthorityChannelLimit
	}
	if !containsChannelUser(ids, creatorID) {
		ids = append(ids, creatorID)
		sort.Strings(ids)
	}
	return ids, nil
}

func containsChannelUser(ids []string, wanted string) bool {
	for _, id := range ids {
		if id == wanted {
			return true
		}
	}
	return false
}

// computeNextPosition returns the next position for a channel within a group (or uncategorized).
func (h *Handler) computeNextPosition(tx *sql.Tx, serverID string, groupID *string) int {
	var maxPos int
	if groupID != nil {
		_ = tx.QueryRow(
			`SELECT COALESCE(MAX(position), -1) FROM channels WHERE server_id = $1 AND group_id = $2`,
			serverID, *groupID,
		).Scan(&maxPos)
	} else {
		_ = tx.QueryRow(
			`SELECT COALESCE(MAX(position), -1) FROM channels WHERE server_id = $1 AND group_id IS NULL`,
			serverID,
		).Scan(&maxPos)
	}
	return maxPos + 1
}

// insertChannel creates the primary channel row within a transaction.
func (h *Handler) insertChannel(tx *sql.Tx, channelID string, req CreateChannelRequest, position int) (models.Channel, error) {
	insertQuery := `
		INSERT INTO channels (id, server_id, name, type, is_nsfw, emoji, group_id, position, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), NOW())
		RETURNING created_at, updated_at
	`

	var channel models.Channel
	channel.ID = channelID
	channel.ServerID = req.ServerID
	channel.Name = req.Name
	channel.Type = req.Type
	channel.IsNSFW = req.IsNSFW
	channel.Emoji = req.Emoji
	channel.GroupID = req.GroupID
	channel.Position = position

	err := tx.QueryRow(insertQuery, channelID, req.ServerID, req.Name, req.Type, req.IsNSFW, req.Emoji, req.GroupID, position).Scan(
		&channel.CreatedAt,
		&channel.UpdatedAt,
	)
	if err != nil {
		h.log.Error("Failed to create channel", "error", err)
		return channel, err
	}
	return channel, nil
}

// storeWrappedKeys inserts a new channel's initial (version 1) wrapped keys for
// the supplied recipients that are current viewers, inside the creation
// transaction. It runs the #2420 recipient-freshness guard on the whole set in
// one statement (splitStaleChannelKeyTargetsTx, FOR SHARE in user_id order,
// serializing against a concurrent ReplaceMyKeys/RecoveryResetAccount): a
// recipient wrapped against a public-key version that is no longer current,
// or with no public key, is skipped and gets an idempotent self-heal request
// so the servicer re-wraps to the new key. Every wrap carries a version; the
// route has already refused a map without one.
func (h *Handler) storeWrappedKeys(ctx context.Context, tx *sql.Tx, channelID string, wrappedKeys map[string]string, wrappedKeyVersions map[string]int, recipients map[string]struct{}) error {
	eligible := make([]string, 0, len(wrappedKeys))
	for memberUserID := range wrappedKeys {
		if _, ok := recipients[memberUserID]; ok {
			eligible = append(eligible, memberUserID)
		}
	}
	slices.Sort(eligible)
	insert, stale, err := splitStaleChannelKeyTargetsTx(ctx, tx, eligible, wrappedKeyVersions)
	if err != nil {
		return err
	}
	if err := enqueueChannelKeyRequestsTx(ctx, tx, channelID, stale); err != nil {
		return fmt.Errorf("enqueue self-heal: %w", err)
	}
	// The channel is new, so no row can conflict.
	if _, err := insertWrappedChannelKeysTx(ctx, tx, channelID, 1, insert, wrappedKeys); err != nil {
		h.log.Error("Failed to store channel keys", "error", err)
		return err
	}
	return nil
}

// initialKeyRecipients returns the transaction's current channel viewers. It
// uses the same fresh permission query at creation and completion so hidden
// members neither receive nor block initial key distribution.
func (h *Handler) initialKeyRecipients(ctx context.Context, tx *sql.Tx, serverID, channelID string) (map[string]struct{}, error) {
	rows, err := tx.QueryContext(ctx, `SELECT user_id FROM server_members WHERE server_id = $1`, serverID)
	if err != nil {
		return nil, fmt.Errorf("list initial key candidates: %w", err)
	}
	defer h.closeRows(rows, "initial key candidates")
	candidates := make([]string, 0)
	for rows.Next() {
		var userID string
		if err := rows.Scan(&userID); err != nil {
			return nil, fmt.Errorf("scan initial key candidate: %w", err)
		}
		candidates = append(candidates, userID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate initial key candidates: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close initial key candidates: %w", err)
	}
	if h.resolver != nil {
		viewers, err := h.resolver.FilterVisibleUserIDsForChannelTx(ctx, tx, serverID, channelID, candidates)
		if err != nil {
			return nil, fmt.Errorf("filter initial key recipients: %w", err)
		}
		candidates = viewers
	}
	candidates, err = filterNSFWKeyRecipientsTx(ctx, tx, channelID, candidates)
	if err != nil {
		return nil, fmt.Errorf("filter initial nsfw key recipients: %w", err)
	}
	recipients := make(map[string]struct{}, len(candidates))
	for _, userID := range candidates {
		recipients[userID] = struct{}{}
	}
	return recipients, nil
}

func ensureInitialCreatorKey(ctx context.Context, tx *sql.Tx, channelID, creatorID string) error {
	var hasKey bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (
			SELECT 1 FROM channel_keys
			WHERE channel_id = $1 AND user_id = $2 AND key_version = 1
		)`, channelID, creatorID).Scan(&hasKey); err != nil {
		return fmt.Errorf("check creator initial key: %w", err)
	}
	if !hasKey {
		return errInitialCreatorKeyMissing
	}
	return nil
}

func (h *Handler) respondInitialCreatorKeyError(c *gin.Context, err error) {
	if errors.Is(err, errInitialCreatorKeyMissing) {
		c.JSON(http.StatusConflict, gin.H{"error": "Creator must provide a current encryption key"})
		return
	}
	h.log.Error("Failed to verify creator initial encryption key", "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedStoreEncryptionKeys})
}

// startInitialKeyDistribution records the creator as the only writer while an
// initial epoch-1 distribution is incomplete. It counts durable key rows, not
// caller-supplied wraps, because stale recipient wraps are intentionally skipped.
func (h *Handler) startInitialKeyDistribution(ctx context.Context, tx *sql.Tx, serverID, channelID, creatorID string) (bool, error) {
	recipients, err := h.initialKeyRecipients(ctx, tx, serverID, channelID)
	if err != nil {
		return false, err
	}
	recipientIDs := make([]string, 0, len(recipients))
	for userID := range recipients {
		recipientIDs = append(recipientIDs, userID)
	}
	var incomplete bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM unnest($2::uuid[]) AS recipient(user_id)
			WHERE NOT EXISTS (
				SELECT 1 FROM channel_keys key
				WHERE key.channel_id = $1
				  AND key.user_id = recipient.user_id
				  AND key.key_version = 1
			)
		)`, channelID, pq.Array(recipientIDs)).Scan(&incomplete); err != nil {
		return false, fmt.Errorf("check initial key recipients: %w", err)
	}
	if !incomplete {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO pending_key_requests (channel_id, user_id)
		SELECT $1, recipient.user_id
		FROM unnest($2::uuid[]) AS recipient(user_id)
		WHERE NOT EXISTS (
			SELECT 1 FROM channel_keys key
			WHERE key.channel_id = $1
			  AND key.user_id = recipient.user_id
			  AND key.key_version = 1
		)
		ON CONFLICT (channel_id, user_id) DO NOTHING
	`, channelID, pq.Array(recipientIDs)); err != nil {
		return false, fmt.Errorf("enqueue initial key recipients: %w", err)
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO channel_initial_key_distributions (channel_id, creator_id)
		 VALUES ($1, $2)`,
		channelID, creatorID,
	)
	if err != nil {
		return false, fmt.Errorf("record initial key distribution: %w", err)
	}
	return true, nil
}

func (h *Handler) notifyInitialKeyDistribution(creatorID, serverID, channelID string) {
	h.notifyKeyNeeded(creatorID, serverID, channelID)
}

func (h *Handler) notifyKeyNeeded(userID, serverID, channelID string) {
	if h.hub == nil {
		return
	}
	userUUID, err := uuid.Parse(userID)
	if err != nil {
		return
	}
	h.hub.BroadcastToUser(userUUID, websocket.OutgoingMessage{
		Type: "key_needed",
		Data: map[string]interface{}{
			"server_id":   serverID,
			"user_id":     userID,
			"channel_ids": []string{channelID},
		},
	})
}

// maybeCreateLinkedTextChannel creates a linked text channel for voice channels, or returns nil for other types.
func (h *Handler) maybeCreateLinkedTextChannel(ctx context.Context, tx *sql.Tx, req CreateChannelRequest, voiceChannelID string, nextPos int) (*models.Channel, error) {
	if req.Type != "voice" {
		return nil, nil
	}
	return h.createLinkedTextChannel(ctx, tx, req, voiceChannelID, nextPos+1)
}

// createLinkedTextChannel creates a linked text channel for a voice channel.
func (h *Handler) createLinkedTextChannel(_ context.Context, tx *sql.Tx, req CreateChannelRequest, voiceChannelID string, position int) (*models.Channel, error) {
	linkedTextID := uuid.New().String()
	linkedInsert := `
		INSERT INTO channels (id, server_id, name, type, is_nsfw, group_id, linked_voice_channel_id, position, created_at, updated_at)
		VALUES ($1, $2, $3, 'text', $4, $5, $6, $7, NOW(), NOW())
		RETURNING created_at, updated_at
	`
	var ltc models.Channel
	ltc.ID = linkedTextID
	ltc.ServerID = req.ServerID
	ltc.Name = req.Name
	ltc.Type = "text"
	ltc.IsNSFW = req.IsNSFW
	ltc.GroupID = req.GroupID
	ltc.LinkedVoiceChannelID = &voiceChannelID
	ltc.Position = position

	err := tx.QueryRow(linkedInsert, linkedTextID, req.ServerID, req.Name, req.IsNSFW, req.GroupID, voiceChannelID, position).Scan(
		&ltc.CreatedAt,
		&ltc.UpdatedAt,
	)
	if err != nil {
		h.log.Error("Failed to create linked text channel", "error", err)
		return nil, err
	}

	return &ltc, nil
}

// channelBroadcastTimeout bounds queue admission for detached channel-event
// broadcasts.
const channelBroadcastTimeout = 3 * time.Second

// broadcastChannelCreated sends channel_created events only to current viewers
// of each channel (voice and linked text filtered separately).
func (h *Handler) broadcastChannelCreated(serverID string, channel models.Channel, linkedTextChannel *models.Channel) {
	if h.hub == nil {
		return
	}
	serverUUID, err := uuid.Parse(serverID)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), channelBroadcastTimeout)
	defer cancel()

	h.sendChannelCreated(ctx, serverUUID, channel)
	if linkedTextChannel != nil {
		h.sendChannelCreated(ctx, serverUUID, *linkedTextChannel)
	}
}

func (h *Handler) sendChannelCreated(ctx context.Context, serverUUID uuid.UUID, ch models.Channel) {
	channelUUID, err := uuid.Parse(ch.ID)
	if err != nil {
		return
	}
	if !h.hub.BroadcastChannelEventToViewers(ctx, serverUUID, channelUUID, websocket.OutgoingMessage{
		Type: "channel_created",
		Data: map[string]interface{}{
			"channel": channelToMap(ch),
		},
	}) {
		h.log.Warn("channel_created broadcast not queued", "channel_id", ch.ID, "server_id", serverUUID.String())
	}
}

// channelToMap converts a Channel model to a map for broadcast payloads.
func channelToMap(ch models.Channel) map[string]interface{} {
	m := map[string]interface{}{
		"id":                          ch.ID,
		"server_id":                   ch.ServerID,
		"name":                        ch.Name,
		"type":                        ch.Type,
		"is_nsfw":                     ch.IsNSFW,
		"emoji":                       ch.Emoji,
		"group_id":                    ch.GroupID,
		"position":                    ch.Position,
		"expiration_window_seconds":   ch.ExpirationWindowSeconds,
		"expiration_updated_at":       ch.ExpirationUpdatedAt,
		"expiration_revision":         ch.ExpirationRevision,
		"expiration_backfill_pending": ch.ExpirationBackfillPending,
		"expiration_include_pinned":   ch.ExpirationIncludePinned,
		"created_at":                  ch.CreatedAt,
		"updated_at":                  ch.UpdatedAt,
	}
	if ch.LinkedVoiceChannelID != nil {
		m["linked_voice_channel_id"] = ch.LinkedVoiceChannelID
	}
	return m
}

// GetChannel returns a specific channel
func (h *Handler) GetChannel(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")

	// Validate channel ID
	if _, err := uuid.Parse(channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}

	// Get channel and check if user is a member of the server
	query := `
		SELECT c.id, c.server_id, c.name, c.type, c.is_nsfw, c.description, c.emoji, c.audio_quality_tier, c.group_id, c.linked_voice_channel_id, c.sync_permissions, c.position,
		       c.expiration_window_seconds, c.expiration_updated_at, c.expiration_revision, c.expiration_backfill_mode IS NOT NULL,
		       c.expiration_window_seconds IS NOT NULL AND c.expiration_include_pinned, c.created_at, c.updated_at
		FROM channels c
		INNER JOIN server_members sm ON c.server_id = sm.server_id
		WHERE c.id = $1 AND sm.user_id = $2
	`

	var channel models.Channel
	err := h.db.QueryRow(query, channelID, userID).Scan(
		&channel.ID,
		&channel.ServerID,
		&channel.Name,
		&channel.Type,
		&channel.IsNSFW,
		&channel.Description,
		&channel.Emoji,
		&channel.AudioQualityTier,
		&channel.GroupID,
		&channel.LinkedVoiceChannelID,
		&channel.SyncPermissions,
		&channel.Position,
		&channel.ExpirationWindowSeconds,
		&channel.ExpirationUpdatedAt,
		&channel.ExpirationRevision,
		&channel.ExpirationBackfillPending, &channel.ExpirationIncludePinned,
		&channel.CreatedAt,
		&channel.UpdatedAt,
	)

	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFoundOrDenied})
		return
	} else if err != nil {
		h.log.Error("Failed to fetch channel", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchChannel})
		return
	}

	// CV-CAN-001: server membership alone is insufficient — a member denied
	// channel visibility must not read hidden channel metadata by UUID. Require
	// the type-appropriate view permission (mirrors ListChannels' visibility);
	// deny with the same not-found response as a non-member to avoid an
	// existence oracle.
	viewPerm, viewable := rbac.ViewPermissionForChannelType(channel.Type)
	if !viewable {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFoundOrDenied})
		return
	}
	canView, permErr := h.resolver.HasPermission(c.Request.Context(), channel.ServerID, userID, channelID, viewPerm)
	if permErr != nil {
		h.log.Error("Failed to check channel view permission", "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchChannel})
		return
	}
	if !canView {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFoundOrDenied})
		return
	}

	c.JSON(http.StatusOK, gin.H{"channel": channel})
}

// validateUpdateChannelGroupOwnership verifies req's target group_id belongs to
// serverID (CV-CAN-011). On a lookup error or a foreign group it writes the HTTP
// error response and returns false.
func (h *Handler) validateUpdateChannelGroupOwnership(c *gin.Context, req UpdateChannelRequest, serverID string) bool {
	groupOK, groupErr := h.groupBelongsToServer(c.Request.Context(), req.GroupID, serverID)
	if groupErr != nil {
		h.log.Error("Failed to validate channel group ownership", "error", groupErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateChannel})
		return false
	}
	if !groupOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgForeignGroup})
		return false
	}
	return true
}

// UpdateChannel updates a channel's details
func (h *Handler) UpdateChannel(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")

	parsedChannelID, err := uuid.Parse(channelID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}
	channelID = parsedChannelID.String()

	var req UpdateChannelRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	normalizeUpdateChannelGroupID(&req)

	serverID, state, ok := h.admitUpdateChannel(c, userID, channelID, req)
	if !ok {
		return
	}

	if !h.validateUpdateChannelAudioTier(c, req, serverID) {
		return
	}

	channel, prior, err := h.executeChannelUpdate(c.Request.Context(), serverID, userID, middleware.TokenCredentialEpoch(c), channelID, req, state)
	if err != nil {
		h.writeUpdateChannelError(c, err)
		return
	}

	h.log.Info("Channel updated", "channel_id", channelID, "user_id", userID)
	h.auditChannelChange(c.Request.Context(), serverID, userID, channelID, "channel_updated",
		map[string]interface{}{"changed_fields": channelChangedFields(prior, channel)})
	h.broadcastChannelUpdated(channel)
	if channel.IsNSFW && !prior.IsNSFW {
		h.revalidateNSFWChannelSubscriptions(serverID, channelID)
		h.recheckNSFWVoiceChannel(serverID, channelID, prior.isVoice())
	}
	if prior.isVoice() && prior.IsNSFW != channel.IsNSFW {
		h.broadcastLinkedChannelNSFWUpdates(serverID, channelID)
	}
	c.JSON(http.StatusOK, gin.H{"channel": channel})
}

func (h *Handler) writeUpdateChannelError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, errChannelTypeChangeRefused):
		c.JSON(http.StatusBadRequest, gin.H{"error": "Channel type cannot be changed"})
	case errors.Is(err, errLinkedChannelNSFWManaged):
		c.JSON(http.StatusBadRequest, gin.H{"error": "Linked voice text channel NSFW setting is managed by its voice channel"})
	case errors.Is(err, errChannelDeletedDuringAuthorityRotation):
		c.JSON(http.StatusGone, gin.H{"error": "Channel was deleted during authority reconciliation"})
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFound})
	case errors.Is(err, credepoch.ErrEpochMismatch), errors.Is(err, credepoch.ErrBlocked):
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgAuthRequired})
	case errors.Is(err, rbac.ErrOverrideCopyExceedsActor):
		c.JSON(http.StatusForbidden, gin.H{"error": "Cannot grant permissions you do not have"})
	case errors.Is(err, errManageChannelsDenied), errors.Is(err, rbac.ErrNotMember):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
	case mfaenforce.IsGateError(err):
		// RS5 at channel scope, decided on the transaction.
		mfaenforce.WriteError(c, h.log, err, writeChannelNotFound)
	case errors.Is(err, rbac.ErrOverrideTargetLimit):
		collection.LimitError(c, "channel_overrides", rbac.OverrideTargetLimit)
	case errors.Is(err, rbac.ErrTemporaryChannelOverrideManaged):
		c.JSON(http.StatusConflict, gin.H{"error": "Temporary move access is system-managed"})
	case errors.Is(err, errChannelAuthoritySetChanged):
		c.JSON(http.StatusConflict, gin.H{"error": "Channel authority changed; retry"})
	default:
		h.log.Error(errMsgFailedUpdateChannel, "failure_class", "channel_update_failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateChannel})
	}
}

// channelChangedFields is the channel_updated audit's changed_fields: the
// sorted names of the fields whose value differs between prior, the row locked
// in the write transaction, and channel, the row the UPDATE returned. Names
// only, never values: the audit log is readable with View Audit Log alone, so a
// value would show a private channel's contents to a member who cannot see
// that channel. The type is not compared: it cannot change.
func channelChangedFields(prior channelAuthorityState, channel models.Channel) []string {
	changed := []string{}
	for field, same := range map[string]bool{
		"name":               prior.Name == channel.Name,
		"is_nsfw":            prior.IsNSFW == channel.IsNSFW,
		"emoji":              sameOptionalString(prior.Emoji, channel.Emoji),
		"audio_quality_tier": sameOptionalString(prior.AudioQualityTier, channel.AudioQualityTier),
		"group_id":           sameOptionalString(prior.GroupID, channel.GroupID),
	} {
		if !same {
			changed = append(changed, field)
		}
	}
	sort.Strings(changed)
	return changed
}

func sameOptionalString(left, right *string) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

// auditChannelChange writes a channel PATCH, DELETE or expiration audit row
// after a confirmed commit (#477), through the rbac audit writer, best-effort.
// authority is one of the rbac audit authorities: server when the actor's
// server-scope permissions hold Manage Channels or Administrator,
// channel_delegate when they do not, and unknown when they cannot be read,
// which is logged with its failure_class.
// ponytail: authority is read after the commit, so a demotion in between can
// label a server-authorized change channel_delegate; return the transaction's
// own decision from authorizeManageChannelsTx if the audit needs to be exact.
func (h *Handler) auditChannelChange(ctx context.Context, serverID, userID, channelID, action string, metadata map[string]interface{}) {
	if h.authority == nil {
		return
	}
	perms, err := h.resolver.GetEffectivePermissions(ctx, serverID, userID, "")
	switch {
	case err != nil:
		h.log.Warn("Failed to read channel audit authority", "failure_class", "channel_audit_authority_read",
			"action", action, "server_id", serverID, "channel_id", channelID, "error", err)
		metadata["authority"] = rbac.AuthorityUnknown
	case perms&(rbac.PermAdministrator|rbac.PermManageChannels) != 0:
		metadata["authority"] = rbac.AuthorityServer
	default:
		metadata["authority"] = rbac.AuthorityChannelDelegate
	}
	h.authority.AuditChannelChange(ctx, serverID, userID, channelID, action, metadata)
}

// normalizeUpdateChannelGroupID makes all UUID spellings accepted by the
// request validator use one value before they reach authority-set comparisons.
// A malformed value remains unchanged so validateUpdateChannelGroupOwnership
// preserves its established 400 response.
func normalizeUpdateChannelGroupID(req *UpdateChannelRequest) {
	if req.GroupID == nil || *req.GroupID == "" {
		return
	}
	groupID, err := uuid.Parse(*req.GroupID)
	if err != nil {
		return
	}
	canonicalGroupID := groupID.String()
	req.GroupID = &canonicalGroupID
}

// admitUpdateChannel is UpdateChannel's pooled admission: the channel's server
// and its unlocked authority state, then authorizeChannelUpdateTx's predicate
// on that unlocked read, then the group binding. The returned state is the
// preflight executeChannelUpdate starts from. The pool only refuses: RS5 at
// channel scope, on the pool, where the denial came from.
func (h *Handler) admitUpdateChannel(c *gin.Context, userID, channelID string, req UpdateChannelRequest) (string, channelAuthorityState, bool) {
	serverID, err := h.lookupChannelServerID(channelID)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFound})
		return "", channelAuthorityState{}, false
	}
	if err != nil {
		h.log.Error("Failed to look up channel server", "failure_class", "channel_server_lookup", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateChannel})
		return "", channelAuthorityState{}, false
	}
	ctx := c.Request.Context()
	state, err := h.channelAuthorityState(ctx, channelID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFound})
		return "", channelAuthorityState{}, false
	}
	if err != nil {
		h.log.Error("Failed to read channel authority state", "failure_class", "channel_authority_state_read", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateChannel})
		return "", channelAuthorityState{}, false
	}
	if err := h.refuseManageChannelsOnPool(ctx, serverID, userID, isServerScopedChannelUpdate(state, req), []string{channelID}); err != nil {
		if mfaenforce.IsGateError(err) {
			mfaenforce.WriteError(c, h.log, err, writeChannelNotFound)
		} else {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		}
		return "", channelAuthorityState{}, false
	}
	if !h.validateUpdateChannelGroupOwnership(c, req, serverID) {
		return "", channelAuthorityState{}, false
	}
	return serverID, state, true
}

func (h *Handler) validateUpdateChannelAudioTier(c *gin.Context, req UpdateChannelRequest, serverID string) bool {
	if req.AudioQualityTier == nil || *req.AudioQualityTier == "" {
		return true
	}
	if !validAudioQualityTiers[*req.AudioQualityTier] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid audio quality tier"})
		return false
	}
	if !entitlements.AudioTierAllowedForServer(*req.AudioQualityTier, h.serverTier(c.Request.Context(), serverID)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Audio quality tier exceeds this server's tier"})
		return false
	}
	return true
}

func (h *Handler) lookupChannelServerID(channelID string) (string, error) {
	var serverID string
	err := h.db.QueryRow(`SELECT server_id FROM channels WHERE id = $1`, channelID).Scan(&serverID)
	if err != nil && err != sql.ErrNoRows {
		h.log.Error("Failed to look up channel", "error", err)
	}
	return serverID, err
}

// groupBelongsToServer reports whether a channel's group_id is safe to set on a
// channel in serverID. A nil/empty group_id (uncategorized) is always allowed;
// otherwise the referenced channel_groups row MUST belong to the same server.
// This blocks binding or moving a channel under a category owned by ANOTHER
// server — the permission-sync cascade keys on group_id with no server
// predicate, so a cross-server binding would copy the foreign category's
// overrides into this channel (CV-CAN-010/011/012). Returns (false, nil) when
// the group is missing, malformed, or cross-server, (true, nil) when allowed,
// and a non-nil error only on a DB failure. The composite (group_id, server_id)
// FK added in migration 000082 is the structural backstop for this check.
func (h *Handler) groupBelongsToServer(ctx context.Context, groupID *string, serverID string) (bool, error) {
	if groupID == nil || *groupID == "" {
		return true, nil
	}
	// A malformed (non-UUID) group_id is a client input error, not a server
	// fault. Reject it as a bad binding (400 at the caller) instead of letting
	// the Postgres uuid cast fail the query and surface as a 500.
	if _, err := uuid.Parse(*groupID); err != nil {
		return false, nil //nolint:nilerr // malformed group_id is a client input error (400 at caller), not a server fault
	}
	// Match server ownership inside Postgres so both ids are compared as
	// canonical uuid values. Comparing the DB's canonical server_id against the
	// raw request string in Go would falsely reject an equivalent but
	// differently-cased serverID (e.g. uppercase from the client).
	var sameServer bool
	err := h.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM channel_groups WHERE id = $1 AND server_id = $2)`,
		*groupID, serverID,
	).Scan(&sameServer)
	if err != nil {
		return false, err
	}
	return sameServer, nil
}

func resolveGroupIDParam(groupID *string) interface{} {
	if groupID == nil {
		return nil
	}
	if *groupID == "" {
		return nil
	}
	return *groupID
}

type channelAuthorityState struct {
	GroupID         *string
	SyncPermissions bool
	Type            string
	// Name, Emoji and AudioQualityTier are read only by
	// lockChannelAuthorityStateTx, for the channel_updated audit.
	Name                 string
	IsNSFW               bool
	LinkedVoiceChannelID *string
	Emoji                *string
	AudioQualityTier     *string
}

// isVoice reports whether the stored channel type is voice.
func (s channelAuthorityState) isVoice() bool {
	return s.Type == "voice"
}

func sameOptionalGroupID(left, right *string) bool {
	return resolveGroupIDParam(left) == resolveGroupIDParam(right)
}

func (h *Handler) channelAuthorityState(ctx context.Context, channelID string) (channelAuthorityState, error) {
	var state channelAuthorityState
	err := h.db.QueryRowContext(ctx, `
		SELECT group_id, sync_permissions, type
		FROM channels WHERE id = $1`, channelID,
	).Scan(&state.GroupID, &state.SyncPermissions, &state.Type)
	if err != nil {
		return state, fmt.Errorf("read channel authority state: %w", err)
	}
	return state, nil
}

// executeChannelUpdate runs the update from state, admitUpdateChannel's
// unlocked preflight read of the channel. It returns the updated channel and
// the row as the write transaction locked it, before the UPDATE.
func (h *Handler) executeChannelUpdate(ctx context.Context, serverID, userID, tokenEpoch, channelID string, req UpdateChannelRequest, state channelAuthorityState) (models.Channel, channelAuthorityState, error) {
	// Any type change is refused, text<->bulletin included. Each write
	// transaction re-checks the type against its locked row, so a request
	// that raced past this read still gets the refusal and writes nothing.
	if state.Type != req.Type {
		return models.Channel{}, channelAuthorityState{}, errChannelTypeChangeRefused
	}
	if req.GroupID != nil {
		return h.moveSyncedChannel(ctx, serverID, userID, tokenEpoch, channelID, req, state)
	}
	return h.executeOrdinaryChannelUpdate(ctx, serverID, userID, tokenEpoch, channelID, req)
}

func (h *Handler) executeOrdinaryChannelUpdate(ctx context.Context, serverID, userID, tokenEpoch, channelID string, req UpdateChannelRequest) (models.Channel, channelAuthorityState, error) {
	if h.authority != nil && req.Type == "voice" && req.IsNSFW != nil && *req.IsNSFW {
		var (
			channel models.Channel
			locked  channelAuthorityState
		)
		plan, err := h.authority.RunChannelAuthorityMutation(ctx, serverID, []string{channelID},
			func(txCtx context.Context, tx *sql.Tx) error {
				var txErr error
				channel, locked, txErr = h.executeOrdinaryChannelUpdateTx(txCtx, tx, serverID, userID, tokenEpoch, channelID, req)
				return txErr
			}, userID,
		)
		if err != nil {
			return models.Channel{}, channelAuthorityState{}, err
		}
		h.authority.CompleteChannelAuthorityMutation(ctx, serverID, []string{channelID}, plan)
		return channel, locked, nil
	}

	var none channelAuthorityState
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return models.Channel{}, none, fmt.Errorf("begin channel update transaction: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			h.log.Error("Failed to rollback channel update transaction", "error", rollbackErr)
		}
	}()
	if err := rbac.LockServerVisibilityCapture(ctx, tx, serverID); err != nil {
		return models.Channel{}, none, err
	}
	channel, locked, err := h.executeOrdinaryChannelUpdateTx(ctx, tx, serverID, userID, tokenEpoch, channelID, req)
	if err != nil {
		return channel, none, err
	}
	if err := tx.Commit(); err != nil {
		return channel, none, fmt.Errorf("commit channel update transaction: %w", err)
	}
	return channel, locked, nil
}

func (h *Handler) executeOrdinaryChannelUpdateTx(ctx context.Context, tx *sql.Tx, serverID, userID, tokenEpoch, channelID string, req UpdateChannelRequest) (models.Channel, channelAuthorityState, error) {
	var channel models.Channel
	channel.ID = channelID
	channel.Name = req.Name
	channel.Type = req.Type
	var none channelAuthorityState

	if err := credepoch.GuardFamilyTx(ctx, tx, userID, tokenEpoch); err != nil {
		return channel, none, err
	}
	// The row is locked, with its type and group_id, before the permission
	// check that reads them (spec §7.2). The check still precedes the type
	// re-check here, as it did before the lock moved.
	locked, err := lockChannelAuthorityStateTx(ctx, tx, serverID, channelID)
	if err != nil {
		return channel, none, err
	}
	if err := h.authorizeChannelUpdateTx(ctx, tx, serverID, userID, channelID, locked, req); err != nil {
		return channel, none, err
	}
	if locked.Type != req.Type {
		return channel, none, errChannelTypeChangeRefused
	}

	nextNSFW, err := validateChannelNSFWUpdate(locked, req.IsNSFW)
	if err != nil {
		return channel, none, err
	}

	err = tx.QueryRowContext(ctx,
		`UPDATE channels
		SET name = $1, type = $2, is_nsfw = $3, emoji = $4, audio_quality_tier = $5, updated_at = NOW()
		WHERE id = $6 AND server_id = $7
		RETURNING server_id, is_nsfw, emoji, audio_quality_tier, group_id, linked_voice_channel_id, sync_permissions, position,
		          expiration_window_seconds, expiration_updated_at, expiration_revision, expiration_backfill_mode IS NOT NULL,
		          expiration_window_seconds IS NOT NULL AND expiration_include_pinned, created_at, updated_at`,
		req.Name, req.Type, nextNSFW, req.Emoji, req.AudioQualityTier, channelID, serverID,
	).Scan(
		&channel.ServerID, &channel.IsNSFW, &channel.Emoji, &channel.AudioQualityTier,
		&channel.GroupID, &channel.LinkedVoiceChannelID, &channel.SyncPermissions,
		&channel.Position, &channel.ExpirationWindowSeconds, &channel.ExpirationUpdatedAt,
		&channel.ExpirationRevision, &channel.ExpirationBackfillPending, &channel.ExpirationIncludePinned, &channel.CreatedAt, &channel.UpdatedAt,
	)
	if err != nil {
		if err != sql.ErrNoRows {
			h.log.Error(errMsgFailedUpdateChannel, "error", err)
		}
		return channel, none, err
	}
	if err := h.syncChannelNSFWUpdateTx(ctx, tx, serverID, channelID, locked, channel.IsNSFW); err != nil {
		return channel, none, err
	}
	return channel, locked, nil
}

// moveSyncedChannel changes a materialized category authority source. A synced
// child may never retain copied rows from its old parent: it either receives an
// exact copy from the destination category or becomes unsynced with no rows.
func (h *Handler) moveSyncedChannel(
	ctx context.Context,
	serverID, userID, tokenEpoch, channelID string,
	req UpdateChannelRequest,
	preflight channelAuthorityState,
) (models.Channel, channelAuthorityState, error) {
	var none channelAuthorityState
	if h.authority == nil {
		return models.Channel{}, none, errChannelAuthorityUnavailable
	}
	move := syncedChannelMoveRequest{
		serverID: serverID, userID: userID, tokenEpoch: tokenEpoch, channelID: channelID,
		update: req, preflight: preflight,
	}
	move.target = newSyncedChannelMoveTarget(move.preflight, move.channelID, move.update)
	for attempt := 0; attempt < 2; attempt++ {
		out, err := h.runSyncedChannelMoveAttempt(ctx, move)
		if errors.Is(err, errChannelAuthoritySetChanged) {
			state, stateErr := h.channelAuthorityState(ctx, channelID)
			if stateErr != nil {
				return models.Channel{}, none, stateErr
			}
			move.preflight = state
			move.target = newSyncedChannelMoveTarget(move.preflight, move.channelID, move.update)
			continue
		}
		if err != nil {
			if rbac.IsAmbiguousAuthorityCommit(err) {
				h.authority.FailClosedChannelAuthorityMutation(ctx, serverID, move.target.affectedIDs)
			}
			return models.Channel{}, none, err
		}
		if _, wasDeleted := authorityRotationDeletedChannelIDs(out.rotations)[channelID]; wasDeleted {
			return models.Channel{}, none, errChannelDeletedDuringAuthorityRotation
		}
		return out.channel, out.prior, nil
	}
	return models.Channel{}, none, errChannelAuthoritySetChanged
}

// syncedChannelMoveTarget is derived from the authoritative preflight and is
// rebuilt after a stale-capture retry. The same exact channel IDs must drive
// both ambiguous-commit recovery and confirmed post-commit revalidation.
type syncedChannelMoveTarget struct {
	groupID     *string
	affectedIDs []string
	voiceIDs    []string
}

type syncedChannelMoveRequest struct {
	serverID, userID, tokenEpoch, channelID string
	update                                  UpdateChannelRequest
	preflight                               channelAuthorityState
	target                                  syncedChannelMoveTarget
}

func newSyncedChannelMoveTarget(preflight channelAuthorityState, channelID string, req UpdateChannelRequest) syncedChannelMoveTarget {
	target := syncedChannelMoveTarget{groupID: preflight.GroupID, voiceIDs: []string{}}
	if req.GroupID != nil {
		target.groupID = req.GroupID
	}
	// Capture before a possible NSFW transition even if no permissions move.
	// The old NSFW flag can change between preflight and the locked update.
	if preflight.isVoice() && req.IsNSFW != nil && *req.IsNSFW {
		target.voiceIDs = []string{channelID}
	}
	if !preflight.SyncPermissions || sameOptionalGroupID(preflight.GroupID, target.groupID) {
		return target
	}
	target.affectedIDs = []string{channelID}
	if preflight.isVoice() {
		target.voiceIDs = []string{channelID}
	}
	return target
}

// syncedChannelMoveOutput is what one move attempt's transaction produced. Each
// attempt starts from a fresh value, so a retried attempt never carries the
// strips or rotations of a rolled-back one.
type syncedChannelMoveOutput struct {
	channel         models.Channel
	rotations       []keyrotation.Rotation
	deniedByChannel map[string][]string
	// strips is the bit-62 rows a sync move deleted (cause
	// synced_channel_move). They are audited with the acting user after a
	// confirmed commit only.
	strips     rbac.AdministratorOverrideStrips
	stripCause rbac.AdministratorStripCause
	// prior is the channel row as the transaction locked it, for the
	// channel_updated audit.
	prior channelAuthorityState
}

func (h *Handler) runSyncedChannelMoveAttempt(ctx context.Context, request syncedChannelMoveRequest) (syncedChannelMoveOutput, error) {
	out := syncedChannelMoveOutput{channel: models.Channel{ID: request.channelID, Name: request.update.Name, Type: request.update.Type}}
	plan, err := h.authority.RunChannelAuthorityMutation(ctx, request.serverID, request.target.voiceIDs,
		func(ctx context.Context, tx *sql.Tx) error {
			// The callback can run again on a retry inside the coordinator;
			// start each run from nothing.
			out = syncedChannelMoveOutput{channel: models.Channel{ID: request.channelID, Name: request.update.Name, Type: request.update.Type}}
			return h.moveSyncedChannelTx(ctx, tx, request, &out)
		}, request.userID,
	)
	if err != nil {
		if rbac.IsAmbiguousAuthorityCommit(err) {
			// No audit row for an unconfirmed commit; this line is the trace.
			h.authority.LogUnconfirmedAdministratorOverrideStrips(request.serverID, out.stripCause, out.strips)
		}
		return syncedChannelMoveOutput{}, err
	}
	h.authority.CompleteChannelAuthorityMutationWithRotations(ctx, request.serverID, request.target.affectedIDs, plan, out.rotations, out.deniedByChannel)
	h.authority.AnnounceChannelPermissionsUpdated(ctx, request.serverID, request.target.affectedIDs)
	h.authority.LogAdministratorOverrideStrips(ctx, request.serverID, request.userID, out.stripCause, out.strips, out.rotations)
	return out, nil
}

type syncedChannelMoveState struct {
	// syncMove is a synced channel moving to another category, or out of
	// every category: its rows are deleted and its new category is copied,
	// masked to its type.
	syncMove bool
	// deleted is the bit-62 rows a sync move's DELETE removed, collected just
	// before it (Phase 4 M4).
	deleted    rbac.AdministratorOverrideStrips
	candidates rbac.ChannelKeyCandidates
	// locked is the channel row as this transaction locked it.
	locked channelAuthorityState
	connectedBefore rbac.ConnectedChannelViewers
	// fenceIDs is the moved channel and, for a voice channel, its linked
	// chat, locked together: the set the key fence captures and revokes
	// (#467, D6).
	fenceIDs []string
}

func (h *Handler) moveSyncedChannelTx(ctx context.Context, tx *sql.Tx, request syncedChannelMoveRequest, out *syncedChannelMoveOutput) error {
	state, err := h.prepareSyncedChannelMoveTx(ctx, tx, request)
	if err != nil {
		return err
	}
	out.prior = state.locked
	if state.locked.LinkedVoiceChannelID != nil && request.update.IsNSFW != nil && *request.update.IsNSFW != state.locked.IsNSFW {
		return errLinkedChannelNSFWManaged
	}
	if err := updateSyncedChannelTx(ctx, tx, request, state.syncMove, state.locked.IsNSFW, &out.channel); err != nil {
		return err
	}
	if err := h.syncChannelNSFWUpdateTx(ctx, tx, request.serverID, request.channelID, state.locked, out.channel.IsNSFW); err != nil {
		return err
	}
	if !state.syncMove {
		return nil
	}
	out.stripCause = rbac.StripCauseSyncedChannelMove
	out.strips = state.deleted
	// A synced move out of every category (group_id now NULL) deleted the
	// rows and copies nothing.
	if out.channel.GroupID != nil {
		actorPerms, permErr := h.resolver.ResolveServerPermissionsTx(ctx, tx, request.serverID, request.userID)
		if permErr != nil {
			return permErr
		}
		if err := rbac.ReplaceCategoryOverridesForChannelsTx(ctx, tx, *out.channel.GroupID, []string{request.channelID}, actorPerms); err != nil {
			return err
		}
	}
	out.rotations, out.deniedByChannel, err = h.authority.RevokeDeniedChannelKeyCandidatesTx(
		ctx, tx, request.serverID, request.userID, state.fenceIDs, state.candidates,
	)
	if err != nil {
		return err
	}
	out.deniedByChannel, err = h.authority.MergeLostConnectedViewersTx(ctx, tx, request.serverID, state.connectedBefore, out.deniedByChannel)
	return err
}

func (h *Handler) prepareSyncedChannelMoveTx(ctx context.Context, tx *sql.Tx, request syncedChannelMoveRequest) (syncedChannelMoveState, error) {
	if err := credepoch.GuardFamilyTx(ctx, tx, request.userID, request.tokenEpoch); err != nil {
		return syncedChannelMoveState{}, err
	}
	if err := lockChannelGroupsTx(ctx, tx, request.serverID, moveChannelGroupIDs(request.preflight.GroupID, request.target.groupID)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return syncedChannelMoveState{}, errChannelAuthoritySetChanged
		}
		return syncedChannelMoveState{}, err
	}
	locked, err := lockChannelAuthorityStateTx(ctx, tx, request.serverID, request.channelID)
	if err != nil {
		return syncedChannelMoveState{}, err
	}
	// The type is re-checked against the locked row, so a type change can
	// never race past the preflight refusal in executeChannelUpdate.
	if locked.Type != request.update.Type {
		return syncedChannelMoveState{}, errChannelTypeChangeRefused
	}
	if locked.SyncPermissions != request.preflight.SyncPermissions || !sameOptionalGroupID(locked.GroupID, request.preflight.GroupID) {
		return syncedChannelMoveState{}, errChannelAuthoritySetChanged
	}
	if err := h.authorizeChannelUpdateTx(ctx, tx, request.serverID, request.userID, request.channelID, locked, request.update); err != nil {
		return syncedChannelMoveState{}, err
	}
	state := syncedChannelMoveState{
		syncMove: locked.SyncPermissions && !sameOptionalGroupID(locked.GroupID, request.target.groupID),
		locked:   locked,
	}
	if !state.syncMove {
		return state, nil
	}
	protected, err := rbac.HasTemporaryMoveGrantForChannelsTx(ctx, tx, []string{request.channelID})
	if err != nil {
		return syncedChannelMoveState{}, err
	}
	if protected {
		return syncedChannelMoveState{}, rbac.ErrTemporaryChannelOverrideManaged
	}
	if id := request.target.groupID; id != nil && *id != "" {
		if err := rbac.EnsureCategoryOverrideSyncCapacityTx(ctx, tx, *id); err != nil {
			return syncedChannelMoveState{}, err
		}
	}
	state.fenceIDs, err = rbac.LockLinkedChatsTx(ctx, tx, request.serverID, []string{request.channelID})
	if err != nil {
		return syncedChannelMoveState{}, err
	}
	state.candidates, err = rbac.CaptureChannelKeyCandidatesTx(ctx, tx, state.fenceIDs, maxChannelWrappedKeys)
	if err != nil {
		return syncedChannelMoveState{}, err
	}
	state.connectedBefore, err = h.authority.CaptureConnectedChannelViewersTx(ctx, tx, request.serverID, state.fenceIDs)
	if err != nil {
		return syncedChannelMoveState{}, err
	}
	// Every row goes together, so no bit-62 pair is split (I7); the category
	// copy in moveSyncedChannelTx rewrites them for the channel's type, and
	// the capture above records any VIEW the move removes (I3). The bit-62
	// rows are collected first, after the protected-row check above, for the
	// post-commit audit (Phase 4 M4).
	if state.deleted, err = rbac.CollectAdministratorOverrideRowsForDeleteTx(ctx, tx, []string{request.channelID}); err != nil {
		return syncedChannelMoveState{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM channel_permission_overrides WHERE channel_id = $1`, request.channelID); err != nil {
		return syncedChannelMoveState{}, fmt.Errorf("clear old synchronized channel overrides: %w", err)
	}
	return state, nil
}

func moveChannelGroupIDs(current, target *string) []string {
	ids := make([]string, 0, 2)
	if currentID := resolveGroupIDParam(current); currentID != nil {
		ids = append(ids, currentID.(string))
	}
	if targetID := resolveGroupIDParam(target); targetID != nil && (len(ids) == 0 || ids[0] != targetID.(string)) {
		ids = append(ids, targetID.(string))
	}
	sort.Strings(ids)
	return ids
}

func lockChannelAuthorityStateTx(ctx context.Context, tx *sql.Tx, serverID, channelID string) (channelAuthorityState, error) {
	var state channelAuthorityState
	err := tx.QueryRowContext(ctx, `
		SELECT group_id, sync_permissions, type, is_nsfw, linked_voice_channel_id, name, emoji, audio_quality_tier
		FROM channels WHERE id = $1 AND server_id = $2 FOR UPDATE`, channelID, serverID,
	).Scan(&state.GroupID, &state.SyncPermissions, &state.Type, &state.IsNSFW, &state.LinkedVoiceChannelID, &state.Name, &state.Emoji, &state.AudioQualityTier)
	if err != nil {
		return state, fmt.Errorf("lock channel authority state: %w", err)
	}
	return state, nil
}

// isServerScopedChannelUpdate reports whether an update needs server-scope
// Manage Channels on top of channel scope (spec §7.2): only a group move. A
// request that resends the current group_id is not one. A type change is
// refused with the PR 1 400 instead (D-P25), so it is not judged here.
func isServerScopedChannelUpdate(current channelAuthorityState, req UpdateChannelRequest) bool {
	return req.GroupID != nil && !sameOptionalGroupID(current.GroupID, req.GroupID)
}

// authorizeChannelUpdateTx is UpdateChannel's Manage Channels check on the
// locked row (spec §7.2, D-M1): channel-scope bit 3 for every change, and
// server-scope bit 3 as well for a group move, so a channel deny blocks a
// server manager too. RS5 is at channel scope, on tx.
func (h *Handler) authorizeChannelUpdateTx(
	ctx context.Context, tx *sql.Tx, serverID, userID, channelID string,
	locked channelAuthorityState, req UpdateChannelRequest,
) error {
	return h.authorizeManageChannelsTx(ctx, tx, serverID, userID, isServerScopedChannelUpdate(locked, req), []string{channelID})
}

// authorizeManageChannelsTx resolves Manage Channels on tx, bypassing the
// cache, on every channel in channelIDs, and at server scope as well when
// serverScoped. A denial is answered by manageChannelsRefusal on tx.
func (h *Handler) authorizeManageChannelsTx(ctx context.Context, tx *sql.Tx, serverID, userID string, serverScoped bool, channelIDs []string) error {
	serverPerms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, serverID, userID)
	if err != nil {
		return fmt.Errorf("resolve server-scope manage channels: %w", err)
	}
	for _, channelID := range channelIDs {
		channelPerms, err := h.resolver.ResolveChannelPermissionsTx(ctx, tx, serverID, userID, channelID)
		if err != nil {
			return fmt.Errorf("resolve channel-scope manage channels: %w", err)
		}
		if !holdsManageChannels(serverPerms, channelPerms, serverScoped) {
			return h.manageChannelsRefusal(ctx, tx, serverID, userID, channelID, serverPerms, serverScoped)
		}
	}
	return nil
}

// refuseManageChannelsOnPool is authorizeManageChannelsTx's predicate on the
// cached permissions, before any transaction. It only refuses: a read it
// cannot make returns nil and leaves the verdict to the transaction. A
// refusal is answered by manageChannelsRefusal on the pool, where it was
// decided.
func (h *Handler) refuseManageChannelsOnPool(ctx context.Context, serverID, userID string, serverScoped bool, channelIDs []string) error {
	serverPerms, ok := h.cachedPermissions(ctx, serverID, userID, "")
	if !ok {
		return nil
	}
	for _, channelID := range channelIDs {
		channelPerms, ok := h.cachedPermissions(ctx, serverID, userID, channelID)
		if !ok {
			return nil
		}
		if !holdsManageChannels(serverPerms, channelPerms, serverScoped) {
			err := h.manageChannelsRefusal(ctx, h.db, serverID, userID, channelID, serverPerms, serverScoped)
			if isRefusalReadFailure(err) {
				// Ruling 5: a refusal probe that cannot read only fails to
				// choose a refusal; the transaction decides and answers.
				return nil
			}
			return err
		}
	}
	return nil
}

// isRefusalReadFailure reports whether err is the 500 *stepup.Error a
// refusal probe returns when it cannot read.
func isRefusalReadFailure(err error) bool {
	var stepErr *stepup.Error
	return errors.As(err, &stepErr) && stepErr.Status == http.StatusInternalServerError
}

// cachedPermissions is a pooled pre-check's read of the cached, masked
// permissions. A non-member holds nothing, as in HasPermission. Any other
// failure is logged and reported as undecided (false).
func (h *Handler) cachedPermissions(ctx context.Context, serverID, userID, channelID string) (rbac.Permission, bool) {
	perms, err := h.resolver.GetEffectivePermissions(ctx, serverID, userID, channelID)
	if errors.Is(err, rbac.ErrNotMember) {
		return 0, true
	}
	if err != nil {
		h.log.Warn(logMsgFailedCheckPermissions, "failure_class", "manage_channels_precheck_read", "error", err)
		return 0, false
	}
	return perms, true
}

// holdsManageChannels is the Manage Channels predicate of UpdateChannel and
// DeleteChannel: channel-scope bit 3, plus server-scope bit 3 when
// serverScoped. Every test is bitwise on purpose. Permission.Has reads bit 62
// as every permission, so a legacy channel-override allow of bit 62, which
// folds into the channel value as a plain bit, would count as bit 3. The
// Administrator bypass is read at server scope instead, where bit 62 comes
// only from a role and the resolver applies no channel override, so the
// bypass does not change. The owner's value carries bit 3 itself.
func holdsManageChannels(serverPerms, channelPerms rbac.Permission, serverScoped bool) bool {
	if serverPerms&rbac.PermAdministrator != 0 {
		return true
	}
	if serverScoped && serverPerms&rbac.PermManageChannels == 0 {
		return false
	}
	return channelPerms&rbac.PermManageChannels != 0
}

// permissionQuerier is the pool or the caller's transaction, whichever a
// Manage Channels denial was decided on. *sql.DB and *sql.Tx both satisfy it.
type permissionQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// manageChannelsRefusal answers a denial holdsManageChannels made, on q, the
// querier it was decided on. It names enrollment only when an inline factor
// would lift every half that failed. A group move refused at server scope is
// judged at server scope first: a member whose bit 3 exists only on the
// channel cannot gain it there by enrolling, so they get the generic 403.
// The channel half is then channelManageChannelsDenial's. When the server
// half is judged, the channel half runs too whatever the server half answered,
// and the answer is chosen afterwards: the statements a refusal makes must not
// depend on whether the server enforces MFA (#1240 equal work).
func (h *Handler) manageChannelsRefusal(
	ctx context.Context, q permissionQuerier, serverID, userID, channelID string,
	serverPerms rbac.Permission, serverScoped bool,
) error {
	if serverScoped && serverPerms&rbac.PermManageChannels == 0 {
		serverErr := manageChannelsDenial(ctx, q, serverID, "", userID)
		channelErr := h.channelManageChannelsDenial(ctx, q, serverID, channelID, userID)
		if !isEnrollmentRefusal(serverErr) {
			return serverErr
		}
		return channelErr
	}
	return h.channelManageChannelsDenial(ctx, q, serverID, channelID, userID)
}

// isEnrollmentRefusal reports whether err is manageChannelsDenial's
// enrollment refusal, the 403 *stepup.Error. EnrollmentDenial's only other
// *stepup.Error is the 500 for a failed read.
func isEnrollmentRefusal(err error) bool {
	var stepErr *stepup.Error
	return errors.As(err, &stepErr) && stepErr.Status == http.StatusForbidden
}

// channelManageChannelsDenial is manageChannelsDenial at channelID's scope,
// limited to a denial that an inline factor would lift under
// holdsManageChannels' own rule. EnrollmentDenial reads raw bit 62 as every
// permission, so a legacy channel-override allow of bit 62 would otherwise
// earn the enrollment refusal, and the member would still get 403 after
// enrolling. A read failure is the 500 *stepup.Error, as EnrollmentDenial's.
func (h *Handler) channelManageChannelsDenial(ctx context.Context, q permissionQuerier, serverID, channelID, userID string) error {
	lifts, err := h.enrollmentCouldGrantManageChannels(ctx, q, serverID, channelID, userID)
	if err != nil {
		return stepup.VerificationFailed(fmt.Errorf("resolve manage channels enrollment: %w", err))
	}
	if !lifts {
		return errManageChannelsDenied
	}
	return manageChannelsDenial(ctx, q, serverID, channelID, userID)
}

// enrollmentCouldGrantManageChannels reports whether the actor would hold
// bit 3 on channelID under holdsManageChannels once the MFA mask is lifted:
// as the owner (whose raw value carries bit 3), through a role base that
// holds bit 62 (the Administrator bypass), or through a raw channel value
// that holds bit 3 without counting bit 62. raw is the stored state before
// the mask, from RawChannelPermissions, which reads no enrollment, so this
// probe issues the same statements whether or not the server enforces MFA.
// Raw-only is sound here because the probe only chooses between two refusals
// after the masked check has denied. It runs only on a denial.
func (h *Handler) enrollmentCouldGrantManageChannels(ctx context.Context, q permissionQuerier, serverID, channelID, userID string) (bool, error) {
	raw, err := h.resolver.RawChannelPermissions(ctx, q, serverID, userID, channelID)
	if errors.Is(err, rbac.ErrNotMember) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if (raw&^rbac.PermAdministrator)&rbac.PermManageChannels != 0 {
		return true, nil
	}
	if raw&rbac.PermAdministrator == 0 {
		return false, nil
	}
	base, err := rbac.RawRolePermissions(ctx, q, serverID, userID)
	if err != nil {
		return false, err
	}
	return base&rbac.PermAdministrator != 0, nil
}

func updateSyncedChannelTx(ctx context.Context, tx *sql.Tx, request syncedChannelMoveRequest, syncMove, priorIsNSFW bool, channel *models.Channel) error {
	nextNSFW := resolveNextNSFW(priorIsNSFW, request.update.IsNSFW)
	if request.update.GroupID != nil && resolveGroupIDParam(request.target.groupID) == nil && syncMove {
		return tx.QueryRowContext(ctx, `
			UPDATE channels SET name = $1, type = $2, is_nsfw = $3, emoji = $4, audio_quality_tier = $5, group_id = NULL,
				sync_permissions = FALSE, updated_at = NOW()
			WHERE id = $6 AND server_id = $7
			RETURNING server_id, is_nsfw, emoji, audio_quality_tier, group_id, linked_voice_channel_id, sync_permissions, position,
			          expiration_window_seconds, expiration_updated_at, expiration_revision, expiration_backfill_mode IS NOT NULL,
		          expiration_window_seconds IS NOT NULL AND expiration_include_pinned, created_at, updated_at`,
			request.update.Name, request.update.Type, nextNSFW, request.update.Emoji, request.update.AudioQualityTier, request.channelID, request.serverID,
		).Scan(&channel.ServerID, &channel.IsNSFW, &channel.Emoji, &channel.AudioQualityTier, &channel.GroupID,
			&channel.LinkedVoiceChannelID, &channel.SyncPermissions, &channel.Position, &channel.ExpirationWindowSeconds,
			&channel.ExpirationUpdatedAt, &channel.ExpirationRevision, &channel.ExpirationBackfillPending, &channel.ExpirationIncludePinned, &channel.CreatedAt, &channel.UpdatedAt)
	}
	return tx.QueryRowContext(ctx, `
		UPDATE channels SET name = $1, type = $2, is_nsfw = $3, emoji = $4, audio_quality_tier = $5, group_id = $6, updated_at = NOW()
		WHERE id = $7 AND server_id = $8
		RETURNING server_id, is_nsfw, emoji, audio_quality_tier, group_id, linked_voice_channel_id, sync_permissions, position,
		          expiration_window_seconds, expiration_updated_at, expiration_revision, expiration_backfill_mode IS NOT NULL,
		          expiration_window_seconds IS NOT NULL AND expiration_include_pinned, created_at, updated_at`,
		request.update.Name, request.update.Type, nextNSFW, request.update.Emoji, request.update.AudioQualityTier, resolveGroupIDParam(request.target.groupID), request.channelID, request.serverID,
	).Scan(&channel.ServerID, &channel.IsNSFW, &channel.Emoji, &channel.AudioQualityTier, &channel.GroupID,
		&channel.LinkedVoiceChannelID, &channel.SyncPermissions, &channel.Position, &channel.ExpirationWindowSeconds,
		&channel.ExpirationUpdatedAt, &channel.ExpirationRevision, &channel.ExpirationBackfillPending, &channel.ExpirationIncludePinned, &channel.CreatedAt, &channel.UpdatedAt)
}

func (h *Handler) broadcastChannelUpdated(channel models.Channel) {
	if h.hub == nil {
		return
	}
	serverUUID, err := uuid.Parse(channel.ServerID)
	if err != nil {
		return
	}
	channelUUID, err := uuid.Parse(channel.ID)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), channelBroadcastTimeout)
	defer cancel()
	if !h.hub.BroadcastChannelEventToViewers(ctx, serverUUID, channelUUID, websocket.OutgoingMessage{
		Type: "channel_updated",
		Data: map[string]interface{}{
			"channel_id":         channel.ID,
			"server_id":          channel.ServerID,
			"name":               channel.Name,
			"type":               channel.Type,
			"is_nsfw":            channel.IsNSFW,
			"emoji":              channel.Emoji,
			"audio_quality_tier": channel.AudioQualityTier,
			"group_id":           channel.GroupID,
		},
	}) {
		h.log.Warn("channel_updated broadcast not queued", "channel_id", channel.ID, "server_id", channel.ServerID)
	}
}

// DeleteChannel deletes a channel. The actor needs Manage Channels on it and
// on every linked text channel its row cascades to.
func (h *Handler) DeleteChannel(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")

	// Validate channel ID
	if _, err := uuid.Parse(channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}
	// DeleteChannel bound no body before #3454, so the gate's confirmation
	// arrives through the optional step-up reader (A-6): an empty body is no
	// code. Only mfa_code is read; a D1 gate never accepts a step_up_token.
	stepUp, e := stepup.ReadOptionalStepUp(c)
	if e != nil {
		e.Write(c)
		return
	}

	// Get channel's server ID
	var serverID string
	err := h.db.QueryRow(`SELECT server_id FROM channels WHERE id = $1`, channelID).Scan(&serverID)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFound})
		return
	} else if err != nil {
		h.log.Error("Failed to look up channel", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteChannel})
		return
	}

	// Manage Channels at channel scope on the channel and on every linked
	// text channel its DELETE cascades to, from unlocked reads. RS5 at the
	// denied channel's scope, on the pool, where the denial came from: no
	// transaction is open.
	ctx := c.Request.Context()
	if err := h.refuseManageChannelsOnPool(ctx, serverID, userID, false, h.deleteChannelScopeOnPool(ctx, channelID)); err != nil {
		h.respondDeleteChannelError(c, serverID, channelID, err)
		return
	}

	if h.authority == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteChannel})
		return
	}
	var preflightVoice bool
	if err := h.db.QueryRowContext(ctx, `SELECT type = 'voice' FROM channels WHERE id = $1`, channelID).Scan(&preflightVoice); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFound})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteChannel})
		}
		return
	}
	voiceIDs := []string{}
	if preflightVoice {
		voiceIDs = []string{channelID}
	}
	confirm, ok := h.chargeChannelGate(c, serverID, userID, stepUp.MFACode, true)
	if !ok {
		return
	}
	tokenEpoch := middleware.TokenCredentialEpoch(c)
	var outcome mfaenforce.Outcome
	var deleted deletedChannel
	in := deleteChannelInput{
		serverID: serverID, userID: userID, tokenEpoch: tokenEpoch, channelID: channelID,
		preflightVoice: preflightVoice, confirm: confirm,
	}
	plan, err := h.authority.RunChannelAuthorityMutation(ctx, serverID, voiceIDs,
		func(ctx context.Context, tx *sql.Tx) error {
			var writeErr error
			outcome, writeErr = h.deleteChannelTx(ctx, tx, in, &deleted)
			return writeErr
		}, userID,
	)
	if err != nil {
		h.refundChannelGateIfBusy(ctx, err, confirm) // the transaction has ended
		h.respondDeleteChannelError(c, serverID, channelID, err)
		return
	}
	h.settleChannelGate(ctx, outcome, confirm, userID)
	h.authority.CompleteChannelAuthorityMutation(ctx, serverID, []string{channelID}, plan)

	h.log.Info("Channel deleted", "channel_id", channelID, "user_id", userID)
	h.auditChannelChange(ctx, serverID, userID, channelID, "channel_deleted",
		map[string]interface{}{"cascaded_channel_ids": deleted.cascadedChannelIDs})

	h.broadcastChannelDeleted(serverID, channelID, deleted.viewerIDs)

	c.JSON(http.StatusOK, gin.H{"message": "Channel deleted successfully"})
}

// respondDeleteChannelError answers a refused or failed deletion. An
// ambiguous commit is failed closed first, whatever is answered. Then the
// route's own sentinels, then the gate's refusals (#3454), then the route's
// own 500.
func (h *Handler) respondDeleteChannelError(c *gin.Context, serverID, channelID string, err error) {
	if rbac.IsAmbiguousAuthorityCommit(err) {
		h.authority.FailClosedChannelAuthorityMutation(c.Request.Context(), serverID, []string{channelID})
	}
	switch {
	case errors.Is(err, errChannelAuthoritySetChanged):
		c.JSON(http.StatusConflict, gin.H{"error": errChannelAuthorityRetry})
	case errors.Is(err, credepoch.ErrEpochMismatch) || errors.Is(err, credepoch.ErrBlocked):
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgAuthRequired})
	case errors.Is(err, rbac.ErrNotMember) || errors.Is(err, errManageChannelsDenied):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
	case mfaenforce.IsGateError(err):
		mfaenforce.WriteError(c, h.log, err, writeDeleteChannelServerGone)
	default:
		h.log.Error("Failed to delete channel", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteChannel})
	}
}

func (h *Handler) broadcastChannelDeleted(serverID, channelID string, viewerIDs []string) {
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
	viewers := parseViewerUUIDs(viewerIDs)
	if len(viewers) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), channelBroadcastTimeout)
	defer cancel()
	if !h.hub.BroadcastChannelEventToSnapshot(ctx, serverUUID, channelUUID, viewers, websocket.OutgoingMessage{
		Type: "channel_deleted",
		Data: map[string]interface{}{"channel_id": channelID, "server_id": serverID},
	}) {
		h.log.Warn("channel_deleted broadcast not queued", "channel_id", channelID, "server_id", serverID)
	}
}

func parseViewerUUIDs(viewerIDs []string) []uuid.UUID {
	if len(viewerIDs) == 0 {
		return nil
	}
	out := make([]uuid.UUID, 0, len(viewerIDs))
	for _, raw := range viewerIDs {
		id, err := uuid.Parse(raw)
		if err == nil && id != uuid.Nil {
			out = append(out, id)
		}
	}
	return out
}

// deleteChannelInput is DeleteChannel's request scalars, bundled so
// deleteChannelTx stays under the parameter ceiling: the route's identifiers,
// the token's credential epoch, whether the preflight saw a voice channel (the
// locked re-read must agree), and the gate's confirmation.
type deleteChannelInput struct {
	serverID, userID, tokenEpoch, channelID string
	preflightVoice                          bool
	confirm                                 channelGateConfirm
}

// deletedChannel is what deleteChannelTx read under lock for the
// channel_deleted audit: the linked text channels its DELETE cascaded to, in
// id order. IDs only, like every channel-targeted audit row.
type deletedChannel struct {
	cascadedChannelIDs []string
	viewerIDs          []string
}

// deleteChannelTx is DeleteChannel's write inside withAuthorityCapture, which
// has already taken the advisory lock, the actor's users row FOR NO KEY UPDATE
// and the servers row FOR UPDATE. The dangerous-action gate (#3454 A-7) goes
// right after GuardTx and re-takes both rows at the strength the capture
// holds, so it adds no lock edge; the channel lock, the lock on its linked
// text channels, the membership read and the channel-scope ManageChannels
// check (I7) follow, then Require, then the DELETE.
//
// I-RETRY: RunChannelAuthorityMutation runs this exactly once and never
// retries. errChannelAuthoritySetChanged is the route's terminal 409, and
// every return of it below precedes Require, so nothing after the gate starts
// verifying may return it. A rollback restores any factor Require spent
// (A-1), so a client's own retry after a 409 re-verifies rather than finding
// its code consumed.
func (h *Handler) deleteChannelTx(ctx context.Context, tx *sql.Tx, in deleteChannelInput, deleted *deletedChannel) (mfaenforce.Outcome, error) {
	if err := credepoch.GuardFamilyTx(ctx, tx, in.userID, in.tokenEpoch); err != nil {
		return mfaenforce.Unconfirmed, err
	}
	g, err := mfaenforce.LockGateTx(ctx, tx, in.serverID, in.userID,
		stepup.LockForNoKeyUpdate, mfaenforce.ServerForUpdate, in.tokenEpoch)
	if err != nil {
		return mfaenforce.Unconfirmed, err
	}
	var lockedServerID string
	var lockedVoice bool
	if err := tx.QueryRowContext(ctx, `SELECT server_id, type = 'voice' FROM channels WHERE id = $1 FOR UPDATE`, in.channelID).Scan(&lockedServerID, &lockedVoice); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return mfaenforce.Unconfirmed, errChannelAuthoritySetChanged
		}
		return mfaenforce.Unconfirmed, err
	}
	if lockedServerID != in.serverID || lockedVoice != in.preflightVoice {
		return mfaenforce.Unconfirmed, errChannelAuthoritySetChanged
	}
	linked, err := lockLinkedTextChannelsTx(ctx, tx, in.channelID)
	if err != nil {
		return mfaenforce.Unconfirmed, err
	}
	if err := h.authorizeDeleteChannelTx(ctx, tx, in.serverID, in.userID, append([]string{in.channelID}, linked...)); err != nil {
		return mfaenforce.Unconfirmed, err
	}
	outcome, err := h.requireChannelGate(ctx, tx, g, in.userID, stepup.PurposeChannelDelete, in.confirm, true)
	if err != nil {
		return mfaenforce.Unconfirmed, err
	}
	viewerIDs, err := channelperm.AllViewers(ctx, tx, in.serverID, in.channelID)
	if err != nil {
		return mfaenforce.Unconfirmed, fmt.Errorf("snapshot channel viewers before delete: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM channels WHERE id = $1 AND server_id = $2`, in.channelID, in.serverID); err != nil {
		return mfaenforce.Unconfirmed, fmt.Errorf("delete channel: %w", err)
	}
	if err := h.notifyNSFWRatioTx(ctx, tx, in.serverID); err != nil {
		return mfaenforce.Unconfirmed, err
	}
	*deleted = deletedChannel{cascadedChannelIDs: append([]string{}, linked...), viewerIDs: viewerIDs}
	return outcome, nil
}

// authorizeDeleteChannelTx is DeleteChannel's ManageChannels check under the
// capture's locks, at channel scope on every channel the DELETE removes (the
// channel, then the linked text channels it cascades to), like the pooled
// check it re-verifies. A member who lost the bit since that check gets
// manageChannelsDenial on tx at the denied channel's scope.
func (h *Handler) authorizeDeleteChannelTx(ctx context.Context, tx *sql.Tx, serverID, userID string, channelIDs []string) error {
	if err := tx.QueryRowContext(ctx, `SELECT user_id FROM server_members WHERE server_id = $1 AND user_id = $2 FOR SHARE`, serverID, userID).Scan(new(string)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return rbac.ErrNotMember
		}
		return err
	}
	return h.authorizeManageChannelsTx(ctx, tx, serverID, userID, false, channelIDs)
}

// linkedTextChannelsQuery lists the channels a DELETE of $1 cascades to
// through linked_voice_channel_id (migration 000023). The cascade follows the
// column whatever the parent's type, so it is not filtered by type. The lock
// uses the one channel lock order (#467, D16); every row it locks is a chat,
// so that is id order.
const (
	linkedTextChannelsQuery       = `SELECT id FROM channels WHERE linked_voice_channel_id = $1 ORDER BY id`
	lockLinkedTextChannelsTxQuery = `SELECT id FROM channels WHERE linked_voice_channel_id = $1 ORDER BY (linked_voice_channel_id IS NOT NULL), id FOR UPDATE`
)

// deleteChannelScopeOnPool is channelID and, from an unlocked read, every
// linked text channel its DELETE cascades to. A failed read leaves the
// children out: the pool only refuses, and deleteChannelTx reads them again
// under lock.
func (h *Handler) deleteChannelScopeOnPool(ctx context.Context, channelID string) []string {
	var linked []string
	rows, err := h.db.QueryContext(ctx, linkedTextChannelsQuery, channelID)
	if err == nil {
		linked, err = scanChannelIDs(rows, "linked text channels")
	}
	if err != nil {
		h.log.Warn("Failed to read linked text channels", "failure_class", "delete_channel_linked_read", "error", err)
	}
	return append([]string{channelID}, linked...)
}

// lockLinkedTextChannelsTx locks FOR UPDATE, in id order, every linked text
// channel the DELETE of channelID cascades to. The caller has already locked
// channelID itself, so the order is the voice row, then its children.
func lockLinkedTextChannelsTx(ctx context.Context, tx *sql.Tx, channelID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, lockLinkedTextChannelsTxQuery, channelID)
	if err != nil {
		return nil, fmt.Errorf("lock linked text channels: %w", err)
	}
	return scanChannelIDs(rows, "linked text channels")
}

// scanChannelIDs reads a one-column channel id result and closes rows. It
// reuses the key-distribution scan, which reads any one-column id result.
func scanChannelIDs(rows *sql.Rows, what string) ([]string, error) {
	return scanKeyDistributionUserIDs(rows, what)
}

// GetUnreadCounts returns per-channel unread message counts for the channels the
// caller can view in a server.
func (h *Handler) GetUnreadCounts(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	// Verify membership
	var isMember bool
	err := h.db.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		serverID, userID,
	).Scan(&isMember)
	if err != nil {
		h.log.Error(errMsgFailedCheckMembership, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchUnreadCounts})
		return
	}
	if !isMember {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMemberOfServer})
		return
	}

	// CV-CAN-002: unread counts disclose message activity, so require history
	// access as well as visibility.
	readableIDs, visErr := h.resolver.GetReadableChannelIDs(c.Request.Context(), serverID, userID)
	if visErr != nil {
		h.log.Error(errMsgFailedResolveVisible, "error", visErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchUnreadCounts})
		return
	}

	type unreadEntry struct {
		ChannelID   string `json:"channel_id"`
		UnreadCount int    `json:"unread_count"`
	}
	unreads := []unreadEntry{}
	if len(readableIDs) == 0 {
		c.JSON(http.StatusOK, gin.H{"unreads": unreads})
		return
	}
	canNSFW, nsfwErr := age.CanAccessNSFW(c.Request.Context(), h.db, userID)
	if nsfwErr != nil {
		h.log.Error("Failed to verify NSFW access for unread counts", "error", nsfwErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchUnreadCounts})
		return
	}

	// For each readable channel in the server, count messages newer than
	// last_read_at. If no read state exists, fall back to the user's join date so
	// pre-existing messages are not counted as unread for first-time members.
	// Uses JOINs instead of correlated subqueries for better query planning.
	//
	// CV-CAN-002: scope aggregation to readable channels in SQL, so a member
	// cannot query message activity from history-denied channels.
	query := `
		SELECT ch.id,
			COUNT(m.id)::int AS unread_count
		FROM channels ch
		CROSS JOIN (
			SELECT joined_at FROM server_members WHERE server_id = $1 AND user_id = $2
		) sm
		LEFT JOIN channel_read_states crs
			ON crs.channel_id = ch.id AND crs.user_id = $2
		LEFT JOIN messages m
			ON m.channel_id = ch.id
			AND m.user_id != $2
			AND m.created_at > COALESCE(crs.last_read_at, sm.joined_at)
			AND erasure_history_can_read('channel', m.id, $2)
		WHERE ch.server_id = $1
		  AND ch.id = ANY($3::uuid[])
		  AND ($4::boolean OR NOT ch.is_nsfw)
		GROUP BY ch.id
	`

	rows, err := h.db.Query(query, serverID, userID, pq.Array(readableIDs), canNSFW)
	if err != nil {
		h.log.Error("Failed to query unread counts", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchUnreadCounts})
		return
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			h.log.Warn("Failed to close unread count rows", "error", closeErr)
		}
	}()

	for rows.Next() {
		var entry unreadEntry
		if err := rows.Scan(&entry.ChannelID, &entry.UnreadCount); err != nil {
			h.log.Error("Failed to scan unread count", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchUnreadCounts})
			return
		}
		unreads = append(unreads, entry)
	}
	if err := rows.Err(); err != nil {
		h.log.Error("Error iterating unread counts", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchUnreadCounts})
		return
	}

	c.JSON(http.StatusOK, gin.H{"unreads": unreads})
}

type channelUnread struct {
	ChannelID   string `json:"channel_id"`
	ServerID    string `json:"server_id"`
	UnreadCount int    `json:"unread_count"`
}

// GetServerUnreadStatus returns unread channel counts and their derived server IDs.
func (h *Handler) GetServerUnreadStatus(c *gin.Context) {
	userID := c.GetString("user_id")

	// An unread count is message-activity disclosure, so visibility alone is not
	// enough: the caller also needs history access.
	readableIDs, visErr := h.resolver.GetAllReadableChannelIDs(c.Request.Context(), userID)
	if visErr != nil {
		h.log.Error(errMsgFailedResolveVisible, "error", visErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchServerUnread})
		return
	}
	if len(readableIDs) == 0 {
		c.JSON(http.StatusOK, gin.H{"server_ids": []string{}, "channels": []channelUnread{}})
		return
	}
	canNSFW, nsfwErr := age.CanAccessNSFW(c.Request.Context(), h.db, userID)
	if nsfwErr != nil {
		h.log.Error("Failed to verify NSFW access for server unread status", "error", nsfwErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchServerUnread})
		return
	}

	// Group per channel so clients can apply their own mute resolution while the
	// server_ids projection stays derived from exactly the same rows.
	query := `
		SELECT ch.id, ch.server_id, COUNT(*) AS unread_count
		FROM channels ch
		INNER JOIN server_members sm
			ON ch.server_id = sm.server_id AND sm.user_id = $1
		LEFT JOIN channel_read_states crs
			ON crs.channel_id = ch.id AND crs.user_id = $1
		INNER JOIN messages m
			ON m.channel_id = ch.id
			AND m.user_id != $1
			AND m.created_at > COALESCE(crs.last_read_at, sm.joined_at)
			AND erasure_history_can_read('channel', m.id, $1)
		WHERE ch.id = ANY($2::uuid[])
		  AND ($3::boolean OR NOT ch.is_nsfw)
		GROUP BY ch.id, ch.server_id
	`

	rows, err := h.db.Query(query, userID, pq.Array(readableIDs), canNSFW)
	if err != nil {
		h.log.Error("Failed to query server unread status", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchServerUnread})
		return
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			h.log.Warn("Failed to close server unread status rows", "error", closeErr)
		}
	}()

	channels := []channelUnread{}
	seenServers := map[string]struct{}{}
	serverIDs := []string{}
	for rows.Next() {
		var row channelUnread
		if err := rows.Scan(&row.ChannelID, &row.ServerID, &row.UnreadCount); err != nil {
			h.log.Error("Failed to scan channel unread row", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchServerUnread})
			return
		}
		channels = append(channels, row)
		if _, ok := seenServers[row.ServerID]; !ok {
			seenServers[row.ServerID] = struct{}{}
			serverIDs = append(serverIDs, row.ServerID)
		}
	}
	if err := rows.Err(); err != nil {
		h.log.Error("Error iterating server unread status", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchServerUnread})
		return
	}

	c.JSON(http.StatusOK, gin.H{"server_ids": serverIDs, "channels": channels})
}

// MarkChannelRead updates the user's last_read_at for a channel (upsert).
func (h *Handler) MarkChannelRead(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")

	if _, err := uuid.Parse(channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}

	// Verify user is a member of the channel's server, and load the channel type
	// so per-channel view visibility can be enforced. Restricting the row to the
	// caller's servers means a non-member (or a non-existent channel) is
	// indistinguishable — both yield sql.ErrNoRows.
	var serverID, channelType string
	err := h.db.QueryRow(
		`SELECT c.server_id, c.type
		 FROM channels c
		 INNER JOIN server_members sm ON c.server_id = sm.server_id
		 WHERE c.id = $1 AND sm.user_id = $2`,
		channelID, userID,
	).Scan(&serverID, &channelType)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMemberOfServer})
		return
	} else if err != nil {
		h.log.Error("Failed to check channel membership", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedMarkChannelRead})
		return
	}

	// CV-CAN-002: server membership alone is insufficient — a member denied
	// channel visibility must not write read state for a hidden channel (this
	// mirrors the bulk MarkServerRead gating and closes the existence-oracle /
	// read-state-write vector for the per-channel path). Require the
	// type-appropriate view permission; deny with the same response a non-member
	// receives so a hidden channel cannot be distinguished.
	viewPerm, viewable := rbac.ViewPermissionForChannelType(channelType)
	if !viewable {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMemberOfServer})
		return
	}
	canView, permErr := h.resolver.HasPermission(c.Request.Context(), serverID, userID, channelID, viewPerm)
	if permErr != nil {
		h.log.Error("Failed to check channel view permission", "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedMarkChannelRead})
		return
	}
	if !canView {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMemberOfServer})
		return
	}

	// Upsert read state
	_, err = h.db.Exec(
		`INSERT INTO channel_read_states (user_id, channel_id, last_read_at)
		 VALUES ($1, $2, NOW())
		 ON CONFLICT (user_id, channel_id) DO UPDATE SET last_read_at = NOW()`,
		userID, channelID,
	)
	if err != nil {
		h.log.Error("Failed to upsert read state", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedMarkChannelRead})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Channel marked as read"})
}

// MarkServerRead marks all channels in a server as read for the user.
func (h *Handler) MarkServerRead(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	// Verify membership
	var isMember bool
	err := h.db.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		serverID, userID,
	).Scan(&isMember)
	if err != nil {
		h.log.Error(errMsgFailedCheckMembership, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedMarkServerRead})
		return
	}
	if !isMember {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMemberOfServer})
		return
	}

	// CV-CAN-002: only write read state for channels the caller can view — do not
	// upsert read state for hidden channels the member is denied visibility on.
	visibleIDs, visErr := h.resolver.GetVisibleChannelIDs(c.Request.Context(), serverID, userID)
	if visErr != nil {
		h.log.Error(errMsgFailedResolveVisible, "error", visErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedMarkServerRead})
		return
	}
	if len(visibleIDs) == 0 {
		c.JSON(http.StatusOK, gin.H{"message": "All channels marked as read"})
		return
	}

	// Upsert read state for every VISIBLE channel in the server
	_, err = h.db.Exec(
		`INSERT INTO channel_read_states (user_id, channel_id, last_read_at)
		 SELECT $1, id, NOW() FROM channels WHERE server_id = $2 AND id = ANY($3::uuid[])
		 ON CONFLICT (user_id, channel_id) DO UPDATE SET last_read_at = NOW()`,
		userID, serverID, pq.Array(visibleIDs),
	)
	if err != nil {
		h.log.Error("Failed to mark server read", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedMarkServerRead})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "All channels marked as read"})
}

// GetChannelKeys returns the caller's wrapped channel key for an E2EE channel.
// channelKeyAccess reports whether channelID is a channel the user is a member
// of (isMember) and, if so, whether they hold the type-appropriate channel VIEW
// permission (canView). It is the authorization primitive for E2EE channel-key
// access (CV-CAN-005): server membership alone must not grant retrieval of a
// hidden channel's wrapped key material, enroll the member for its key
// distribution, or push a rotated key to them. When no RBAC resolver is
// configured (tests) it falls back to membership-only (canView == isMember).
// Returns isMember == false when channelID is not a channel or the user is not a
// member (callers treat that as "route to the DM branch / deny").
// sanitizeID strips CR/LF and other control characters from an id/label before
// it is logged (CWE-117 log-forging defense). Applied uniformly to logged
// user-derived strings — even structurally-safe uuids — per observability.md /
// #1645. Package-local to avoid importing the websocket helper.
func sanitizeID(s string) string {
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func (h *Handler) channelKeyAccess(ctx context.Context, channelID, userID string) (isMember, canView bool, err error) {
	target, isMember, err := readChannelKeyTarget(ctx, h.db, channelID, userID)
	if err != nil || !isMember {
		return false, false, err
	}
	if h.resolver != nil {
		perms, permErr := h.resolver.ResolveEffectivePermissionsUncached(ctx, target.serverID, target.userID, target.channelID)
		if permErr != nil {
			return true, false, permErr
		}
		canView = rbac.CanViewChannel(perms, target.channelType)
	} else {
		canView = true
	}
	if !canView || !target.isNSFW {
		return true, canView, nil
	}
	nsfwOK, nsfwErr := age.CanAccessNSFW(ctx, h.db, target.userID)
	if nsfwErr != nil {
		return true, false, nsfwErr
	}
	return true, nsfwOK, nil
}

// channelKeyTarget is one (channel, user) pair after canonicalization, with the
// channel's server and the view permission its type requires.
type channelKeyTarget struct {
	channelID, userID, serverID string
	channelType                 string
	isNSFW                      bool
}

// readChannelKeyTarget canonicalizes the pair and reads the channel's server and
// type, joined on the user's membership of that server, through q (the pool or
// a transaction). isMember=false with a nil error is a missing channel or a
// non-member.
func readChannelKeyTarget(ctx context.Context, q dmKeyVersionQueryRower, channelID, userID string) (target channelKeyTarget, isMember bool, err error) {
	if target.channelID, err = requestid.Canonical(channelID); err != nil {
		return target, false, fmt.Errorf("canonicalize channel key access channel: %w", err)
	}
	if target.userID, err = requestid.Canonical(userID); err != nil {
		return target, false, fmt.Errorf("canonicalize channel key access user: %w", err)
	}
	var channelType string
	qErr := q.QueryRowContext(ctx, `
		SELECT c.server_id, c.type, c.is_nsfw FROM channels c
		INNER JOIN server_members sm ON c.server_id = sm.server_id AND sm.user_id = $2
		WHERE c.id = $1
	`, target.channelID, target.userID).Scan(&target.serverID, &channelType, &target.isNSFW)
	if qErr == sql.ErrNoRows {
		return target, false, nil
	}
	if qErr != nil {
		return target, false, qErr
	}
	target.channelType = channelType
	return target, true, nil
}

// GetChannelKeys returns the caller's own wrapped channel key (optionally a
// specific ?version=N) for an E2EE channel they can view.
func (h *Handler) GetChannelKeys(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")
	channelID, err := requestid.Canonical(channelID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}

	// CV-CAN-005: channel-key fetch requires channel VIEW, not just server
	// membership — a hidden-channel member must not retrieve wrapped CSK material.
	// A non-member and a no-view member get the same 403 (no existence oracle).
	isMember, canView, err := h.channelKeyAccess(c.Request.Context(), channelID, userID)
	if err != nil {
		h.log.Error("Failed to check channel access", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch channel keys"})
		return
	}
	if !isMember || !canView {
		c.JSON(http.StatusForbidden, gin.H{"error": "Not a member of this channel's server"})
		return
	}

	// Support ?version=N to fetch a specific key version (for decrypting old messages)
	var key models.ChannelKey
	if versionStr := c.Query("version"); versionStr != "" {
		var version int
		if _, scanErr := fmt.Sscanf(versionStr, "%d", &version); scanErr == nil && version > 0 {
			err = h.db.QueryRow(
				`SELECT id, channel_id, user_id, wrapped_key, key_version, created_at
				 FROM channel_keys
				 WHERE channel_id = $1 AND user_id = $2 AND key_version = $3`,
				channelID, userID, version,
			).Scan(&key.ID, &key.ChannelID, &key.UserID, &key.WrappedKey, &key.KeyVersion, &key.CreatedAt)
		} else {
			c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidVersion})
			return
		}
	} else {
		// Default: latest version
		err = h.db.QueryRow(
			`SELECT id, channel_id, user_id, wrapped_key, key_version, created_at
			 FROM channel_keys
			 WHERE channel_id = $1 AND user_id = $2
			 ORDER BY key_version DESC LIMIT 1`,
			channelID, userID,
		).Scan(&key.ID, &key.ChannelID, &key.UserID, &key.WrappedKey, &key.KeyVersion, &key.CreatedAt)
	}
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgNoEncryptionKey, "pending": true})
		return
	} else if err != nil {
		h.log.Error("Failed to fetch channel key", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch channel keys"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"key": key})
}

// DistributeChannelKeysRequest represents wrapped keys for new members
type DistributeChannelKeysRequest struct {
	WrappedKeys    map[string]string `json:"wrapped_keys" binding:"required"` // user_id → wrapped CSK
	KeyVersion     *int              `json:"key_version,omitempty"`           // Explicit epoch for rotation (must be > current max)
	KeyFingerprint string            `json:"key_fingerprint,omitempty"`       // SHA-256(CSK), required when claiming a rotation epoch
	// WrappedKeyVersions carries the public_keys.key_version each CSK was wrapped
	// against (#2420). Required: it must name exactly the WrappedKeys
	// recipients, each at version 1 or higher (validateWrappedKeyVersions).
	// Shared by the channel and DM distribution paths (the DM handlers bind this
	// same struct). Serves the recipient-freshness guard.
	WrappedKeyVersions map[string]int `json:"wrapped_key_versions,omitempty"`
}

// DistributeChannelKeys stores wrapped channel keys for new members (key distribution).
// Uses first-response-wins: if a key already exists for a (channel, user), returns 409.
func (h *Handler) DistributeChannelKeys(c *gin.Context) {
	// VULN-079: one deadline for the whole request, below the server's write
	// deadline, so a distribution that overruns still answers 503.
	ctx, cancel := context.WithTimeout(c.Request.Context(), keyDistributionDeadline)
	defer cancel()
	h.distributeChannelKeysWithin(ctx, c)
}

// distributeChannelKeysWithin serves a channel-key distribution under ctx,
// which carries the request's keyDistributionDeadline. DistributeUnifiedKeys
// passes the context its channel pre-check already ran under, so the pre-check
// and the distribution share one deadline.
func (h *Handler) distributeChannelKeysWithin(ctx context.Context, c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")
	channelID, err := requestid.Canonical(channelID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}

	var req DistributeChannelKeysRequest
	if !bindStrictJSONBody(c, &req, maxChannelWrappedKeysRequestBytes) {
		return
	}
	if len(req.WrappedKeys) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	if len(req.WrappedKeys) > maxChannelWrappedKeys || len(req.WrappedKeyVersions) > maxChannelWrappedKeys {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTooManyWrappedKeys})
		return
	}
	wrappedKeys, wrappedKeyVersions, ok := h.admitWrappedKeyMaps(c, req.WrappedKeys, req.WrappedKeyVersions)
	if !ok {
		return
	}
	if err := h.verifyChannelKeyDistributor(ctx, channelID, userID); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			// A pre-check that ran out of time is not a denial.
			h.respondKeyDistributionError(c, ctxErr, channelID)
			return
		}
		h.respondKeyDistError(c, err)
		return
	}

	rotationKeyFingerprint, err := normalizeChannelKeyFingerprint(req.KeyFingerprint)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	distribution, distErr := h.distributeChannelKeysToMembers(ctx, channelKeyDistributionRequest{
		actorID:                userID,
		tokenEpoch:             middleware.TokenCredentialEpoch(c),
		channelID:              channelID,
		wrappedKeys:            wrappedKeys,
		wrappedKeyVersions:     wrappedKeyVersions,
		requestedKeyVersion:    req.KeyVersion,
		rotationKeyFingerprint: rotationKeyFingerprint,
	})
	if distErr != nil {
		h.respondKeyDistributionError(c, withDistributionContextErr(ctx, distErr), channelID)
		return
	}

	h.log.Info("Channel keys distributed",
		"channel_id", channelID, "by_user", userID,
		"distributed", distribution.distributed, "duplicates", distribution.duplicates,
		"skipped_stale", distribution.skippedStale)

	// CV-CAN-005: distribution fails CLOSED. The view check is one statement
	// for the whole batch, and its failure fails the request (503 or 500) with
	// nothing written, so no target is ever skipped on error: "skipped" stays in
	// the body for clients that read it, and is always 0.
	c.JSON(http.StatusOK, gin.H{
		"distributed":   distribution.distributed,
		"duplicates":    distribution.duplicates,
		"skipped":       0,
		"skipped_stale": distribution.skippedStale,
	})
}

// withDistributionContextErr adds the request deadline's error to a failure
// that happened after it expired. The driver reports an expiry in several
// shapes (a cancelled statement, a transaction database/sql already rolled
// back, a closed connection); joining ctx.Err() lets the 503 mapping see the
// cause whatever the shape.
func withDistributionContextErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return errors.Join(err, ctxErr)
	}
	return err
}

// verifyChannelKeyDistributor runs the pre-transaction distributor checks:
// current channel VIEW, then holding the channel key.
func (h *Handler) verifyChannelKeyDistributor(ctx context.Context, channelID, userID string) error {
	if err := h.verifyChannelEncrypted(ctx, channelID, userID); err != nil {
		return err
	}
	if !h.callerHasChannelKey(ctx, channelID, userID) {
		return &keyDistError{http.StatusForbidden, "You must have the channel key to distribute keys"}
	}
	return nil
}

type keyDistError struct {
	status  int
	message string
}

func (e *keyDistError) Error() string { return e.message }

func (h *Handler) verifyChannelEncrypted(ctx context.Context, channelID, userID string) error {
	// All channels are encrypted under E2EE-everywhere (#201). CV-CAN-005: the
	// distributor must currently hold channel VIEW, not merely server membership
	// plus a (possibly stale) key. Without this a hidden-channel member who kept
	// an old key row could still POST wraps/rotations for visible targets (and
	// DistributeUnifiedKeys delegates here after a membership-only probe, so the
	// same gap applies there). Fail closed on a resolver error — do not fall back
	// to membership-only on the write path.
	isMember, canView, err := h.channelKeyAccess(ctx, channelID, userID)
	if err != nil {
		h.log.Error(logMsgFailedCheckPermissions, "error", err)
		return &keyDistError{http.StatusInternalServerError, errMsgFailedDistributeKeys}
	}
	if !isMember || !canView {
		return &keyDistError{http.StatusForbidden, "Not a member of this channel's server"}
	}
	return nil
}

func (h *Handler) respondKeyDistError(c *gin.Context, err error) {
	if kde, ok := err.(*keyDistError); ok {
		c.JSON(kde.status, gin.H{"error": kde.message})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDistributeKeys})
}

// callerHasChannelKey does not let its read error decide the answer, and unlike
// the epoch resolver above (#1218) that is safe: a failed Scan leaves hasKey
// false, so the caller is treated as NOT holding the key and the request is
// denied. Failing closed is the whole point — do not copy this shape to a read
// whose zero value would ADMIT something or stand in for a real value.
//
// It is logged rather than discarded because failing closed and reporting
// nothing are different properties: a legitimate distributor refused by a
// database fault sees the same bare 403 as an unauthorized one, and without
// this line nothing anywhere records which it was.
func (h *Handler) callerHasChannelKey(ctx context.Context, channelID, userID string) bool {
	var hasKey bool
	if err := h.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM channel_keys WHERE channel_id = $1 AND user_id = $2)`,
		channelID, userID,
	).Scan(&hasKey); err != nil {
		h.log.Warn("channel key holder check failed; denying",
			"channel_id", sanitizeID(channelID),
			"user_id", sanitizeID(userID), "error", err)
		return false
	}
	return hasKey
}

// verifyChannelKeyDistributorTx repeats the distributor checks after the
// channel lock. A removal can otherwise commit while this request waits for
// that lock, leaving a stale actor able to claim the successor epoch.
func (h *Handler) verifyChannelKeyDistributorTx(ctx context.Context, tx *sql.Tx, serverID, channelID, actorID string) error {
	var memberID string
	err := tx.QueryRowContext(ctx,
		`SELECT user_id FROM server_members
		 WHERE server_id = $1 AND user_id = $2
		 FOR KEY SHARE`,
		serverID, actorID,
	).Scan(&memberID)
	if errors.Is(err, sql.ErrNoRows) {
		return errChannelKeyDistributorAccess
	}
	if err != nil {
		return fmt.Errorf("lock channel distributor membership: %w", err)
	}

	if h.resolver != nil {
		canDistribute, err := h.resolver.CanDistributeChannelKeyTx(ctx, tx, serverID, channelID, actorID)
		if err != nil {
			return fmt.Errorf("recheck channel distributor access: %w", err)
		}
		if !canDistribute {
			return errChannelKeyDistributorAccess
		}
	}
	nsfwOK, nsfwErr := canAccessChannelKeyNSFW(ctx, tx, channelID, actorID)
	if nsfwErr != nil {
		return fmt.Errorf("recheck channel distributor nsfw access: %w", nsfwErr)
	}
	if !nsfwOK {
		return errChannelKeyDistributorAccess
	}

	var keyHolderID string
	err = tx.QueryRowContext(ctx,
		`SELECT user_id FROM channel_keys
		 WHERE channel_id = $1 AND user_id = $2
		 ORDER BY key_version DESC
		 LIMIT 1
		 FOR KEY SHARE`,
		channelID, actorID,
	).Scan(&keyHolderID)
	if errors.Is(err, sql.ErrNoRows) {
		return errChannelKeyDistributorAccess
	}
	if err != nil {
		return fmt.Errorf("lock channel distributor key: %w", err)
	}
	return nil
}

func (h *Handler) initialKeyDistributionActive(ctx context.Context, channelID string) (bool, error) {
	var active bool
	if err := h.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM channel_initial_key_distributions WHERE channel_id = $1)`, channelID,
	).Scan(&active); err != nil {
		return false, fmt.Errorf("check initial key distribution: %w", err)
	}
	return active, nil
}

func normalizeChannelKeyFingerprint(fingerprint string) (string, error) {
	if fingerprint == "" {
		return "", nil
	}
	digest, err := base64.StdEncoding.DecodeString(fingerprint)
	if err != nil || len(digest) != 32 || base64.StdEncoding.EncodeToString(digest) != fingerprint {
		return "", errors.New("invalid channel key fingerprint")
	}
	return fingerprint, nil
}

func resolveChannelKeyVersionTx(ctx context.Context, tx *sql.Tx, channelID, actorID, keyFingerprint string, explicitVersion *int) (int, error) {
	var currentVersion int
	if err := tx.QueryRowContext(ctx,
		`SELECT GREATEST(
			COALESCE(MAX(key_version), 1),
			COALESCE((SELECT MAX(successor_epoch) FROM key_revocations WHERE channel_id = $1), 1)
		) FROM channel_keys WHERE channel_id = $1`,
		channelID,
	).Scan(&currentVersion); err != nil {
		return 0, fmt.Errorf("read current channel key version: %w", err)
	}
	keyVersion := currentVersion
	if explicitVersion != nil && *explicitVersion > 0 {
		if *explicitVersion == 1 && currentVersion == 1 {
			return 1, nil
		}
		if *explicitVersion != currentVersion && *explicitVersion != currentVersion+1 {
			return 0, errUnissuedChannelKeyVersion
		}
		keyVersion = *explicitVersion
	}
	if err := claimChannelKeyRotationTx(ctx, tx, channelID, actorID, keyFingerprint, keyVersion, explicitVersion != nil && *explicitVersion > 0); err != nil {
		return 0, err
	}
	return keyVersion, nil
}

// claimChannelKeyRotationTx binds or verifies the CSK assertion for a recorded
// successor epoch. A marker has already authorized its explicit version, even
// when no intermediary channel_keys rows have been distributed yet.
func claimChannelKeyRotationTx(ctx context.Context, tx *sql.Tx, channelID, actorID, keyFingerprint string, keyVersion int, requireIssued bool) error {
	var distributorClaimed sql.NullBool
	var distributorKeyFingerprint sql.NullString
	if err := tx.QueryRowContext(ctx,
		`SELECT rotation_distributor_claimed, rotation_key_fingerprint
		 FROM key_revocations
		 WHERE channel_id = $1
		   AND revoked_epoch = $2 - 1
		   AND successor_epoch = $2
		 FOR UPDATE`, channelID, keyVersion,
	).Scan(&distributorClaimed, &distributorKeyFingerprint); errors.Is(err, sql.ErrNoRows) {
		if requireIssued {
			return errUnissuedChannelKeyVersion
		}
		return nil
	} else if err != nil {
		return fmt.Errorf("read issued channel key version: %w", err)
	}
	// A NULL claim denotes a legacy successor epoch whose CSK is unknown. Do
	// not let a current client attach a different CSK to it. Once an epoch is
	// claimed, any member holding that same CSK may service later rewraps.
	if !distributorClaimed.Valid {
		return errRotationDistributor
	}
	if distributorClaimed.Bool {
		if !distributorKeyFingerprint.Valid || distributorKeyFingerprint.String != keyFingerprint {
			return errRotationDistributor
		}
		return nil
	}
	if !requireIssued {
		return errUnissuedChannelKeyVersion
	}
	if keyFingerprint == "" {
		return errRotationDistributor
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE key_revocations
		 SET rotation_distributor_id = $3, rotation_distributor_claimed = TRUE,
		     rotation_key_fingerprint = $4
		 WHERE channel_id = $1 AND revoked_epoch = $2 - 1 AND successor_epoch = $2`, channelID, keyVersion, actorID, keyFingerprint,
	); err != nil {
		return fmt.Errorf("claim rotation key distribution: %w", err)
	}
	return nil
}

// admitChannelKeyTargetsTx applies the CV-CAN-005 gate to a whole distribution
// batch: it returns the candidates that are members of serverID and can view
// channelID. A target lacking channel VIEW, or not a member, gets no key.
//
// It is one statement on tx (VULN-079). On tx, so it takes no second pool
// connection while the distribution holds the channel row lock. One statement,
// because concurrent distributions queue on that lock: a check per target held
// it long enough that the queue behind a 500-target batch ran past
// lock_timeout and honest distributions got 503. FilterVisibleUserIDsForChannelTx
// decides what channelKeyAccess decides for one user (membership, the owner and
// Administrator bypasses, role and user overrides, the type's view bit; the MFA
// mask never removes a view bit), and TestChannelKeyAdmissionTx_MatchesPoolVariant
// holds the two to one answer. With no resolver, membership alone admits, as it
// does in channelKeyAccess.
//
// An error fails the batch closed. The failed statement aborted the
// transaction, so nothing is written, and the caller answers 503 for a lock or
// statement timeout and 500 otherwise; the client retries the distribution.
func (h *Handler) admitChannelKeyTargetsTx(ctx context.Context, tx *sql.Tx, serverID, channelID string, candidates []string) ([]string, error) {
	if len(candidates) == 0 {
		return []string{}, nil
	}
	var viewers []string
	var err error
	if h.resolver == nil {
		viewers, err = channelKeyMembersTx(ctx, tx, serverID, candidates)
	} else {
		viewers, err = h.resolver.FilterVisibleUserIDsForChannelTx(ctx, tx, serverID, channelID, candidates)
	}
	if err != nil {
		return nil, fmt.Errorf("filter key distribution targets: %w", err)
	}
	return filterNSFWKeyRecipientsTx(ctx, tx, channelID, viewers)
}

// channelKeyMembersTx returns the candidates that are members of serverID.
func channelKeyMembersTx(ctx context.Context, tx *sql.Tx, serverID string, candidates []string) ([]string, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT user_id FROM server_members
		 WHERE server_id = $1 AND user_id = ANY($2::uuid[])
		 ORDER BY user_id`, serverID, pq.Array(candidates))
	if err != nil {
		return nil, fmt.Errorf("list key distribution members: %w", err)
	}
	return scanKeyDistributionUserIDs(rows, "key distribution members")
}

// scanKeyDistributionUserIDs reads a one-column user_id result and closes rows.
func scanKeyDistributionUserIDs(rows *sql.Rows, what string) (ids []string, err error) {
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			ids, err = nil, fmt.Errorf("close %s: %w", what, closeErr)
		}
	}()
	ids = []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan %s: %w", what, err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s: %w", what, err)
	}
	return ids, nil
}

// distributionOutcome classifies one target of a channel-key distribution.
type distributionOutcome int

const (
	distributionSkipped distributionOutcome = iota
	distributionDuplicate
	distributionDelivered
	// distributionSkippedStale: the recipient's public key rotated after the
	// distributor wrapped this CSK (#2420). The insert is refused and a self-heal
	// re-request is enqueued; no key_delivered notification fires.
	distributionSkippedStale
)

// recipientKeyFresh reports whether the recipient's current public-key version
// still equals the version the distributor wrapped the CSK against (#2420). The
// FOR SHARE lock is load-bearing: it conflicts with a concurrent key-reset's
// FOR NO KEY UPDATE on the same public_keys row (key_version is not a key
// column), so the compare-then-insert can no longer straddle the reset — under
// READ COMMITTED a bare snapshot SELECT would NOT serialize. A missing row means
// the recipient has no key to wrap to, so treat it as not-fresh. The caller must
// hold the distribution transaction.
func recipientKeyFresh(ctx context.Context, tx *sql.Tx, userID string, wrappedVersion int) (bool, error) {
	var current int
	err := tx.QueryRowContext(ctx,
		`SELECT key_version FROM public_keys
		 WHERE user_id = $1 ORDER BY key_version DESC LIMIT 1
		 FOR SHARE`, userID).Scan(&current)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("recipient key freshness read: %w", err)
	}
	return current == wrappedVersion, nil
}

// currentPublicKeyVersionsTx is recipientKeyFresh for a set: it returns each
// user's current public-key version and takes FOR SHARE on those public_keys
// rows, in user_id order. The lock is load-bearing for the same reason: it
// conflicts with a concurrent key reset's FOR NO KEY UPDATE on the rows, so the
// compare-then-insert cannot straddle the reset (#2420). A user with no row is
// absent from the result, which the caller treats as not fresh.
func currentPublicKeyVersionsTx(ctx context.Context, tx *sql.Tx, userIDs []string) (map[string]int, error) {
	current := make(map[string]int, len(userIDs))
	if len(userIDs) == 0 {
		return current, nil
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT user_id, key_version FROM public_keys
		 WHERE user_id = ANY($1::uuid[])
		 ORDER BY user_id, key_version DESC
		 FOR SHARE`, pq.Array(userIDs))
	if err != nil {
		return nil, fmt.Errorf("recipient key freshness read: %w", err)
	}
	return current, scanCurrentPublicKeyVersions(rows, current)
}

func scanCurrentPublicKeyVersions(rows *sql.Rows, current map[string]int) (err error) {
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close recipient key freshness rows: %w", closeErr)
		}
	}()
	for rows.Next() {
		var userID string
		var version int
		if err := rows.Scan(&userID, &version); err != nil {
			return fmt.Errorf("scan recipient key freshness row: %w", err)
		}
		if _, seen := current[userID]; !seen {
			current[userID] = version // rows are newest first per user
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate recipient key freshness rows: %w", err)
	}
	return nil
}

// channelKeyHoldersTx returns which of userIDs already hold channelID's key at
// keyVersion. keyVersion must be the batch's version after the server's epoch
// guard accepted it, never a caller-supplied wrapped_key_versions value: the
// caller chooses those, and checking against one would let a stale submission
// write a pending request for a target that already holds the current key
// (VULN-080).
func channelKeyHoldersTx(ctx context.Context, tx *sql.Tx, channelID string, keyVersion int, userIDs []string) (map[string]struct{}, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT user_id FROM channel_keys
		 WHERE channel_id = $1 AND key_version = $2 AND user_id = ANY($3::uuid[])`,
		channelID, keyVersion, pq.Array(userIDs))
	if err != nil {
		return nil, fmt.Errorf("read held channel keys: %w", err)
	}
	ids, err := scanKeyDistributionUserIDs(rows, "held channel keys")
	if err != nil {
		return nil, err
	}
	return userIDSet(ids), nil
}

func userIDSet(ids []string) map[string]struct{} {
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set
}

// enqueueChannelKeyRequestsTx re-requests distribution for the recipients
// skipped as stale: one self-heal request per user (#2420), in one statement.
// Idempotent against the existing retry loop; ON CONFLICT DO NOTHING never
// raises a statement error, so it cannot poison the batch transaction.
func enqueueChannelKeyRequestsTx(ctx context.Context, tx *sql.Tx, channelID string, userIDs []string) error {
	if len(userIDs) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO pending_key_requests (channel_id, user_id)
		 SELECT $1, target.user_id FROM unnest($2::uuid[]) AS target(user_id)
		 ON CONFLICT (channel_id, user_id) DO NOTHING`,
		channelID, pq.Array(userIDs))
	return err
}

// wellFormedChannelKeyTargets returns the wrapped-key recipients that parse as
// UUIDs, sorted, so every statement of the batch visits them in one order. A
// recipient that does not parse is ignored, as before.
func wellFormedChannelKeyTargets(wrappedKeys map[string]string) []string {
	targets := make([]string, 0, len(wrappedKeys))
	for memberUserID := range wrappedKeys {
		if _, err := uuid.Parse(memberUserID); err == nil {
			targets = append(targets, memberUserID)
		}
	}
	slices.Sort(targets)
	return targets
}

// splitStaleChannelKeyTargetsTx separates the admitted targets the #2420
// freshness guard refuses, because the distributor wrapped against a public-key
// version that is no longer current or the target has no public key, from the
// targets to insert. Every target is guarded. A target with no
// wrapped_key_versions entry fails the batch: the wrap routes refuse such a map
// before they get here, so only a direct caller can reach this, and skipping
// the guard for it would be the fail-open this check replaced.
func splitStaleChannelKeyTargetsTx(ctx context.Context, tx *sql.Tx, admitted []string, wrappedKeyVersions map[string]int) (insert, stale []string, err error) {
	for _, memberUserID := range admitted {
		if _, ok := wrappedKeyVersions[memberUserID]; !ok {
			return nil, nil, &wrappedKeyVersionsError{reason: wrappedKeyVersionsMissing}
		}
	}
	current, err := currentPublicKeyVersionsTx(ctx, tx, admitted)
	if err != nil {
		return nil, nil, err
	}
	insert = make([]string, 0, len(admitted))
	for _, memberUserID := range admitted {
		currentVersion, hasKey := current[memberUserID]
		if !hasKey || currentVersion != wrappedKeyVersions[memberUserID] {
			stale = append(stale, memberUserID)
			continue
		}
		insert = append(insert, memberUserID)
	}
	return insert, stale, nil
}

// recordStaleChannelKeyTargetsTx classifies the stale targets. One that already
// holds the key at keyVersion is a duplicate: its stale wrap is redundant, not a
// reason to re-request the key (VULN-080). The rest get the self-heal request
// and count as skipped_stale.
func recordStaleChannelKeyTargetsTx(ctx context.Context, tx *sql.Tx, channelID string, keyVersion int, stale []string, tally *channelDistributionTally) error {
	if len(stale) == 0 {
		return nil
	}
	held, err := channelKeyHoldersTx(ctx, tx, channelID, keyVersion, stale)
	if err != nil {
		return err
	}
	missing := make([]string, 0, len(stale))
	for _, memberUserID := range stale {
		if _, ok := held[memberUserID]; ok {
			tally.record(distributionDuplicate, memberUserID)
			continue
		}
		missing = append(missing, memberUserID)
	}
	if err := enqueueChannelKeyRequestsTx(ctx, tx, channelID, missing); err != nil {
		return fmt.Errorf("enqueue self-heal: %w", err)
	}
	for _, memberUserID := range missing {
		tally.record(distributionSkippedStale, memberUserID)
	}
	return nil
}

// insertWrappedChannelKeysTx inserts the wrapped keys for userIDs in one
// statement inside the caller's epoch-guarded transaction and returns the users
// whose row it wrote. A user it did not write already had the (channel, user,
// version) row. A statement error, the revoked-epoch trigger included, fails the
// batch.
func insertWrappedChannelKeysTx(ctx context.Context, tx *sql.Tx, channelID string, keyVersion int, userIDs []string, wrappedKeys map[string]string) (map[string]struct{}, error) {
	if len(userIDs) == 0 {
		return map[string]struct{}{}, nil
	}
	keys := make([]string, len(userIDs))
	for i, memberUserID := range userIDs {
		keys[i] = wrappedKeys[memberUserID]
	}
	rows, err := tx.QueryContext(ctx, `
		INSERT INTO channel_keys (channel_id, user_id, wrapped_key, key_version)
		SELECT $1, target.user_id, target.wrapped_key, $4
		FROM unnest($2::uuid[], $3::text[]) AS target(user_id, wrapped_key)
		ON CONFLICT (channel_id, user_id, key_version) DO NOTHING
		RETURNING user_id`, channelID, pq.Array(userIDs), pq.Array(keys), keyVersion)
	if err != nil {
		return nil, fmt.Errorf("store keys: %w", err)
	}
	inserted, err := scanKeyDistributionUserIDs(rows, "stored keys")
	if err != nil {
		return nil, fmt.Errorf("store keys: %w", err)
	}
	return userIDSet(inserted), nil
}

// deleteFulfilledChannelKeyRequestsTx deletes the pending requests of the
// delivered and duplicate targets in one statement, inside the distribution
// transaction and before its commit (VULN-080).
//
// Inside, because pending rows are per (channel, user), not per epoch. A
// cleanup after commit raced a rotation that committed in between and enqueued
// the same user for the successor epoch, and deleted that request. Rotation and
// the key-request enroll both wait on the channel row this transaction holds
// FOR UPDATE, so neither can write between this DELETE and the commit.
//
// A row is deleted only while the target still holds the key at keyVersion,
// and the check takes FOR SHARE on that channel_keys row, because a key reset
// (ReplaceMyKeys, RecoveryResetAccount) purges it without the channel lock. The
// check is a correlated sub-select under LockRows, run per pending row, so a
// reset meets it in one of three ways. Committed before this statement: the
// snapshot has no key row, the request stays. Deleting the row while the check
// arrives: the check waits for the reset, finds the row deleted, and the request
// stays (READ COMMITTED skips a row whose deleter committed). Arriving after
// the check: the reset's DELETE waits for this transaction's commit, so the
// target loses its key only afterwards and its next fetch enrolls it again. An
// unlocked join let the reset and the target's fetch both commit while this
// DELETE waited on the pending row, and then deleted the request the target
// had just been told was pending.
func deleteFulfilledChannelKeyRequestsTx(ctx context.Context, tx *sql.Tx, channelID string, keyVersion int, userIDs []string) error {
	if len(userIDs) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM pending_key_requests pending
		WHERE pending.channel_id = $1
		  AND pending.user_id = ANY($2::uuid[])
		  AND EXISTS (
			SELECT 1 FROM channel_keys key
			WHERE key.channel_id = pending.channel_id
			  AND key.user_id = pending.user_id
			  AND key.key_version = $3
			FOR SHARE
		  )
	`, channelID, pq.Array(userIDs), keyVersion); err != nil {
		return fmt.Errorf("clear fulfilled key requests: %w", err)
	}
	return nil
}

// respondKeyDistributionError maps a distribution failure onto the wire (#2201):
// revoked epochs get a typed 409, credential-epoch rejections get the generic
// 401, and unexpected transaction or statement failures get a 500.
func (h *Handler) respondKeyDistributionError(c *gin.Context, distErr error, contextID string) {
	if status, body, known := keyDistributionErrorResponse(distErr); known {
		c.JSON(status, body)
		return
	}
	if h.respondKeyDistributionTimeout(c, distErr, contextID, errMsgFailedDistributeKeys) {
		return
	}
	h.log.Error("Key distribution failed", "error", distErr, "context_id", sanitizeID(contextID))
	c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDistributeKeys})
}

// distributionTimeoutsSQL bounds a key-distribution transaction (VULN-079):
// lock_timeout a wait on the channel or conversation lock, statement_timeout
// any one statement, idle_in_transaction_session_timeout a transaction left
// open between statements. statement_timeout sits below keyDistributionDeadline,
// so one slow statement fails with room left to roll back and answer 503 before
// the server's 15 s WriteTimeout. All three are SET LOCAL because the same pool
// runs migrations, which a pool-wide statement_timeout would cut short. It is a
// const statement, never built from input.
const distributionTimeoutsSQL = `SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '10s'; SET LOCAL idle_in_transaction_session_timeout = '15s'`

// keyDistributionDeadline bounds a whole channel-key distribution request, its
// pre-checks included (VULN-079). It sits below the server's 15 s WriteTimeout
// (cmd/server/main.go), so a distribution that overruns still has its 503
// written instead of the connection dropped.
const keyDistributionDeadline = 12 * time.Second

// msgDMDistributionRollbackFailed is logged when a DM distribution rollback fails.
const msgDMDistributionRollbackFailed = "Failed to rollback dm distribution tx"

// setDistributionTimeouts applies distributionTimeoutsSQL. It is the first
// statement after every distribution BeginTx; its error fails the request.
func setDistributionTimeouts(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, distributionTimeoutsSQL); err != nil {
		return fmt.Errorf("set distribution timeouts: %w", err)
	}
	return nil
}

const (
	pgLockNotAvailable = "55P03"
	pgQueryCanceled    = "57014"
)

// keyDistributionTimeoutClass reports whether a distribution gave up on one of
// its bounds — the request deadline, lock_timeout (55P03) or statement_timeout
// (57014, which the driver's cancel on an expired context also raises) — and the
// failure class to log for it.
func keyDistributionTimeoutClass(err error) (string, bool) {
	if errors.Is(err, context.DeadlineExceeded) {
		return "distribution_deadline", true
	}
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) {
		return "", false
	}
	switch pqErr.Code {
	case pgLockNotAvailable:
		return "distribution_lock_timeout", true
	case pgQueryCanceled:
		return "distribution_statement_timeout", true
	}
	return "", false
}

// respondKeyDistributionTimeout answers a timed-out distribution with 503 and
// the route's own generic body. The transaction rolled back, so nothing was
// written and the client may retry. It reports whether it responded.
func (h *Handler) respondKeyDistributionTimeout(c *gin.Context, distErr error, contextID, body string) bool {
	class, timedOut := keyDistributionTimeoutClass(distErr)
	if c.Request != nil && errors.Is(c.Request.Context().Err(), context.Canceled) {
		// The client went away. The statement may report that as a cancelled
		// query or a closed transaction; either way it is not a server bound.
		class, timedOut = "distribution_client_canceled", true
	}
	if !timedOut {
		return false
	}
	h.log.Warn("Key distribution timed out", "failure_class", class, "context_id", sanitizeID(contextID))
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": body})
	return true
}

// keyDistributionErrorResponse maps a distribution or rotation error to its
// status and body. known=false leaves the caller to log and return its own 500.
func keyDistributionErrorResponse(distErr error) (int, interface{}, bool) {
	switch {
	case errors.Is(distErr, errDMKeyDistributorNotParticipant):
		return http.StatusNotFound, gin.H{"error": errMsgContextNotFoundOrDenied}, true
	case errors.Is(distErr, errChannelKeyDistributorAccess):
		return http.StatusForbidden, gin.H{"error": "You must have the channel key to distribute keys"}, true
	case errors.Is(distErr, errNoChannelKeyRecipients):
		return http.StatusBadRequest, gin.H{"error": "No eligible recipients supplied for channel-key distribution"}, true
	case errors.Is(distErr, errInitialKeyDistributionCreator):
		return http.StatusForbidden, gin.H{"error": errMsgInitialKeyDistributionOnly}, true
	case errors.Is(distErr, errInitialKeyDistributionBusy):
		return http.StatusConflict, gin.H{"error": errMsgInitialKeyDistributionBusy}, true
	case errors.Is(distErr, errUnissuedChannelKeyVersion):
		return http.StatusConflict, gin.H{"error": "Key rotation has not been initiated"}, true
	case errors.Is(distErr, errRotationDistributor):
		return http.StatusConflict, gin.H{"error": "Key rotation requires its established key fingerprint"}, true
	}
	var stale *dmEpochClaimStaleError
	if errors.As(distErr, &stale) {
		return http.StatusConflict, gin.H{"error": errMsgRotationNextEpoch, "current_version": stale.current}, true
	}
	if errors.Is(distErr, errDMEpochClaimNotHolder) {
		return http.StatusForbidden, gin.H{"error": errMsgRotationNotHolder}, true
	}
	if errors.Is(distErr, errDMRotationNotAuthorized) {
		return http.StatusForbidden, gin.H{"error": errMsgRotationGroupAdminOnly}, true
	}
	if errors.Is(distErr, errDMRotationBudgetUnavailable) {
		return http.StatusServiceUnavailable, gin.H{"error": errMsgRotationTemporarilyUnavailable}, true
	}
	if status, body, known := wrappedKeyVersionsResponse(distErr); known {
		return status, body, true
	}
	var incomplete *dmEpochClaimIncompleteError
	if errors.As(distErr, &incomplete) {
		return http.StatusBadRequest, gin.H{"error": errMsgRotationIncomplete, "missing": incomplete.missing}, true
	}
	var staleRecipient *dmEpochClaimStaleRecipientError
	if errors.As(distErr, &staleRecipient) {
		return http.StatusConflict, gin.H{"error": errMsgRotationRecipientChanged, "stale_recipients": staleRecipient.stale}, true
	}
	var pqErr *pq.Error
	if errors.As(distErr, &pqErr) && pqErr.Code == pgRevokedChannelKeyEpoch {
		return http.StatusConflict, e2eekeys.ErrorResponse{
			Error: "Key epoch has been revoked; rekey required",
			Code:  e2eekeys.CodeRevokedEpoch,
			Kind:  e2eekeys.KindChannel,
		}, true
	}
	if errors.Is(distErr, credepoch.ErrEpochMismatch) || errors.Is(distErr, credepoch.ErrBlocked) {
		return http.StatusUnauthorized, gin.H{"error": errMsgAuthRequired}, true
	}
	return 0, nil, false
}

type channelKeyDistributionRequest struct {
	actorID                string
	tokenEpoch             string
	channelID              string
	wrappedKeys            map[string]string
	wrappedKeyVersions     map[string]int
	requestedKeyVersion    *int
	rotationKeyFingerprint string
}

type channelKeyDistributionState struct {
	serverID                      string
	keyVersion                    int
	initialKeyVersion             int
	rotationRecipientsPending     bool
	initialDistributionIncomplete bool
}

func (h *Handler) prepareChannelKeyDistribution(ctx context.Context, tx *sql.Tx, req channelKeyDistributionRequest) (channelKeyDistributionState, error) {
	var state channelKeyDistributionState
	if guardErr := credepoch.GuardFamilyTx(ctx, tx, req.actorID, req.tokenEpoch); guardErr != nil {
		return state, guardErr
	}
	if err := tx.QueryRowContext(ctx, `SELECT server_id FROM channels WHERE id = $1 FOR UPDATE`, req.channelID).Scan(&state.serverID); err != nil {
		return state, fmt.Errorf("lock channel for key distribution: %w", err)
	}
	if err := h.verifyChannelKeyDistributorTx(ctx, tx, state.serverID, req.channelID, req.actorID); err != nil {
		return state, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT set_config('concord.rotation_distributor_id', $1, TRUE)`, req.actorID); err != nil {
		return state, fmt.Errorf("set rotation distributor: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT set_config('concord.rotation_key_fingerprint', $1, TRUE)`, req.rotationKeyFingerprint); err != nil {
		return state, fmt.Errorf("set rotation key fingerprint: %w", err)
	}
	initialKeyVersion, err := h.authorizeInitialKeyDistribution(ctx, tx, req.channelID, req.actorID, req.requestedKeyVersion)
	if err != nil {
		return state, err
	}
	state.initialKeyVersion = initialKeyVersion
	state.initialDistributionIncomplete = initialKeyVersion > 0
	return h.resolveChannelKeyDistributionVersion(ctx, tx, req, state)
}

func (h *Handler) resolveChannelKeyDistributionVersion(ctx context.Context, tx *sql.Tx, req channelKeyDistributionRequest, state channelKeyDistributionState) (channelKeyDistributionState, error) {
	state.keyVersion = state.initialKeyVersion
	if state.keyVersion == 0 {
		keyVersion, err := resolveChannelKeyVersionTx(ctx, tx, req.channelID, req.actorID, req.rotationKeyFingerprint, req.requestedKeyVersion)
		if err != nil {
			return state, err
		}
		state.keyVersion = keyVersion
	} else if state.keyVersion > 1 {
		if err := claimChannelKeyRotationTx(ctx, tx, req.channelID, req.actorID, req.rotationKeyFingerprint, state.keyVersion, true); err != nil {
			return state, err
		}
	}
	if state.keyVersion <= 1 {
		return state, nil
	}
	if err := h.enqueueRotationKeyRecipients(ctx, tx, state.serverID, req.channelID, state.keyVersion); err != nil {
		return state, err
	}
	return state, nil
}

// distributeChannelKeyBatch classifies and writes a whole batch in a fixed
// number of statements on tx: admission, the #2420 freshness read for every
// admitted target (each carries a wrapped-against version), the held check for
// stale ones, the self-heal
// enqueue, the key insert, and the pending cleanup. Each target's outcome is the
// one the per-target loop gave for the same state: not admitted is skipped;
// stale and already holding the key is a duplicate; stale otherwise is
// skipped_stale with a self-heal request; inserted is delivered; an insert
// conflict is a duplicate.
func (h *Handler) distributeChannelKeyBatch(ctx context.Context, tx *sql.Tx, req channelKeyDistributionRequest, serverID string, keyVersion int) (channelDistributionTally, error) {
	var tally channelDistributionTally
	admitted, err := h.admitChannelKeyTargetsTx(ctx, tx, serverID, req.channelID, wellFormedChannelKeyTargets(req.wrappedKeys))
	if err != nil {
		return tally, err
	}
	insert, stale, err := splitStaleChannelKeyTargetsTx(ctx, tx, admitted, req.wrappedKeyVersions)
	if err != nil {
		return tally, err
	}
	if err := recordStaleChannelKeyTargetsTx(ctx, tx, req.channelID, keyVersion, stale, &tally); err != nil {
		return tally, err
	}
	inserted, err := insertWrappedChannelKeysTx(ctx, tx, req.channelID, keyVersion, insert, req.wrappedKeys)
	if err != nil {
		return tally, err
	}
	for _, memberUserID := range insert {
		if _, ok := inserted[memberUserID]; ok {
			tally.record(distributionDelivered, memberUserID)
		} else {
			tally.record(distributionDuplicate, memberUserID)
		}
	}
	fulfilled := append(slices.Clone(tally.delivered), tally.duplicate...)
	if err := deleteFulfilledChannelKeyRequestsTx(ctx, tx, req.channelID, keyVersion, fulfilled); err != nil {
		return tally, err
	}
	return tally, nil
}

func (h *Handler) completeChannelKeyDistribution(ctx context.Context, tx *sql.Tx, req channelKeyDistributionRequest, state channelKeyDistributionState, tally channelDistributionTally) (channelKeyDistributionState, error) {
	if state.keyVersion > 1 && tally.distributed == 0 && tally.duplicates == 0 {
		return state, errNoChannelKeyRecipients
	}
	if state.initialKeyVersion > 0 {
		incomplete, err := h.finishInitialKeyDistribution(ctx, tx, req.channelID, state.keyVersion)
		if err != nil {
			return state, err
		}
		state.initialDistributionIncomplete = incomplete
	}
	if state.keyVersion > 1 && state.initialKeyVersion == 0 {
		pending, err := h.rotationKeyRecipientsPending(ctx, tx, state.serverID, req.channelID, state.keyVersion)
		if err != nil {
			return state, err
		}
		state.rotationRecipientsPending = pending
	}
	if err := tx.Commit(); err != nil {
		return state, fmt.Errorf("commit distribution tx: %w", err)
	}
	return state, nil
}

func (h *Handler) notifyChannelKeyDistribution(req channelKeyDistributionRequest, state channelKeyDistributionState, tally channelDistributionTally) {
	// Pending requests were cleared inside the transaction
	// (deleteFulfilledChannelKeyRequestsTx). A duplicate gets no key_delivered:
	// nothing new was written for it.
	for _, memberUserID := range tally.delivered {
		h.notifyKeyDelivered(req.channelID, memberUserID)
	}
	if state.initialDistributionIncomplete {
		// A marker remains creator-only even after it advances. Wake that
		// creator, not a recipient that happens to hold its successor key.
		h.notifyKeyNeeded(req.actorID, state.serverID, req.channelID)
	} else if state.keyVersion > 1 && state.rotationRecipientsPending && len(tally.holders) > 0 {
		// The holder received or already had the successor key, so it can drain
		// the durable queue if the original batching renderer has gone away.
		h.notifyKeyNeeded(tally.holders[0], state.serverID, req.channelID)
	}
}

// distributeChannelKeysToMembers writes wrapped keys inside ONE transaction
// guarded by the distributing actor's credential epoch (#2201): a distributor
// admitted before a destructive key reset cannot recreate wrapped-key rows
// after it (GuardTx FOR SHARE serializes against the reset's user-row lock).
// key_delivered notifications fire only after commit so a notified client
// never fetches an uncommitted row. A guard/transaction failure returns an
// error (the caller maps epoch errors to 401), and so does any statement error
// in the batch: nothing is written and the client retries.
func (h *Handler) distributeChannelKeysToMembers(ctx context.Context, req channelKeyDistributionRequest) (channelDistributionTally, error) {
	var tally channelDistributionTally
	normalizedWrappedKeys, normalizedVersions, err := canonicalizeWrappedKeyMaps(req.wrappedKeys, req.wrappedKeyVersions)
	if err != nil {
		return tally, err
	}
	req.wrappedKeys = normalizedWrappedKeys
	req.wrappedKeyVersions = normalizedVersions
	// #2201 review: run on the request context so a client disconnect cancels a
	// GuardTx FOR SHARE lock-wait (which blocks against a destructive reset's
	// FOR NO KEY UPDATE) instead of pinning a pooled connection with no deadline.
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return tally, fmt.Errorf("begin distribution tx: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && rbErr != sql.ErrTxDone {
			h.log.Error("Failed to rollback distribution tx", "error", rbErr)
		}
	}()
	if err := setDistributionTimeouts(ctx, tx); err != nil {
		return tally, err
	}
	state, err := h.prepareChannelKeyDistribution(ctx, tx, req)
	if err != nil {
		return tally, err
	}
	tally, err = h.distributeChannelKeyBatch(ctx, tx, req, state.serverID, state.keyVersion)
	if err != nil {
		return tally, err
	}
	state, err = h.completeChannelKeyDistribution(ctx, tx, req, state, tally)
	if err != nil {
		return tally, err
	}
	h.notifyChannelKeyDistribution(req, state, tally)
	return tally, nil
}

// enqueueRotationKeyRecipients makes an established successor CSK recoverable
// if a later client batch fails or its renderer reloads. Current holders first
// clear stale requests in this transaction; successful new deliveries remove
// their rows after commit.
func (h *Handler) enqueueRotationKeyRecipients(ctx context.Context, tx *sql.Tx, serverID, channelID string, keyVersion int) error {
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM pending_key_requests pending
		USING channel_keys key
		WHERE pending.channel_id = $1
		  AND key.channel_id = pending.channel_id
		  AND key.user_id = pending.user_id
		  AND key.key_version = $2
	`, channelID, keyVersion); err != nil {
		return fmt.Errorf("clear delivered rotation key requests: %w", err)
	}
	recipients, err := h.initialKeyRecipients(ctx, tx, serverID, channelID)
	if err != nil {
		return fmt.Errorf("list rotation key recipients: %w", err)
	}
	recipientIDs := make([]string, 0, len(recipients))
	for userID := range recipients {
		recipientIDs = append(recipientIDs, userID)
	}
	if len(recipientIDs) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO pending_key_requests (channel_id, user_id)
		SELECT $1, recipient.user_id
		FROM unnest($2::uuid[]) AS recipient(user_id)
		WHERE NOT EXISTS (
			SELECT 1 FROM channel_keys key
			WHERE key.channel_id = $1
			  AND key.user_id = recipient.user_id
			  AND key.key_version = $3
		)
		ON CONFLICT (channel_id, user_id) DO NOTHING
	`, channelID, pq.Array(recipientIDs), keyVersion); err != nil {
		return fmt.Errorf("enqueue rotation key recipients: %w", err)
	}
	return nil
}

func (h *Handler) rotationKeyRecipientsPending(ctx context.Context, tx *sql.Tx, serverID, channelID string, keyVersion int) (bool, error) {
	recipients, err := h.initialKeyRecipients(ctx, tx, serverID, channelID)
	if err != nil {
		return false, fmt.Errorf("list rotation key recipients: %w", err)
	}
	recipientIDs := make([]string, 0, len(recipients))
	for userID := range recipients {
		recipientIDs = append(recipientIDs, userID)
	}
	var pending bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM unnest($2::uuid[]) AS recipient(user_id)
			WHERE NOT EXISTS (
				SELECT 1 FROM channel_keys key
				WHERE key.channel_id = $1
				  AND key.user_id = recipient.user_id
				  AND key.key_version = $3
			)
		)`, channelID, pq.Array(recipientIDs), keyVersion).Scan(&pending); err != nil {
		return false, fmt.Errorf("check pending rotation key recipients: %w", err)
	}
	return pending, nil
}

func (h *Handler) authorizeInitialKeyDistribution(ctx context.Context, tx *sql.Tx, channelID, actorID string, requestedKeyVersion *int) (int, error) {
	var creatorID sql.NullString
	var markerKeyVersion int
	err := tx.QueryRowContext(ctx,
		`SELECT creator_id, key_version FROM channel_initial_key_distributions
		 WHERE channel_id = $1 FOR UPDATE`, channelID,
	).Scan(&creatorID, &markerKeyVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read initial key distribution: %w", err)
	}
	if !creatorID.Valid {
		return 0, errInitialKeyDistributionBusy
	}
	if creatorID.String != actorID || (requestedKeyVersion != nil && *requestedKeyVersion > 0 && *requestedKeyVersion != markerKeyVersion) {
		return 0, errInitialKeyDistributionCreator
	}
	if markerKeyVersion > 1 && (requestedKeyVersion == nil || *requestedKeyVersion != markerKeyVersion) {
		return 0, errInitialKeyDistributionCreator
	}
	return markerKeyVersion, nil
}

func (h *Handler) finishInitialKeyDistribution(ctx context.Context, tx *sql.Tx, channelID string, keyVersion int) (bool, error) {
	var serverID string
	if err := tx.QueryRowContext(ctx, `SELECT server_id FROM channels WHERE id = $1`, channelID).Scan(&serverID); err != nil {
		return false, fmt.Errorf("read initial key distribution server: %w", err)
	}
	recipients, err := h.initialKeyRecipients(ctx, tx, serverID, channelID)
	if err != nil {
		return false, err
	}
	recipientIDs := make([]string, 0, len(recipients))
	for userID := range recipients {
		recipientIDs = append(recipientIDs, userID)
	}
	var incomplete bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM unnest($2::uuid[]) AS recipient(user_id)
			WHERE NOT EXISTS (
				SELECT 1 FROM channel_keys key
				WHERE key.channel_id = $1
				  AND key.user_id = recipient.user_id
				  AND key.key_version = $3
			)
		)`, channelID, pq.Array(recipientIDs), keyVersion).Scan(&incomplete); err != nil {
		return false, fmt.Errorf("check initial key completion: %w", err)
	}
	if incomplete {
		return true, nil
	}
	return false, keyrotation.CompleteInitialKeyDistributionTx(ctx, tx, channelID)
}

// channelDistributionTally accumulates per-target outcomes for a channel-key
// distribution. Split out (with record) to keep distributeChannelKeysToMembers
// under the cognitive-complexity ceiling.
type channelDistributionTally struct {
	distributed, duplicates, skippedStale int
	delivered, holders                    []string
	// duplicate lists the targets that already held the key; their pending
	// requests are deleted with the delivered targets' before commit.
	duplicate []string
}

func (t *channelDistributionTally) record(outcome distributionOutcome, memberUserID string) {
	switch outcome {
	case distributionDelivered:
		t.delivered = append(t.delivered, memberUserID)
		t.holders = append(t.holders, memberUserID)
		t.distributed++
	case distributionDuplicate:
		t.holders = append(t.holders, memberUserID)
		t.duplicate = append(t.duplicate, memberUserID)
		t.duplicates++
	case distributionSkippedStale:
		// Guarded out (#2420): recipient rotated after wrap. A deterministic skip
		// (retrying the SAME stale wrap won't help; the in-tx self-heal enqueue
		// re-requests a fresh wrap), reported apart from the retryable failures.
		// No key_delivered notification fires.
		t.skippedStale++
	case distributionSkipped:
	}
}

func (h *Handler) notifyKeyDelivered(contextID, memberUserID string) {
	if h.hub == nil {
		return
	}
	recipientUUID, err := uuid.Parse(memberUserID)
	if err != nil {
		return
	}
	h.hub.BroadcastToUser(recipientUUID, websocket.OutgoingMessage{
		Type: "key_delivered",
		Data: map[string]interface{}{
			"channel_id": contextID,
			"user_id":    memberUserID,
		},
	})
}

// GetPendingKeyRequests returns pending key requests for channels the caller can service.
// pendingKeyRequest is a single pending E2EE key request row (channel or DM)
// returned by GetPendingKeyRequests.
type pendingKeyRequest struct {
	ID         string `json:"id"`
	ChannelID  string `json:"channel_id"`
	UserID     string `json:"user_id"`
	KeyVersion int    `json:"key_version,omitempty"`
	CreatedAt  string `json:"created_at"`
}

// GetPendingKeyRequests lists, one page at a time, the pending channel and DM
// key requests the caller may service: channel requests filtered fail-closed
// to channels the caller and the requester can both view, DM requests to
// conversations still available to the caller whose requester is still a
// participant. The page is bounded by ?limit= (default 100, max 200) and the work by a scan cap
// (VULN-080, VULN-207); next_cursor is null on the last page.
// GET /api/v1/e2ee/pending-keys
func (h *Handler) GetPendingKeyRequests(c *gin.Context) {
	userID := c.GetString("user_id")
	limit, after, err := parsePendingKeysPage(c, h.pendingCursors)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidPendingKeysPage})
		return
	}
	requests, next, err := h.pendingKeyRequestsPage(c.Request.Context(), userID, after, limit)
	if err != nil {
		h.log.Error("Failed to fetch pending key requests", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchPendingKeys})
		return
	}
	var nextCursor *string
	if next != nil {
		sealed, sealErr := h.pendingCursors.seal(*next)
		if sealErr != nil {
			h.log.Error("Failed to seal pending key request cursor", "error", sealErr)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchPendingKeys})
			return
		}
		nextCursor = &sealed
	}
	c.JSON(http.StatusOK, gin.H{"pending_requests": requests, "next_cursor": nextCursor})
}

func (h *Handler) dmPendingConversationAvailable(ctx context.Context, conversationID, userID string) (bool, error) {
	caller, parseErr := uuid.Parse(userID)
	if parseErr != nil {
		return false, errDMKeyFetchNotParticipant
	}
	for attempt := 0; attempt < 2; attempt++ {
		tx, err := h.db.BeginTx(ctx, nil)
		if err != nil {
			return false, err
		}
		available, err := readDMPendingParticipantTx(ctx, tx, conversationID, userID, caller)
		if err == nil && available {
			// A commit failure keeps available=true, and the Rollback below
			// tolerates the finished transaction.
			err = tx.Commit()
		}
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Failed to rollback DM pending-read transaction", "error", rbErr)
		}
		if errors.Is(err, dmblock.ErrMembershipChanged) && attempt == 0 {
			continue
		}
		if errors.Is(err, dmblock.ErrUnavailable) {
			return false, nil
		}
		return available, err
	}
	return false, dmblock.ErrMembershipChanged
}

// readDMPendingParticipantTx is one attempt's read inside the transaction its
// caller opened, commits and rolls back. It prepares the conversation under
// share locks, then reads the caller's participant row FOR SHARE. A missing
// row is (false, nil); a present row is (true, nil).
func readDMPendingParticipantTx(ctx context.Context, tx *sql.Tx, conversationID, userID string, caller uuid.UUID) (bool, error) {
	if _, err := dmblock.PrepareConversationTx(ctx, tx, conversationID, []uuid.UUID{caller}, dmblock.LockShare, dmblock.LockShare); err != nil {
		return false, err
	}
	var participant string
	if err := tx.QueryRowContext(ctx, `SELECT user_id FROM dm_participants WHERE conversation_id = $1 AND user_id = $2 FOR SHARE`, conversationID, userID).Scan(&participant); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// GetUnifiedKeys resolves a context_id to either a server channel or DM conversation
// and returns the caller's wrapped key.
//
// Side effect: on the 404 NO_KEY_YET path (key row missing), auto-enrolls the
// caller into pending_key_requests / dm_pending_key_requests so peers can
// fulfill via DistributeUnifiedKeys (#1023). Idempotent via ON CONFLICT DO NOTHING.
//
// GET /e2ee/keys/:context_id
func (h *Handler) GetUnifiedKeys(c *gin.Context) {
	userID := c.GetString("user_id")
	contextID, err := requestid.Param(c, "context_id")
	if err != nil {
		c.JSON(http.StatusBadRequest, e2eekeys.ErrorResponse{
			Error: errMsgInvalidContextID,
			Code:  e2eekeys.CodeInvalidRequest,
			Kind:  e2eekeys.KindUnknown,
		})
		return
	}

	// Under E2EE-everywhere (#201) all channels are encrypted; membership +
	// channel VIEW (CV-CAN-005) gate channel-key access. A member without VIEW is
	// routed to the DM branch, which returns not-found — so a hidden channel is
	// indistinguishable from a non-existent context (no existence oracle).
	isMember, canView, err := h.channelKeyAccess(c.Request.Context(), contextID, userID)
	if err != nil {
		h.log.Error("e2ee key fetch: channel check failed",
			"kind", "channel_check_db_error",
			"context_id", contextID,
			"user_id", userID,
			"error", err)
		c.JSON(http.StatusInternalServerError, e2eekeys.ErrorResponse{
			Error: errMsgFailedFetchKeys,
			Code:  e2eekeys.CodeInternalError,
			Kind:  e2eekeys.KindUnknown,
		})
		return
	}
	if isMember && canView {
		h.getChannelKeyResponse(c, contextID, userID)
		return
	}

	h.getDMKeyResponse(c, contextID, userID)
}

// enrollPending inserts an idempotent (context, user) row into the pending
// table corresponding to the kind. Returns true if a new row was inserted,
// false if the insert was a duplicate (silent enrollment).
//
// Uses pre-written parameterized SQL strings selected by a switch on the
// kind argument — no fmt.Sprintf, no string concatenation. Per
// [internal]rules/backend.md, SQL statements must be parameterized with
// $1, $2; this helper preserves that rule while still presenting a single
// call shape to enrollChannelRewrap and enrollDMRewrap.
//
// Used by RequestRewrap (explicit POST /rewrap path). The channel kind runs
// enrollPendingChannel, the same locked insert the auto-enroll path uses.
// Logging is delegated to callers — they have different log contexts.
func (h *Handler) enrollPending(ctx context.Context, kind, contextID, userID string) (inserted bool, err error) {
	var query string
	switch kind {
	case "channel":
		// The row is inserted only under the server visibility lock, after a
		// fresh VIEW re-check, so a concurrent VIEW removal cannot leave it behind.
		return h.enrollPendingChannel(ctx, contextID, userID)
	case "dm":
		query = `INSERT INTO dm_pending_key_requests (conversation_id, user_id)
		         VALUES ($1, $2)
		         ON CONFLICT (conversation_id, user_id) DO NOTHING`
	default:
		return false, fmt.Errorf("enrollPending: unknown kind %q", kind)
	}
	result, execErr := h.db.Exec(query, contextID, userID)
	if execErr != nil {
		return false, execErr
	}
	rows, rowsErr := result.RowsAffected()
	if rowsErr != nil {
		return false, fmt.Errorf("enrollPending: rows affected: %w", rowsErr)
	}
	return rows > 0, nil
}

// errEnrollResolverUnavailable fails auto-enroll closed when the handler has no
// resolver to re-check the caller's VIEW under the visibility lock.
var errEnrollResolverUnavailable = errors.New("enroll pending channel: resolver unavailable")

// enrollPendingTimeout bounds the enroll, including its wait on the per-server
// visibility lock. The RBAC role-mutation transactions use the same 3 s, as a
// lock_timeout on their row-lock waits after they take that lock.
const enrollPendingTimeout = 3 * time.Second

// enrollPendingChannel auto-enrolls userID into pending_key_requests for
// channelID only while userID can still view it. The insert runs in a
// transaction whose first statement is the server visibility lock, and the
// viewer check is repeated under it, so a concurrent VIEW removal either
// commits first (and the check refuses) or waits for this commit (and its
// capture purges the row).
func (h *Handler) enrollPendingChannel(ctx context.Context, channelID, userID string) (inserted bool, err error) {
	if h.resolver == nil {
		return false, errEnrollResolverUnavailable
	}
	var serverID string
	var alreadyPending bool
	if err := h.db.QueryRowContext(ctx, `SELECT c.server_id, EXISTS (
			SELECT 1 FROM pending_key_requests p WHERE p.channel_id = c.id AND p.user_id = $2)
		FROM channels c WHERE c.id = $1`, channelID, userID).Scan(&serverID, &alreadyPending); err != nil {
		return false, fmt.Errorf("enroll pending channel: read server: %w", err)
	}
	if alreadyPending {
		// A repeated fetch while the request waits for a key needs no lock.
		return false, nil
	}

	// The bound caps how long a member-triggered enroll holds a pool
	// connection while it waits on the server-wide lock. A timed-out enroll is
	// retried by the caller's next key fetch or rewrap request.
	txCtx, cancel := context.WithTimeout(ctx, enrollPendingTimeout)
	defer cancel()
	// READ COMMITTED is pinned so the VIEW re-check below sees a removal that
	// committed while this transaction waited on the lock.
	tx, err := h.db.BeginTx(txCtx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return false, fmt.Errorf("enroll pending channel: begin: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("enroll pending channel: rollback: %w", rbErr))
		}
	}()
	if err := rbac.LockServerVisibilityCapture(txCtx, tx, serverID); err != nil {
		return false, fmt.Errorf("enroll pending channel: %w", err)
	}
	// The visibility lock is held to commit, so the insert's foreign-key row
	// locks must give up fast instead of holding every RBAC writer behind it.
	if _, err := tx.ExecContext(txCtx, `SET LOCAL lock_timeout = '500ms'`); err != nil {
		return false, fmt.Errorf("enroll pending channel: lock timeout: %w", err)
	}
	viewers, err := h.resolver.FilterVisibleUserIDsForChannelTx(txCtx, tx, serverID, channelID, []string{userID})
	if err != nil {
		return false, fmt.Errorf("enroll pending channel: check viewer: %w", err)
	}
	if len(viewers) != 1 {
		return false, nil
	}
	eligible, err := filterNSFWKeyRecipientsTx(txCtx, tx, channelID, viewers)
	if err != nil {
		return false, fmt.Errorf("enroll pending channel: check nsfw: %w", err)
	}
	if len(eligible) != 1 {
		return false, nil
	}
	result, err := tx.ExecContext(txCtx, `INSERT INTO pending_key_requests (channel_id, user_id)
		VALUES ($1, $2)
		ON CONFLICT (channel_id, user_id) DO NOTHING`, channelID, userID)
	if err != nil {
		return false, fmt.Errorf("enroll pending channel: insert: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("enroll pending channel: rows affected: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("enroll pending channel: commit: %w", err)
	}
	return rows > 0, nil
}

func (h *Handler) enrollDMPendingGuarded(ctx context.Context, conversationID, userID string) (bool, error) {
	participantID, parseErr := uuid.Parse(userID)
	if parseErr != nil {
		return false, errDMKeyFetchNotParticipant
	}
	for attempt := 0; attempt < 2; attempt++ {
		tx, err := h.db.BeginTx(ctx, nil)
		if err != nil {
			return false, fmt.Errorf("begin guarded dm enrollment: %w", err)
		}
		inserted := false
		err = func() error {
			if _, err := dmblock.PrepareConversationTx(ctx, tx, conversationID, []uuid.UUID{participantID}, dmblock.LockShare, dmblock.LockShare); err != nil {
				return err
			}
			var participant string
			if err := tx.QueryRowContext(ctx, `SELECT user_id FROM dm_participants WHERE conversation_id=$1 AND user_id=$2 FOR SHARE`, conversationID, userID).Scan(&participant); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return errDMKeyFetchNotParticipant
				}
				return fmt.Errorf("recheck guarded dm enrollment participant: %w", err)
			}
			result, err := tx.ExecContext(ctx, `INSERT INTO dm_pending_key_requests (conversation_id,user_id) VALUES ($1,$2) ON CONFLICT (conversation_id,user_id) DO NOTHING`, conversationID, userID)
			if err != nil {
				return fmt.Errorf("insert guarded dm enrollment: %w", err)
			}
			rows, err := result.RowsAffected()
			if err != nil {
				return err
			}
			inserted = rows > 0
			if err := tx.Commit(); err != nil {
				return fmt.Errorf("commit guarded dm enrollment: %w", err)
			}
			return nil
		}()
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Error("Failed to rollback DM pending-enrollment transaction", "error", rbErr)
		}
		if errors.Is(err, dmblock.ErrMembershipChanged) && attempt == 0 {
			continue
		}
		return inserted, err
	}
	return false, dmblock.ErrMembershipChanged
}

// RequestRewrap enrolls the caller into the peer-fulfillment queue for a
// missing channel/DM key. Idempotent: ON CONFLICT DO NOTHING.
// POST /api/v1/e2ee/keys/:context_id/rewrap
//
// Security (per [internal]rules/e2ee.md):
//   - Takes NO request body. Server uses existing peer-fulfillment flow
//     which relies on ALREADY-STORED pubkeys; no client-supplied pubkey
//     is ever consumed.
//   - RBAC before any DB write: server member (channel) or DM participant.
//   - Rate-limited per-user at the route layer (10/min).
//   - Logs context_id, user_id, action only. No key material.
//
// The channel vs DM branches are extracted into enrollChannelRewrap and
// enrollDMRewrap helpers to keep cognitive complexity under the SonarQube
// threshold of 15 (S3776) and eliminate Block B duplication between the
// two enrollment paths.
func (h *Handler) RequestRewrap(c *gin.Context) {
	userID := c.GetString("user_id")
	contextID, err := requestid.Param(c, "context_id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidContextID})
		return
	}

	// Resolve channel vs DM. CV-CAN-005: channel-key rewrap enrollment requires
	// channel VIEW, not just membership — a hidden-channel member must not enroll
	// for its key distribution. A no-view member routes to the DM branch, which
	// returns not-found (no existence oracle).
	isChannel, canView, err := h.channelKeyAccess(c.Request.Context(), contextID, userID)
	if err != nil {
		h.log.Error("re_wrap_request: channel check failed",
			"kind", "re_wrap_check_db_error",
			"context_id", contextID,
			"user_id", userID,
			"error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedProcessRewrap})
		return
	}

	if isChannel && canView {
		h.enrollChannelRewrap(c, contextID, userID)
		return
	}

	// CV-CAN-005: a member without channel VIEW must be indistinguishable from a
	// caller probing a non-existent context. Falling through to enrollDMRewrap
	// would reach respondNotMemberOrUnknown, which returns 403 for an existing
	// (hidden) channel but 404 for an unknown context — an existence oracle. Emit
	// the same 404 an unknown context yields instead of leaking existence via 403.
	if isChannel {
		h.log.Info("re_wrap_request: no-view channel member",
			"kind", "re_wrap_no_view",
			"context_id", sanitizeID(contextID),
			"user_id", sanitizeID(userID))
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgContextNotFound})
		return
	}

	h.enrollDMRewrap(c, contextID, userID)
}

// enrollChannelRewrap handles the channel half of RequestRewrap: inserts a row
// into pending_key_requests only if the caller still has VIEW under the server
// visibility lock (idempotent via ON CONFLICT DO NOTHING), and answers 202
// either way. An enroll error, including the 3 s lock bound, answers 500.
//
// Extracted from RequestRewrap to keep cognitive complexity under the SonarQube
// S3776 threshold of 15 and eliminate code duplication with enrollDMRewrap.
func (h *Handler) enrollChannelRewrap(c *gin.Context, contextID, userID string) {
	inserted, enrollErr := h.enrollPending(c.Request.Context(), "channel", contextID, userID)
	if enrollErr != nil {
		h.log.Error("re_wrap_request: channel enrollment insert failed",
			"kind", "re_wrap_insert_db_error",
			"context_id", contextID,
			"user_id", userID,
			"error", enrollErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedEnrollRewrap})
		return
	}
	h.emitEnrollResult(c, contextID, userID, "channel", inserted)
}

// enrollDMRewrap handles the DM half of RequestRewrap: verifies participation,
// distinguishes unknown-context (404) from non-participant (403), and inserts
// into dm_pending_key_requests on success.
//
// Extracted from RequestRewrap to keep cognitive complexity under the SonarQube
// S3776 threshold of 15 and eliminate code duplication with enrollChannelRewrap.
func (h *Handler) enrollDMRewrap(c *gin.Context, contextID, userID string) {
	var isDMParticipant bool
	err := h.db.QueryRow(`
		SELECT EXISTS(
			SELECT 1 FROM dm_conversations dc
			INNER JOIN dm_participants dp ON dp.conversation_id = dc.id AND dp.user_id = $2
			WHERE dc.id = $1
		)
	`, contextID, userID).Scan(&isDMParticipant)
	if err != nil {
		h.log.Error("re_wrap_request: dm check failed",
			"kind", "re_wrap_check_db_error",
			"context_id", contextID,
			"user_id", userID,
			"error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedProcessRewrap})
		return
	}

	if !isDMParticipant {
		h.respondNotMemberOrUnknown(c, contextID, userID)
		return
	}

	inserted, enrollErr := h.enrollDMPendingGuarded(c.Request.Context(), contextID, userID)
	if enrollErr != nil {
		h.log.Error("re_wrap_request: dm enrollment insert failed",
			"kind", "re_wrap_insert_db_error",
			"context_id", contextID,
			"user_id", userID,
			"error", enrollErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedEnrollRewrap})
		return
	}
	h.emitEnrollResult(c, contextID, userID, "dm", inserted)
}

// emitEnrollResult writes the structured log line corresponding to whether
// the insert happened (re_wrap_enrolled vs re_wrap_already_enrolled) and
// sends the 202 response. Extracted to deduplicate the symmetric tails of
// enrollChannelRewrap and enrollDMRewrap (SonarQube duplication threshold).
func (h *Handler) emitEnrollResult(c *gin.Context, contextID, userID, contextKind string, inserted bool) {
	if inserted {
		h.log.Info("re_wrap_enrolled",
			"kind", "re_wrap_enrolled",
			"context_id", contextID,
			"user_id", userID,
			"context_kind", contextKind)
	} else {
		h.log.Info("re_wrap_already_enrolled",
			"kind", "re_wrap_already_enrolled",
			"context_id", contextID,
			"user_id", userID,
			"context_kind", contextKind)
	}
	c.JSON(http.StatusAccepted, gin.H{"enrolled": true, "kind": contextKind})
}

// respondNotMemberOrUnknown distinguishes "context doesn't exist" (404) from
// "caller isn't a member or participant" (403) when neither the channel-member
// nor DM-participant checks matched. Extracted so enrollDMRewrap stays under
// the cognitive-complexity threshold (S3776).
func (h *Handler) respondNotMemberOrUnknown(c *gin.Context, contextID, userID string) {
	var contextExists bool
	ceErr := h.db.QueryRow(`
		SELECT EXISTS(SELECT 1 FROM channels WHERE id = $1)
		OR EXISTS(SELECT 1 FROM dm_conversations WHERE id = $1)
	`, contextID).Scan(&contextExists)
	if ceErr != nil {
		// error field included for incident triage; per observability.md this is not key material.
		h.log.Error("re_wrap_request: context existence check failed",
			"kind", "re_wrap_check_db_error",
			"context_id", contextID,
			"user_id", userID,
			"error", ceErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedProcessRewrap})
		return
	}
	if !contextExists {
		h.log.Info("re_wrap_request: unknown context",
			"kind", "re_wrap_unknown_context",
			"context_id", contextID,
			"user_id", userID)
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgContextNotFound})
		return
	}
	h.log.Info("re_wrap_request: not member or participant",
		"kind", "re_wrap_not_member",
		"context_id", contextID,
		"user_id", userID)
	c.JSON(http.StatusForbidden, gin.H{"error": errMsgNotMemberOrParticipant})
}

func (h *Handler) getChannelKeyResponse(c *gin.Context, contextID, userID string) {
	key, err := h.fetchChannelKey(contextID, userID, c.Query("version"))
	if err == errInvalidVersion {
		c.JSON(http.StatusBadRequest, e2eekeys.ErrorResponse{
			Error: errMsgInvalidVersion,
			Code:  e2eekeys.CodeInvalidRequest,
			Kind:  e2eekeys.KindChannel,
		})
		return
	}
	if err == sql.ErrNoRows {
		issued := func() (int, error) { return keyrotation.IssuedChannelEpoch(c.Request.Context(), h.db, contextID) }
		if h.undeliverableVersionedMiss(issued, contextID, c.Query("version")) {
			respondUndeliverableVersionedMiss(c, e2eekeys.KindChannel)
			return
		}
		// Auto-enroll caller into pending_key_requests (#1023 — missing-wrap recovery).
		// Idempotent via ON CONFLICT DO NOTHING. Complement to POST /rewrap
		// (RequestRewrap): gives immediate enrollment without requiring a second
		// round-trip from the client. The insert re-checks VIEW under the server
		// visibility lock, so a concurrent VIEW removal cannot leave a row behind.
		inserted, enrollErr := h.enrollPendingChannel(c.Request.Context(), contextID, userID)
		if enrollErr != nil {
			// Log but don't fail the request — the 404+pending response is the
			// contract; auto-enroll is a defense-in-depth side effect.
			h.log.Error("auto-enroll pending channel insert failed",
				"kind", "auto_enroll_insert_db_error",
				"context_id", contextID,
				"user_id", userID,
				"error", enrollErr)
		} else if inserted {
			h.log.Info("auto-enrolled pending channel request",
				"kind", "enroll_pending_channel",
				"context_id", contextID,
				"user_id", userID)
		}

		h.log.Info("e2ee key fetch: no channel key row",
			"kind", "no_channel_key_row",
			"context_id", contextID,
			"user_id", userID,
			"version", c.Query("version"))
		c.JSON(http.StatusNotFound, e2eekeys.ErrorResponse{
			Error:   errMsgNoEncryptionKey,
			Code:    e2eekeys.CodeNoKeyYet,
			Kind:    e2eekeys.KindChannel,
			Pending: true,
		})
		return
	}
	if err != nil {
		h.log.Error("e2ee key fetch: channel key query failed",
			"kind", "channel_key_fetch_db_error",
			"context_id", contextID,
			"user_id", userID,
			"error", err)
		c.JSON(http.StatusInternalServerError, e2eekeys.ErrorResponse{
			Error: errMsgFailedFetchKeys,
			Code:  e2eekeys.CodeInternalError,
			Kind:  e2eekeys.KindUnknown,
		})
		return
	}

	c.JSON(http.StatusOK, e2eekeys.KeyResponse{
		Key: e2eekeys.KeyPayload{
			WrappedKey: key.WrappedKey,
			KeyVersion: key.KeyVersion,
		},
		Kind: e2eekeys.KindChannel,
	})
}

var errInvalidVersion = fmt.Errorf("invalid version parameter")

func (h *Handler) fetchChannelKey(channelID, userID, versionStr string) (models.ChannelKey, error) {
	var key models.ChannelKey
	if versionStr != "" {
		var version int
		if _, scanErr := fmt.Sscanf(versionStr, "%d", &version); scanErr != nil || version <= 0 {
			return key, errInvalidVersion
		}
		err := h.db.QueryRow(
			`SELECT id, channel_id, user_id, wrapped_key, key_version, created_at
			 FROM channel_keys
			 WHERE channel_id = $1 AND user_id = $2 AND key_version = $3`,
			channelID, userID, version,
		).Scan(&key.ID, &key.ChannelID, &key.UserID, &key.WrappedKey, &key.KeyVersion, &key.CreatedAt)
		return key, err
	}
	err := h.db.QueryRow(
		`SELECT id, channel_id, user_id, wrapped_key, key_version, created_at
		 FROM channel_keys
		 WHERE channel_id = $1 AND user_id = $2
		 ORDER BY key_version DESC LIMIT 1`,
		channelID, userID,
	).Scan(&key.ID, &key.ChannelID, &key.UserID, &key.WrappedKey, &key.KeyVersion, &key.CreatedAt)
	return key, err
}

type dmKey struct {
	ID             string `json:"id"`
	ConversationID string `json:"conversation_id"`
	UserID         string `json:"user_id"`
	WrappedKey     string `json:"wrapped_key"`
	KeyVersion     int    `json:"key_version"`
	CreatedAt      string `json:"created_at"`
}

// undeliverableVersionedMiss reports whether a versioned fetch that found no
// row asked for an epoch no pending request can deliver. A pending request is
// only ever fulfilled with the context's issued epoch (the channel query's
// active-epoch join, pendingKeyRequestsPage), so a miss for any other epoch —
// superseded, or above anything issued — would only page holders for a key
// they will never send, and pending:true leaves the row waiting forever
// (#2822). The issued epoch itself stays pending, including a successor whose
// wraps are still being distributed. A lookup failure reports false, which
// keeps the pre-existing enroll-and-wait contract.
func (h *Handler) undeliverableVersionedMiss(issued func() (int, error), contextID, versionStr string) bool {
	if versionStr == "" {
		return false
	}
	var requested int
	if _, err := fmt.Sscanf(versionStr, "%d", &requested); err != nil {
		return false
	}
	issuedEpoch, err := issued()
	if err != nil {
		h.log.Error("e2ee key fetch: issued epoch lookup failed",
			"kind", "issued_epoch_lookup_db_error",
			"context_id", contextID,
			"error", err)
		return false
	}
	return requested != issuedEpoch
}

// respondUndeliverableVersionedMiss answers a versioned miss no holder can
// deliver: final, no enrollment.
func respondUndeliverableVersionedMiss(c *gin.Context, kind e2eekeys.Kind) {
	c.JSON(http.StatusNotFound, e2eekeys.ErrorResponse{
		Error:   errMsgNoEncryptionKey,
		Code:    e2eekeys.CodeNoKeyYet,
		Kind:    kind,
		Pending: false,
	})
}

// fetchDMKeyLocked performs membership, key selection and the epoch decision
// under one parent/participant lock. A Block can therefore never remove a
// recipient between the former preflight and its wrapped-key read.
func (h *Handler) fetchDMKeyLocked(ctx context.Context, conversationID, userID, versionStr string) (dmKey, bool, int, error) {
	version, err := parseDMKeyVersion(versionStr)
	if err != nil {
		return dmKey{}, false, 0, err
	}
	participantID, parseErr := uuid.Parse(userID)
	if parseErr != nil {
		return dmKey{}, false, 0, errDMKeyFetchNotParticipant
	}
	for attempt := 0; attempt < 2; attempt++ {
		key, revoked, successorEpoch, fetchErr := h.fetchDMKeyLockedAttempt(ctx, conversationID, userID, participantID, versionStr, version)
		if errors.Is(fetchErr, dmblock.ErrMembershipChanged) && attempt == 0 {
			continue
		}
		return key, revoked, successorEpoch, fetchErr
	}
	return dmKey{}, false, 0, dmblock.ErrMembershipChanged
}

func parseDMKeyVersion(versionStr string) (int, error) {
	if versionStr == "" {
		return 0, nil
	}
	var version int
	scanned, err := fmt.Sscanf(versionStr, "%d", &version)
	if err != nil || scanned != 1 || version <= 0 {
		return 0, errInvalidVersion
	}
	return version, nil
}

func (h *Handler) fetchDMKeyLockedAttempt(ctx context.Context, conversationID, userID string, participantID uuid.UUID, versionStr string, version int) (dmKey, bool, int, error) {
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return dmKey{}, false, 0, fmt.Errorf("begin locked dm key fetch: %w", err)
	}
	key, revoked, successorEpoch, fetchErr := fetchDMKeyLockedTx(ctx, tx, conversationID, userID, participantID, versionStr, version)
	if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
		h.log.Error("Failed to rollback DM key-fetch transaction", "error", rbErr)
	}
	return key, revoked, successorEpoch, fetchErr
}

func fetchDMKeyLockedTx(ctx context.Context, tx *sql.Tx, conversationID, userID string, participantID uuid.UUID, versionStr string, version int) (dmKey, bool, int, error) {
	if err := confirmDMKeyConversationTx(ctx, tx, conversationID); err != nil {
		return dmKey{}, false, 0, err
	}
	if _, err := dmblock.PrepareConversationTx(ctx, tx, conversationID, []uuid.UUID{participantID}, dmblock.LockShare, dmblock.LockShare); err != nil {
		return dmKey{}, false, 0, err
	}
	if err := lockDMKeyParticipantTx(ctx, tx, conversationID, userID); err != nil {
		return dmKey{}, false, 0, err
	}
	key, err := readLockedDMKeyTx(ctx, tx, conversationID, userID, versionStr, version)
	if errors.Is(err, sql.ErrNoRows) {
		successor := 0
		if versionStr == "" {
			if successor, err = dmOrphanedSuccessorTx(ctx, tx, conversationID); err != nil {
				return dmKey{}, false, 0, err
			}
		}
		if commitErr := tx.Commit(); commitErr != nil {
			return dmKey{}, false, 0, fmt.Errorf("commit missing dm key: %w", commitErr)
		}
		if successor > 0 {
			return dmKey{}, true, successor, nil
		}
		return dmKey{}, false, 0, sql.ErrNoRows
	}
	if err != nil {
		return dmKey{}, false, 0, err
	}
	// A versioned fetch is a history read. Only the current-key request is
	// refused for a revoked epoch; the successor is read under the same locks.
	revoked := false
	successorEpoch := 0
	if versionStr == "" {
		revoked, successorEpoch, err = dmKeyRevokedTx(ctx, tx, conversationID, key.KeyVersion)
		if err != nil {
			return dmKey{}, false, 0, err
		}
	}
	if revoked {
		// The reader's newest key can be older than the epoch that lost its holders.
		orphaned, err := dmOrphanedSuccessorTx(ctx, tx, conversationID)
		if err != nil {
			return dmKey{}, false, 0, err
		}
		successorEpoch = max(successorEpoch, orphaned)
	}
	if err := tx.Commit(); err != nil {
		return dmKey{}, false, 0, fmt.Errorf("commit locked dm key fetch: %w", err)
	}
	return key, revoked, successorEpoch, nil
}

func confirmDMKeyConversationTx(ctx context.Context, tx *sql.Tx, conversationID string) error {
	// This is classification-only: authorization still comes from the locked
	// participant recheck below. PrepareConversationTx deliberately collapses an
	// empty participant snapshot into ErrUnavailable, so probe the parent first.
	var conversationExists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM dm_conversations WHERE id = $1)`, conversationID).Scan(&conversationExists); err != nil {
		return fmt.Errorf("check dm key conversation: %w", err)
	}
	if !conversationExists {
		return errDMKeyFetchNotParticipant
	}
	return nil
}

func lockDMKeyParticipantTx(ctx context.Context, tx *sql.Tx, conversationID, userID string) error {
	var locked string
	err := tx.QueryRowContext(ctx, `SELECT user_id FROM dm_participants WHERE conversation_id = $1 AND user_id = $2 FOR SHARE`, conversationID, userID).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return errDMKeyFetchNotParticipant
	}
	if err != nil {
		return fmt.Errorf("lock dm key participant: %w", err)
	}
	return nil
}

func readLockedDMKeyTx(ctx context.Context, tx *sql.Tx, conversationID, userID, versionStr string, version int) (dmKey, error) {
	var key dmKey
	var err error
	if versionStr != "" {
		err = tx.QueryRowContext(ctx, `SELECT id, conversation_id, user_id, wrapped_key, key_version, created_at FROM dm_channel_keys WHERE conversation_id=$1 AND user_id=$2 AND key_version=$3`, conversationID, userID, version).Scan(&key.ID, &key.ConversationID, &key.UserID, &key.WrappedKey, &key.KeyVersion, &key.CreatedAt)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT id, conversation_id, user_id, wrapped_key, key_version, created_at FROM dm_channel_keys WHERE conversation_id=$1 AND user_id=$2 ORDER BY key_version DESC LIMIT 1`, conversationID, userID).Scan(&key.ID, &key.ConversationID, &key.UserID, &key.WrappedKey, &key.KeyVersion, &key.CreatedAt)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return dmKey{}, fmt.Errorf("read locked dm key: %w", err)
	}
	return key, err
}

func dmKeyRevokedTx(ctx context.Context, tx *sql.Tx, conversationID string, keyVersion int) (bool, int, error) {
	var successorEpoch int
	err := tx.QueryRowContext(ctx, `
		SELECT successor_epoch FROM dm_key_revocations
		WHERE conversation_id = $1 AND revoked_epoch = $2
	`, conversationID, keyVersion).Scan(&successorEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("read locked dm key revocation: %w", err)
	}
	return true, successorEpoch, nil
}

// dmOrphanedSuccessorTx returns the epoch that a reader without its key may
// claim: the successor of a revoked newest epoch that no participant holds.
// It returns 0 when there is none, and the reader then waits for a holder.
func dmOrphanedSuccessorTx(ctx context.Context, tx *sql.Tx, conversationID string) (int, error) {
	var newest int
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(key_version), 0) FROM dm_channel_keys WHERE conversation_id = $1`,
		conversationID,
	).Scan(&newest); err != nil {
		return 0, fmt.Errorf("read dm newest epoch: %w", err)
	}
	orphaned, err := dmEpochOrphanedTx(ctx, tx, conversationID, newest)
	if err != nil || !orphaned {
		return 0, err
	}
	_, successor, err := dmKeyRevokedTx(ctx, tx, conversationID, newest)
	return successor, err
}

func (h *Handler) getDMKeyResponse(c *gin.Context, contextID, userID string) {

	key, revokedLocked, successorEpoch, err := h.fetchDMKeyLocked(c.Request.Context(), contextID, userID, c.Query("version"))
	if errors.Is(err, errDMKeyFetchNotParticipant) || errors.Is(err, dmblock.ErrUnavailable) {
		c.JSON(http.StatusNotFound, e2eekeys.ErrorResponse{Error: errMsgContextNotFoundOrDenied, Code: e2eekeys.CodeNotMember, Kind: e2eekeys.KindUnknown})
		return
	}
	if err == errInvalidVersion {
		c.JSON(http.StatusBadRequest, e2eekeys.ErrorResponse{
			Error: errMsgInvalidVersion,
			Code:  e2eekeys.CodeInvalidRequest,
			Kind:  e2eekeys.KindDM,
		})
		return
	}

	if err == sql.ErrNoRows {
		issued := func() (int, error) { return keyrotation.IssuedDMEpoch(c.Request.Context(), h.db, contextID) }
		if h.undeliverableVersionedMiss(issued, contextID, c.Query("version")) {
			respondUndeliverableVersionedMiss(c, e2eekeys.KindDM)
			return
		}
		// Auto-enroll caller into dm_pending_key_requests (#1023).
		// Mirror of getChannelKeyResponse auto-enroll path.
		inserted, enrollErr := h.enrollDMPendingGuarded(c.Request.Context(), contextID, userID)
		if enrollErr != nil {
			h.log.Error("auto-enroll pending dm insert failed",
				"kind", "auto_enroll_insert_db_error",
				"context_id", contextID,
				"user_id", userID,
				"error", enrollErr)
		} else if inserted {
			h.log.Info("auto-enrolled pending dm request",
				"kind", "enroll_pending_dm",
				"context_id", contextID,
				"user_id", userID)
			// The guarded transaction has committed. Page holders only for the
			// first enrollment; ON CONFLICT retries must not re-trigger the queue.
			h.notifyDMKeyNeeded(contextID, userID)
		}

		h.log.Info("e2ee key fetch: no DM key row",
			"kind", "no_dm_key_row",
			"context_id", contextID,
			"user_id", userID)
		c.JSON(http.StatusNotFound, e2eekeys.ErrorResponse{
			Error:   errMsgNoEncryptionKey,
			Code:    e2eekeys.CodeNoKeyYet,
			Kind:    e2eekeys.KindDM,
			Pending: true,
		})
		return
	}
	if err != nil {
		h.log.Error("e2ee key fetch: DM key query failed",
			"kind", "dm_key_fetch_db_error",
			"context_id", contextID,
			"user_id", userID,
			"error", err)
		c.JSON(http.StatusInternalServerError, e2eekeys.ErrorResponse{
			Error: errMsgFailedFetchKeys,
			Code:  e2eekeys.CodeInternalError,
			Kind:  e2eekeys.KindUnknown,
		})
		return
	}

	if revokedLocked {
		h.log.Info("e2ee key fetch: dm epoch revoked",
			"kind", "dm_epoch_revoked",
			"context_id", contextID,
			"user_id", userID)
		c.JSON(http.StatusNotFound, e2eekeys.ErrorResponse{
			Error:          "Key epoch has been revoked; rekey required",
			Code:           e2eekeys.CodeRevokedEpoch,
			Kind:           e2eekeys.KindDM,
			SuccessorEpoch: successorEpoch,
		})
		return
	}

	c.JSON(http.StatusOK, e2eekeys.KeyResponse{
		Key: e2eekeys.KeyPayload{
			WrappedKey: key.WrappedKey,
			KeyVersion: key.KeyVersion,
		},
		Kind: e2eekeys.KindDM,
	})
}

// DistributeUnifiedKeys resolves a context_id and distributes wrapped keys.
// POST /e2ee/keys/:context_id
func (h *Handler) DistributeUnifiedKeys(c *gin.Context) {
	userID := c.GetString("user_id")
	contextID := c.Param("context_id")

	parsedContextID, parseErr := uuid.Parse(contextID)
	if parseErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidContextID})
		return
	}
	// Canonicalize before ANY downstream use (#1218 red-team). uuid.Parse accepts
	// upper-case, hyphen-less, braced and urn: spellings, and PostgreSQL's uuid_in
	// accepts the same set — so a re-spelled id passes the membership gate against
	// the same row while minting its OWN per-conversation rate-limit counter with a
	// full budget. A per-resource limiter keyed on raw path bytes therefore binds
	// only clients that use the id the server handed out, which is every honest
	// client and no attacker. Canonicalizing at the parse makes the Redis key, the
	// SQL parameter, the log fields and the WS payload share one representation,
	// closing the class rather than one payload.
	contextID = parsedContextID.String()

	// Don't parse the request body yet — route to channel or DM first.
	// DistributeChannelKeys will parse the body itself; parsing here would
	// consume the one-shot io.ReadCloser, causing a double-read 400 on delegation.

	// CV-CAN-005: gate the channel branch on channel VIEW, not mere server
	// membership. Delegating to DistributeChannelKeys for a member who lacks VIEW
	// would return 403, while an unknown context falls through to the DM branch
	// below and returns 404 — a hidden-channel existence oracle. Mirror the
	// unified GET/rewrap paths: a no-view member gets the same 404 as an unknown
	// context. channelKeyAccess fails closed on a resolver error (returns err),
	// matching the 500 those paths emit.
	//
	// VULN-079: the pre-check runs under the channel distribution's deadline,
	// which the delegated distribution then shares. The DM branch below keeps
	// the request context.
	channelCtx, cancelChannel := context.WithTimeout(c.Request.Context(), keyDistributionDeadline)
	defer cancelChannel()
	isMember, canView, err := h.channelKeyAccess(channelCtx, contextID, userID)
	if err != nil && channelCtx.Err() != nil {
		// A pre-check that ran out of time is not a denial.
		h.respondKeyDistributionError(c, withDistributionContextErr(channelCtx, err), contextID)
		return
	}
	if err != nil {
		h.log.Error("unified key distribution: channel check failed",
			"kind", "distribute_channel_check_db_error",
			"context_id", sanitizeID(contextID),
			"user_id", sanitizeID(userID),
			"error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDistributeKeys})
		return
	}

	if isMember && canView {
		c.Params = append(c.Params, gin.Param{Key: "id", Value: contextID})
		h.distributeChannelKeysWithin(channelCtx, c)
		return
	}

	if isMember {
		// Server member without channel VIEW: do not reveal the hidden channel's
		// existence via a 403. Emit the same not-found the DM branch yields for an
		// unknown context.
		h.log.Info("unified key distribution: no-view channel member",
			"kind", "distribute_no_view",
			"context_id", sanitizeID(contextID),
			"user_id", sanitizeID(userID))
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgContextNotFoundOrDenied})
		return
	}

	var isDM bool
	err = h.db.QueryRow(`
		SELECT EXISTS(
			SELECT 1 FROM dm_conversations dc
			INNER JOIN dm_participants dp ON dp.conversation_id = dc.id AND dp.user_id = $2
			WHERE dc.id = $1
		)
	`, contextID, userID).Scan(&isDM)
	if err != nil {
		// Split from the !isDM arm deliberately. Folded together, a driver
		// error answered an unlogged 404 — indistinguishable from a
		// non-participant on the wire AND absent from the logs, so a dropped
		// index or an exhausted pool presented as a flat 404 rate. The channel
		// branch above already logs and 500s for this same class.
		h.log.Error("Failed to check DM participation",
			"context_id", sanitizeID(contextID),
			"user_id", sanitizeID(userID),
			"error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDistributeKeys})
		return
	}
	if !isDM {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgContextNotFoundOrDenied})
		return
	}

	// Per-conversation rate limit (#1218). Placement is load-bearing in both
	// directions. It sits AFTER the membership check above, so a caller who is
	// not a participant is refused before any Redis key exists — in front of
	// that gate this would mint one key per attacker-chosen UUID, a
	// key-flooding primitive strictly worse than the write pressure it bounds.
	// It sits BEFORE the body parse, so a blocked request costs as little as
	// possible. It must never become gin middleware, which runs before the
	// handler and therefore on the wrong side of the gate; and it must stay
	// outside distributeDMKeys, whose transaction opens by locking the affected
	// users and checking the actor's credential epoch — a new early return after
	// that fence would consult it and then discard it.
	//
	// The 250ms admission bound mirrors RotateKey's. IsRateLimited fails open
	// on a Redis error, so without it a stalled Redis costs the ceiling AND
	// holds the request for the full server timeout — two failures for one
	// outage, where the design accepts only the first.
	rateLimitKey := fmt.Sprintf("ratelimit:dm_key_distribute:%s", contextID)
	admissionCtx, cancelAdmission := context.WithTimeout(c.Request.Context(), 250*time.Millisecond)
	blocked, retryAfter := middleware.IsRateLimited(
		admissionCtx, h.redis, rateLimitKey,
		dmKeyDistributeLimit, dmKeyDistributeWindow,
	)
	cancelAdmission()
	if blocked {
		middleware.RespondRateLimited(c, retryAfter, dmKeyDistributeLimit)
		return
	}

	h.distributeDMKeysFromRequest(c, userID, contextID)
}

// distributeDMKeysFromRequest binds the DM distribution body, reserves the
// rotation budget slot an explicit key_version needs, runs the distribution
// and writes the response. The caller has already admitted the participant
// and the per-conversation rate limit.
func (h *Handler) distributeDMKeysFromRequest(c *gin.Context, userID, contextID string) {
	var req DistributeChannelKeysRequest
	if !bindStrictJSONBody(c, &req, maxDMWrappedKeysRequestBytes) {
		return
	}
	if len(req.WrappedKeys) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	if len(req.WrappedKeys) > maxDMWrappedKeys || len(req.WrappedKeyVersions) > maxDMWrappedKeys {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTooManyWrappedKeys})
		return
	}
	// Refused before the budget reservation below, so a malformed map spends
	// no rotation budget.
	wrappedKeys, wrappedKeyVersions, ok := h.admitWrappedKeyMaps(c, req.WrappedKeys, req.WrappedKeyVersions)
	if !ok {
		return
	}

	// Only a key_version above every stored epoch can claim a successor, so only
	// such a request reserves a rotation budget slot: many holders can rewrap the
	// current key at once, and must not crowd out a rotation. The reservation is
	// made before the transaction (no Redis call runs inside it) and is consulted
	// only if the claim turns out to be an unfenced rotation; any other outcome
	// returns the slot. Every other request passes the zero value, which fails an
	// unfenced claim closed.
	var budget dmRotationBudgetReservation
	if req.KeyVersion != nil && !h.dmEpochStored(c.Request.Context(), contextID, *req.KeyVersion) {
		budget = h.reserveDMRotateBudget(c.Request.Context(), dmRotateBudgetKey(contextID))
	}
	outcome, distErr := h.distributeDMKeys(c.Request.Context(), userID, middleware.TokenCredentialEpoch(c), contextID, wrappedKeys, wrappedKeyVersions, dmRotationRequest{explicitVersion: req.KeyVersion, budget: budget})
	if distErr != nil || !outcome.unfencedRotation {
		h.releaseDMRotateBudget(budget)
	}
	if distErr != nil {
		var exhausted *dmRotationBudgetExhaustedError
		if errors.As(distErr, &exhausted) {
			middleware.RespondRateLimited(c, exhausted.retryAfter, dmRotateLimit)
			return
		}
		h.respondKeyDistributionError(c, distErr, contextID)
		return
	}
	c.JSON(http.StatusOK, gin.H{"distributed": len(outcome.delivered), "context_type": "dm"})
}

// dmEpochStored reports whether the conversation already holds keys at version
// or later. A failed read reports false, so the caller still reserves a slot.
func (h *Handler) dmEpochStored(ctx context.Context, conversationID string, version int) bool {
	var stored bool
	if err := h.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM dm_channel_keys WHERE conversation_id = $1 AND key_version >= $2)`,
		conversationID, version,
	).Scan(&stored); err != nil {
		h.log.Warn("dm stored epoch read failed", "error", err)
		return false
	}
	return stored
}

type dmKeyVersionQueryRower interface {
	QueryRowContext(context.Context, string, ...interface{}) *sql.Row
}

// resolveTargetKeyVersionDM mirrors resolveTargetKeyVersion for DM conversations.
// Returns the explicit version if the caller provided one > 0 (rotation path);
// otherwise returns the EXISTING max version so peer-fulfilled wraps of the
// cached CSK get tagged at the same epoch as established participants. For a
// brand-new conversation with no key rows, returns 1.
//
// CRITICAL: this MUST NOT compute MAX+1 on the fallback path. Stamping a peer
// fulfillment at a new version would break history decryption — the recovering
// user would get a row tagged at a version no historical message references.
// See PR #1080 / issue #1023.
// A read failure FAILS CLOSED (#1218). Clamping to 1 on a driver error was the
// one fallback this function's own contract forbids: for an established
// conversation it stamps the wrapped key at a version no historical message
// references — the exact history-decryption break described above — and answers
// 200, so neither the distributor nor the recovering recipient learns anything
// went wrong. A read error is indistinguishable from "brand-new conversation"
// at this point, so the only safe reading is to refuse. The deleted
// dm.resolveDMDistributionKeyVersion failed closed here; this is now the only
// path that can.
func resolveTargetKeyVersionDM(
	ctx context.Context,
	querier dmKeyVersionQueryRower,
	conversationID string,
	explicitVersion *int,
) (int, error) {
	if explicitVersion != nil && *explicitVersion > 0 {
		return *explicitVersion, nil
	}
	var v int
	if err := querier.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(key_version), 1) FROM dm_channel_keys WHERE conversation_id = $1`,
		conversationID,
	).Scan(&v); err != nil {
		return 0, fmt.Errorf("resolve dm key version: %w", err)
	}
	if v < 1 {
		// COALESCE(MAX(...), 1) cannot yield < 1 over a column holding only
		// values this service wrote, so arriving here means the row or the
		// driver disagrees with that reasoning. Refuse rather than substitute:
		// an unreachable branch that rejects is a backstop, an unreachable
		// branch that substitutes is a latent breach of the same invariant the
		// error return above exists to protect ([internal]rules/e2ee.md).
		return 0, fmt.Errorf("resolve dm key version: non-positive epoch %d", v)
	}
	return v, nil
}

// distributeDMKeys mirrors distributeChannelKeysToMembers' guarded-transaction
// shape (#2201): one tx, actor epoch checked under user locks before domain
// locks, post-commit notifications.
// insertWrappedDMKeyTx is the per-target DM counterpart of
// insertWrappedChannelKeysTx for the unified-DM branch: inserted=false means an idempotent duplicate; any error (statement OR
// RowsAffected — the latter leaves delivery unknowable, Codex #2397 review)
// fails the batch.
func insertWrappedDMKeyTx(ctx context.Context, tx *sql.Tx, conversationID, memberUserID, wrappedKey string, keyVersion int) (inserted bool, err error) {
	result, err := tx.ExecContext(ctx, `
		INSERT INTO dm_channel_keys (conversation_id, user_id, wrapped_key, key_version)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (conversation_id, user_id, key_version) DO NOTHING
	`, conversationID, memberUserID, wrappedKey, keyVersion)
	if err != nil {
		return false, fmt.Errorf("store dm key: %w", err)
	}
	rowsAffected, raErr := result.RowsAffected()
	if raErr != nil {
		return false, fmt.Errorf("dm key rows affected: %w", raErr)
	}
	return rowsAffected > 0, nil
}

// enqueueDMKeyRequest is the DM analogue of enqueueChannelKeyRequest (#2420
// self-heal): idempotent re-request for a recipient skipped as stale.
func enqueueDMKeyRequest(ctx context.Context, tx *sql.Tx, conversationID, userID string) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO dm_pending_key_requests (conversation_id, user_id)
		 VALUES ($1, $2) ON CONFLICT (conversation_id, user_id) DO NOTHING`,
		conversationID, userID)
	return err
}

// distributeOneDMKey processes one DM distribution target inside the caller's
// epoch-guarded transaction: the current-participant and #2420 recipient-
// freshness guards, then the idempotent insert. A stale or removed recipient is
// skipped (inserted=false); a stale recipient additionally gets a self-heal
// enqueue. A target with no wrapped_key_versions entry fails the batch: the
// wrap routes refuse such a map before they get here, so only a direct caller
// can reach this. Any statement error fails the batch (25P02). Its sole caller
// holds the participant-set lock.
func distributeOneDMKey(ctx context.Context, tx *sql.Tx, conversationID, memberUserID, wrappedKey string, wrappedKeyVersions map[string]int, keyVersion int) (dmRecipientOutcome, error) {
	var current bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM dm_participants
			WHERE conversation_id = $1 AND user_id = $2
		)
	`, conversationID, memberUserID).Scan(&current); err != nil {
		return dmRecipientSkippedNotParticipant, fmt.Errorf("read dm key distribution recipient: %w", err)
	}
	if !current {
		return dmRecipientSkippedNotParticipant, nil
	}
	wrappedVersion, ok := wrappedKeyVersions[memberUserID]
	if !ok {
		return dmRecipientSkippedStaleKey, &wrappedKeyVersionsError{reason: wrappedKeyVersionsMissing}
	}
	fresh, fErr := recipientKeyFresh(ctx, tx, memberUserID, wrappedVersion)
	if fErr != nil {
		return dmRecipientSkippedStaleKey, fErr
	}
	if !fresh {
		// keyVersion is the batch's epoch-validated version, never a
		// caller-supplied one (VULN-207).
		held, hErr := dmActorHoldsEpochTx(ctx, tx, conversationID, memberUserID, keyVersion)
		if hErr != nil {
			return dmRecipientSkippedStaleKey, hErr
		}
		if held {
			return dmRecipientAlreadyHeld, nil
		}
		if eErr := enqueueDMKeyRequest(ctx, tx, conversationID, memberUserID); eErr != nil {
			return dmRecipientSkippedStaleKey, fmt.Errorf("enqueue dm self-heal: %w", eErr)
		}
		return dmRecipientSkippedStaleKey, nil
	}
	inserted, err := insertWrappedDMKeyTx(ctx, tx, conversationID, memberUserID, wrappedKey, keyVersion)
	if err != nil {
		return dmRecipientAlreadyHeld, err
	}
	if !inserted {
		return dmRecipientAlreadyHeld, nil
	}
	return dmRecipientInserted, nil
}

// lockDMKeyDistributionUsers takes every user-row lock this request can need
// before touching the DM scope. The UUID ordering is load-bearing: account
// erasure locks its affected users before its conversation scopes, so lazy
// recipient locks here could form a cycle with that path.
func lockDMKeyDistributionUsers(ctx context.Context, tx *sql.Tx, conversationID, actorID, tokenEpoch string) ([]uuid.UUID, error) {
	actorUUID, err := uuid.Parse(actorID)
	if err != nil {
		return nil, fmt.Errorf("parse dm key distributor: %w", err)
	}
	subjects, err := dmblock.LockConversationUsersTx(ctx, tx, conversationID, []uuid.UUID{actorUUID}, dmblock.LockShare)
	if err != nil {
		if errors.Is(err, dmblock.ErrUnavailable) || errors.Is(err, dmblock.ErrMembershipChanged) {
			return nil, errDMKeyDistributorNotParticipant
		}
		return nil, fmt.Errorf("lock dm key distribution users: %w", err)
	}

	var credentialEpoch sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT credential_epoch FROM users WHERE id = $1`, actorUUID).Scan(&credentialEpoch); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errDMKeyDistributorNotParticipant
		}
		return nil, fmt.Errorf("read dm key distributor credential epoch: %w", err)
	}
	if err := credepoch.MatchEpoch(credentialEpoch, tokenEpoch); err != nil {
		return nil, err
	}
	return subjects, nil
}

// dmRotationRequest carries the explicit key_version a caller claims and the
// rotation budget reservation made for it.
type dmRotationRequest struct {
	explicitVersion *int
	budget          dmRotationBudgetReservation
}

// distributeDMKeys runs one DM distribution transaction. budget is the
// rotation budget reservation the caller made before it; the zero value
// refuses an unfenced rotation. The caller releases the reservation unless
// the outcome is a committed unfenced rotation.
func (h *Handler) distributeDMKeys(ctx context.Context, actorID, tokenEpoch, conversationID string, wrappedKeys map[string]string, wrappedKeyVersions map[string]int, rotation dmRotationRequest) (dmDistributionOutcome, error) {
	batch := dmDistributionBatch{
		actorID:             actorID,
		tokenEpoch:          tokenEpoch,
		conversationID:      conversationID,
		wrappedKeys:         wrappedKeys,
		wrappedKeyVersions:  wrappedKeyVersions,
		explicitVersion:     rotation.explicitVersion,
		budget:              rotation.budget,
		afterSuccessorAdmit: h.afterDMSuccessorAdmitHook,
	}
	for attempt := 0; attempt < dmDistributionTopologyAttempts; attempt++ {
		// #2201 review: request context, same rationale as distributeChannelKeysToMembers.
		tx, err := h.db.BeginTx(ctx, nil)
		if err != nil {
			return dmDistributionOutcome{}, fmt.Errorf("begin dm distribution tx: %w", err)
		}
		if err := setDistributionTimeouts(ctx, tx); err != nil {
			if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
				h.log.Error(msgDMDistributionRollbackFailed, "error", rbErr)
			}
			return dmDistributionOutcome{}, err
		}
		outcome, err := distributeDMKeysTx(ctx, tx, batch)
		if err != nil {
			if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
				h.log.Error(msgDMDistributionRollbackFailed, "error", rbErr)
			}
			if errors.Is(err, dmblock.ErrMembershipChanged) && attempt+1 < dmDistributionTopologyAttempts {
				continue
			}
			return dmDistributionOutcome{}, err
		}
		if err := tx.Commit(); err != nil {
			if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
				h.log.Error(msgDMDistributionRollbackFailed, "error", rbErr)
			}
			return dmDistributionOutcome{}, fmt.Errorf("commit dm distribution tx: %w", err)
		}
		h.notifyDMKeyDistribution(conversationID, outcome.delivered)
		return outcome, nil
	}
	return dmDistributionOutcome{}, fmt.Errorf("retry dm distribution topology: %w", dmblock.ErrMembershipChanged)
}

// dmDistributionOutcome is what one DM distribution transaction body wrote:
// the epoch the batch landed at, the conversation's highest epoch BEFORE it
// (0 for a conversation that had no key), and the recipients it reached.
type dmDistributionOutcome struct {
	keyVersion      int
	previousVersion int
	delivered       []string
	// unfencedRotation is true when the batch established a successor that
	// no fence named: a discretionary rotation that spent a budget slot.
	unfencedRotation bool
}

// dmDistributionBatch is one caller's distribution request: who is posting
// (and under which credential epoch), for which conversation, the wraps, the
// recipient identity-key versions they were made against (#2420), and the
// epoch the caller claims — nil resolves to the conversation's current one.
type dmDistributionBatch struct {
	actorID            string
	tokenEpoch         string
	conversationID     string
	wrappedKeys        map[string]string
	wrappedKeyVersions map[string]int
	explicitVersion    *int
	// reason is recorded in dm_key_revocations when this batch establishes a
	// successor epoch; empty means dmSuccessorClaimReason.
	reason string
	// budget is the rotation budget reservation made before the transaction.
	// Only an unfenced successor claim reads it; its zero value refuses one.
	budget dmRotationBudgetReservation
	// afterSuccessorAdmit is a test seam run right after a successor claim is
	// admitted. Nil in production.
	afterSuccessorAdmit func(*sql.Tx)
}

// dmSuccessorClaimReason is the ledger reason for a successor epoch that a
// participant established through the unified route — the rotation
// coordinator answering a member change or a revoked-epoch cue.
const dmSuccessorClaimReason = "successor_claim"

// dmRecipientOutcome is what distributeOneDMKey did for one batch entry.
type dmRecipientOutcome int

const (
	dmRecipientSkippedNotParticipant dmRecipientOutcome = iota
	dmRecipientSkippedStaleKey
	dmRecipientAlreadyHeld
	dmRecipientInserted
)

// distributeDMKeysTx is the transaction body shared by the unified distribute
// route and RotateDMKey. The caller owns the transaction and its commit.
//
// The conversation row is taken FOR UPDATE rather than FOR KEY SHARE: a batch
// that establishes a new epoch must serialise against every other distribution
// for the conversation, or two claimants can each write part of one epoch and
// the participants end up holding two different keys under one version. That
// lock strength is also what makes the successor fences below sound — the
// "previous" epoch they reason about cannot move underneath them.
func distributeDMKeysTx(ctx context.Context, tx *sql.Tx, batch dmDistributionBatch) (dmDistributionOutcome, error) {
	normalizedWrappedKeys, normalizedVersions, err := canonicalizeWrappedKeyMaps(batch.wrappedKeys, batch.wrappedKeyVersions)
	if err != nil {
		return dmDistributionOutcome{}, err
	}
	batch.wrappedKeys = normalizedWrappedKeys
	batch.wrappedKeyVersions = normalizedVersions
	actorID, tokenEpoch, conversationID := batch.actorID, batch.tokenEpoch, batch.conversationID
	wrappedKeys, explicitVersion := batch.wrappedKeys, batch.explicitVersion
	conversationUUID, err := uuid.Parse(conversationID)
	if err != nil {
		return dmDistributionOutcome{}, fmt.Errorf("parse dm conversation ID: %w", err)
	}
	subjects, lockErr := lockDMKeyDistributionUsers(ctx, tx, conversationID, actorID, tokenEpoch)
	if lockErr != nil {
		return dmDistributionOutcome{}, lockErr
	}
	if err := dm.LockDMVoiceParticipantSetTx(ctx, tx, conversationUUID); err != nil {
		return dmDistributionOutcome{}, err
	}
	if _, err := dmblock.PrepareConversationAfterUserLocksTx(ctx, tx, conversationID, subjects, dmblock.LockUpdate); err != nil {
		if errors.Is(err, dmblock.ErrUnavailable) {
			return dmDistributionOutcome{}, errDMKeyDistributorNotParticipant
		}
		return dmDistributionOutcome{}, fmt.Errorf("prepare dm key distribution conversation: %w", err)
	}
	var memberID string
	err = tx.QueryRowContext(ctx, `
		SELECT user_id FROM dm_participants
		WHERE conversation_id = $1 AND user_id = $2
		FOR KEY SHARE
	`, conversationID, actorID).Scan(&memberID)
	if errors.Is(err, sql.ErrNoRows) {
		return dmDistributionOutcome{}, errDMKeyDistributorNotParticipant
	}
	if err != nil {
		return dmDistributionOutcome{}, fmt.Errorf("recheck dm key distributor membership: %w", err)
	}
	var previousVersion int
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(key_version), 0) FROM dm_channel_keys WHERE conversation_id = $1`,
		conversationID,
	).Scan(&previousVersion); err != nil {
		return dmDistributionOutcome{}, fmt.Errorf("read dm current epoch: %w", err)
	}
	keyVersion, err := resolveTargetKeyVersionDM(ctx, tx, conversationID, explicitVersion)
	if err != nil {
		return dmDistributionOutcome{}, err
	}
	successorClaim := keyVersion > previousVersion
	unfencedRotation := false
	switch {
	case successorClaim:
		if err := admitDMSuccessorClaimTx(ctx, tx, conversationID, actorID, previousVersion, keyVersion, wrappedKeys); err != nil {
			return dmDistributionOutcome{}, err
		}
		if batch.afterSuccessorAdmit != nil {
			batch.afterSuccessorAdmit(tx)
		}
		if previousVersion > 0 {
			unfenced, err := admitDMUnfencedRotationTx(ctx, tx, batch, previousVersion, keyVersion)
			if err != nil {
				return dmDistributionOutcome{}, err
			}
			unfencedRotation = unfenced
		}
	case previousVersion > 0:
		if err := admitDMCurrentEpochWriteTx(ctx, tx, conversationID, actorID, previousVersion, keyVersion); err != nil {
			return dmDistributionOutcome{}, err
		}
	}

	outcome := dmDistributionOutcome{keyVersion: keyVersion, previousVersion: previousVersion, unfencedRotation: unfencedRotation}
	delivered, alreadyHeld, stale, err := applyDMKeyBatchTx(ctx, tx, batch, keyVersion)
	if err != nil {
		return dmDistributionOutcome{}, err
	}
	// A holder's batch for the current epoch that includes the holder is a claim
	// that lost to another one. Its key is not this epoch's key. A losing batch
	// that omits its sender looks like a rewrap and is not caught here.
	if !successorClaim && len(delivered) > 0 && slices.Contains(alreadyHeld, actorID) {
		return dmDistributionOutcome{}, &dmEpochClaimStaleError{current: keyVersion}
	}
	outcome.delivered = delivered
	if err := recordDMSuccessorRevocationTx(ctx, tx, batch, previousVersion, keyVersion, stale); err != nil {
		return dmDistributionOutcome{}, err
	}
	fulfilled := append(slices.Clone(delivered), alreadyHeld...)
	if err := deleteFulfilledDMKeyRequestsTx(ctx, tx, conversationID, keyVersion, fulfilled); err != nil {
		return dmDistributionOutcome{}, err
	}
	return outcome, nil
}

// admitDMUnfencedRotationTx classifies an admitted successor claim of an
// established epoch. A fenced successor is one a dm_key_revocations row
// already names (revoked_epoch = previous, successor_epoch = claimed): a
// departure or any other fence wrote it ahead of the mint, so any holder of
// the previous epoch, or anyone when none is left, may complete it and no budget is read or spent,
// whatever the row's reason. Any other successor is an unfenced, manual
// rotation: in a group it needs the creator or an admin, and it needs the
// budget slot reserved before the transaction. It reports whether the claim
// is unfenced.
func admitDMUnfencedRotationTx(ctx context.Context, tx *sql.Tx, batch dmDistributionBatch, previousVersion, keyVersion int) (bool, error) {
	var fenced bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM dm_key_revocations
			WHERE conversation_id = $1 AND revoked_epoch = $2 AND successor_epoch = $3
		)`, batch.conversationID, previousVersion, keyVersion).Scan(&fenced); err != nil {
		return false, fmt.Errorf("classify dm successor claim: %w", err)
	}
	if fenced {
		return false, nil
	}
	// Read on tx, against the rows the distribution transaction holds locked.
	allowed, err := dmRotationAuthorityQuery(ctx, tx, batch.conversationID, batch.actorID)
	if err != nil {
		return false, err
	}
	if !allowed {
		return false, errDMRotationNotAuthorized
	}
	if err := batch.budget.unfencedRotationErr(); err != nil {
		return false, err
	}
	return true, nil
}

// Pending rows are per recipient rather than per epoch. Clear one only while
// its recipient still holds the delivered epoch; the key-row lock serializes
// cleanup with an account reset that removes that key.
func deleteFulfilledDMKeyRequestsTx(ctx context.Context, tx *sql.Tx, conversationID string, keyVersion int, userIDs []string) error {
	if len(userIDs) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM dm_pending_key_requests pending
		WHERE pending.conversation_id = $1
		  AND pending.user_id = ANY($2::uuid[])
		  AND EXISTS (
			SELECT 1 FROM dm_channel_keys key
			WHERE key.conversation_id = pending.conversation_id
			  AND key.user_id = pending.user_id
			  AND key.key_version = $3
			FOR SHARE
		  )
	`, conversationID, pq.Array(userIDs), keyVersion); err != nil {
		return fmt.Errorf("clear fulfilled dm key requests: %w", err)
	}
	return nil
}

// applyDMKeyBatchTx writes each wrap in the batch and reports which recipients
// received a new row, which already held keyVersion, and how many were skipped
// for holding a since-rotated identity key (#2420). It performs no fencing; the
// caller has already admitted the batch against the conversation's current epoch.
func applyDMKeyBatchTx(ctx context.Context, tx *sql.Tx, batch dmDistributionBatch, keyVersion int) (delivered, alreadyHeld []string, stale int, err error) {
	for memberUserID, wrappedKey := range batch.wrappedKeys {
		if _, parseErr := uuid.Parse(memberUserID); parseErr != nil {
			continue
		}
		result, insErr := distributeOneDMKey(ctx, tx, batch.conversationID, memberUserID, wrappedKey, batch.wrappedKeyVersions, keyVersion)
		if insErr != nil {
			return nil, nil, 0, insErr
		}
		switch result {
		case dmRecipientInserted:
			delivered = append(delivered, memberUserID)
		case dmRecipientAlreadyHeld:
			alreadyHeld = append(alreadyHeld, memberUserID)
		case dmRecipientSkippedStaleKey:
			stale++
		case dmRecipientSkippedNotParticipant:
		}
	}
	return delivered, alreadyHeld, stale, nil
}

// recordDMSuccessorRevocationTx writes the dm_key_revocations row for a
// rotation — an established epoch's successor claim — in the same transaction
// as the wraps. It is a no-op for an initial epoch or a current-epoch rewrap
// (previousVersion == 0, or keyVersion not above it).
//
// A rotation must not commit with a participant left behind. A stale wrap is
// skipped rather than stored (#2420), which on a rewrap is a transient the
// pending queue heals — but here the epoch it would have joined is about to be
// revoked, and a participant holding only the revoked one cannot claim its way
// out while another participant holds the successor. A stale recipient therefore refuses the whole
// claim; the client refetches public keys and posts again. For an unfenced
// rotation the ledger row commits WITH the successor wraps. A fence may have
// written the row ahead of the successor (a departure, for example); the claim
// was then admitted as fenced (admitDMUnfencedRotationTx) and ON CONFLICT
// keeps that earlier row.
func recordDMSuccessorRevocationTx(ctx context.Context, tx *sql.Tx, batch dmDistributionBatch, previousVersion, keyVersion, stale int) error {
	if previousVersion == 0 || keyVersion <= previousVersion {
		return nil
	}
	if stale > 0 {
		return &dmEpochClaimStaleRecipientError{stale: stale}
	}
	reason := batch.reason
	if reason == "" {
		reason = dmSuccessorClaimReason
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO dm_key_revocations (conversation_id, revoked_epoch, successor_epoch, reason, revoked_by)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (conversation_id, revoked_epoch) DO NOTHING
	`, batch.conversationID, previousVersion, keyVersion, reason, batch.actorID); err != nil {
		return fmt.Errorf("record dm key revocation: %w", err)
	}
	return nil
}

// admitDMCurrentEpochWriteTx fences a batch at or below the current epoch of a
// conversation that has one. Below is refused outright — no message will ever
// reference an epoch older than the current one for a NEW wrap, and the
// refusal names the current epoch so a client that guessed low can resync. At
// the current epoch the batch is a rewrap for participants still missing a
// row, which only a holder of that epoch may perform: otherwise a participant
// stranded without the key could write an invented one under the live
// version for themselves and for anyone else still missing a row —
// undetectable until decrypt fails, and it consumes the pending request that
// would have healed them.
func admitDMCurrentEpochWriteTx(ctx context.Context, tx *sql.Tx, conversationID, actorID string, previousVersion, claimedVersion int) error {
	if claimedVersion < previousVersion {
		return &dmEpochClaimStaleError{current: previousVersion}
	}
	holder, err := dmActorHoldsEpochTx(ctx, tx, conversationID, actorID, previousVersion)
	if err != nil {
		return err
	}
	if !holder {
		return errDMEpochClaimNotHolder
	}
	return nil
}

// dmActorHoldsEpochTx reports whether actorID has a wrapped key at version.
// It serves both the epoch-claim fence and the distribution already-held
// check (the DM analogue of channelKeyHoldersTx).
func dmActorHoldsEpochTx(ctx context.Context, tx *sql.Tx, conversationID, actorID string, version int) (bool, error) {
	var holder bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM dm_channel_keys
			WHERE conversation_id = $1 AND user_id = $2 AND key_version = $3
		)
	`, conversationID, actorID, version).Scan(&holder); err != nil {
		return false, fmt.Errorf("read dm key holder: %w", err)
	}
	return holder, nil
}

// dmEpochOrphanedTx reports whether no current participant has a wrapped key at
// version.
func dmEpochOrphanedTx(ctx context.Context, tx *sql.Tx, conversationID string, version int) (bool, error) {
	var orphaned bool
	if err := tx.QueryRowContext(ctx, `
		SELECT NOT EXISTS(
			SELECT 1 FROM dm_channel_keys k
			JOIN dm_participants dp ON dp.conversation_id = k.conversation_id AND dp.user_id = k.user_id
			WHERE k.conversation_id = $1 AND k.key_version = $2
		)
	`, conversationID, version).Scan(&orphaned); err != nil {
		return false, fmt.Errorf("read dm epoch holders: %w", err)
	}
	return orphaned, nil
}

// admitDMSuccessorClaimTx fences a batch that would establish a new DM epoch.
// Three things can go wrong with a claim, and each has locked a conversation
// or can: an epoch that is not the next one leaves a gap, or means another
// claimant already won and this batch would fill in behind it with a
// different key; a claimant who never held the current key would re-key the
// conversation onto material the established members never agreed to (unless
// no participant holds it any more); and a
// batch that omits a participant strands them at an epoch about to be
// revoked. A recipient whose public key has since changed is not visible here
// — distributeOneDMKey discovers that per row — and distributeDMKeysTx refuses
// the claim after the loop when it happens, for the same stranding reason.
func admitDMSuccessorClaimTx(ctx context.Context, tx *sql.Tx, conversationID, actorID string, previousVersion, claimedVersion int, wrappedKeys map[string]string) error {
	if claimedVersion != previousVersion+1 {
		return &dmEpochClaimStaleError{current: previousVersion}
	}
	// The first epoch has no holder yet, and its distributor may omit only
	// themself (#1023: their own row is peer-fulfilled later). Once it exists, the
	// holder check below shuts out everyone the batch omitted. The server cannot
	// tell a usable wrap from garbage bytes, so a participant can still strand
	// others that way.
	if previousVersion == 0 {
		return requireDMWrapsTx(ctx, tx, conversationID, actorID, wrappedKeys)
	}
	holder, err := dmActorHoldsEpochTx(ctx, tx, conversationID, actorID, previousVersion)
	if err != nil {
		return err
	}
	if !holder {
		// When the last holder left, no participant can ever pass the holder
		// check, so any of them may claim, with a wrap for everyone.
		orphaned, err := dmEpochOrphanedTx(ctx, tx, conversationID, previousVersion)
		if err != nil {
			return err
		}
		if !orphaned {
			return errDMEpochClaimNotHolder
		}
	}
	return requireDMWrapsTx(ctx, tx, conversationID, "", wrappedKeys)
}

// requireDMWrapsTx refuses a batch that omits a participant, other than
// exceptID, who could receive a wrap. A participant with no key, or with a
// stored key that no client can use, does not count: they reach the epoch
// later through the pending queue.
func requireDMWrapsTx(ctx context.Context, tx *sql.Tx, conversationID, exceptID string, wrappedKeys map[string]string) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT dp.user_id, (
			SELECT pk.public_key FROM public_keys pk
			WHERE pk.user_id = dp.user_id ORDER BY pk.key_version DESC LIMIT 1
		)
		FROM dm_participants dp
		WHERE dp.conversation_id = $1`, conversationID)
	if err != nil {
		return fmt.Errorf("read dm epoch claim participants: %w", err)
	}
	defer func() { _ = rows.Close() }()
	missing := 0
	for rows.Next() {
		var participantID string
		var publicKey []byte
		if err := rows.Scan(&participantID, &publicKey); err != nil {
			return fmt.Errorf("scan dm epoch claim participant: %w", err)
		}
		if !strings.EqualFold(participantID, exceptID) && !wrappedKeysContainUser(wrappedKeys, participantID) &&
			auth.ValidateE2EEPublicKey(publicKey) == nil {
			missing++
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate dm epoch claim participants: %w", err)
	}
	if missing > 0 {
		return &dmEpochClaimIncompleteError{missing: missing}
	}
	return nil
}

// wrappedKeysContainUser compares wrapped-key map entries as UUIDs. PostgreSQL
// canonicalizes UUID spellings, while a Go map does not. A DM batch
// holds at most maxDMWrappedKeys recipients, so the scan stays bounded at the
// trust boundary.
func wrappedKeysContainUser(wrappedKeys map[string]string, userID string) bool {
	target, err := uuid.Parse(userID)
	if err != nil {
		return false
	}
	for wrappedUserID := range wrappedKeys {
		wrappedID, parseErr := uuid.Parse(wrappedUserID)
		if parseErr == nil && wrappedID == target {
			return true
		}
	}
	return false
}

// canonicalizeWrappedKeyMaps gives every parseable recipient one UUID key
// before completeness and public-key freshness checks. Two spellings of one
// recipient inside one map are refused, equal values or not: choosing either
// entry would make the request nondeterministic, and a well-formed client
// names each recipient once. A recipient spelled differently in the two maps
// is one recipient. Unparseable entries are kept as they are for direct
// callers, which skip them; the wrap routes refuse them first
// (validateWrappedKeyVersions).
func canonicalizeWrappedKeyMaps(wrappedKeys map[string]string, wrappedKeyVersions map[string]int) (map[string]string, map[string]int, error) {
	keys := make(map[string]string, len(wrappedKeys))
	for recipientID, wrappedKey := range wrappedKeys {
		parsedID, err := uuid.Parse(recipientID)
		if err != nil {
			keys[recipientID] = wrappedKey
			continue
		}
		canonicalID := parsedID.String()
		if _, ok := keys[canonicalID]; ok {
			return nil, nil, errDuplicateWrappedRecipient
		}
		keys[canonicalID] = wrappedKey
	}
	versions := make(map[string]int, len(wrappedKeyVersions))
	for recipientID, version := range wrappedKeyVersions {
		parsedID, err := uuid.Parse(recipientID)
		if err != nil {
			versions[recipientID] = version
			continue
		}
		canonicalID := parsedID.String()
		if _, ok := versions[canonicalID]; ok {
			return nil, nil, errDuplicateWrappedRecipient
		}
		versions[canonicalID] = version
	}
	return keys, versions, nil
}

// notifyDMKeyDistribution sends delivery notifications only after commit.
func (h *Handler) notifyDMKeyDistribution(conversationID string, delivered []string) {
	for _, memberUserID := range delivered {
		h.notifyKeyDelivered(conversationID, memberUserID)
	}
}

// RotateKey handles manual seal & rotate for server channel E2EE.
// POST /channels/:id/rotate-key
func (h *Handler) RotateKey(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")

	parsedChannelID, parseErr := uuid.Parse(channelID)
	if parseErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}
	// Canonicalize before the per-resource limiter key is built — see
	// DistributeUnifiedKeys for why (#1218 red-team).
	channelID = parsedChannelID.String()

	// Look up channel's server (all channels are encrypted under E2EE-everywhere #201).
	var serverID string
	err := h.db.QueryRow(
		`SELECT server_id FROM channels WHERE id = $1`, channelID,
	).Scan(&serverID)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFound})
		return
	} else if err != nil {
		h.log.Error("Failed to look up channel for rotation", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateKey})
		return
	}

	// Check permission to manage crypto rotation
	hasPerm, err := h.resolver.HasPermission(c.Request.Context(), serverID, userID, "", rbac.PermManageCryptoRotation)
	if err != nil {
		h.log.Error("Failed to check permissions for rotation", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateKey})
		return
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return
	}
	active, activeErr := h.initialKeyDistributionActive(c.Request.Context(), channelID)
	if activeErr != nil {
		h.log.Error("Failed to check initial key distribution", "error", activeErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateKey})
		return
	}
	if active {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgInitialKeyDistributionBusy})
		return
	}

	// Per-resource rate limit: 10 rotations per 24h per channel.
	rateLimitKey := fmt.Sprintf("ratelimit:channel_rotate:%s", channelID)
	var retryAfter time.Duration
	admit := func(ctx context.Context) error {
		admissionCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
		blocked, retry := middleware.IsRateLimited(admissionCtx, h.redis, rateLimitKey, 10, 24*time.Hour)
		if !blocked {
			return nil
		}
		retryAfter = retry
		return errManualRotationRateLimited
	}

	rotation, err := keyrotation.NewRotator(h.db, h.log, h.resolver.CanDistributeChannelKeyTx, websocket.KeyRevocationBroadcaster(h.hub)).StartManualRotation(c.Request.Context(), channelID, userID, middleware.TokenCredentialEpoch(c), admit)
	if err != nil {
		switch {
		case errors.Is(err, credepoch.ErrEpochMismatch) || errors.Is(err, credepoch.ErrBlocked):
			c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgAuthRequired})
		case errors.Is(err, errManualRotationRateLimited):
			middleware.RespondRateLimited(c, retryAfter, 10)
		default:
			h.log.Error("Failed to record channel key rotation", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRotateKey})
		}
		return
	}
	if rotation == nil {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgInitialKeyDistributionBusy})
		return
	}

	h.log.Info("Channel key rotation requested", "channel_id", sanitizeID(channelID), "user_id", sanitizeID(userID), "current_version", rotation.RevokedEpoch)

	c.JSON(http.StatusOK, gin.H{
		"message":         "Key rotation initiated",
		"new_key_version": rotation.SuccessorEpoch,
	})
}

// ValidateEpochs checks if any of the client's cached key epochs have been revoked.
// Called on reconnect to catch missed key_revocation WebSocket events. epochs
// holds server channels (key_revocations) and dm_epochs holds DM
// conversations (dm_key_revocations); at least one of the two must be sent.
// POST /api/v1/e2ee/validate-epochs
func (h *Handler) ValidateEpochs(c *gin.Context) {
	userID := c.GetString("user_id")

	var req struct {
		Epochs   map[string]int `json:"epochs"`    // channel_id → current cached epoch
		DMEpochs map[string]int `json:"dm_epochs"` // conversation_id → current cached epoch
	}
	if !bindStrictJSONBody(c, &req, maxEpochValidationRequestBytes) {
		return
	}
	if req.Epochs == nil && req.DMEpochs == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	if len(req.Epochs) > maxEpochValidationEntries || len(req.DMEpochs) > maxEpochValidationEntries {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgTooManyEpochs})
		return
	}
	canonicalEpochs := canonicalValidationEpochs(req.Epochs)

	var revocations []epochRevocationInfo
	accessLost := []string{}

	for canonicalChannelID, clientEpoch := range canonicalEpochs {
		// CV-CAN-005: revocation metadata, like wrapped keys, must not reveal
		// a hidden channel to a server member who lacks channel VIEW.
		isMember, canView, accessErr := h.channelKeyAccess(c.Request.Context(), canonicalChannelID, userID)
		if accessErr != nil {
			h.log.Error("Failed to check channel access for epoch validation", "error", accessErr)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgValidateEpochsFailed})
			return
		}
		if !isMember || !canView {
			// Return every inaccessible submitted UUID, including unknown IDs, so
			// a missed channel_access_revoked event can purge the local key without
			// revealing whether the channel exists or why access was denied.
			accessLost = append(accessLost, canonicalChannelID)
			continue
		}

		if err := h.appendEpochRevocation(&revocations, canonicalChannelID, clientEpoch); err != nil {
			h.log.Error("Failed to check epoch revocation", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgValidateEpochsFailed})
			return
		}
	}

	if revocations == nil {
		revocations = []epochRevocationInfo{}
	}

	dmRevocations := []epochRevocationInfo{}
	for conversationID, clientEpoch := range canonicalValidationEpochs(req.DMEpochs) {
		if err := h.appendDMEpochRevocation(c.Request.Context(), &dmRevocations, conversationID, userID, clientEpoch); err != nil {
			h.log.Error("Failed to check DM epoch revocation", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgValidateEpochsFailed})
			return
		}
	}

	c.JSON(http.StatusOK, gin.H{"revocations": revocations, "access_lost": accessLost, "dm_revocations": dmRevocations})
}

// canonicalValidationEpochs canonicalizes the IDs of one epochs map. A
// malformed ID or a non-positive epoch is skipped, so a stale cache key cannot
// block validation of valid entries. Aliases keep their oldest positive
// epoch, so an alias cannot hide a missed revocation.
func canonicalValidationEpochs(epochs map[string]int) map[string]int {
	canonical := make(map[string]int, len(epochs))
	for id, clientEpoch := range epochs {
		canonicalID, err := requestid.Canonical(id)
		if err != nil || clientEpoch <= 0 {
			continue
		}
		if previous, exists := canonical[canonicalID]; !exists || clientEpoch < previous {
			canonical[canonicalID] = clientEpoch
		}
	}
	return canonical
}

// appendDMEpochRevocation reports a revoked DM epoch to a participant. A
// non-participant or unknown conversation is omitted silently: it is never
// reported as access_lost, which purges server channels on the client, and
// its existence is not revealed. The successor named is the newest issued
// epoch, so a fence whose successor is not minted yet still names it.
func (h *Handler) appendDMEpochRevocation(ctx context.Context, revocations *[]epochRevocationInfo, conversationID, userID string, clientEpoch int) error {
	var participant bool
	if err := h.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM dm_participants WHERE conversation_id = $1 AND user_id = $2)`,
		conversationID, userID).Scan(&participant); err != nil {
		return err
	}
	if !participant {
		return nil
	}
	revocation := epochRevocationInfo{ChannelID: conversationID}
	err := h.db.QueryRowContext(ctx, `
		SELECT revoked_epoch, successor_epoch, reason
		FROM dm_key_revocations
		WHERE conversation_id = $1 AND revoked_epoch = $2`,
		conversationID, clientEpoch,
	).Scan(&revocation.RevokedEpoch, &revocation.SuccessorEpoch, &revocation.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	issued, err := keyrotation.IssuedDMEpoch(ctx, h.db, conversationID)
	if err != nil {
		return err
	}
	revocation.SuccessorEpoch = max(revocation.SuccessorEpoch, issued)
	*revocations = append(*revocations, revocation)
	return nil
}

type epochRevocationInfo struct {
	ChannelID      string `json:"channel_id"`
	RevokedEpoch   int    `json:"revoked_epoch"`
	SuccessorEpoch int    `json:"successor_epoch"`
	Reason         string `json:"reason"`
}

func (h *Handler) appendEpochRevocation(revocations *[]epochRevocationInfo, channelID string, clientEpoch int) error {
	var revocation epochRevocationInfo
	err := h.db.QueryRow(
		`SELECT revoked_epoch,
			 GREATEST(
				successor_epoch,
				COALESCE((SELECT MAX(key_version) FROM channel_keys WHERE channel_id = $1), 1),
				COALESCE((SELECT MAX(successor_epoch) FROM key_revocations WHERE channel_id = $1), 1)
			 ),
			 reason
		 FROM key_revocations
		 WHERE channel_id = $1 AND revoked_epoch = $2`,
		channelID, clientEpoch,
	).Scan(&revocation.RevokedEpoch, &revocation.SuccessorEpoch, &revocation.Reason)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	revocation.ChannelID = channelID
	*revocations = append(*revocations, revocation)
	return nil
}
