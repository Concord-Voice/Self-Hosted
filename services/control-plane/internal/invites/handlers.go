package invites

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/age"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/erasurefence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencecapture"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presencehook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servertag"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/servicecodes"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/vanityinvite"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
)

const (
	errMsgInvalidServerID       = "Invalid server ID"
	errMsgInvalidInviteCode     = "Invalid invite code"
	errMsgFailedJoinServer      = "Failed to join server"
	errMsgFailedRevokeInvite    = "Failed to revoke invite"
	errMsgFailedFetchInviteInfo = "Failed to fetch invite info"
)

// PublicInviteIconSVG is the shared anonymous fallback for invite icon routes.
const PublicInviteIconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><rect width="128" height="128" rx="28" fill="#20242c"/><circle cx="64" cy="58" r="30" fill="#eef3ff"/><path d="M34 106c6-20 20-31 30-31s24 11 30 31" fill="#eef3ff"/></svg>`

// Handler handles invite-related requests.
type Handler struct {
	db          *sql.DB
	log         *logger.Logger
	hub         *websocket.Hub
	resolver    *rbac.Resolver
	serverTiers entitlements.ServerTierResolver

	// graphPresence is the #2447 membership presence capture. nil means unwired.
	graphPresence presencecapture.GraphPresenceCapture
	// snapshots serves the additive (hydrate) direction, outside the
	// presencecapture contract. nil means no hydrate.
	snapshots *presence.ActivitySnapshotService

	mfaVerifier  stepup.MFATxCodeVerifier
	redis        *redis.Client
	instanceType string
	serviceID    uuid.UUID
}

// SetServiceID binds the immutable public service UUID used to mint and verify
// structured cvci1 community invite codes (Self-Hosted#114).
func (h *Handler) SetServiceID(id uuid.UUID) {
	h.serviceID = id
}

func (h *Handler) enrichInvite(inv *models.ServerInvite) {
	if h.serviceID == uuid.Nil {
		return
	}
	inv.ServiceID = h.serviceID.String()
	if formatted, err := servicecodes.FormatCommunityInvite(h.serviceID, inv.Code); err == nil {
		inv.StructuredCode = formatted
	}
}

func (h *Handler) parseCommunityCode(raw string, badStatusMsg string) (code string, status int, msg string) {
	secret, _, err := servicecodes.ParseCommunityInvite(raw, h.serviceID)
	if err == nil {
		return secret, 0, ""
	}
	if errors.Is(err, servicecodes.ErrIssuerMismatch) {
		return "", http.StatusNotFound, errMsgInvalidInviteCode
	}
	return "", http.StatusBadRequest, badStatusMsg
}

// NewHandler creates a new invite handler.
func NewHandler(db *sql.DB, log *logger.Logger, hub *websocket.Hub, resolver *rbac.Resolver) *Handler {
	return &Handler{db: db, log: log, hub: hub, resolver: resolver}
}

// SetServerTierResolver wires the server-axis tier resolver so invite
// endpoints resolve server tiers and filter server tags consistently.
func (h *Handler) SetServerTierResolver(r entitlements.ServerTierResolver) {
	h.serverTiers = r
}

func (h *Handler) getServerTier(ctx context.Context, serverID string) string {
	if config.IsSelfHostedInstance(h.instanceType) {
		return entitlements.TierSelfHost
	}
	if h.serverTiers != nil {
		return h.serverTiers.GetServerTier(ctx, serverID)
	}
	return entitlements.ResolveServerTier(ctx, h.db, serverID)
}

// createInviteRequest is the JSON body for creating an invite.
type createInviteRequest struct {
	MaxUses   *int `json:"max_uses"`   // nil → default 1
	ExpiresIn *int `json:"expires_in"` // seconds; nil → default 86400 (24h)
}

// joinServerRequest is the JSON body for joining via invite code.
type joinServerRequest struct {
	Code string `json:"code" binding:"required"`
}

// --- helpers ---

func (h *Handler) checkInvitePermission(c *gin.Context, serverID, userID string) bool {
	hasPerm, err := h.resolver.HasPermission(c.Request.Context(), serverID, userID, "", rbac.PermInvite)
	if err != nil {
		h.log.Error("Failed to check permissions", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal error"})
		return false
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": "insufficient permissions"})
		return false
	}
	return true
}

func resolveMaxUses(req createInviteRequest) *int {
	if req.MaxUses == nil {
		defaultMax := 1
		return &defaultMax
	}
	if *req.MaxUses <= 0 {
		return nil // unlimited
	}
	maxUses := *req.MaxUses
	if maxUses > 100 {
		maxUses = 100
	}
	return &maxUses
}

func resolveExpiresIn(req createInviteRequest) int {
	if req.ExpiresIn == nil {
		return 86400
	}
	sec := *req.ExpiresIn
	if sec < 300 {
		return 300
	}
	if sec > 604800 {
		return 604800
	}
	return sec
}

type txQuerier interface {
	QueryRow(query string, args ...interface{}) *sql.Row
	Exec(stmt string, args ...interface{}) (sql.Result, error)
}

// inviteUsable reports whether an invite is not revoked, not expired at now,
// and below its usage limit (if any).
func inviteUsable(isRevoked bool, expiresAt *time.Time, maxUses *int, useCount int, now time.Time) bool {
	if isRevoked {
		return false
	}
	if expiresAt != nil && !expiresAt.After(now) {
		return false
	}
	return maxUses == nil || *maxUses == 0 || useCount < *maxUses
}

func validateInvite(invite models.ServerInvite) (int, string) {
	now := time.Now().UTC()
	if inviteUsable(invite.IsRevoked, invite.ExpiresAt, invite.MaxUses, invite.UseCount, now) {
		return 0, ""
	}
	if invite.IsRevoked {
		return http.StatusGone, "This invite has been revoked"
	}
	if invite.ExpiresAt != nil && !invite.ExpiresAt.After(now) {
		return http.StatusGone, "This invite has expired"
	}
	return http.StatusGone, "This invite has reached its maximum uses"
}

type publicInvitePreview struct {
	serverID          string
	serverName        string
	serverIcon        *string
	tagText           sql.NullString
	tagIcon           sql.NullString
	tagColor          sql.NullString
	expiresAt         *time.Time
	isRevoked         bool
	maxUses           *int
	useCount          int
	isDirectoryInvite bool
	effectiveNSFW     bool
}

func (p publicInvitePreview) valid(now time.Time) bool {
	return inviteUsable(p.isRevoked, p.expiresAt, p.maxUses, p.useCount, now)
}

func checkBanAndMembership(tx txQuerier, serverID, userID string) (int, string, error) {
	var isBanned bool
	err := tx.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM server_bans WHERE server_id = $1 AND user_id = $2)`,
		serverID, userID,
	).Scan(&isBanned)
	if err != nil {
		return http.StatusInternalServerError, errMsgFailedJoinServer, err
	}
	if isBanned {
		return http.StatusForbidden, "You are banned from this server", nil
	}

	var exists bool
	err = tx.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		serverID, userID,
	).Scan(&exists)
	if err != nil {
		return http.StatusInternalServerError, errMsgFailedJoinServer, err
	}
	if exists {
		return http.StatusConflict, "You are already a member of this server", nil
	}
	return 0, "", nil
}

// addMemberToServer inserts the membership row and its default roles inside the
// caller's transaction.
//
// Both inserts carry ON CONFLICT DO NOTHING, matching members.AddMember. That is
// what makes JoinServer's fail-OPEN posture safe: the additive path returns 200
// on a committed row even when post-commit delivery fails (with
// "presence":"pending"), so a client may
// legitimately retry the join, and without ON CONFLICT that retry would 500 on a
// duplicate key.
func addMemberToServer(tx txQuerier, serverID, userID, inviteID string) error {
	// Migration 000213's BEFORE INSERT trigger restores any retained server mute,
	// server deafen, or unexpired timeout from departed_server_member_sanctions.
	_, err := tx.Exec(`
		INSERT INTO server_members (server_id, user_id, role, joined_at)
		VALUES ($1, $2, 'member', NOW())
		ON CONFLICT (server_id, user_id) DO NOTHING
	`, serverID, userID)
	if err != nil {
		return err
	}

	_, err = tx.Exec(`
		INSERT INTO member_roles (server_id, user_id, role_id)
		SELECT $1, $2, id FROM roles
		WHERE server_id = $1 AND is_default = TRUE
		ON CONFLICT DO NOTHING
	`, serverID, userID)
	if err != nil {
		return err
	}

	if inviteID != "" {
		_, err = tx.Exec(`UPDATE server_invites SET use_count = use_count + 1 WHERE id = $1`, inviteID)
		return err
	}
	return nil
}

func isUniqueViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505"
}

const errMsgFailedCreateInvite = "Failed to create invite"

func (h *Handler) tryInsertInvite(c *gin.Context, serverID, userID string, maxUsesPtr *int, expiresAt time.Time) (models.ServerInvite, bool) {
	for attempts := 0; attempts < 5; attempts++ {
		code, err := GenerateCode()
		if err != nil {
			h.log.Error("Failed to generate invite code", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateInvite})
			return models.ServerInvite{}, false
		}

		createdByCopy := userID
		invite := models.ServerInvite{
			ID:        uuid.New().String(),
			ServerID:  serverID,
			Code:      code,
			CreatedBy: &createdByCopy,
			MaxUses:   maxUsesPtr,
			UseCount:  0,
			ExpiresAt: &expiresAt,
			IsRevoked: false,
		}

		insertErr := h.tryInsertInviteAttemptTx(c.Request.Context(), middleware.TokenCredentialEpoch(c), &invite, maxUsesPtr, expiresAt)

		if insertErr != nil {
			if errors.Is(insertErr, rbac.ErrAuthorizedWriteDenied) || errors.Is(insertErr, rbac.ErrNotMember) {
				c.JSON(http.StatusForbidden, gin.H{"error": "You don't have permission to manage invites"})
				return models.ServerInvite{}, false
			}
			if errors.Is(insertErr, credepoch.ErrEpochMismatch) || errors.Is(insertErr, credepoch.ErrBlocked) {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
				return models.ServerInvite{}, false
			}
			if errors.Is(insertErr, sql.ErrNoRows) || isUniqueViolation(insertErr) {
				continue
			}
			h.log.Error("Failed to insert invite code", "error", insertErr)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateInvite})
			return models.ServerInvite{}, false
		}
		return invite, true
	}

	h.log.Error("Failed to create unique invite code after retries")
	c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCreateInvite})
	return models.ServerInvite{}, false
}

func (h *Handler) tryInsertInviteAttemptTx(
	ctx context.Context, tokenEpoch string, invite *models.ServerInvite, maxUsesPtr *int, expiresAt time.Time,
) error {
	req := rbac.AuthorizedWriteRequest{
		ServerID:   invite.ServerID,
		ActorID:    *invite.CreatedBy,
		TokenEpoch: tokenEpoch,
		Perm:       rbac.PermInvite,
	}
	return rbac.WithServerAuthorizedWriteTx(ctx, h.db, h.resolver, req, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '3s'`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('concord.vanity_invite.slug:' || LOWER($1::text), 0))`, invite.Code); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `
			INSERT INTO server_invites (id, server_id, code, created_by, max_uses, expires_at, created_at)
			SELECT $1, $2, $3::text, $4, $5, $6, NOW()
			WHERE NOT EXISTS (SELECT 1 FROM server_vanity_invites WHERE slug = LOWER($3::text))
			  AND NOT EXISTS (SELECT 1 FROM server_vanity_invite_holdbacks WHERE slug = LOWER($3::text) AND held_until > NOW())
			ON CONFLICT (code) DO NOTHING
			RETURNING created_at
		`, invite.ID, invite.ServerID, invite.Code, invite.CreatedBy, maxUsesPtr, expiresAt).Scan(&invite.CreatedAt)
	})
}

func (h *Handler) broadcastMemberJoined(ctx context.Context, serverID, userID string) {
	var username string
	var displayName *string
	var avatarURL *string
	var badgeServerID, tagText, tagIcon, tagColor sql.NullString
	if err := h.db.QueryRowContext(ctx, `
		SELECT u.username, u.display_name, u.avatar_url,
		       sm_badge.server_id, s_badge.tag_text, s_badge.tag_icon, s_badge.tag_color
		FROM users u
		LEFT JOIN server_members sm_badge
			ON sm_badge.server_id = u.badge_server_id AND sm_badge.user_id = u.id
		LEFT JOIN servers s_badge
			ON s_badge.id = sm_badge.server_id
		WHERE u.id = $1
	`, userID).Scan(&username, &displayName, &avatarURL, &badgeServerID, &tagText, &tagIcon, &tagColor); err != nil {
		h.log.Warn("Member joined broadcast lookup failed", "error", err)
		return
	}

	serverUUID, parseErr := uuid.Parse(serverID)
	if parseErr != nil {
		return
	}
	data := map[string]interface{}{
		"server_id":    serverID,
		"user_id":      userID,
		"username":     username,
		"display_name": displayName,
		"avatar_url":   avatarURL,
		"role":         "member",
	}
	if badgeServerID.Valid {
		if serverTag := servertag.FilterForDisplay(ctx, h.serverTiers, servertag.RawTag{
			ServerID: badgeServerID.String,
			Text:     tagText,
			Icon:     tagIcon,
			Color:    tagColor,
		}); serverTag != nil {
			data["server_tag"] = serverTag
		}
	}
	h.hub.BroadcastToServer(serverUUID, websocket.OutgoingMessage{
		Type: "member_joined",
		Data: data,
	})
}

// pendingKeyRequestTimeout bounds each phase of the post-join key-request
// work: the visibility-locked transaction, then the key_needed enqueues.
const pendingKeyRequestTimeout = 5 * time.Second

// createPendingKeyRequests records a pending key request for every channel the
// joiner can view and prompts that channel's viewers with one key_needed each.
//
// It runs after the membership commit. The request context is detached, so a
// client that disconnects cannot drop the key requests of a join that already
// committed, and each phase is bounded instead. A failure in the transaction
// is logged and sends nothing; a prompt that cannot be queued skips only its
// channel. The joiner's own key fetch auto-enrolls a pending request for each
// channel it can view, which is the recovery path.
func (h *Handler) createPendingKeyRequests(parent context.Context, serverID, userID string) {
	detached := context.WithoutCancel(parent)
	if h.resolver == nil {
		h.log.Error("Pending key requests skipped",
			"failure_class", "resolver_unavailable", "user_id", userID, "server_id", serverID)
		return
	}

	txCtx, cancelTx := context.WithTimeout(detached, pendingKeyRequestTimeout)
	inserted, err := h.recordVisiblePendingKeyRequests(txCtx, serverID, userID)
	cancelTx()
	if err != nil {
		h.log.Error("Failed to create pending key requests",
			"user_id", userID, "server_id", serverID, "error", err)
		return
	}
	if len(inserted) == 0 {
		return
	}

	serverUUID, err := uuid.Parse(serverID)
	if err != nil {
		h.log.Error("Pending key requests not announced",
			"failure_class", "invalid_server_id", "user_id", userID)
		return
	}
	sendCtx, cancelSend := context.WithTimeout(detached, pendingKeyRequestTimeout)
	defer cancelSend()
	notQueued := 0
	for _, channelID := range inserted {
		channelUUID, parseErr := uuid.Parse(channelID)
		if parseErr != nil {
			notQueued++
			continue
		}
		// One channel per event: the delivery worker checks each recipient's
		// VIEW of exactly this channel, so a hidden channel is never named.
		if !h.hub.BroadcastToServerChannelViewAuthorizedContext(sendCtx, serverUUID, channelUUID, websocket.OutgoingMessage{
			Type: "key_needed",
			Data: map[string]interface{}{
				"server_id":   serverID,
				"user_id":     userID,
				"channel_ids": []string{channelID},
			},
		}) {
			notQueued++
		}
	}
	if notQueued > 0 {
		h.log.Warn("Pending key request prompts not queued",
			"failure_class", "key_needed_not_queued", "user_id", userID, "server_id", serverID,
			"count", notQueued)
	}
	h.log.Info("Pending key requests created",
		"user_id", userID, "server_id", serverID,
		"channels", len(inserted))
}

// recordVisiblePendingKeyRequests inserts the joiner's pending key requests
// under the server visibility lock. The lock is the transaction's first
// statement, and every VIEW-removing writer takes it first too, so a
// concurrent removal either commits before the visibility read (which then
// sees it) or waits for this commit (and its capture then purges these rows).
func (h *Handler) recordVisiblePendingKeyRequests(ctx context.Context, serverID, userID string) (inserted []string, err error) {
	// READ COMMITTED is pinned: under a REPEATABLE READ default the lock
	// statement would take the snapshot before it waits, and the visibility
	// read would miss a VIEW removal that committed during the wait.
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, fmt.Errorf("begin pending key requests: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			err = errors.Join(err, fmt.Errorf("rollback pending key requests: %w", rbErr))
		}
	}()

	if err := rbac.LockServerVisibilityCapture(ctx, tx, serverID); err != nil {
		return nil, err
	}
	// The visibility lock is held to commit, so the insert's foreign-key row
	// locks must give up fast instead of holding every RBAC writer behind it.
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '500ms'`); err != nil {
		return nil, fmt.Errorf("set pending key request lock timeout: %w", err)
	}
	visible, err := h.resolver.GetVisibleChannelIDsTx(ctx, tx, serverID, userID)
	if err != nil {
		return nil, fmt.Errorf("resolve visible channels: %w", err)
	}
	if len(visible) == 0 {
		return nil, nil
	}
	inserted, err = insertVisiblePendingKeyRequests(ctx, tx, serverID, userID, visible)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit pending key requests: %w", err)
	}
	return inserted, nil
}

// insertVisiblePendingKeyRequests inserts one pending request per channel in
// channelIDs that belongs to serverID, in one statement, and returns the
// channels it inserted. The server_id predicate keeps a channel of any other
// server out even if the caller passes one.
func insertVisiblePendingKeyRequests(
	ctx context.Context, tx *sql.Tx, serverID, userID string, channelIDs []string,
) (inserted []string, err error) {
	rows, err := tx.QueryContext(ctx, `
		INSERT INTO pending_key_requests (channel_id, user_id)
		SELECT c.id, $1
		FROM channels c
		WHERE c.server_id = $2 AND c.id = ANY($3::uuid[])
		-- Each row's foreign key locks its channel row (KEY SHARE), so insert in
		-- the D16 channel lock order (#467) that account erasure also uses.
		ORDER BY (c.linked_voice_channel_id IS NOT NULL), c.id
		ON CONFLICT (channel_id, user_id) DO NOTHING
		RETURNING channel_id
	`, userID, serverID, pq.Array(channelIDs))
	if err != nil {
		return nil, fmt.Errorf("insert pending key requests: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close pending key request rows: %w", closeErr))
		}
	}()

	inserted = make([]string, 0, len(channelIDs))
	for rows.Next() {
		var channelID string
		if err := rows.Scan(&channelID); err != nil {
			return nil, fmt.Errorf("scan pending key request: %w", err)
		}
		inserted = append(inserted, channelID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read pending key requests: %w", err)
	}
	return inserted, nil
}

// CreateInvite generates a new invite code for a server.
// Default: 1 use, expires in 24 hours. Caller can override.
func (h *Handler) CreateInvite(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	var req createInviteRequest
	_ = c.ShouldBindJSON(&req)

	if !h.checkInvitePermission(c, serverID, userID) {
		return
	}

	maxUsesPtr := resolveMaxUses(req)
	expiresAt := time.Now().UTC().Add(time.Duration(resolveExpiresIn(req)) * time.Second)

	invite, ok := h.tryInsertInvite(c, serverID, userID, maxUsesPtr, expiresAt)
	if !ok {
		return
	}
	h.enrichInvite(&invite)

	h.log.Info("Invite created", "server_id", serverID, "created_by", userID)
	c.JSON(http.StatusCreated, gin.H{"invite": invite})
}

// ListInvites returns all invites for a server.
func (h *Handler) ListInvites(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	if !h.checkInvitePermission(c, serverID, userID) {
		return
	}

	rows, err := h.db.Query(`
		SELECT si.id, si.server_id, si.code, si.created_by, si.is_directory_invite,
		       si.max_uses, si.use_count, si.expires_at, si.is_revoked, si.created_at,
		       u.username AS creator_username
		FROM server_invites si
		LEFT JOIN users u ON si.created_by = u.id
		WHERE si.server_id = $1
		ORDER BY si.created_at DESC
	`, serverID)
	if err != nil {
		h.log.Error("Failed to query invites", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list invites"})
		return
	}
	defer func() { _ = rows.Close() }()

	invites := []models.ServerInviteWithCreator{}
	for rows.Next() {
		var inv models.ServerInviteWithCreator
		if err := rows.Scan(
			&inv.ID, &inv.ServerID, &inv.Code, &inv.CreatedBy, &inv.IsDirectoryInvite,
			&inv.MaxUses, &inv.UseCount, &inv.ExpiresAt,
			&inv.IsRevoked, &inv.CreatedAt, &inv.CreatorUsername,
		); err != nil {
			h.log.Error("Failed to scan invite", "error", err)
			continue
		}
		h.enrichInvite(&inv.ServerInvite)
		invites = append(invites, inv)
	}
	if err := rows.Err(); err != nil {
		h.log.Error("Error iterating invites", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list invites"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"invites": invites})
}

// RevokeInvite soft-revokes an invite by setting is_revoked = true.
func (h *Handler) RevokeInvite(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")
	inviteID := c.Param("invite_id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}
	if _, err := uuid.Parse(inviteID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid invite ID"})
		return
	}

	if !h.checkInvitePermission(c, serverID, userID) {
		return
	}

	var isDirectoryInvite, alreadyRevoked bool
	lookupErr := h.db.QueryRow(`
		SELECT is_directory_invite, is_revoked
		FROM server_invites
		WHERE id = $1 AND server_id = $2
	`, inviteID, serverID).Scan(&isDirectoryInvite, &alreadyRevoked)
	if errors.Is(lookupErr, sql.ErrNoRows) || (lookupErr == nil && alreadyRevoked) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Invite not found or already revoked"})
		return
	}
	if lookupErr != nil {
		h.log.Error("Failed to look up invite for revoke", "error", lookupErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRevokeInvite})
		return
	}
	if isDirectoryInvite {
		c.JSON(http.StatusConflict, gin.H{
			"error": "Directory invites cannot be revoked directly; unlist the server or rotate the directory invite instead",
			"code":  "directory_invite_protected",
		})
		return
	}

	result, err := h.db.Exec(`
		UPDATE server_invites SET is_revoked = TRUE
		WHERE id = $1 AND server_id = $2 AND is_revoked = FALSE
	`, inviteID, serverID)
	if err != nil {
		h.log.Error(errMsgFailedRevokeInvite, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedRevokeInvite})
		return
	}

	affected, _ := result.RowsAffected()
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Invite not found or already revoked"})
		return
	}

	h.log.Info("Invite revoked", "invite_id", inviteID, "server_id", serverID, "revoked_by", userID)
	c.JSON(http.StatusOK, gin.H{"message": "Invite revoked"})
}

// JoinServer allows any authenticated user to join a server via invite code.
func (h *Handler) JoinServer(c *gin.Context) {
	userID := c.GetString("user_id")

	var req joinServerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invite code is required"})
		return
	}

	code, errStatus, errMsg := h.parseCommunityCode(req.Code, "Invalid invite code format")
	if errStatus != 0 {
		c.JSON(errStatus, gin.H{"error": errMsg})
		return
	}

	ctx := c.Request.Context()

	// ONE spec for the gates, the capture and the focal set. Invite join is
	// ADDITIVE: FamilyMemberJoin is registered with CanRevokeVisibility false,
	// because true would seed plan.viewers and disconnect every device of the
	// user who just joined.
	spec := presencehook.Spec{
		Family:      presencecapture.FamilyMemberJoin,
		Posture:     presencecapture.FailClosedBlockWrite,
		PrincipalID: userID,
	}

	var joined joinResult

	// WithGatedTx acquires the sender gates BEFORE opening the transaction and
	// owns both the rollback and — through Complete — the commit. This handler
	// no longer calls tx.Commit(): doing so would yield sql.ErrTxDone.
	err := presencehook.WithGatedTx(ctx, h.graphPresence, h.db, h.log, spec, func(tx *sql.Tx) error {
		var txErr error
		joined, txErr = h.joinServerTx(ctx, tx, spec, code, userID)
		return txErr
	})

	var rejection *joinRejection
	if errors.As(err, &rejection) {
		body := gin.H{"error": rejection.msg}
		if rejection.code != "" {
			body["code"] = rejection.code
		}
		c.JSON(rejection.status, body)
		return
	}
	// A DURABLE join whose presence delivery failed must NOT return here. The
	// membership row is committed, and returning would skip broadcastMemberJoined
	// and createPendingKeyRequests, so no key holder would be prompted to wrap
	// keys for the joiner. A second join cannot repair that:
	// checkBanAndMembership 409s it before the insert is reached. The recovery
	// path when createPendingKeyRequests itself fails is the joiner's own key
	// fetch, which auto-enrolls a pending request for each channel the joiner
	// can view. Same class as the kick/ban fall-through (code review, PR #2840).
	var deliveryFailure *presencehook.Failure
	if err != nil {
		failure := presencehook.Classify(err)
		h.log.Error("Failed to join server", "failure_class", failure.Code, "error", err)
		if !errors.Is(err, presencecapture.ErrPostCommitDelivery) {
			if retryAfter, ok := failure.RetryAfterHeader(); ok {
				c.Header(presencehook.HeaderRetryAfter, retryAfter)
			}
			c.JSON(failure.Status, gin.H{"error": failure.Body(errMsgFailedJoinServer)})
			return
		}
		deliveryFailure = &failure
	}

	server, serverID := joined.server, joined.serverID
	if h.resolver != nil {
		if bumpErr := h.resolver.PublishPermissionInputChange(c.Request.Context(), rbac.UserPermissionChange(serverID, userID)); bumpErr != nil {
			h.log.Error("invite join permission-cache generation bump failed", "failure_class", "permission_generation_bump_failed", "server_id", serverID, "user_id", userID, "error", bumpErr)
		}
	}
	server.ServerTier = h.getServerTier(ctx, server.ID)
	server.ServerTag = servertag.FilterForTier(server.ServerTier, joined.rawTag)

	h.log.Info("User joined server", "user_id", userID, "server_id", serverID)
	h.broadcastMemberJoined(ctx, serverID, userID)
	if joined.timedOutUntil != nil && joined.timedOutUntil.After(time.Now().UTC()) {
		h.broadcastRestoredTimeout(serverID, userID, joined.timedOutUntil)
	}
	h.createPendingKeyRequests(c.Request.Context(), serverID, userID)

	// Post-commit and fail-OPEN, exactly as members.AddMember: a missed hydrate
	// shows the joiner less than they are entitled to and self-corrects.
	h.hydrateJoinerPresence(ctx, userID)

	// Joined, broadcast and key-requested; only presence delivery is unsettled.
	// The additive posture fails OPEN, so this stays a success — it just reports
	// the unsettled fan-out rather than a bare 200.
	if deliveryFailure != nil {
		c.JSON(http.StatusOK, gin.H{"server": server, "role": "member", "presence": "pending"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"server": server, "role": "member"})
}

// joinResult is what joinServerTx resolved: the joined server as fetched inside
// the transaction, and its ID.
type joinResult struct {
	server        models.Server
	serverID      string
	rawTag        servertag.RawTag
	timedOutUntil *time.Time
}

func readMemberTimeoutTx(tx txQuerier, serverID, userID string) (*time.Time, error) {
	var until sql.NullTime
	if err := tx.QueryRow(`SELECT timed_out_until FROM server_members WHERE server_id = $1 AND user_id = $2`, serverID, userID).Scan(&until); err != nil {
		return nil, err
	}
	if !until.Valid {
		return nil, nil
	}
	t := until.Time
	return &t, nil
}

func (h *Handler) broadcastRestoredTimeout(serverID, userID string, timedOutUntil *time.Time) {
	if h.hub == nil || timedOutUntil == nil {
		return
	}
	serverUUID, err := uuid.Parse(serverID)
	if err != nil {
		return
	}
	h.hub.BroadcastToServer(serverUUID, websocket.OutgoingMessage{
		Type: "member_timeout",
		Data: map[string]interface{}{
			"server_id":       serverID,
			"user_id":         userID,
			"timed_out_until": timedOutUntil.UTC().Format(time.RFC3339),
		},
	})
}

// joinServerTx is JoinServer's WithGatedTx body.
//
// It returns a populated joinResult exactly when it reaches its final
// statement, presencehook.Complete, whatever Complete returns. That includes
// an error wrapping presencecapture.ErrPostCommitDelivery: the membership row
// is committed by then, and JoinServer goes on to read both fields on that path
// (the tier lookup, broadcastMemberJoined, createPendingKeyRequests and the
// 200 body), so they must be set. Every earlier return carries the zero
// joinResult. JoinServer reads neither field after one of those: a rejection
// answers its own status, and any other error that is not a post-commit
// delivery failure answers the classified error and returns. Only Complete
// produces ErrPostCommitDelivery, so no earlier path can reach the fall-through.
func (h *Handler) joinServerTx(
	ctx context.Context, tx *sql.Tx, spec presencehook.Spec, code, userID string,
) (joinResult, error) {
	if lockErr := rbac.LockAuthorityPrincipalsTx(ctx, tx, []string{userID}); lockErr != nil {
		return joinResult{}, fmt.Errorf("lock joining member: %w", lockErr)
	}
	if len(code) == 8 {
		invite, lookupErr := h.lookupInvite(tx, code)
		if lookupErr == nil {
			return h.completeInviteJoinTx(ctx, tx, spec, invite, userID)
		}
		if !errors.Is(lookupErr, sql.ErrNoRows) {
			return joinResult{}, fmt.Errorf("query invite: %w", lookupErr)
		}
	}
	if vanityinvite.IsValidLookupSlug(code) {
		return h.joinVanityInviteTx(ctx, tx, spec, code, userID)
	}
	return joinResult{}, &joinRejection{status: http.StatusNotFound, msg: errMsgInvalidInviteCode}
}

func (h *Handler) completeInviteJoinTx(
	ctx context.Context, tx *sql.Tx, spec presencehook.Spec, invite models.ServerInvite, userID string,
) (joinResult, error) {
	if status, msg := validateInvite(invite); status != 0 {
		return joinResult{}, &joinRejection{status: status, msg: msg}
	}

	if rej, gateErr := checkDirectoryNSFWGateTx(ctx, tx, invite, userID); gateErr != nil {
		return joinResult{}, gateErr
	} else if rej != nil {
		return joinResult{}, rej
	}

	if status, msg, checkErr := checkBanAndMembership(tx, invite.ServerID, userID); checkErr != nil {
		return joinResult{}, fmt.Errorf("check ban/membership: %w", checkErr)
	} else if status != 0 {
		return joinResult{}, &joinRejection{status: status, msg: msg}
	}

	// Capture strictly precedes the write, with nothing between them.
	plan, captureErr := presencehook.Capture(ctx, h.graphPresence, tx, spec)
	if captureErr != nil {
		return joinResult{}, fmt.Errorf("capture invite join presence: %w", captureErr)
	}

	if addErr := addMemberToServer(tx, invite.ServerID, userID, invite.ID); addErr != nil {
		presencehook.Abandon(h.graphPresence, plan, presencecapture.CauseWriteFailed)
		return joinResult{}, fmt.Errorf("add member to server: %w", addErr)
	}
	// A server whose owner is being erased is deleted with the account, so
	// its invites stop working once the erasure is queued.
	if queued, fenceErr := erasurefence.OwnerErasureQueuedTx(ctx, tx, invite.ServerID); fenceErr != nil || queued {
		presencehook.Abandon(h.graphPresence, plan, presencecapture.CauseWriteFailed)
		if fenceErr != nil {
			return joinResult{}, fmt.Errorf("check owner erasure: %w", fenceErr)
		}
		return joinResult{}, &joinRejection{status: http.StatusNotFound, msg: errMsgInvalidInviteCode}
	}

	timedOutUntil, timeoutErr := readMemberTimeoutTx(tx, invite.ServerID, userID)
	if timeoutErr != nil {
		presencehook.Abandon(h.graphPresence, plan, presencecapture.CauseWriteFailed)
		return joinResult{}, fmt.Errorf("read restored timeout: %w", timeoutErr)
	}

	server, rawTag, fetchErr := h.fetchServer(tx, invite.ServerID)
	if fetchErr != nil {
		presencehook.Abandon(h.graphPresence, plan, presencecapture.CauseWriteFailed)
		return joinResult{}, fmt.Errorf("fetch server: %w", fetchErr)
	}

	return joinResult{server: server, serverID: invite.ServerID, rawTag: rawTag, timedOutUntil: timedOutUntil},
		presencehook.Complete(ctx, h.graphPresence, tx, plan)
}

// joinRejection carries a non-5xx outcome out of the hooked transaction. The
// pre-hook handler wrote its response inline and relied on the deferred
// rollback; WithGatedTx's closure must return an error instead, so the status
// and message ride along rather than being flattened into a generic 500.
type joinRejection struct {
	status int
	msg    string
	code   string
}

func (e *joinRejection) Error() string { return e.msg }

// hydrateJoinerPresence pushes the newly authorized viewer their current
// snapshot. It runs AFTER the commit and NEVER changes the response: hydration
// has no minuend, so a missed hydrate shows the joiner less than they are
// entitled to and self-corrects on the next presence event.
//
// Duplicated in members and invites, and it stays that way — the #2840 scope
// review proposed hoisting it, and BOTH obvious homes are blocked by a real
// constraint. internal/presence cannot host it: that package forbids importing
// pkg/logger at all, enforced by TestActivityProductionEmitsNoPayloadOrIdentityLogs,
// so a helper that logs cannot live there. internal/presencehook cannot host it
// either: it deliberately imports only the zero-internal-dependency
// presencecapture leaf, and giving it a dependency on presence to host a helper
// would invert that layering. Twelve duplicated lines is the cheaper defect.
func (h *Handler) hydrateJoinerPresence(ctx context.Context, viewerID string) {
	if h.snapshots == nil {
		return
	}
	parsed, parseErr := uuid.Parse(viewerID)
	if parseErr != nil {
		h.log.Error("Presence hydrate skipped", "failure_class", "invalid_viewer")
		return
	}
	if _, err := h.snapshots.Snapshot(ctx, parsed); err != nil {
		h.log.Error("Presence hydrate failed", "failure_class", "delivery")
	}
}

func checkDirectoryNSFWGateTx(ctx context.Context, tx *sql.Tx, invite models.ServerInvite, userID string) (*joinRejection, error) {
	if !invite.IsDirectoryInvite {
		return nil, nil
	}
	var effectiveNSFW bool
	err := tx.QueryRowContext(ctx, `
		SELECT effective_nsfw
		FROM server_directory_listings
		WHERE server_id = $1
	`, invite.ServerID).Scan(&effectiveNSFW)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !effectiveNSFW) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("check directory invite nsfw status: %w", err)
	}
	canAccess, err := age.CanAccessNSFW(ctx, tx, userID)
	if err != nil {
		return nil, fmt.Errorf("check user nsfw access: %w", err)
	}
	if !canAccess {
		return &joinRejection{
			status: http.StatusForbidden,
			msg:    "NSFW access is required to join this server",
			code:   "nsfw_access_required",
		}, nil
	}
	return nil, nil
}

func (h *Handler) lookupInvite(tx *sql.Tx, code string) (models.ServerInvite, error) {
	var invite models.ServerInvite
	err := tx.QueryRow(`
		SELECT id, server_id, code, created_by, is_directory_invite, max_uses, use_count, expires_at, is_revoked, created_at
		FROM server_invites
		WHERE code = $1
		FOR UPDATE
	`, code).Scan(
		&invite.ID, &invite.ServerID, &invite.Code, &invite.CreatedBy, &invite.IsDirectoryInvite,
		&invite.MaxUses, &invite.UseCount, &invite.ExpiresAt,
		&invite.IsRevoked, &invite.CreatedAt,
	)
	return invite, err
}

func (h *Handler) fetchServer(tx *sql.Tx, serverID string) (models.Server, servertag.RawTag, error) {
	var server models.Server
	var tagText, tagIcon, tagColor sql.NullString
	err := tx.QueryRow(`
		SELECT id, name, icon_url, banner_url, owner_id, allow_embedded_content, created_at, updated_at,
		       tag_text, tag_icon, tag_color, allow_role_subscription_management
		FROM servers WHERE id = $1
	`, serverID).Scan(
		&server.ID, &server.Name, &server.IconURL, &server.BannerURL, &server.OwnerID,
		&server.AllowEmbeddedContent, &server.CreatedAt, &server.UpdatedAt,
		&tagText, &tagIcon, &tagColor, &server.AllowRoleSubscriptionManagement,
	)
	return server, servertag.RawTag{ServerID: server.ID, Text: tagText, Icon: tagIcon, Color: tagColor}, err
}

func (h *Handler) lookupPublicInvitePreview(code string) (publicInvitePreview, error) {
	var preview publicInvitePreview
	err := h.db.QueryRow(`
		SELECT si.expires_at, si.is_revoked, si.max_uses, si.use_count,
		       si.is_directory_invite, COALESCE(sdl.effective_nsfw, FALSE),
		       s.id, s.name, s.icon_url, s.tag_text, s.tag_icon, s.tag_color
		FROM server_invites si
		INNER JOIN servers s ON si.server_id = s.id
		LEFT JOIN server_directory_listings sdl ON sdl.server_id = s.id
		WHERE si.code = $1
		  AND NOT EXISTS (SELECT 1 FROM account_erasure_jobs j WHERE j.user_id = s.owner_id)
	`, code).Scan(
		&preview.expiresAt, &preview.isRevoked, &preview.maxUses, &preview.useCount,
		&preview.isDirectoryInvite, &preview.effectiveNSFW,
		&preview.serverID, &preview.serverName, &preview.serverIcon,
		&preview.tagText, &preview.tagIcon, &preview.tagColor,
	)
	return preview, err
}

// GetPublicInvitePreview returns an unauthenticated, privacy-trimmed invite
// card for invite.concordvoice.chat.
func (h *Handler) GetPublicInvitePreview(c *gin.Context) {
	// The edge rate-limit rule matches on the RAW wire path, but gin routes on
	// the percent-DECODED path, so /…/CODE%2Fpreview reaches this handler while
	// matching no WAF rule — no managed challenge, no edge bucket.
	// URL.RawPath is non-empty only when the raw and decoded forms differ, i.e.
	// exactly when something was percent-encoded, and no legitimate caller
	// encodes anything here: the code charset is entirely RFC-3986 unreserved.
	// Reject in the SAME uniform shape as every other invalid class, so closing
	// the rate-limit bypass introduces no enumeration oracle (#945, VULN-001).
	if c.Request.URL.RawPath != "" {
		c.JSON(http.StatusOK, gin.H{"valid": false})
		return
	}

	code := c.Param("code")
	if !IsValidServerInviteIdentifier(code) {
		c.JSON(http.StatusOK, gin.H{"valid": false})
		return
	}

	preview, found, err := h.resolvePublicPreview(c.Request.Context(), code)
	if err != nil {
		h.log.Error("Failed to fetch public invite preview", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch invite preview"})
		return
	}
	if !found || !preview.valid(time.Now().UTC()) || (preview.isDirectoryInvite && preview.effectiveNSFW) {
		c.JSON(http.StatusOK, gin.H{"valid": false})
		return
	}

	serverTag := servertag.FilterForDisplay(c.Request.Context(), h.serverTiers, servertag.RawTag{
		ServerID: preview.serverID,
		Text:     preview.tagText,
		Icon:     preview.tagIcon,
		Color:    preview.tagColor,
	})

	body := gin.H{
		"valid":       true,
		"server_name": preview.serverName,
	}
	if preview.serverIcon != nil {
		body["icon_url"] = "/api/v1/invites/" + code + "/icon"
	}
	if serverTag != nil {
		body["server_tag"] = serverTag
	}
	c.JSON(http.StatusOK, body)
}

// GetPublicInviteIconFallback serves a constant icon when object storage is not
// configured. Production route wiring uses media.ProxyInviteServerIcon.
func (h *Handler) GetPublicInviteIconFallback(c *gin.Context) {
	c.Header("Cache-Control", "public, max-age=60, must-revalidate")
	c.Data(http.StatusOK, "image/svg+xml; charset=utf-8", []byte(PublicInviteIconSVG))
}

// GetInviteInfo returns a preview of the server for an invite code or vanity slug.
func (h *Handler) GetInviteInfo(c *gin.Context) {
	h.serveInviteInfo(c, c.Param("code"))
}

// PreviewInvite returns a preview of the server for an invite code passed in the
// JSON request body so bearer-like secrets stay out of URL paths and logs.
// POST /invites/preview
func (h *Handler) PreviewInvite(c *gin.Context) {
	var req joinServerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invite code is required"})
		return
	}
	h.serveInviteInfo(c, req.Code)
}

func (h *Handler) serveInviteInfo(c *gin.Context, rawCode string) {
	code, errStatus, errMsg := h.parseCommunityCode(rawCode, errMsgInvalidInviteCode)
	if errStatus != 0 {
		c.JSON(errStatus, gin.H{"error": errMsg})
		return
	}

	info, found, err := h.resolveInviteInfo(c.Request.Context(), code)
	if err != nil {
		h.log.Error(errMsgFailedFetchInviteInfo, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchInviteInfo})
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgInvalidInviteCode})
		return
	}

	if info.isDirectoryInvite && info.effectiveNSFW {
		canAccess, nsfwErr := age.CanAccessNSFW(c.Request.Context(), h.db, c.GetString("user_id"))
		if nsfwErr != nil {
			h.log.Error("Failed to check NSFW access for invite info", "error", nsfwErr)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchInviteInfo})
			return
		}
		if !canAccess {
			c.JSON(http.StatusForbidden, gin.H{
				"error": "NSFW access is required to join this server",
				"code":  "nsfw_access_required",
			})
			return
		}
	}

	if !info.valid {
		c.JSON(http.StatusOK, gin.H{"valid": false})
		return
	}

	serverTag := servertag.FilterForDisplay(c.Request.Context(), h.serverTiers, servertag.RawTag{
		ServerID: info.serverID,
		Text:     info.tagText,
		Icon:     info.tagIcon,
		Color:    info.tagColor,
	})

	body := gin.H{
		"server_id":     info.serverID,
		"server_name":   info.serverName,
		"server_icon":   info.serverIcon,
		"server_banner": info.serverBanner,
		"member_count":  info.memberCount,
		"valid":         info.valid,
	}
	if h.serviceID != uuid.Nil {
		body["service_id"] = h.serviceID.String()
		if formatted, fmtErr := servicecodes.FormatCommunityInvite(h.serviceID, code); fmtErr == nil {
			body["structured_code"] = formatted
		}
	}
	if serverTag != nil {
		body["server_tag"] = serverTag
	}
	c.JSON(http.StatusOK, body)
}

// SetGraphPresenceCapture wires the #2447 membership presence capture. A nil
// capture leaves this handler behaving exactly as it did before the hook, so a
// replica without it degrades to the pre-existing <=90s presence TTL.
func (h *Handler) SetGraphPresenceCapture(c presencecapture.GraphPresenceCapture) {
	h.graphPresence = c
}

// HasGraphPresenceCapture reports whether the capture was wired. The router's
// boot guard interrogates the HANDLER through this, never the constructed
// reconciler value: graphpresence.New always returns a non-nil pointer, so a
// check on that value is a tautology that still boots with the wiring line
// deleted -- the one fail-OPEN path the guard exists to catch.
func (h *Handler) HasGraphPresenceCapture() bool { return h.graphPresence != nil }

// SetActivitySnapshots wires the viewer-scoped snapshot service the additive
// direction hydrates through. Nil means no hydrate, which is a safe degrade:
// hydration has no minuend, so a missed hydrate shows the joiner LESS than they
// are entitled to and self-corrects on the next presence event.
func (h *Handler) SetActivitySnapshots(s *presence.ActivitySnapshotService) {
	h.snapshots = s
}
