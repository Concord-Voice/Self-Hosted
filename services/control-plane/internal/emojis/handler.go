// Package emojis implements HTTP handlers for custom server emoji CRUD.
package emojis

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/media"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	emojiPutObjectTimeout     = 5 * time.Second
	emojiCleanupDeleteTimeout = 5 * time.Second
	emojiPostDeleteTimeout    = 10 * time.Second
	emojiMultipartOverhead    = 16384
	emojiJSONMaxBodyBytes     = 1024
	maxStepUpCodeLen          = 256

	errMsgInternalError      = "Internal error"
	errMsgInvalidServerID    = "Invalid server ID"
	errMsgInvalidEmojiID     = "Invalid emoji ID"
	errMsgInvalidRequestBody = "Invalid request body"
	errMsgInsufficientPerms  = "Insufficient permissions"
	errMsgStorageUnavailable = "Object storage unavailable"
	errMsgEmojiNotFound      = "Emoji not found"
	errMsgServerNotFound     = "Server not found"
	errMsgCheckManagePerm    = "Failed to check manage server permission"
	errMsgInvalidEmojiName   = "Invalid emoji name"

	errCodeInvalidEmojiName = "invalid_emoji_name"
	errCodeEmojiNameTaken   = "emoji_name_taken"

	jsonKeyError    = "error"
	jsonKeyCode     = "code"
	jsonKeyEmoji    = "emoji"
	jsonKeyServerID = "server_id"
	jsonKeyEmojiID  = "emoji_id"
	ctxKeyUserID    = "user_id"
	paramServerID   = "id"
	paramEmojiID    = "emoji_id"
)

var (
	errEmojiInsufficientPerm = errors.New("insufficient permissions")
	errEmojiNameTaken        = errors.New("emoji name taken")
	errEmojiNotFound         = errors.New("emoji not found")
)

type cosmeticCapReachedError struct {
	limit int
	err   error
}

func (e *cosmeticCapReachedError) Error() string { return e.err.Error() }
func (e *cosmeticCapReachedError) Unwrap() error { return e.err }

// Handler handles custom server emoji endpoints.
type Handler struct {
	db           *sql.DB
	store        media.ObjectStore
	log          *logger.Logger
	hub          *websocket.Hub
	resolver     *rbac.Resolver
	serverTiers  entitlements.ServerTierResolver
	mfaVerifier  stepup.MFATxCodeVerifier
	redis        *redis.Client
	instanceType string
	backends     media.StoreResolver
	writeRouter  media.WriteRouter
}

// NewHandler constructs an emojis Handler.
func NewHandler(
	db *sql.DB,
	store media.ObjectStore,
	log *logger.Logger,
	hub *websocket.Hub,
	resolver *rbac.Resolver,
	serverTiers entitlements.ServerTierResolver,
) *Handler {
	return &Handler{
		db:          db,
		store:       store,
		log:         log,
		hub:         hub,
		resolver:    resolver,
		serverTiers: serverTiers,
	}
}

// SetMFAVerifier wires the inline MFA verifier for emoji mutations.
func (h *Handler) SetMFAVerifier(v stepup.MFATxCodeVerifier) { h.mfaVerifier = v }

// SetRedis wires the Redis client for step-up attempt budgets and grace reads.
func (h *Handler) SetRedis(r *redis.Client) { h.redis = r }

// SetInstanceType sets the deployment instance type (saas vs self-hosted).
func (h *Handler) SetInstanceType(instanceType string) { h.instanceType = instanceType }

// SetStoreResolver wires per-object backend resolution for emoji deletes.
func (h *Handler) SetStoreResolver(r media.StoreResolver) { h.backends = r }

// SetWriteRouter wires purpose-based write routing for emoji uploads.
func (h *Handler) SetWriteRouter(r media.WriteRouter) { h.writeRouter = r }

// HasMFAVerifier reports whether an MFA verifier has been wired.
func (h *Handler) HasMFAVerifier() bool { return h != nil && h.mfaVerifier != nil }

// HasRedis reports whether a Redis client has been wired.
func (h *Handler) HasRedis() bool { return h != nil && h.redis != nil }

// HasResolver reports whether a permission resolver has been wired.
func (h *Handler) HasResolver() bool { return h != nil && h.resolver != nil }

func parseCanonicalUUID(raw string) (uuid.UUID, bool) {
	parsed, err := uuid.Parse(raw)
	if err != nil || parsed.String() != raw {
		return uuid.Nil, false
	}
	return parsed, true
}

func computeAvailability(emojis []models.ServerEmoji, limit int) {
	for i := range emojis {
		emojis[i].URL = models.EmojiMediaURL(emojis[i].ServerID, emojis[i].ID)
		emojis[i].Available = limit < 0 || i < limit
	}
}

func (h *Handler) rollbackTx(tx *sql.Tx) {
	if tx == nil {
		return
	}
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		if h.log != nil {
			h.log.Warn("Failed to roll back emoji transaction", jsonKeyError, err)
		}
	}
}

func (h *Handler) closeRows(rows *sql.Rows) {
	if rows == nil {
		return
	}
	if err := rows.Close(); err != nil && h.log != nil {
		h.log.Warn("Failed to close emoji query rows", jsonKeyError, err)
	}
}

func (h *Handler) resolveTier1WriteStore(c *gin.Context) (media.ObjectStore, bool) {
	if h.writeRouter != nil {
		store, err := h.writeRouter.ResolveTier1WriteStore()
		if err != nil || store == nil {
			h.log.Error("Could not resolve Tier-1 write store for emoji upload", jsonKeyError, err)
			c.JSON(http.StatusServiceUnavailable, gin.H{jsonKeyError: errMsgStorageUnavailable})
			return nil, false
		}
		return store, true
	}
	if h.store == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{jsonKeyError: errMsgStorageUnavailable})
		return nil, false
	}
	return h.store, true
}

func (h *Handler) resolveStoreForBackend(backend *string) (media.ObjectStore, error) {
	if h.backends != nil {
		return h.backends.ResolveStore(backend)
	}
	if backend != nil {
		return nil, errors.New("emojis: store resolver not configured for non-legacy backend")
	}
	if h.store == nil {
		return nil, errors.New("emojis: object store not configured")
	}
	return h.store, nil
}

type emojiGateConfirm struct {
	code    string
	grace   stepup.GraceRead
	charged stepup.Charged
}

func (h *Handler) requireManageServerPrecheck(c *gin.Context, serverID, userID string) bool {
	if h.resolver == nil {
		c.JSON(http.StatusInternalServerError, gin.H{jsonKeyError: errMsgInternalError})
		return false
	}
	hasPerm, err := h.resolver.HasPermission(c.Request.Context(), serverID, userID, "", rbac.PermManageServer)
	if err != nil {
		h.log.Error(errMsgCheckManagePerm, jsonKeyError, err)
		c.JSON(http.StatusInternalServerError, gin.H{jsonKeyError: errMsgInternalError})
		return false
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{jsonKeyError: errMsgInsufficientPerms})
		return false
	}
	return true
}

func (h *Handler) chargeEmojiGate(c *gin.Context, serverUUID uuid.UUID, userID, code string) (emojiGateConfirm, bool) {
	ctx := c.Request.Context()
	charged, stepErr := stepup.ChargeAttempt(ctx, stepup.DangerousActionBudget(h.redis), userID, code)
	if stepErr != nil {
		mfaenforce.WriteError(c, h.log, stepErr, nil)
		return emojiGateConfirm{}, false
	}
	confirm := emojiGateConfirm{code: code, charged: charged}
	if actor, err := uuid.Parse(userID); err == nil {
		confirm.grace = stepup.NewGraceStore(h.redis).Read(
			ctx,
			stepup.GraceActorFromContext(c, actor),
			stepup.DangerousActionGraceScope(serverUUID, int64(rbac.PermManageServer)),
		)
	}
	return confirm, true
}

func (h *Handler) settleEmojiGate(ctx context.Context, outcome mfaenforce.Outcome, in emojiGateConfirm, userID string) {
	mfaenforce.Settle(
		ctx,
		h.log,
		outcome,
		stepup.DangerousActionBudget(h.redis),
		stepup.NewGraceStore(h.redis),
		in.grace,
		userID,
	)
}

func (h *Handler) beginEmojiMutationTx(
	ctx context.Context,
	serverID, userID, tokenEpoch string,
) (*sql.Tx, mfaenforce.Gate, error) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, mfaenforce.Gate{}, err
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '3s'`); err != nil {
		h.rollbackTx(tx)
		return nil, mfaenforce.Gate{}, err
	}
	if _, err := tx.ExecContext(ctx,
		`SELECT pg_advisory_xact_lock(hashtextextended('concord.server_emoji.server:' || $1, 0))`,
		serverID,
	); err != nil {
		h.rollbackTx(tx)
		return nil, mfaenforce.Gate{}, err
	}
	g, err := mfaenforce.LockGateTx(ctx, tx, serverID, userID, stepup.LockForShare, mfaenforce.ServerForShare, tokenEpoch)
	if err != nil {
		h.rollbackTx(tx)
		return nil, mfaenforce.Gate{}, err
	}
	if err := h.requireManageServerTx(ctx, tx, serverID, userID); err != nil {
		h.rollbackTx(tx)
		return nil, mfaenforce.Gate{}, err
	}
	return tx, g, nil
}

func (h *Handler) requireManageServerTx(ctx context.Context, tx *sql.Tx, serverID, userID string) error {
	perms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, serverID, userID)
	if err != nil {
		if errors.Is(err, rbac.ErrNotMember) {
			return errEmojiInsufficientPerm
		}
		return err
	}
	if !perms.Has(rbac.PermManageServer) {
		return errEmojiInsufficientPerm
	}
	return nil
}

func (h *Handler) writeEmojiMutationError(c *gin.Context, err error) {
	if errors.Is(err, errEmojiInsufficientPerm) {
		c.JSON(http.StatusForbidden, gin.H{jsonKeyError: errMsgInsufficientPerms})
		return
	}
	if errors.Is(err, errEmojiNotFound) {
		c.JSON(http.StatusNotFound, gin.H{jsonKeyError: errMsgEmojiNotFound})
		return
	}
	if errors.Is(err, errEmojiNameTaken) {
		c.JSON(http.StatusConflict, gin.H{
			jsonKeyError: "An emoji with this name already exists in this server",
			jsonKeyCode:  errCodeEmojiNameTaken,
		})
		return
	}
	var capErr *cosmeticCapReachedError
	if errors.As(err, &capErr) {
		c.JSON(http.StatusForbidden, gin.H{
			jsonKeyError: capErr.Error(),
			jsonKeyCode:  "cosmetic_cap_reached",
			"kind":       string(entitlements.CosmeticEmoji),
			"limit":      capErr.limit,
		})
		return
	}
	mfaenforce.WriteError(c, h.log, err, func(ctx *gin.Context) {
		ctx.JSON(http.StatusNotFound, gin.H{jsonKeyError: errMsgServerNotFound})
	})
}
