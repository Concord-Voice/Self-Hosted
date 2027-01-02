package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/collection"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
)

const (
	errMsgInvalidServerID          = "Invalid server ID"
	errMsgInvalidRoleID            = "Invalid role ID"
	errMsgInvalidChannelID         = "Invalid channel ID"
	errMsgInvalidCategoryID        = "Invalid category ID"
	errMsgInvalidRequestBody       = "Invalid request body"
	errMsgAuthenticationRequired   = "Authentication required"
	errMsgInsufficientPermissions  = "Insufficient permissions"
	errMsgFailedCheckPermissions   = "Failed to check permissions"
	errMsgRoleNotFound             = "Role not found"
	errMsgChannelNotFound          = "Channel not found"
	errMsgCategoryNotFound         = "Category not found"
	errMsgInvalidTarget            = "Invalid target"
	errMsgTargetNotFound           = "Target not found"
	errMsgFailedCreateRole         = "Failed to create role"
	errMsgFailedUpdateRole         = "Failed to update role"
	errMsgFailedDeleteRole         = "Failed to delete role"
	errMsgFailedReorderRoles       = "Failed to reorder roles"
	errMsgCannotReorderManaged     = "Cannot reorder managed roles"
	errMsgDefaultRoleMustBeLowest  = "The default role must remain the lowest role"
	errMsgFailedAssignRole         = "Failed to assign role"
	errMsgFailedUnassignRole       = "Failed to unassign role"
	errMsgFailedFetchRoles         = "Failed to fetch roles"
	errMsgFailedFetchOverrides     = "Failed to fetch overrides"
	errMsgFailedSaveOverride       = "Failed to save override"
	errMsgFailedDeleteOverride     = "Failed to delete override"
	errMsgFailedFetchPermissions   = "Failed to fetch permissions"
	errMsgFailedUpdateSync         = "Failed to update sync"
	errMsgCannotGrantPerms         = "Cannot grant permissions you do not have"
	errMsgForeignRoleTarget        = "Override target role does not belong to this server"
	errMsgFailedGetServerOwner     = "Failed to get server owner"
	errMsgFailedGetActorPosition   = "Failed to get actor role position"
	errMsgNoLegalRolePosition      = "No available role position below your own"
	errMsgInvalidColorFormat       = "Invalid color format (expected #RRGGBB)"
	errMsgFailedQueryRole          = "Failed to query role"
	errMsgFailedQueryChannel       = "Failed to query channel"
	errMsgFailedQueryCategory      = "Failed to query category"
	errMsgFailedGetActorPerms      = "Failed to get actor permissions"
	errMsgTemporaryOverrideManaged = "Temporary move access is system-managed"
	errMsgCategorySyncRetry        = "Category sync membership changed; retry"
	errMsgOverrideNotFound         = "Override not found"
	errMsgChannelKeyCleanupLimit   = "This change affects more than 500 channels and cannot be applied in one operation"
)

const logMsgCacheInvalidateFailed = "Failed to invalidate permission cache"

var (
	// ErrTemporaryChannelOverrideManaged rejects generic writers that would
	// remove a lifecycle-owned temporary move grant.
	ErrTemporaryChannelOverrideManaged = errors.New("temporary channel override is system-managed")
	errTemporaryChannelOverrideManaged = ErrTemporaryChannelOverrideManaged
	errCategorySyncSetChanged          = errors.New("category sync membership changed")
	errManageChannelsDenied            = errors.New("current actor lacks manage channels")
	errRolePermissionDenied            = errors.New("current actor lacks role mutation permission")
	errForeignRoleTarget               = errors.New("override target role does not belong to server")
	errInvalidOverrideTarget           = errors.New("override target user is not a server member")
)

// resolveManageChannelsTx revalidates a channel-configuration writer's actor
// after the server visibility lock has serialized the current authority view.
// Callers map ErrNotMember and errManageChannelsDenied to the route's existing
// 403 response; all other resolution failures remain operational errors.
func (h *Handler) resolveManageChannelsTx(ctx context.Context, tx *sql.Tx, serverID, userID string) (Permission, error) {
	actorPerms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, serverID, userID)
	if err != nil {
		return 0, fmt.Errorf("resolve current actor permissions: %w", err)
	}
	if !actorPerms.Has(PermManageChannels) {
		return 0, errManageChannelsDenied
	}
	return actorPerms, nil
}

// requireRoleMutationPermissionTx makes the route permission authoritative at
// the write transaction. The route middleware remains only the cached fast path.
//
// A denial the MFA mask caused is answered with RS5's mfa_enrollment_required
// (#3454 §14.1), read on tx, the querier the denial came from. For a
// permission the mask never withholds (ManageRolesAssign) EnrollmentDenial
// returns before any statement, so AssignRole and UnassignRole pay nothing.
func (h *Handler) requireRoleMutationPermissionTx(
	ctx context.Context, tx *sql.Tx, serverID, actorID string, permission Permission,
) error {
	actorPerms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, serverID, actorID)
	if err != nil {
		return fmt.Errorf("resolve current actor permissions: %w", err)
	}
	if !actorPerms.Has(permission) {
		if e := EnrollmentDenial(ctx, tx, serverID, "", actorID, permission); e != nil {
			return e
		}
		return errRolePermissionDenied
	}
	return nil
}

func respondRoleMutationPermissionError(c *gin.Context, err error) bool {
	if !errors.Is(err, errRolePermissionDenied) {
		return false
	}
	c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
	return true
}

// hasTemporaryMoveGrantForChannelsTx locks only protected move grants in the
// exact child set the caller is about to rewrite. Category-targeted role rows
// cannot delete a user-targeted grant, so they intentionally do not conflict.
// Callers hold the server visibility lock before invoking this helper.
func hasTemporaryMoveGrantForChannelsTx(ctx context.Context, tx *sql.Tx, channelIDs []string, targetType, targetID string) (bool, error) {
	if len(channelIDs) == 0 || (targetType != "" && targetType != "user") {
		return false, nil
	}
	query := `
		SELECT id FROM channel_permission_overrides
		WHERE channel_id = ANY($1::uuid[])
		  AND target_type = 'user'
		  AND is_temporary = TRUE AND temporary_reason = 'move_granted'`
	args := []interface{}{pq.Array(channelIDs)}
	if targetType != "" {
		query += " AND target_id = $2"
		args = append(args, targetID)
	}
	query += " LIMIT 1 FOR UPDATE"
	var id string
	err := tx.QueryRowContext(ctx, query, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lock temporary move grant conflict: %w", err)
	}
	return true, nil
}

// HasTemporaryMoveGrantForChannelsTx is the shared protected-row gate for
// topology and category-sync rewrites. It intentionally protects only the
// system-owned move_granted user rows; all other temporary rows remain normal
// override data.
func HasTemporaryMoveGrantForChannelsTx(ctx context.Context, tx *sql.Tx, channelIDs []string) (bool, error) {
	return hasTemporaryMoveGrantForChannelsTx(ctx, tx, channelIDs, "", "")
}

func sameChannelIDs(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// syncedChannelsForCategoryTx locks a category's synced children. It skips the
// chats, so the D16 order is plain id order here; it is written out so one
// rule covers every statement that locks more than one channel row (#467,
// D16). Its pool twin syncedChannelsForCategory uses the same order.
func (h *Handler) syncedChannelsForCategoryTx(ctx context.Context, tx *sql.Tx, categoryID string) (all []string, voice []string, err error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, type = 'voice' FROM channels
		WHERE group_id = $1 AND sync_permissions = TRUE AND linked_voice_channel_id IS NULL
		ORDER BY (linked_voice_channel_id IS NOT NULL), id
		LIMIT $2
		FOR UPDATE`, categoryID, maxChannelAuthorityChannels+1)
	if err != nil {
		return nil, nil, fmt.Errorf("query locked synced channels: %w", err)
	}
	for rows.Next() {
		var (
			channelID string
			isVoice   bool
		)
		if err := rows.Scan(&channelID, &isVoice); err != nil {
			return nil, nil, fmt.Errorf("scan locked synced channel: %w", errors.Join(err, rows.Close()))
		}
		all = append(all, channelID)
		if isVoice {
			voice = append(voice, channelID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("iterate locked synced channels: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, nil, fmt.Errorf("close locked synced channels: %w", err)
	}
	if len(all) > maxChannelAuthorityChannels {
		return nil, nil, ErrChannelAuthorityChannelLimit
	}
	return all, voice, nil
}

// withStableSyncedCategoryAuthority binds category fan-out to one exact child
// set. A preflight/locked mismatch retries the entire capture once; a second
// mismatch is retryable rather than risking a capture/write scope divergence.
//
// I-RETRY (#3454): errCategorySyncSetChanged is returned only before write
// runs. Nothing that runs after write starts may return it, because a
// dangerous-action gate lives inside write: a sentinel after the gate would
// re-run the gate on the retry and ask the actor's factor twice.
func (h *Handler) withStableSyncedCategoryAuthority(
	ctx context.Context,
	serverID, categoryID string,
	write func(context.Context, *sql.Tx, []string) error,
	principalIDs ...string,
) (PresenceRecheckPlan, []string, error) {
	for attempt := 0; attempt < 2; attempt++ {
		preflightAll, preflightVoice, err := h.syncedChannelsForCategory(ctx, categoryID)
		if err != nil {
			return nil, nil, err
		}
		// nil means "all server voice channels" to withAuthorityCapture. An empty
		// synced voice set must remain an explicit empty set instead.
		if preflightVoice == nil {
			preflightVoice = []string{}
		}
		if h.syncedCategoryPreflight != nil {
			h.syncedCategoryPreflight()
		}
		var lockedAll []string
		plan, err := h.withAuthorityCapture(ctx, serverID, preflightVoice, nil,
			func(ctx context.Context, tx *sql.Tx) error {
				var lockedCategoryID string
				if err := tx.QueryRowContext(ctx, `
					SELECT id FROM channel_groups
					WHERE id = $1 AND server_id = $2
					FOR KEY SHARE`, categoryID, serverID,
				).Scan(&lockedCategoryID); err != nil {
					return fmt.Errorf("lock category authority source: %w", err)
				}
				actualAll, actualVoice, err := h.syncedChannelsForCategoryTx(ctx, tx, categoryID)
				if err != nil {
					return err
				}
				if !sameChannelIDs(preflightAll, actualAll) || !sameChannelIDs(preflightVoice, actualVoice) {
					return errCategorySyncSetChanged
				}
				lockedAll = actualAll
				return write(ctx, tx, actualAll)
			}, principalIDs...,
		)
		if !errors.Is(err, errCategorySyncSetChanged) {
			return plan, lockedAll, err
		}
	}
	return nil, nil, errCategorySyncSetChanged
}

// completeAmbiguousCategoryOverrideCommit applies only idempotent, fail-closed
// effects after a category/sync COMMIT acknowledgement was lost. It never
// executes the captured presence plan or reports success.
func (h *Handler) completeAmbiguousCategoryOverrideCommit(ctx context.Context, serverID string, channelIDs []string) {
	safeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	h.logIfErr("ambiguous category override generation bump",
		h.resolver.PublishPermissionInputChange(safeCtx, ServerPermissionChange(serverID)))
	for _, id := range channelIDs {
		if id == "" {
			continue
		}
		h.recheckVoiceChannel(serverID, id)
		h.revalidateChannelSubscribers(serverID, id)
	}
	h.revalidateLinkedChatSubscribers(safeCtx, serverID, channelIDs)
}

// CompleteChannelAuthorityMutation runs the shared post-commit ordering for a
// channel authority rewrite. The exact channel IDs must come from the locked
// transaction set; querying membership again here could miss a moved child.
func (h *Handler) CompleteChannelAuthorityMutation(
	ctx context.Context,
	serverID string,
	channelIDs []string,
	plan PresenceRecheckPlan,
) {
	safeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	h.invalidateSyncedChannelCaches(safeCtx, serverID, channelIDs)
	h.presenceExecute(plan)
}

// FailClosedChannelAuthorityMutation applies only idempotent effects after an
// ambiguous topology commit. The presence plan is abandoned by the authority
// transaction itself; this helper must never report success or execute it.
func (h *Handler) FailClosedChannelAuthorityMutation(ctx context.Context, serverID string, channelIDs []string) {
	h.completeAmbiguousCategoryOverrideCommit(ctx, serverID, channelIDs)
}

// invalidateAmbiguousRolePermissionCache keeps a lost commit acknowledgement
// from canceling the cache eviction that prevents stale authorization.
func (h *Handler) invalidateAmbiguousRolePermissionCache(ctx context.Context, serverID string, userID *string) {
	safeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var ch PermissionInputChange
	if userID == nil {
		ch = ServerPermissionChange(serverID)
	} else {
		ch = UserPermissionChange(serverID, *userID)
	}
	if err := h.resolver.PublishPermissionInputChange(safeCtx, ch); err != nil {
		h.log.Error("ambiguous role permission generation bump", "error", err, "server_id", serverID)
	}
}

// Handler handles RBAC-related HTTP requests
type Handler struct {
	db       *sql.DB
	log      *logger.Logger
	redis    *redis.Client
	hub      *websocket.Hub
	resolver *Resolver
	cache    *PermissionCache
	audit    *AuditWriter
	// voiceEnforcer pushes recomputed permissions to voice-connected members
	// after a mutation (CV-CAN-007 review P1). Wired via SetVoiceEnforcer;
	// nil (dev/test default) means no push — join-snapshot behavior.
	voiceEnforcer VoiceEnforcer
	// presenceRecheck reconciles active Server Voice Rich Presence with the
	// pre-mutation authorized audience captured inside the authority
	// transaction (#2445). Wired via SetPresenceRecheck; nil (dev/test default)
	// means no capture and no clear.
	presenceRecheck PresenceRecheck
	// authorityCommit is a test seam for an acknowledgement-lost commit: the
	// supplied function may commit then return an error. Nil uses tx.Commit.
	authorityCommit func(*sql.Tx) error
	// syncedCategoryPreflight is a test seam that makes the preflight/lock
	// membership race deterministic. Production leaves it nil.
	syncedCategoryPreflight func()
	// channelKeyAuthorityPreflight is the same seam for
	// withServerChannelKeyAuthorityMutation: it runs after each attempt's
	// preflight read and before the visibility lock, so a test can change the
	// channel set in between and force the wrapper's retry (#3454 §14.9).
	// Production leaves it nil.
	channelKeyAuthorityPreflight func()
	permAnnouncer                channelPermissionsAnnouncer
	// skipLinkedChatPoolStage is a test seam that skips the pool stage of the
	// linked voice chat refusal (#467), so a test reaches the stage under the
	// channel row lock. Production leaves it false.
	skipLinkedChatPoolStage bool
	// mfaVerifier confirms #3454's dangerous-action gates. Wired via
	// SetMFAVerifier (mfa_wiring.go); nil fails every gate closed with a 500.
	mfaVerifier stepup.MFATxCodeVerifier
}

// NewHandler creates a new RBAC handler
func NewHandler(
	db *sql.DB,
	log *logger.Logger,
	redis *redis.Client,
	hub *websocket.Hub,
	resolver *Resolver,
	cache *PermissionCache,
	audit *AuditWriter,
) *Handler {
	return &Handler{
		db:       db,
		log:      log,
		redis:    redis,
		hub:      hub,
		resolver: resolver,
		cache:    cache,
		audit:    audit,
	}
}

// Role represents a server role
type Role struct {
	ID                string  `json:"id"`
	ServerID          string  `json:"server_id"`
	Name              string  `json:"name"`
	Color             *string `json:"color,omitempty"`
	Emoji             *string `json:"emoji,omitempty"`
	Position          int     `json:"position"`
	Permissions       int64   `json:"permissions,string"`
	IsDefault         bool    `json:"is_default"`
	IsManaged         bool    `json:"is_managed"`
	Mentionable       bool    `json:"mentionable"`
	DisplaySeparately bool    `json:"display_separately"`
	CreatedAt         string  `json:"created_at"`
	UpdatedAt         string  `json:"updated_at"`
}

// RoleListViewer is the CALLING actor's own standing in the role hierarchy,
// published alongside the role list. Without it a client cannot tell which
// roles it may reorder: there is no /members/me endpoint, and deriving the
// ceiling from the member list would mean an unbounded member fetch to learn
// one integer.
//
// The wire shape is a discriminated union on Kind:
//
//	{"kind": "owner"}                            — hierarchy guards do not apply
//	{"kind": "bounded", "max_role_position": 3}  — ceiling is 3
//
// An ABSENT viewer block means "unknown", and a client seeing that must fail
// closed (read-only). That is why MaxRolePosition is a pointer with omitempty
// rather than a plain int: a bounded ceiling of 0 is a real answer and must be
// emitted, while the owner case must carry no ceiling at all. Never emit null,
// and never emit a guessed ceiling — the client cannot distinguish a guess
// from the truth, which is exactly how a client ends up building a payload the
// server will refuse.
//
// The value is ADVISORY. It may be stale by the time the client acts on it, so
// it may only ever shrink what the UI offers — never permit anything. A 403
// from the reorder endpoint remains a first-class expected outcome.
type RoleListViewer struct {
	Kind            string `json:"kind"`
	MaxRolePosition *int   `json:"max_role_position,omitempty"`
}

// Wire values for RoleListViewer.Kind. PINNED — the desktop client models these
// as a discriminated union and treats anything else as unknown.
const (
	viewerKindOwner   = "owner"
	viewerKindBounded = "bounded"
)

// CreateRoleRequest represents a request to create a new role
type CreateRoleRequest struct {
	Name              string  `json:"name" binding:"required,min=1,max=100"`
	Color             *string `json:"color,omitempty"`
	Emoji             *string `json:"emoji,omitempty"`
	Permissions       int64   `json:"permissions,string" binding:"gte=0"` // bit 63 is not a permission (#2869)
	Mentionable       bool    `json:"mentionable"`
	DisplaySeparately bool    `json:"display_separately"`
	// MFACode confirms a role that confers a dangerous grant on a server that
	// enforces MFA on dangerous actions (#3454 A-6). Not stepup.Fields: this is
	// not an own-rule route, so it neither refuses current_password nor
	// accepts a step_up_token.
	MFACode string `json:"mfa_code" binding:"max=256"`
}

// UpdateRoleRequest represents a request to update an existing role
type UpdateRoleRequest struct {
	Name              *string `json:"name,omitempty"`
	Color             *string `json:"color,omitempty"`
	Emoji             *string `json:"emoji,omitempty"`
	Permissions       *int64  `json:"permissions,string,omitempty" binding:"omitempty,gte=0"` // #2869: the owner bypass writes this unmasked
	Mentionable       *bool   `json:"mentionable,omitempty"`
	DisplaySeparately *bool   `json:"display_separately,omitempty"`
	// MFACode confirms a permissions write that newly confers a dangerous
	// grant on an enforcing server (#3454 A-6). It is read only when
	// Permissions is present; see CreateRoleRequest.MFACode.
	MFACode string `json:"mfa_code" binding:"max=256"`
}

// ReorderRolesRequest represents a request to reorder roles (changes position values).
//
// `dive,uuid` validates every ELEMENT, not just the slice, and closes CodeQL
// go/log-injection (alert 1262) at the boundary rather than at the sink. Without
// it a non-UUID entry reached PostgreSQL as `roles.id = ANY($3)`, raised
// `invalid input syntax for type uuid: "<attacker string>"`, and that error —
// carrying the attacker's string and any newlines in it — was written to the
// log by the handler's default error branch. The same value also turned what
// should be a 400 into a 500. One boundary check removes all three symptoms.
//
// `max` and `unique` are load-bearing for the WRITE, not merely hygiene, which
// is why they live here rather than waiting for #2841. `applyRolePositions`
// holds a SERVER-WIDE advisory lock until COMMIT, so an unbounded list let one
// request monopolise every role mutation on the server; and the batched UPDATE
// verifies `RowsAffected == len(RoleIDs)`, a comparison that is only exact when
// no id appears twice. #2841 still owns the wider input policy.
type ReorderRolesRequest struct {
	RoleIDs []string `json:"role_ids" binding:"required,min=1,max=500,unique,dive,uuid"`
}

// resolveRoleListViewer computes the calling actor's own hierarchy standing on
// a server from the same ceiling expression the reorder guard enforces.
//
// Read-only and additive: it changes no guard verdict and no other query's
// result. The caller OMITS the block on error rather than substituting a
// default — absent means unknown, and unknown means read-only client-side.
func resolveRoleListViewer(ctx context.Context, q rowQuerier, serverID, userID string) (RoleListViewer, error) {
	var (
		ownerID     string
		maxPosition int
	)
	if err := q.QueryRowContext(ctx, viewerCeilingQuery, serverID, userID).
		Scan(&ownerID, &maxPosition); err != nil {
		return RoleListViewer{}, fmt.Errorf("resolve role list viewer: %w", err)
	}

	// The same identity comparison evaluateReorderGuards makes. The owner
	// bypasses the hierarchy guards, so reporting a ceiling for them would be
	// reporting a bound that does not exist — and a client that believed it
	// would hide roles the owner can in fact move.
	if ownerID == userID {
		return RoleListViewer{Kind: viewerKindOwner}, nil
	}
	return RoleListViewer{Kind: viewerKindBounded, MaxRolePosition: &maxPosition}, nil
}

// logIfErr records a failure that must not fail the request, because the write
// it follows has already committed. It must not pass silently either: a failed
// cache invalidation leaves a stale grant readable for up to the cache TTL, which
// after a revoke is a live over-grant (backend.md: no blank discards).
func (h *Handler) logIfErr(msg string, err error) {
	if err != nil {
		h.log.Error(msg, "error", err)
	}
}

// logAudit writes an audit entry, logging rather than discarding a failure: the
// audited change has already committed, and a silent gap in the trail is what an
// incident review cannot see.
func (h *Handler) logAudit(ctx context.Context, serverID string, actorID *string, action, targetType string, targetID *string, metadata map[string]interface{}) {
	if err := h.audit.Log(ctx, serverID, actorID, action, targetType, targetID, metadata); err != nil {
		h.log.Error("Failed to write audit log", "action", action, "error", err)
	}
}

// AuditChannelChange writes one audit row about channelID for the channels
// package (#477): a channel PATCH, DELETE or expiration change, after a
// confirmed commit, best-effort through logAudit like the override audit rows.
func (h *Handler) AuditChannelChange(ctx context.Context, serverID, actorID, channelID, action string, metadata map[string]interface{}) {
	if h.audit == nil {
		return
	}
	h.logAudit(ctx, serverID, &actorID, action, "channel", &channelID, metadata)
}

// Audit authorities (#477): the "authority" value on channel override rows and
// on channel_updated, channel_deleted and channel_expiration_updated rows.
// AuthorityServer is server-scope Manage Channels (or Administrator),
// AuthorityChannelDelegate is channel-scope authority without it, and
// AuthorityUnknown is a channel row whose post-commit read failed.
const (
	AuthorityServer          = "server"
	AuthorityChannelDelegate = "channel_delegate"
	AuthorityUnknown         = "unknown"
)

// logOverrideWriteFailure logs a channel override write's 500. A delegated
// read that could not decide logs its fixed failure_class and SQLSTATE, with
// the server and channel, and never the cause text
// (delegationCheckFailure.logArgs); any other error keeps the route's log.
func (h *Handler) logOverrideWriteFailure(msg string, err error, serverID, channelID string) {
	var failure delegationCheckFailure
	if errors.As(err, &failure) {
		h.log.Error(msg, append(failure.logArgs(), "server_id", logSafeID(serverID), "channel_id", logSafeID(channelID))...)
		return
	}
	h.log.Error(msg, "error", err)
}

// logSafeID strips line breaks from a request-derived id before it reaches a
// log sink (CWE-117). Keep the ReplaceAll form: CodeQL's go/log-injection
// model recognises it as a sanitizer.
func logSafeID(id string) string {
	return strings.ReplaceAll(strings.ReplaceAll(id, "\n", ""), "\r", "")
}

// ListRoles returns all roles for a server
func (h *Handler) ListRoles(c *gin.Context) {
	serverID := c.Param("id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	// permissions on the wire is the flag state, the two columns merged
	// (D-P31).
	query := `
		SELECT id, server_id, name, color, emoji, position, permissions, inactive_any_rank,
		       is_default, is_managed, mentionable, display_separately, created_at, updated_at
		FROM roles
		WHERE server_id = $1
		ORDER BY position DESC
	`

	rows, err := h.db.Query(query, serverID)
	if err != nil {
		h.log.Error("Failed to query roles", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchRoles})
		return
	}
	defer rows.Close() //nolint:errcheck

	roles := []Role{}
	for rows.Next() {
		var role Role
		var inactive int64
		if err := rows.Scan(
			&role.ID, &role.ServerID, &role.Name, &role.Color, &role.Emoji,
			&role.Position, &role.Permissions, &inactive, &role.IsDefault, &role.IsManaged,
			&role.Mentionable, &role.DisplaySeparately, &role.CreatedAt, &role.UpdatedAt,
		); err != nil {
			h.log.Error("Failed to scan role", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchRoles})
			return
		}
		role.Permissions = mergeAnyRank(role.Permissions, inactive)
		roles = append(roles, role)
	}

	// A SHORT role list must never reach the client as 200.
	//
	// This endpoint is the input to the role-hierarchy rail, which sends back the
	// COMPLETE band of roles below the caller's ceiling. applyRolePositions
	// renumbers only the ids it is given and leaves omitted roles exactly where
	// they are, so a list that arrives silently short produces a payload that is
	// silently short — and that commits with DUPLICATE POSITIONS at HTTP 200,
	// proven by probe (#2359 design spec §2.1). Nothing in this response says
	// "this is all of them", so the client cannot detect the shortfall; the
	// completeness guarantee has to be made here, where the list is produced.
	//
	// Two leaks, closed above and below. A per-row scan error used to `continue`,
	// dropping that role from an otherwise-200 response. And rows.Err() was never
	// read at all, so a driver error mid-iteration ended the loop
	// indistinguishably from a clean finish. Failing loudly beats a partial
	// hierarchy that reads as complete. Mandated by [internal]rules/backend.md §25;
	// this file already does it at three other sites.
	if err := rows.Err(); err != nil {
		h.log.Error("Failed to iterate roles", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchRoles})
		return
	}

	resp := gin.H{"roles": roles, "capabilities": gin.H{
		"view_member_activity": true,
		"voice_any_rank":       true,
		"channel_members":      true,
	}}

	// Self-scoped: the CALLER's own ceiling only, never another member's. The
	// route carries RequireMembership so user_id is present; the emptiness
	// check guards the impossible case, not a supported one.
	//
	// Fails closed by OMISSION — an unreadable ceiling leaves the block out and
	// the client reads that as unknown.
	if userID := c.GetString("user_id"); userID != "" {
		viewer, viewerErr := resolveRoleListViewer(c.Request.Context(), h.db, serverID, userID)
		if viewerErr != nil {
			h.log.Error("Failed to resolve role list viewer", "error", viewerErr)
		} else {
			resp["viewer"] = viewer
		}
	}

	c.JSON(http.StatusOK, resp)
}

// validateHexColor checks an optional role colour is #RRGGBB.
//
// It validates the hex DIGITS, not just the leading '#' and the length: the
// previous check accepted "#ZZZZZZ". The value is rendered into a React style
// prop, and while CSSOM drops an invalid colour rather than executing it, a
// validator that admits arbitrary characters is not one worth having.
//
// Returns false once a response has been written; the caller must return.
func validateHexColor(c *gin.Context, color *string) bool {
	if color == nil || len(*color) == 0 {
		return true
	}
	v := *color
	if len(v) != 7 || v[0] != '#' {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidColorFormat})
		return false
	}
	for i := 1; i < len(v); i++ {
		d := v[i]
		isHex := (d >= '0' && d <= '9') || (d >= 'a' && d <= 'f') || (d >= 'A' && d <= 'F')
		if !isHex {
			c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidColorFormat})
			return false
		}
	}
	return true
}

// resolveNewRolePosition returns the position a newly created role should take
// and whether shiftRolesForNewRole must make room for it there, which it must
// when the actor is not the server owner. It only reads: the shift is a write,
// and CreateRole's dangerous-action gate must run between this hierarchy
// verdict and any write (#3454 I7), so the two halves are separate calls.
//
// Non-owners get a slot strictly below their own highest role. CreateRole
// previously used a server-wide MAX(position)+1, which placed every created role
// above the entire hierarchy including Admin (#2359) — durable authority rather
// than a display artifact, since roles.position is the axis every role and member
// mutation compares against.
//
// It SHIFTS rather than clamps. A clamp to actorMaxPosition-1 always returns that
// same value (the actor's roles are a subset of the server's, so MAX(position)+1
// can never be the smaller operand), so every role an actor created collided on
// one position. Searching for a free slot below the actor does not help either:
// applyRolePositions repacks positions densely as len-i-1 on every reorder, so a
// server that has been reordered once has no gaps at all. Raising everything at or
// above the actor by one is the only approach that yields a distinct position in a
// densely-packed server. Relative order is preserved and no authority changes.
//
// The actorMaxPosition < 2 guard keeps the shift floor at 2 or higher, so the
// default @everyone role at position 0 is never moved.
//
// The owner check is identity on servers.owner_id, matching checkRoleOwnerAndHierarchy
// and AssignRole — never PermAdministrator.
//
// Returns the position, and whether other roles will be SHIFTED to make room --
// the caller must tell clients when they were, since a shift moves roles the
// role_created broadcast does not name.
func (h *Handler) resolveNewRolePosition(ctx context.Context, tx *sql.Tx, serverID, userID string) (int, bool, error) {
	// One query, one snapshot. Three sequential reads would observe three
	// different snapshots of a hierarchy another writer may be mutating.
	//
	// No FOR SHARE here, unlike roleGuardQuery: this statement names no target
	// role to lock, and the ceiling is an aggregate, which PostgreSQL refuses to
	// lock at all. Snapshot coherence plus the advisory lock the caller already
	// holds is the available mechanism, and it is the same one role_guard.go
	// relies on.
	const snapshotQuery = `
		SELECT
			(SELECT owner_id FROM servers WHERE id = $1),
			(SELECT COALESCE(MAX(position), 0) FROM roles WHERE server_id = $1),
			(SELECT COALESCE(MAX(r.position), 0) FROM member_roles mr
			   INNER JOIN roles r ON mr.role_id = r.id AND r.server_id = mr.server_id
			   WHERE mr.server_id = $1 AND mr.user_id = $2)
	`
	var ownerID sql.NullString
	var maxPosition, actorMaxPosition int
	if err := tx.QueryRowContext(ctx, snapshotQuery, serverID, userID).
		Scan(&ownerID, &maxPosition, &actorMaxPosition); err != nil {
		return 0, false, fmt.Errorf("create role: resolve position snapshot: %w", err)
	}
	// servers.owner_id is NOT NULL, so a NULL here means the scalar subquery
	// found no servers row. Since #3454 the caller's gate holds the servers row
	// FOR SHARE from before this read until commit, so this is a backstop: a
	// server deleted before the gate is refused by the gate itself, with the
	// same answer. The actor is not a member of a server that no longer exists
	// — ErrNotMember, which mapGuardError renders as the 403 it gives any
	// non-member. A Scan error above is unchanged and stays a fault.
	if !ownerID.Valid {
		return 0, false, ErrNotMember
	}

	// Owner bypass is identity on servers.owner_id, matching the role guard --
	// never PermAdministrator.
	if ownerID.String == userID {
		return maxPosition + 1, false, nil
	}

	// No branch here for "the actor holds no roles at all": it is UNREACHABLE.
	// RequirePermission(PermManageRoles) gates this route and permissions derive
	// solely from member_roles, so a member with no rows resolves to zero
	// permissions and is refused before this handler runs -- and an owner has
	// already returned above. Defensive code for an impossible state is worse
	// than none; TestCreateRole_ActorWithNoRoles_RefusedByMiddleware pins which
	// layer actually refuses.

	// Strictly below the actor, and never at the default role's slot.
	//
	// Only actorMaxPosition == 0 has no legal slot: the shift below is
	// `position >= actorMaxPosition`, so shifting at 0 would raise the default
	// role off position 0 -- the one thing that must never happen, since every
	// member holds it and raising it lifts the whole server's ceiling at once.
	//
	// At 1 there IS a legal slot: the shift moves the actor 1 -> 2 and leaves
	// position 0 untouched, freeing slot 1 strictly below them. An earlier
	// revision refused `< 2` here, which looked equivalent and was not: a fresh
	// server holds only the default role at 0, so the owner's FIRST created role
	// lands at 1 -- and granting that role is the ordinary way to delegate Manage
	// Roles. Refusing at 1 therefore locked the first delegated admin out of role
	// creation permanently, through the product's own happy path, with only the
	// owner able to undo it. The test that covered the refusal seeded position 1
	// directly and so never surfaced how a real server reaches it.
	if actorMaxPosition < 1 {
		return 0, false, fmt.Errorf("create role: no legal position below %d: %w", actorMaxPosition, errHierarchyDenied)
	}
	return actorMaxPosition, true, nil
}

// shiftRolesForNewRole makes room at position for a role a non-owner creates:
// everything at or above it moves up by one.
//
// SHIFT rather than clamp. A clamp to actorMaxPosition-1 always returns that
// one value -- the actor's roles are a subset of the server's, so
// MAX(position)+1 is never the smaller operand -- and every role an actor
// created would collide on it, in an axis with no unique constraint.
// Searching for a free slot below the actor does not help either, because
// applyRolePositions repacks densely as len-i-1 on every reorder, so a server
// reordered even once has no gaps. Raising everything at or above the actor
// by one is the only approach yielding a distinct position in a dense server.
// Relative order is preserved and no authority relationship changes.
//
// This makes CreateRole a MULTI-ROW roles.position writer, which is only safe
// because the caller takes LockServerVisibilityCapture as its first statement
// and applyRolePositions now does the same (#2861) -- the two families are
// totally ordered and cannot interleave. Before #2856 this shift was an
// escalation primitive: it let an actor raise their own ceiling between a
// guard's two unsynchronized reads. roleGuardQuery closed that by making the
// ceiling structurally unable to be newer than the target.
func shiftRolesForNewRole(ctx context.Context, tx *sql.Tx, serverID string, position int) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE roles SET position = position + 1, updated_at = NOW() WHERE server_id = $1 AND position >= $2`,
		serverID, position,
	); err != nil {
		return fmt.Errorf("create role: shift role positions: %w", err)
	}
	return nil
}

// CreateRole creates a new role in a server
func (h *Handler) CreateRole(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	var req CreateRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil || hasUndefinedPermissionBits(req.Permissions) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	// The privilege-escalation check moved INSIDE the transaction below (#2721).
	// It previously ran here against h.resolver.GetEffectivePermissions, which is
	// CACHE-FIRST with a 5-minute TTL — while UpdateRole and AssignRole both
	// resolved cache-bypassing. CreateRole writes a roles.permissions bitfield,
	// the most durable authority in the model, so a stale cache entry let a
	// just-demoted actor mint a permanent over-privileged role that the
	// role_created audit entry then recorded as legitimate.

	if !validateHexColor(c, req.Color) {
		return
	}

	// roles.create is always fresh (D-2): the charge reads no grace.
	confirm, ok := h.chargeRoleGate(c, serverID, userID, stepup.PurposeRoleCreate, req.MFACode)
	if !ok {
		return
	}

	role := Role{
		ID:                uuid.New().String(),
		ServerID:          serverID,
		Name:              req.Name,
		Color:             req.Color,
		Emoji:             req.Emoji,
		Permissions:       req.Permissions,
		Mentionable:       req.Mentionable,
		DisplaySeparately: req.DisplaySeparately,
	}
	shifted, outcome, err := h.createRoleTx(c.Request.Context(), userID, req, confirm, &role)
	if err != nil {
		h.refundRoleGateIfBusy(c.Request.Context(), err, confirm) // createRoleTx has rolled back
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			c.JSON(http.StatusConflict, gin.H{"error": "A role with that name already exists in this server"})
			return
		}
		// errHierarchyDenied IS reachable here as of #2359: resolveNewRolePosition
		// returns it when the actor's highest role sits at position 0 or 1, so
		// there is no slot strictly below them and above the default role.
		if h.respondCredentialEpochError(c, err) {
			return
		}
		h.mapGuardError(c, err, errMsgNoLegalRolePosition, errMsgFailedCreateRole)
		return
	}
	h.settleRoleGate(c.Request.Context(), outcome, confirm, userID)

	h.announceRoleCreated(c, serverID, userID, role.ID, req, role, shifted)
	c.JSON(http.StatusCreated, gin.H{"role": role})
}

// createRoleTx is CreateRole's transaction. It fills role's position and
// timestamps, and reports whether other roles were shifted to make room and
// what the dangerous-action gate decided.
//
// CreateRole deliberately does NOT use withAuthorityCapture: a memberless new
// role changes nobody's Rich Presence visibility, so there is no pre-mutation
// audience to capture. It uses the same lighter seam the category-override
// paths already use — BeginTx -> LockServerVisibilityCapture -> work -> Commit
// — so it joins the per-server advisory total order without adding a fifth
// transaction pattern (#2721).
//
// The gate (#3454 A-8) follows GuardTx and the lock timeout: users FOR SHARE,
// which GuardTx already holds, then servers FOR SHARE, which covers the FK
// KEY SHARE the INSERT takes with no upgrade. The gate fires only when the new
// role confers a dangerous grant (prior 0), and runs after the permission,
// escalation and hierarchy verdicts and before the position shift, the first
// write.
func (h *Handler) createRoleTx(
	ctx context.Context, userID string, req CreateRoleRequest, confirm roleGateConfirm, role *Role,
) (shifted bool, outcome mfaenforce.Outcome, err error) {
	serverID := role.ServerID
	tx, txErr := h.db.BeginTx(ctx, nil)
	if txErr != nil {
		return false, outcome, fmt.Errorf("begin create role transaction: %w", txErr)
	}
	// See discardOutcome: a failed discard is a fault, never the denial.
	defer func() { err = discardOutcome(tx.Rollback(), "create role", err) }()

	// FIRST statement, and the only advisory key this transaction takes.
	if lockErr := LockServerVisibilityCapture(ctx, tx, serverID); lockErr != nil {
		return false, outcome, fmt.Errorf("lock server for create role: %w", lockErr)
	}
	if guardErr := credepoch.GuardFamilyTx(ctx, tx, userID, confirm.tokenEpoch); guardErr != nil {
		return false, outcome, roleGuardError(ctx, tx, serverID, guardErr)
	}
	if toErr := applyGuardLockTimeout(ctx, tx); toErr != nil {
		return false, outcome, toErr
	}
	g, gateErr := lockRoleGateTx(ctx, tx, serverID, userID, stepup.LockForShare, mfaenforce.ServerForShare, confirm)
	if gateErr != nil {
		return false, outcome, gateErr
	}
	if authErr := h.authorizeCreateRoleTx(ctx, tx, serverID, userID, g.OwnerID, req.Permissions); authErr != nil {
		return false, outcome, authErr
	}

	// Non-owners get a slot strictly below their own highest role, shifting
	// everything at or above them up by one to make room (#2359). The owner
	// is unclamped at MAX(position)+1. This is the replacement #2856 shaped
	// this transaction to hold.
	position, shift, posErr := h.resolveNewRolePosition(ctx, tx, serverID, userID)
	if posErr != nil {
		return false, outcome, posErr
	}
	if outcome, err = h.requireRoleGate(ctx, tx, g, userID, confirm, grantsDangerous(0, req.Permissions)); err != nil {
		return false, outcome, err
	}
	if shift {
		if shiftErr := shiftRolesForNewRole(ctx, tx, serverID, position); shiftErr != nil {
			return false, outcome, shiftErr
		}
	}
	role.Position = position

	// The request is the flag state; the row stores it split.
	live, inactive := splitAnyRank(req.Permissions)
	if insErr := tx.QueryRowContext(ctx, `
		INSERT INTO roles (id, server_id, name, color, emoji, position, permissions, inactive_any_rank, mentionable, display_separately)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING created_at, updated_at`,
		role.ID, serverID, req.Name, req.Color, req.Emoji,
		role.Position, live, inactive, req.Mentionable, req.DisplaySeparately,
	).Scan(&role.CreatedAt, &role.UpdatedAt); insErr != nil {
		return false, outcome, roleInsertError(insErr)
	}
	return shift, outcome, roleCommitError(tx.Commit())
}

// authorizeCreateRoleTx is CreateRole's permission and escalation verdict, in
// the transaction and cache-free. There is no owner bypass here, so an owner is
// bounded by OwnerPermissions, which EXCLUDES bit 62: an owner cannot CREATE a
// role carrying PermAdministrator. That does not keep bit 62 out of a server -
// UpdateRole's owner bypass writes it - and owners may delegate it by decision;
// letting CreateRole confer exactly that bit for the owner is #3407.
//
// A ManageRoles denial the MFA mask caused is answered with RS5's
// mfa_enrollment_required (#3454 §14.1), read on tx. The escalation denial
// needs no RS5: an actor the mask binds has already lost ManageRoles itself,
// so only an actor the mask does not bind reaches it.
//
// The subset check leaves the any-rank bits out; the any-rank verdict runs
// after it against a stored value of 0 (D-P26, D-P28), so only the
// owner (ownerID, read under the gate's lock) or an Administrator may create a
// role carrying a flag.
func (h *Handler) authorizeCreateRoleTx(ctx context.Context, tx *sql.Tx, serverID, userID, ownerID string, requested int64) error {
	actorPerms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, serverID, userID)
	if err != nil {
		// %w, not %v: errors.Is unwraps, so ErrNotMember stays matchable and
		// mapGuardError still renders its 403 rather than the default 500.
		return fmt.Errorf("create role: resolve actor permissions: %w", err)
	}
	// The route decorator's HasPermission is cache-first with a 5-minute TTL,
	// and CreateRole has no hierarchy check to fail closed behind it — so a
	// fully-demoted actor riding a stale entry could still mint a
	// permissions=0 role, complete with a role_created audit entry and
	// broadcast attributed to someone who no longer holds ManageRoles. The
	// other four handlers are covered by the ceiling dropping to 0. This is
	// one comparison on a value already resolved above; it costs no query.
	// Has, as in UpdateRole and AssignRole, passes an Administrator: bit 62
	// implies every other bit (Mark, 2026-12-02). actorPerms is masked, so an
	// unenrolled Administrator of an enforcing server has lost bit 62 and
	// ManageRoles is checked bitwise.
	if !actorPerms.Has(PermManageRoles) {
		if e := EnrollmentDenial(ctx, tx, serverID, "", userID, PermManageRoles); e != nil {
			return e
		}
		return errEscalationDenied
	}
	// actorPerms is masked (ResolveServerPermissionsTx), so only an enrolled or
	// non-enforcing Administrator passes on bit 62.
	if err := subsetEscalationVerdict(actorPerms, int64(Permission(requested)&^AnyRankPermissions)); err != nil {
		return err
	}
	if invalid := anyRankChangeVerdict(anyRankChanged(requested, 0), userID == ownerID, actorPerms); invalid != 0 {
		return anyRankRefusal{Invalid: invalid}
	}
	return nil
}

// roleServerFKConstraint is roles.server_id's foreign key to servers(id).
const roleServerFKConstraint = "roles_server_id_fkey"

// roleInsertError classifies CreateRole's INSERT failure. Since #3454 the
// gate holds the servers row FOR SHARE from before the position snapshot to
// commit, so a server delete waits for this transaction and the FK arm below
// is a backstop. A violation of roles.server_id's FK is the same fact the
// snapshot answers with ErrNotMember, so it gets the same 403. Everything else is wrapped with %w, not
// %v: errors.As unwraps, so the call site's errors.As(err, &pqErr) still sees
// the 23505 and renders the 409.
func roleInsertError(err error) error {
	if IsServerFKViolation(err, roleServerFKConstraint) {
		return ErrNotMember
	}
	return fmt.Errorf("create role: insert: %w", err)
}

// announceRoleCreated performs every post-commit side effect of a successful
// create: cache invalidation, the audit entry, the client broadcasts, and the
// log line. Extracted from CreateRole, which had grown past the cognitive
// complexity limit -- and these are one coherent unit, all of them "the write
// committed, now tell everyone", none of them able to fail the request.
func (h *Handler) announceRoleCreated(
	c *gin.Context, serverID, userID, roleID string, req CreateRoleRequest, role Role, shifted bool,
) {
	h.logIfErr(logMsgCacheInvalidateFailed, h.resolver.PublishPermissionInputChange(c.Request.Context(), ServerPermissionChange(serverID)))

	if h.audit != nil {
		h.logAudit(c.Request.Context(), serverID, &userID, "role_created", "role", &roleID,
			map[string]interface{}{"role_name": req.Name, "permissions": Permission(req.Permissions)})
	}

	serverUUID, _ := uuid.Parse(serverID)
	h.hub.BroadcastToServer(serverUUID, websocket.OutgoingMessage{
		Type: "role_created",
		Data: map[string]interface{}{
			"server_id": serverID,
			"role":      role,
		},
	})

	// A non-owner create SHIFTS the actor's own role and everything above it up
	// by one, so role_created alone leaves every other client rendering from
	// cached positions with a stale order -- the new role and the actor's role
	// both appearing at the same slot until something forces a refetch. Authority
	// is unaffected (every guard re-reads position fresh), so this is display
	// only, but ReorderRoles already emits roles_reordered when it moves roles
	// and CreateRole now moves roles too. Reusing that event rather than adding a
	// type keeps the client contract at one "positions changed, refetch" signal.
	if shifted {
		h.hub.BroadcastToServer(serverUUID, websocket.OutgoingMessage{
			Type: "roles_reordered",
			Data: map[string]interface{}{"server_id": serverID},
		})
	}

	h.log.Info("Role created", "role_id", roleID, "server_id", serverID, "name", req.Name)
}

// UpdateRole updates an existing role
func (h *Handler) UpdateRole(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")
	roleID := c.Param("role_id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}
	if _, err := uuid.Parse(roleID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRoleID})
		return
	}

	var req UpdateRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil || (req.Permissions != nil && hasUndefinedPermissionBits(*req.Permissions)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	// Cheap pre-check only: rejects a missing or managed role without paying
	// PrepareCapture's O(#senders) cost on the common denial. NOT authoritative —
	// the position it returns is deliberately discarded, because the guard inside
	// the write transaction re-reads it under FOR SHARE (#2721).
	if _, err := h.validateRoleModifiable(c, roleID, serverID); err != nil {
		return // Response already written
	}

	// gateCode stays empty unless the request writes permissions: only that
	// write can confer a dangerous grant, so nothing else is charged or gated
	// (I-UNGATED).
	guardMode, guardRequested, gateCode := confersNothing, int64(0), ""
	if req.Permissions != nil {
		guardMode, guardRequested, gateCode = confersRequested, *req.Permissions, req.MFACode
	}

	// Cheap, non-authoritative hierarchy denial BEFORE the transaction, so a
	// certain 403 never pays PrepareCapture, never takes the advisory lock, and
	// can never observe ErrPresenceCaptureLimited (#2721 red-team F1/F2/F3).
	if preErr := h.preCheckRoleMutation(c.Request.Context(), serverID, userID, roleID, guardMode, guardRequested); preErr != nil {
		h.mapGuardError(c, preErr, "Cannot modify a role at or above your own position", errMsgFailedUpdateRole)
		return
	}

	updates, args, argIdx := h.buildRoleUpdateClauses(req, roleID, serverID)
	if h.validateRoleColor(c, req.Color, &updates, &args, &argIdx) {
		return
	}

	if len(updates) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No fields to update"})
		return
	}

	query := "UPDATE roles SET " + strings.Join(updates, ", ") +
		", updated_at = NOW() WHERE id = $1 AND server_id = $2 RETURNING id, server_id, name, color, emoji, position, permissions, inactive_any_rank, is_default, is_managed, mentionable, display_separately, created_at, updated_at"

	// roles.update is always fresh (D-2): the charge reads no grace.
	confirm, ok := h.chargeRoleGate(c, serverID, userID, stepup.PurposeRoleUpdate, gateCode)
	if !ok {
		return
	}
	txRequest := roleUpdateTxRequest{
		serverID:        serverID,
		userID:          userID,
		credentialEpoch: middleware.TokenCredentialEpoch(c),
		roleID:          roleID,
		guardMode:       guardMode,
		guardRequested:  guardRequested,
		confirm:         confirm,
	}
	var (
		role        Role
		outcome     mfaenforce.Outcome
		priorMerged int64
	)
	// nil channelIDs = server scope: every voice channel with active senders.
	// nil onlyUserID = the full candidate set (a role edit can change any
	// member's visibility).
	writeRole := func(ctx context.Context, tx *sql.Tx) error {
		updated, gated, prior, err := h.updateRoleTx(ctx, tx, txRequest, query, args)
		role, outcome, priorMerged = updated, gated, prior
		return err
	}
	plan, mutation, err := h.runRoleUpdate(c.Request.Context(), txRequest, writeRole)
	h.refundRoleGateIfBusy(c.Request.Context(), err, confirm) // the transaction has ended
	if errors.Is(err, ErrChannelAuthorityChannelLimit) {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgChannelKeyCleanupLimit})
		return
	}
	if IsAmbiguousAuthorityCommit(err) && req.Permissions != nil {
		h.invalidateAmbiguousRolePermissionCache(c.Request.Context(), serverID, nil)
		h.FailClosedChannelAuthorityMutation(c.Request.Context(), serverID, mutation.ChannelIDs)
	}
	if h.respondCredentialEpochError(c, err) || respondRoleMutationPermissionError(c, err) || h.mapGuardError(c, err,
		"Cannot modify a role at or above your own position", errMsgFailedUpdateRole) {
		return
	}

	h.settleRoleGate(c.Request.Context(), outcome, confirm, userID)
	h.completeRoleUpdate(c.Request.Context(), serverID, req.Permissions != nil, plan, mutation)
	h.auditRoleUpdate(c, serverID, userID, roleID, req, priorMerged)
	h.broadcastRoleUpdated(serverID, roleID, role)

	h.log.Info("Role updated", "role_id", roleID, "server_id", serverID)
	c.JSON(http.StatusOK, gin.H{"role": role})
}

// runRoleUpdate runs UpdateRole's write in the transaction its shape needs. A
// permissions write can change effective VIEW on every channel, so it goes
// through the channel-key coordinator; any other edit only needs the capture.
func (h *Handler) runRoleUpdate(
	ctx context.Context, req roleUpdateTxRequest, write func(context.Context, *sql.Tx) error,
) (PresenceRecheckPlan, ChannelAuthorityMutation, error) {
	if req.guardMode == confersRequested {
		mutation, err := h.withServerChannelKeyAuthorityMutation(ctx, req.serverID, req.userID, req.credentialEpoch, nil, nil, write)
		return mutation.Plan, mutation, err
	}
	plan, err := h.withAuthorityCapture(ctx, req.serverID, nil, nil, write, req.userID)
	return plan, ChannelAuthorityMutation{}, err
}

// completeRoleUpdate runs a committed role update's side effects. A
// permissions write went through the channel-key coordinator and completes its
// rotations; any other edit changed no key authority and only rechecks.
func (h *Handler) completeRoleUpdate(
	ctx context.Context, serverID string, wrotePermissions bool, plan PresenceRecheckPlan, mutation ChannelAuthorityMutation,
) {
	h.logIfErr(logMsgCacheInvalidateFailed, h.resolver.PublishPermissionInputChange(ctx, ServerPermissionChange(serverID)))
	if wrotePermissions {
		h.CompleteChannelAuthorityMutationWithRotations(ctx, serverID, mutation.ChannelIDs, plan, mutation.Rotations, mutation.DeniedByChannel)
		return
	}
	h.recheckVoiceServer(serverID)
	h.presenceExecute(plan)
	h.revalidateServerSubscribers(serverID)
}

type roleUpdateTxRequest struct {
	serverID        string
	userID          string
	credentialEpoch string
	roleID          string
	guardMode       conferredMode
	guardRequested  int64
	confirm         roleGateConfirm
}

// updateRoleTx is UpdateRole's write callback. When the request writes
// permissions (confersRequested) it runs inside
// withServerChannelKeyAuthorityMutation's write, after that wrapper's
// retry sentinel can fire (I-RETRY), and takes the dangerous-action gate
// (#3454 §4): LockGateTx at NO KEY UPDATE and FOR UPDATE, both already held
// by the wrapper, so the gate adds no edge; then the permission and hierarchy
// verdicts; then the prior bitfield; then Require when the write newly confers
// a dangerous grant. Any other edit takes no new lock (I-UNGATED).
//
// It also returns the role's merged stored bitfield as the gate read it, for
// the audit's old_permissions, and 0 when the request writes no permissions.
// The returned role's Permissions is the merged value.
func (h *Handler) updateRoleTx(
	ctx context.Context,
	tx *sql.Tx,
	req roleUpdateTxRequest,
	query string,
	args []interface{},
) (Role, mfaenforce.Outcome, int64, error) {
	if err := credepoch.GuardFamilyTx(ctx, tx, req.userID, req.credentialEpoch); err != nil {
		return Role{}, mfaenforce.Unconfirmed, 0, err
	}
	if err := applyGuardLockTimeout(ctx, tx); err != nil {
		return Role{}, mfaenforce.Unconfirmed, 0, err
	}
	gated := req.guardMode == confersRequested
	var g mfaenforce.Gate
	if gated {
		var err error
		if g, err = lockRoleGateTx(ctx, tx, req.serverID, req.userID,
			stepup.LockForNoKeyUpdate, mfaenforce.ServerForUpdate, req.confirm); err != nil {
			return Role{}, mfaenforce.Unconfirmed, 0, err
		}
	}
	if err := h.requireRoleMutationPermissionTx(ctx, tx, req.serverID, req.userID, PermManageRoles); err != nil {
		return Role{}, mfaenforce.Unconfirmed, 0, err
	}
	// Authoritative guard: same transaction, same snapshot, one row lock.
	// Must stay below capturePresenceVisibility, which runs before this callback.
	result, err := h.authorizeRoleMutationTx(
		ctx, tx, req.serverID, req.userID, req.roleID, req.guardMode, req.guardRequested,
	)
	if err != nil {
		return Role{}, mfaenforce.Unconfirmed, 0, err
	}
	if err := rejectRoleFlags(result, "Cannot modify managed roles", ""); err != nil {
		return Role{}, mfaenforce.Unconfirmed, 0, err
	}
	outcome, priorMerged := mfaenforce.Unconfirmed, int64(0)
	if gated {
		if outcome, priorMerged, err = h.requireRoleUpdateGate(ctx, tx, g, req); err != nil {
			return Role{}, outcome, 0, err
		}
	}
	var role Role
	var inactive int64
	err = tx.QueryRowContext(ctx, query, args...).Scan(
		&role.ID, &role.ServerID, &role.Name, &role.Color, &role.Emoji,
		&role.Position, &role.Permissions, &inactive, &role.IsDefault, &role.IsManaged,
		&role.Mentionable, &role.DisplaySeparately, &role.CreatedAt, &role.UpdatedAt,
	)
	role.Permissions = mergeAnyRank(role.Permissions, inactive)
	return role, outcome, priorMerged, err
}

// requireRoleUpdateGate reads the role's prior bitfield and runs the gate when
// the requested one newly confers a dangerous grant: (new &^ prior) & D ≠ 0.
// The prior read re-reads the latest committed version under READ COMMITTED;
// a row missing or deleted since the guard read it is prior 0, which can only
// over-gate (#3454 §4).
//
// It locks FOR NO KEY UPDATE, the lock the UPDATE that follows takes anyway,
// so it adds no lock strength. Plain FOR UPDATE would be stronger than the
// write needs and would also conflict with FOR KEY SHARE, the lock a foreign
// key takes on this row (a member_roles INSERT, such as a join's default-role
// assignment): a deadlock shape against the servers FOR UPDATE this
// transaction already holds.
//
// The guard already holds this row FOR SHARE, so this read upgrades it. That
// is safe only because every other SHARE holder on a role row (the assign,
// unassign and reorder guards) first takes LockServerVisibilityCapture, and
// this transaction holds it and servers FOR UPDATE: no second holder can be
// waiting to make the same upgrade.
//
// The gate compares merged values (D-P32): the stored row's
// mergeAnyRank(permissions, inactive_any_rank) against the merged request, so
// setting an any-rank flag fires whether its base permission is on or off, and
// turning the base permission on or off never does. It returns that merged
// prior for the audit.
func (h *Handler) requireRoleUpdateGate(
	ctx context.Context, tx *sql.Tx, g mfaenforce.Gate, req roleUpdateTxRequest,
) (mfaenforce.Outcome, int64, error) {
	var prior, priorInactive int64
	err := tx.QueryRowContext(ctx,
		`SELECT permissions, inactive_any_rank FROM roles WHERE id = $1 AND server_id = $2 FOR NO KEY UPDATE`, req.roleID, req.serverID,
	).Scan(&prior, &priorInactive)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return mfaenforce.Unconfirmed, 0, fmt.Errorf("update role: read prior permissions: %w", err)
	}
	priorMerged := mergeAnyRank(prior, priorInactive)
	outcome, err := h.requireRoleGate(ctx, tx, g, req.userID, req.confirm, grantsDangerous(priorMerged, req.guardRequested))
	return outcome, priorMerged, err
}

// validateRoleModifiable checks that the role exists, belongs to the server, and is not managed.
// Returns the role position, or writes an error response and returns an error.
func (h *Handler) validateRoleModifiable(c *gin.Context, roleID, serverID string) (int, error) {
	var isManaged bool
	var rolePosition int
	err := h.db.QueryRow(`SELECT is_managed, position FROM roles WHERE id = $1 AND server_id = $2`, roleID, serverID).Scan(&isManaged, &rolePosition)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgRoleNotFound})
		return 0, err
	}
	if err != nil {
		h.log.Error(errMsgFailedQueryRole, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateRole})
		return 0, err
	}
	if isManaged {
		c.JSON(http.StatusForbidden, gin.H{"error": "Cannot modify managed roles"})
		return 0, fmt.Errorf("managed role")
	}
	return rolePosition, nil
}

// buildRoleUpdateClauses builds the SET clauses and args for the role update query
// (excluding color, which requires validation).
func (h *Handler) buildRoleUpdateClauses(req UpdateRoleRequest, roleID, serverID string) ([]string, []interface{}, int) {
	updates := []string{}
	args := []interface{}{roleID, serverID}
	argIdx := 3

	if req.Name != nil {
		updates = append(updates, "name = $"+strconv.Itoa(argIdx))
		args = append(args, *req.Name)
		argIdx++
	}
	if req.Emoji != nil {
		updates = append(updates, "emoji = $"+strconv.Itoa(argIdx))
		args = append(args, *req.Emoji)
		argIdx++
	}
	if req.Permissions != nil {
		// The request is the flag state; the row stores it split.
		live, inactive := splitAnyRank(*req.Permissions)
		updates = append(updates, "permissions = $"+strconv.Itoa(argIdx))
		args = append(args, live)
		argIdx++
		updates = append(updates, "inactive_any_rank = $"+strconv.Itoa(argIdx))
		args = append(args, inactive)
		argIdx++
	}
	if req.Mentionable != nil {
		updates = append(updates, "mentionable = $"+strconv.Itoa(argIdx))
		args = append(args, *req.Mentionable)
		argIdx++
	}
	if req.DisplaySeparately != nil {
		updates = append(updates, "display_separately = $"+strconv.Itoa(argIdx))
		args = append(args, *req.DisplaySeparately)
		argIdx++
	}
	return updates, args, argIdx
}

// validateRoleColor validates and appends the color clause if provided.
// Returns true if the request was blocked due to invalid color format.
func (h *Handler) validateRoleColor(c *gin.Context, color *string, updates *[]string, args *[]interface{}, argIdx *int) bool {
	if color == nil || len(*color) == 0 {
		return false
	}
	// Same format check as CreateRole. NOTE the inverted polarity of this
	// method: it returns true when it has WRITTEN a response.
	if !validateHexColor(c, color) {
		return true
	}
	*updates = append(*updates, "color = $"+strconv.Itoa(*argIdx))
	*args = append(*args, *color)
	*argIdx++
	return false
}

// auditRoleUpdate writes an audit log entry for a role update if audit logging is configured.
// priorMerged is the role's merged bitfield before the write; both values are
// merged, so the entry shows the flag state.
func (h *Handler) auditRoleUpdate(c *gin.Context, serverID, userID, roleID string, req UpdateRoleRequest, priorMerged int64) {
	if h.audit == nil {
		return
	}
	metadata := make(map[string]interface{})
	if req.Name != nil {
		metadata["new_name"] = *req.Name
	}
	if req.Permissions != nil {
		metadata["old_permissions"] = Permission(priorMerged)
		metadata["new_permissions"] = Permission(*req.Permissions)
	}
	h.logAudit(c.Request.Context(), serverID, &userID, "role_updated", "role", &roleID, metadata)
}

// broadcastRoleUpdated sends a role_updated WebSocket event to server members.
func (h *Handler) broadcastRoleUpdated(serverID, roleID string, role Role) {
	serverUUID, _ := uuid.Parse(serverID)
	h.hub.BroadcastToServer(serverUUID, websocket.OutgoingMessage{
		Type: "role_updated",
		Data: map[string]interface{}{
			"server_id": serverID,
			"role_id":   roleID,
			"role":      role,
		},
	})
}

// execRequiringRow runs an authority write and reports sql.ErrNoRows when the
// statement matched no rows, so the caller can tell "not found" apart from a
// transaction failure.
func execRequiringRow(ctx context.Context, tx *sql.Tx, query string, args ...interface{}) error {
	result, execErr := tx.ExecContext(ctx, query, args...)
	if execErr != nil {
		return execErr
	}
	rowsAffected, affectedErr := result.RowsAffected()
	if affectedErr != nil {
		return affectedErr
	}
	if rowsAffected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// loadDeletableRole loads the role's hierarchy position after rejecting managed
// and default roles, which cannot be deleted. Returns false once a response has
// been written.
func (h *Handler) loadDeletableRole(c *gin.Context, roleID, serverID string) (int, bool) {
	var isManaged, isDefault bool
	var rolePosition int
	err := h.db.QueryRow(
		`SELECT is_managed, is_default, position FROM roles WHERE id = $1 AND server_id = $2`,
		roleID, serverID,
	).Scan(&isManaged, &isDefault, &rolePosition)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgRoleNotFound})
		return 0, false
	}
	if err != nil {
		h.log.Error(errMsgFailedQueryRole, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteRole})
		return 0, false
	}

	if isManaged {
		c.JSON(http.StatusForbidden, gin.H{"error": "Cannot delete managed roles"})
		return 0, false
	}
	if isDefault {
		c.JSON(http.StatusForbidden, gin.H{"error": "Cannot delete default roles"})
		return 0, false
	}
	return rolePosition, true
}

// DeleteRole deletes a role from a server
func (h *Handler) DeleteRole(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")
	roleID := c.Param("role_id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}
	if _, err := uuid.Parse(roleID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRoleID})
		return
	}

	// DeleteRole bound no body before #3454, so the confirmation arrives
	// through the optional step-up reader (A-6): an empty body is no code.
	// Only mfa_code is read; a D1 gate never accepts a step_up_token.
	stepUp, e := stepup.ReadOptionalStepUp(c)
	if e != nil {
		e.Write(c)
		return
	}

	// Cheap pre-check only: rejects managed/default roles without paying
	// PrepareCapture's cost. NOT authoritative — the position it returns is
	// deliberately discarded; the in-transaction guard re-reads it (#2721).
	if _, ok := h.loadDeletableRole(c, roleID, serverID); !ok {
		return
	}
	const errMsgDeleteRoleHierarchy = "Cannot delete a role at or above your own position"
	if preErr := h.preCheckRoleMutation(c.Request.Context(), serverID, userID, roleID, confersNothing, 0); preErr != nil {
		h.mapGuardError(c, preErr, errMsgDeleteRoleHierarchy, errMsgFailedDeleteRole)
		return
	}
	if preErr := h.preCheckRoleDenyLift(c.Request.Context(), serverID, userID, roleID, false); preErr != nil {
		h.mapGuardError(c, preErr, errMsgDeleteRoleHierarchy, errMsgFailedDeleteRole)
		return
	}
	confirm, ok := h.chargeRoleGate(c, serverID, userID, stepup.PurposeRoleDelete, stepUp.MFACode)
	if !ok {
		return
	}

	// Delete role (CASCADE will remove member_roles entries)
	// nil channelIDs = server scope; nil onlyUserID = the full candidate set.
	var outcome mfaenforce.Outcome
	var administratorStrips []administratorOverrideStrip
	mutation, err := h.withServerChannelKeyAuthorityMutation(c.Request.Context(), serverID, userID, confirm.tokenEpoch, nil, &administratorStrips,
		func(ctx context.Context, tx *sql.Tx) error {
			var deleteErr error
			outcome, deleteErr = h.deleteRoleTx(ctx, tx, serverID, userID, roleID, confirm, &administratorStrips)
			return deleteErr
		},
	)
	h.refundRoleGateIfBusy(c.Request.Context(), err, confirm) // the transaction has ended
	if errors.Is(err, ErrChannelAuthorityChannelLimit) {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgChannelKeyCleanupLimit})
		return
	}
	if IsAmbiguousAuthorityCommit(err) {
		h.invalidateAmbiguousRolePermissionCache(c.Request.Context(), serverID, nil)
		h.FailClosedChannelAuthorityMutation(c.Request.Context(), serverID, mutation.ChannelIDs)
		h.logUnconfirmedAdministratorStrips(serverID, StripCauseRoleDelete, administratorStrips)
	}
	if h.respondCredentialEpochError(c, err) || respondRoleMutationPermissionError(c, err) || h.mapGuardError(c, err,
		errMsgDeleteRoleHierarchy, errMsgFailedDeleteRole) {
		return
	}
	h.settleRoleGate(c.Request.Context(), outcome, confirm, userID)
	// Invalidate cache
	h.logIfErr(logMsgCacheInvalidateFailed, h.resolver.PublishPermissionInputChange(c.Request.Context(), ServerPermissionChange(serverID)))
	h.CompleteChannelAuthorityMutationWithRotations(c.Request.Context(), serverID, mutation.ChannelIDs, mutation.Plan, mutation.Rotations, mutation.DeniedByChannel)

	// Audit log
	if h.audit != nil {
		h.logAudit(c.Request.Context(), serverID, &userID, "role_deleted", "role", &roleID, nil)
	}
	// The completion above already invalidated and rechecked every locked
	// server channel for every user, which covers the stripped channels.
	h.logAdministratorStrips(c.Request.Context(), serverID, &userID, StripCauseRoleDelete, administratorStrips, mutation.Rotations)

	// Broadcast role_deleted event
	serverUUID, _ := uuid.Parse(serverID)
	h.hub.BroadcastToServer(serverUUID, websocket.OutgoingMessage{
		Type: "role_deleted",
		Data: map[string]interface{}{
			"server_id": serverID,
			"role_id":   roleID,
		},
	})

	h.log.Info("Role deleted", "role_id", roleID, "server_id", serverID)
	c.JSON(http.StatusOK, gin.H{"message": "Role deleted"})
}

// deleteRoleTx is DeleteRole's write callback, run inside
// withServerChannelKeyAuthorityMutation's write after that wrapper's retry
// sentinel can fire (I-RETRY). The dangerous-action gate (#3454 §4) re-takes
// the actor's users row at NO KEY UPDATE and the servers row FOR UPDATE, both
// already held by the wrapper, so it adds no edge; it follows the wrapper's
// GuardTx and runs before the permission and hierarchy verdicts, and every
// deletion fires it.
func (h *Handler) deleteRoleTx(
	ctx context.Context, tx *sql.Tx, serverID, userID, roleID string, confirm roleGateConfirm,
	administratorStrips *[]administratorOverrideStrip,
) (mfaenforce.Outcome, error) {
	if err := applyGuardLockTimeout(ctx, tx); err != nil {
		return mfaenforce.Unconfirmed, err
	}
	g, err := lockRoleGateTx(ctx, tx, serverID, userID, stepup.LockForNoKeyUpdate, mfaenforce.ServerForUpdate, confirm)
	if err != nil {
		return mfaenforce.Unconfirmed, err
	}
	if err := h.requireRoleMutationPermissionTx(ctx, tx, serverID, userID, PermManageRoles); err != nil {
		return mfaenforce.Unconfirmed, err
	}
	// Position/hierarchy guard first; lifted DENY overrides checked at channel
	// scope (and category DENYs at server scope) before any DML.
	res, err := h.authorizeRoleMutationTx(ctx, tx, serverID, userID, roleID, confersNothing, 0)
	if err != nil {
		return mfaenforce.Unconfirmed, err
	}
	if err := rejectRoleFlags(res, "Cannot delete managed roles", "Cannot delete default roles"); err != nil {
		return mfaenforce.Unconfirmed, err
	}
	if err := h.requireRoleDenyLiftHeldTx(ctx, tx, serverID, userID, roleID, res, false); err != nil {
		return mfaenforce.Unconfirmed, err
	}
	outcome, err := h.requireRoleGate(ctx, tx, g, userID, confirm, true)
	if err != nil {
		return outcome, err
	}
	// After every verdict, before the role DML (#452 §7.1 "Role writers"): a
	// deleted role's bit-62 deny would otherwise stop masking another row's
	// bit-62 allow.
	if *administratorStrips, err = h.stripRoleAdministratorOnServerTx(ctx, tx, serverID, roleID); err != nil {
		return outcome, err
	}
	return outcome, execRequiringRow(ctx, tx,
		`DELETE FROM roles WHERE id = $1 AND server_id = $2`, roleID, serverID)
}

// reorderVerdict is the outcome of one evaluation of the ReorderRoles guards.
// It carries no *gin.Context and writes no response, which is what lets the
// identical evaluation run both on the pooled connection and inside the write
// transaction.
type reorderVerdict struct {
	denied bool
	reason string
	// positionOffset shifts every assigned position upward so that position 0
	// belongs to the default role and to nothing else. It is 0 when the default
	// role is named (it takes 0 itself) and 1 when it is absent, RESERVING 0.
	//
	// Without it, a reorder that simply omits @all assigns the last named role
	// position 0 while @all also sits at 0 — a tie, so @all is no longer
	// strictly the lowest role, and RowsAffected still matches so the write
	// commits. Verified by probe before this was added.
	positionOffset int
}

// reorderDeniedError carries an in-transaction guard denial back out of
// applyRolePositions so ReorderRoles can map it to 403 rather than a generic 500.
type reorderDeniedError struct{ reason string }

func (e *reorderDeniedError) Error() string { return "reorder denied: " + e.reason }

// actorCeilingSelect is THE definition of an actor's hierarchy ceiling: the
// highest position among the roles that actor actually holds on this server,
// COALESCEd to 0 for an actor holding none.
//
// It exists as ONE expression because two consumers must agree on it exactly:
// reorderGuardQuery, which ENFORCES the ceiling, and viewerCeilingQuery, which
// REPORTS it to the client so the client can build a payload the guard will
// accept. A second copy would let the number the UI plans against and the
// number the server refuses it with drift apart silently on the next edit to
// either — the ceiling is only useful to a client if it is the same ceiling.
//
// The placeholders are positional and part of the contract: $1 = server id,
// $2 = actor user id. Any query embedding this must bind them in that order.
const actorCeilingSelect = `
    SELECT COALESCE(MAX(r.position), 0) AS max_position
    FROM member_roles mr
    INNER JOIN roles r ON mr.role_id = r.id AND r.server_id = $1
    WHERE mr.server_id = $1 AND mr.user_id = $2`

// viewerCeilingQuery resolves the SELF-SCOPED reorder viewer for ListRoles: the
// server's owner and the CALLING actor's own ceiling. It reports nothing about
// any other member, and nothing that this endpoint does not already publish —
// every role's position is in the response body already.
//
// Like reorderGuardQuery it carries no locking clause (the ceiling is an
// aggregate, and PostgreSQL rejects a locking clause at an aggregating query
// level). The value is therefore ADVISORY and may be stale by the time the
// client acts on it; the authoritative decision stays where it is, inside
// applyRolePositions' transaction.
const viewerCeilingQuery = `
WITH actor AS (` + actorCeilingSelect + `
)
SELECT s.owner_id, a.max_position
FROM servers s
CROSS JOIN actor a
WHERE s.id = $1`

// reorderGuardQuery reads every operand of the reorder decision in ONE
// statement so they share a snapshot. Three separate autocommit reads is the
// incoherence #2721 found across the sibling handlers: under READ COMMITTED
// each read takes its own snapshot, so `position >= actorMaxPosition` can
// compare operands captured at different points in time.
//
// It carries NO locking clause, and cannot: the actor ceiling is an aggregate
// and PostgreSQL rejects a locking clause at a query level carrying
// aggregation. That constraint is load-bearing at the pre-transaction call
// site, where no SET LOCAL lock_timeout applies and a locking clause could
// therefore block indefinitely — recreating #2721's F1 by another route.
//
// COALESCE on is_managed is deliberate: roles.is_managed is NULLABLE
// (000035_rbac_system.up.sql declares BOOLEAN DEFAULT FALSE with no NOT NULL),
// and the write filter COALESCEs identically so the guard's verdict and the
// write's filter cannot disagree about what NULL means.
const reorderGuardQuery = `
WITH actor AS (` + actorCeilingSelect + `
), named AS (
    SELECT r.id,
           r.position,
           COALESCE(r.is_managed, FALSE) AS is_managed,
           COALESCE(r.is_default, FALSE) AS is_default
    FROM roles r
    WHERE r.server_id = $1 AND r.id = ANY($3)
)
SELECT s.owner_id,
       a.max_position,
       (SELECT COUNT(*) FROM named n WHERE n.position >= a.max_position),
       (SELECT COUNT(*) FROM named n WHERE n.is_managed AND NOT n.is_default),
       (SELECT d.id::text FROM roles d
         WHERE d.server_id = $1 AND COALESCE(d.is_default, FALSE) LIMIT 1)
FROM servers s
CROSS JOIN actor a
WHERE s.id = $1`

// evaluateReorderGuards decides whether an actor may apply the requested role
// order. It replaces checkReorderHierarchy and checkRolePositionViolations,
// which read on h.db in autocommit while the write ran in its own transaction.
//
// The CALLER decides what a denial means. ReorderRoles runs this once on the
// pooled connection as a cheap fast path that FAILS OPEN, and once inside the
// write transaction where it is authoritative.
func evaluateReorderGuards(
	ctx context.Context, q rowQuerier, serverID, userID string, roleIDs []string,
) (reorderVerdict, error) {
	var (
		ownerID          string
		actorMaxPosition int
		violations       int
		managedNamed     int
		serverDefaultID  sql.NullString
	)
	if err := q.QueryRowContext(ctx, reorderGuardQuery, serverID, userID, pq.Array(roleIDs)).
		Scan(&ownerID, &actorMaxPosition, &violations, &managedNamed, &serverDefaultID); err != nil {
		return reorderVerdict{}, err
	}

	// Managed roles are refused for EVERY caller, the server owner included:
	// this is an integrity rule, not a hierarchy one, matching
	// loadDeletableRole's refusal to delete managed roles. Placing it ABOVE the
	// owner bypass is therefore deliberate.
	//
	// Before this, the flag was enforced only by the UPDATE's WHERE clause, so
	// a named managed role passed the guard and was then filtered out of the
	// write while every other role still moved — 200 OK for a partial write
	// that left two roles sharing a position. That is #2721's F4 shape: a flag
	// read by nothing authoritative.
	//
	// The DEFAULT role is excluded from this refusal on purpose. `@all` is
	// created `is_default = TRUE, is_managed = TRUE` on every server
	// (internal/servers/handlers.go), so refusing every managed role would
	// reject any FULL-LIST reorder — which is exactly the payload the role
	// hierarchy UI sends. The default role is governed by the stricter rule
	// below instead.
	if managedNamed > 0 {
		return reorderVerdict{denied: true, reason: errMsgCannotReorderManaged}, nil
	}

	// The default role is ALWAYS the lowest role in the hierarchy and can never
	// be promoted above anything — by anyone, the server owner included.
	//
	// This is not stylistic. Every member of the server holds `@all`, so it is
	// the term that sets the floor of `COALESCE(MAX(r.position), 0)` for the
	// entire membership. Raising it by one reorder would raise EVERY member's
	// hierarchy ceiling simultaneously, handing the whole server authority over
	// every role beneath the new position — a mass privilege change disguised
	// as a drag-and-drop.
	//
	// TWO distinct ways to break the invariant, so there are two defences:
	//
	//  1. NAMING it somewhere other than last. Positions run high-to-low, so
	//     any earlier slot resolves above 0. Refused rather than silently
	//     corrected — a caller asking to move it is asking for something that
	//     must not happen and should be told so.
	//
	//  2. OMITTING it. The last named role would then take position 0 while the
	//     default role also sits at 0 — a tie, and no longer STRICTLY the
	//     lowest. `positionOffset` reserves 0 instead. This is why the query
	//     resolves the server's default role independently of the payload: a
	//     lookup scoped to the named set cannot see a role that was left out.
	positionOffset := 0
	if serverDefaultID.Valid {
		namedDefault := false
		for _, id := range roleIDs {
			if strings.EqualFold(id, serverDefaultID.String) {
				namedDefault = true
				break
			}
		}
		switch {
		case namedDefault && !strings.EqualFold(roleIDs[len(roleIDs)-1], serverDefaultID.String):
			return reorderVerdict{denied: true, reason: errMsgDefaultRoleMustBeLowest}, nil
		case !namedDefault:
			positionOffset = 1
		}
	}

	if ownerID == userID {
		return reorderVerdict{positionOffset: positionOffset}, nil
	}
	if violations > 0 {
		return reorderVerdict{denied: true, reason: "Cannot reorder roles at or above your own position"}, nil
	}
	// Compare the HIGHEST position this request would actually assign, which is
	// offset-dependent — not `len(roleIDs)-1`, which understates it by one
	// whenever position 0 is being reserved.
	if len(roleIDs)-1+positionOffset >= actorMaxPosition {
		return reorderVerdict{denied: true, reason: "Reorder would create roles at or above your position"}, nil
	}
	return reorderVerdict{positionOffset: positionOffset}, nil
}

// ReorderRoles updates position values for roles (for role hierarchy).
//
// Authorization is evaluated TWICE, deliberately. The call below is a cheap
// fast path; the authoritative decision runs inside applyRolePositions'
// transaction, under the per-server advisory lock. See evaluateReorderGuards.
func (h *Handler) ReorderRoles(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	hasPerm, err := h.resolver.HasPermission(c.Request.Context(), serverID, userID, "", PermManageRoles)
	if err != nil || !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
		return
	}

	var req ReorderRolesRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	ctx := c.Request.Context()

	// Cheap NON-AUTHORITATIVE fast path on the pooled connection. It exists only
	// so a request that is certainly going to be denied does not have to open a
	// transaction and take the per-server advisory lock to learn that (#2721
	// F1/F2). It FAILS OPEN by construction — an error falls through to the
	// authoritative evaluation inside applyRolePositions — so it can only ever
	// save work, never grant it.
	//
	// Do NOT make this authoritative, do NOT deny on its error, and do NOT add a
	// locking clause to its query.
	if verdict, guardErr := evaluateReorderGuards(ctx, h.db, serverID, userID, req.RoleIDs); guardErr == nil && verdict.denied {
		c.JSON(http.StatusForbidden, gin.H{"error": verdict.reason})
		return
	}

	if err := h.applyRolePositions(ctx, serverID, userID, middleware.TokenCredentialEpoch(c), req.RoleIDs); err != nil {
		if h.respondCredentialEpochError(c, err) {
			return
		}
		var denied *reorderDeniedError
		switch {
		case errors.As(err, &denied):
			c.JSON(http.StatusForbidden, gin.H{"error": denied.reason})
		case errors.Is(err, errRolePermissionDenied), errors.Is(err, ErrNotMember):
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
		case errors.Is(err, sql.ErrNoRows):
			c.JSON(http.StatusNotFound, gin.H{"error": errMsgRoleNotFound})
		default:
			h.log.Error("Failed to apply role positions", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedReorderRoles})
		}
		return
	}

	h.logIfErr(logMsgCacheInvalidateFailed, h.resolver.PublishPermissionInputChange(c.Request.Context(), ServerPermissionChange(serverID)))

	if h.audit != nil {
		h.logAudit(c.Request.Context(), serverID, &userID, "roles_reordered", "role", nil,
			map[string]interface{}{"new_order": req.RoleIDs})
	}

	serverUUID, _ := uuid.Parse(serverID)
	h.hub.BroadcastToServer(serverUUID, websocket.OutgoingMessage{
		Type: "roles_reordered",
		Data: map[string]interface{}{
			"server_id": serverID,
			"role_ids":  req.RoleIDs,
		},
	})

	c.JSON(http.StatusOK, gin.H{"message": "Roles reordered"})
}

// applyRolePositions writes the requested order under the per-server advisory
// lock, re-evaluating authorization inside the transaction.
//
// The lock is the transaction's FIRST statement, per authority_tx.go. It does
// two jobs at once. It gives the guard re-evaluation below meaning — nothing
// can move the hierarchy between the decision and the write, which is the
// CWE-367 straddle issue #2851 proves with a PoC. And it stops two concurrent
// reorders from taking row locks in opposite CLIENT-SUPPLIED orders, which was
// a 40P01 deadlock reproducible on main with no attacker and no privilege.
func (h *Handler) applyRolePositions(ctx context.Context, serverID, userID, tokenEpoch string, roleIDs []string) (err error) {
	// READ COMMITTED is REQUIRED, not incidental, and is pinned rather than
	// inherited from the server default. The lock is the first statement, so
	// under READ COMMITTED the guard SELECT below takes its snapshot AFTER the
	// lock is granted and therefore observes everything the previous holder
	// committed — which is the entire reason the re-evaluation is
	// authoritative. Under REPEATABLE READ the snapshot would be registered at
	// the first statement, i.e. before the lock is granted, and the guard would
	// read the pre-lock world: the CWE-367 straddle would silently reopen with
	// every test in this package still green. `sql.LevelRepeatableRead` is
	// already used elsewhere in this package (resolver.go), so the idiom is
	// live and the drift is plausible.
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin reorder transaction: %w", err)
	}
	// See discardOutcome: a failed discard is a fault, never a denial such as
	// reorderDeniedError, errRolePermissionDenied or ErrNotMember.
	defer func() { err = discardOutcome(tx.Rollback(), "reorder transaction", err) }()

	if err := LockServerVisibilityCapture(ctx, tx, serverID); err != nil {
		return err
	}
	if err := credepoch.GuardFamilyTx(ctx, tx, userID, tokenEpoch); err != nil {
		return roleGuardError(ctx, tx, serverID, err)
	}
	if err := h.requireRoleMutationPermissionTx(ctx, tx, serverID, userID, PermManageRoles); err != nil {
		return err
	}

	// AUTHORITATIVE. The pre-transaction call in ReorderRoles is a fast path
	// only; this is the decision.
	verdict, err := evaluateReorderGuards(ctx, tx, serverID, userID, roleIDs)
	if err != nil {
		return reorderGuardQueryError(err)
	}
	if verdict.denied {
		return &reorderDeniedError{reason: verdict.reason}
	}

	// ONE statement, not one per role. The advisory lock is held until COMMIT,
	// so a per-role loop kept a SERVER-WIDE lock — the same key that serializes
	// every other role-authority write and internal/voice's temporary-SBAC
	// revoke — across N round trips, with N supplied by the client. Collapsing
	// the loop bounds the hold to a single statement regardless of N, which
	// makes that class structurally hard to reintroduce rather than merely
	// bounded by an input check.
	//
	// `WITH ORDINALITY` numbers the array from 1, so `cardinality - ord`
	// reproduces the previous `len(roleIDs) - i - 1` exactly.
	//
	// The managed-role predicate mirrors the guard's: refuse managed roles that
	// are NOT default, so `@all` — created is_default AND is_managed — is
	// written normally while integration-owned roles are excluded. Guard and
	// write derive from the same rule and cannot disagree.
	result, err := tx.ExecContext(ctx,
		`UPDATE roles AS r
		 SET position = u.new_position, updated_at = NOW()
		 FROM (
		     SELECT t.id, (cardinality($1::uuid[]) - t.ord + $3)::int AS new_position
		     FROM unnest($1::uuid[]) WITH ORDINALITY AS t(id, ord)
		 ) AS u
		 WHERE r.id = u.id
		   AND r.server_id = $2
		   AND NOT (COALESCE(r.is_managed, FALSE) AND NOT COALESCE(r.is_default, FALSE))`,
		pq.Array(roleIDs), serverID, verdict.positionOffset,
	)
	if err != nil {
		return fmt.Errorf("apply role positions: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read reorder rows affected: %w", err)
	}
	// Every named role must have matched. A shortfall means an id names no role
	// on this server (or a managed one slipped past the guard), and the whole
	// reorder rolls back rather than applying a partial order the caller never
	// asked for. `unique` on the binding tag guarantees no id is counted twice,
	// so this comparison is exact.
	if affected != int64(len(roleIDs)) {
		return reorderShortfallError(ctx, tx, serverID, affected, len(roleIDs))
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit reorder transaction: %w", err)
	}
	return nil
}

// reorderGuardQueryError classifies the authoritative guard query's failure.
// Its only row source is the servers row (the actor ceiling is an aggregate),
// and nothing in the transaction holds that row, so no row means the server
// was deleted after the epoch guard: the non-member ErrNotMember, never
// ReorderRoles' "Role not found". Any other error is a fault.
func reorderGuardQueryError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotMember
	}
	return fmt.Errorf("evaluate reorder guards: %w", err)
}

// reorderShortfallError explains a reorder UPDATE that matched fewer roles
// than were named. A server deleted after the guard took its roles with it
// (ON DELETE CASCADE), which is the non-member ErrNotMember; on a server that
// still exists, an ID names no role there, the 404. A failed existence read is
// a fault, never either answer.
func reorderShortfallError(ctx context.Context, tx *sql.Tx, serverID string, affected int64, named int) error {
	gone, err := serverGoneTx(ctx, tx, serverID)
	if err != nil {
		return fmt.Errorf("confirm reorder server after a shortfall: %w", err)
	}
	if gone {
		return ErrNotMember
	}
	return fmt.Errorf("reorder matched %d of %d roles: %w", affected, named, sql.ErrNoRows)
}

// roleGuardError classifies credepoch.GuardTx's failure inside CreateRole's and
// ReorderRoles' transactions. An owner acting mid-erasure finds their own row
// and, through servers.owner_id's cascade, the server gone: that is the
// non-member ErrNotMember, the 403 each route already gives a non-member. Any
// other missing row is a fault, and its sql.ErrNoRows is cut from the chain so
// it cannot reach ReorderRoles' "Role not found" arm, which belongs to the
// reorder UPDATE's shortfall. A failed server read is a fault carrying that
// read's error. Everything else, credepoch.ErrEpochMismatch included, passes
// through unchanged.
func roleGuardError(ctx context.Context, tx *sql.Tx, serverID string, guardErr error) error {
	gone, probeErr := GuardActorGoneWithServer(ctx, tx, serverID, guardErr)
	switch {
	case probeErr != nil:
		return fmt.Errorf("role transaction epoch guard %q: %w", guardErr.Error(), probeErr)
	case gone:
		return ErrNotMember
	case errors.Is(guardErr, sql.ErrNoRows):
		return fmt.Errorf("role transaction epoch guard: %s", guardErr.Error())
	default:
		return guardErr
	}
}

// roleChannelOverrideAllowsQuery reads every channel override row that targets
// role $1 on a channel of server $2, in channel-id order. The resolver reads a
// role's channel-scope grants from this table alone: it never reads
// category_permission_overrides, and a synced channel holds copied rows. So
// these rows are everything the role confers inside channels. A linked chat's
// rows are left out: no resolver reads them (#467 I1), so they confer nothing.
const roleChannelOverrideAllowsQuery = `
	SELECT o.channel_id, o.allow, o.inactive_any_rank
	FROM channel_permission_overrides o
	INNER JOIN channels c ON c.id = o.channel_id
	WHERE o.target_type = 'role' AND o.target_id = $1 AND c.server_id = $2
	  AND c.linked_voice_channel_id IS NULL
	ORDER BY o.channel_id`

// roleChannelConferredBits is what one of a role's channel override rows
// confers on a member who is given the role: its allow and stored any-rank flags. A deny confers nothing.
// Bit 62 is left out because AssignRole strips it from every row of the role
// (stripRoleAdministratorOnServerTx) in the same transaction, before the
// member_roles INSERT, so the assignment never confers it.
func roleChannelConferredBits(allow Permission) Permission {
	return allow &^ PermAdministrator
}

// roleChannelConferral is the bits a role confers on one channel.
type roleChannelConferral struct {
	channelID string
	bits      Permission
	inactive  Permission
}

// readRoleChannelConferrals reads, on q, the channels where roleID's override
// rows confer a bit, in channel-id order. q is the transaction for the
// authoritative check and the pool for its refuse-only pre-check.
func readRoleChannelConferrals(ctx context.Context, q rowsQuerier, serverID, roleID string) ([]roleChannelConferral, error) {
	rows, err := q.QueryContext(ctx, roleChannelOverrideAllowsQuery, roleID, serverID)
	if err != nil {
		return nil, fmt.Errorf("read role channel overrides: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	var out []roleChannelConferral
	for rows.Next() {
		var channelID string
		var allow, inactive Permission
		if err := rows.Scan(&channelID, &allow, &inactive); err != nil {
			return nil, fmt.Errorf("scan role channel override: %w", err)
		}
		if bits := roleChannelConferredBits(allow); bits != 0 || inactive != 0 {
			out = append(out, roleChannelConferral{channelID: channelID, bits: bits, inactive: inactive})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate role channel overrides: %w", err)
	}
	return out, nil
}

// roleChannelConferralChannelIDs is the channels of conferrals, in order.
func roleChannelConferralChannelIDs(conferrals []roleChannelConferral) []string {
	channelIDs := make([]string, 0, len(conferrals))
	for _, conferral := range conferrals {
		channelIDs = append(channelIDs, conferral.channelID)
	}
	return channelIDs
}

// roleChannelConferralsHeld is the comparison the authoritative check and its
// pooled pre-check share: errEscalationDenied unless held covers every
// conferral, bitwise, on its channel.
//
// A held value carrying Administrator (bit 62) covers every conferral on its
// channel: Administrator implies every other bit (Mark, 2026-12-02). held
// carries bit 62 only for a member whose ROLES grant it and whom the MFA mask
// leaves whole. ConferrableChannelPermissionsTx and its pooled twin drop a bit
// 62 a channel override supplies, OwnerPermissions excludes it, and
// MFAMask.Apply clears it, so a legacy override bit 62 and an unenrolled
// Administrator on an enforcing server are still compared bitwise.
func roleChannelConferralsHeld(conferrals []roleChannelConferral, held map[string]Permission, includeInactive bool) error {
	for _, conferral := range conferrals {
		have := held[conferral.channelID]
		if have&PermAdministrator != 0 {
			continue
		}
		// A channel missing from held reads as 0 and refuses.
		required := conferral.bits
		if includeInactive {
			required |= conferral.inactive
		}
		if required&^have != 0 {
			return errEscalationDenied
		}
	}
	return nil
}

// requireRoleChannelConferralsHeldTx is AssignRole's channel half of the
// escalation subset check (#2723, #477). authorizeRoleMutationTx compares only
// roles.permissions, so a role with permissions = 0 passes it while its channel
// override allows still hand the assignee bits on those channels. For each
// channel where the role confers bits, the actor must hold every one of them
// there, bitwise, in the MFA-masked view R4 also reads
// (ConferrableChannelPermissionsTx, which keeps an override's legacy bit 62 from
// covering anything). A miss is errEscalationDenied, the server-level refusal's
// own sentinel and body. Every read is on tx under the per-server visibility
// lock, which every channel override writer also takes, so the rows checked
// here are the rows the INSERT commits against.
func (h *Handler) requireRoleChannelConferralsHeldTx(ctx context.Context, tx *sql.Tx, serverID, actorID, roleID string) error {
	conferrals, err := readRoleChannelConferrals(ctx, tx, serverID, roleID)
	if err != nil || len(conferrals) == 0 {
		return err
	}
	held, includeInactive, err := h.resolver.conferrableChannelPermissions(ctx, tx, serverID, actorID, roleChannelConferralChannelIDs(conferrals))
	if err != nil {
		return err
	}
	return roleChannelConferralsHeld(conferrals, held, includeInactive)
}

// preCheckRoleChannelConferrals is requireRoleChannelConferralsHeldTx on the
// pool, before the transaction opens: the same rows, the same held (the
// pooled twin of ConferrableChannelPermissionsTx, owner and MFA mask
// included) and the same comparison. It exists for the reason
// preCheckRoleMutation does (#2721 F3): without it an assigner who passes that
// pre-check but lacks one of the role's channel allows reaches PrepareCapture,
// which fails closed above presenceCaptureMaxChannels, so the same refusal was
// a 403 below the bound and a 500 above it, disclosing voice occupancy, and
// below the bound it still took the server-wide advisory lock first.
//
// It only refuses. It takes no lock, and any read error returns nil and falls
// through to the transaction, whose check re-decides on the locked state: like
// preCheckRoleMutation it can save work, never grant it.
func (h *Handler) preCheckRoleChannelConferrals(ctx context.Context, serverID, actorID, roleID string) error {
	conferrals, err := readRoleChannelConferrals(ctx, h.db, serverID, roleID)
	if err != nil || len(conferrals) == 0 {
		//nolint:nilerr // deliberate: a pool read fault falls through to the
		// authoritative check, as in preCheckRoleMutation.
		return nil
	}
	held, includeInactive, err := h.resolver.conferrableChannelPermissions(ctx, h.db, serverID, actorID, roleChannelConferralChannelIDs(conferrals))
	if err != nil {
		//nolint:nilerr // deliberate: same fail-open rule as the read above.
		return nil
	}
	return roleChannelConferralsHeld(conferrals, held, includeInactive)
}

// AssignRole assigns a role to a member
func (h *Handler) AssignRole(c *gin.Context) {
	actorID := c.GetString("user_id")
	serverID, err := requestid.Param(c, "id")

	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}
	targetUserID, err := requestid.Param(c, "user_id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	var req struct {
		RoleID string `json:"role_id" binding:"required,uuid"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	req.RoleID, err = requestid.Canonical(req.RoleID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}

	// Verify target is a member
	var targetExists bool
	if err := h.db.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
		serverID, targetUserID,
	).Scan(&targetExists); err != nil {
		h.log.Error("Failed to check membership", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedAssignRole})
		return
	}
	if !targetExists {
		c.JSON(http.StatusNotFound, gin.H{"error": "User is not a member"})
		return
	}

	// Cheap, non-authoritative hierarchy denial before the transaction, so a
	// certain 403 never pays PrepareCapture and never takes the advisory lock
	// (#2721 red-team F1/F2/F3).
	if preErr := h.preCheckRoleMutation(c.Request.Context(), serverID, actorID, req.RoleID, confersTargetRole, 0); preErr != nil {
		h.mapGuardError(c, preErr,
			"Cannot assign a role with equal or higher position than your own", errMsgFailedAssignRole)
		return
	}
	// The channel and category ALLOW halves get the same pooled refusal. Their
	// only refusal is errEscalationDenied, so the answer is the escalation 403 body.
	if h.preCheckRoleChannelConferrals(c.Request.Context(), serverID, actorID, req.RoleID) != nil ||
		h.preCheckRoleCategoryAllows(c.Request.Context(), serverID, actorID, req.RoleID) != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgCannotGrantPerms})
		return
	}

	// The role's position, its permission bitfield, the actor's ceiling and the
	// server owner are ALL read by the in-transaction guard below, in one
	// statement under one snapshot (#2721). They were previously four separate
	// autocommit reads whose comparison straddled four snapshots.
	//
	// Position bounds WHICH roles the actor may assign; the subset check bounds
	// WHICH BITS they may confer (CWE-269). Both are required — a lower-positioned
	// role can carry a bit the actor does not hold. Neither substitutes for the
	// other; do not remove one as "redundant".

	// Assign role
	// nil channelIDs = server scope; the phase-2 visibility-filter input is
	// bounded to the one affected user, because only that user's permission
	// inputs changed. Candidate SETS are never pruned by mutation shape. A
	// channel the bit-62 strip changes, and its linked chat, is fenced for every
	// user, on the no-op path too (fenceAdministratorStrips).
	var administratorStrips []administratorOverrideStrip
	mutation, err := h.withServerChannelKeyAuthorityMutation(c.Request.Context(), serverID, actorID, middleware.TokenCredentialEpoch(c), &targetUserID, &administratorStrips,
		func(ctx context.Context, tx *sql.Tx) error {
			return h.assignRoleTx(ctx, tx, serverID, actorID, targetUserID, req.RoleID, &administratorStrips)
		},
	)
	if errors.Is(err, ErrChannelAuthorityChannelLimit) {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgChannelKeyCleanupLimit})
		return
	}
	if IsAmbiguousAuthorityCommit(err) {
		h.invalidateAmbiguousRolePermissionCache(c.Request.Context(), serverID, &targetUserID)
		h.FailClosedChannelAuthorityMutation(c.Request.Context(), serverID, mutation.ChannelIDs)
		h.logUnconfirmedAdministratorStrips(serverID, StripCauseRoleAssign, administratorStrips)
	}
	if h.respondCredentialEpochError(c, err) || respondRoleMutationPermissionError(c, err) || h.mapGuardError(c, err,
		"Cannot assign a role with equal or higher position than your own",
		errMsgFailedAssignRole) {
		return
	}

	// Invalidate cache
	h.logIfErr(logMsgCacheInvalidateFailed, h.resolver.PublishPermissionInputChange(c.Request.Context(), UserPermissionChange(serverID, targetUserID)))
	h.CompleteChannelAuthorityMutationWithRotations(c.Request.Context(), serverID, mutation.ChannelIDs, mutation.Plan, mutation.Rotations, mutation.DeniedByChannel)

	// Audit log
	if h.audit != nil {
		h.logAudit(c.Request.Context(), serverID, &actorID, "role_assigned", "member", &targetUserID,
			map[string]interface{}{"role_id": req.RoleID})
	}
	// The completion above already invalidated and rechecked every locked
	// server channel for every user, which covers the stripped channels.
	h.logAdministratorStrips(c.Request.Context(), serverID, &actorID, StripCauseRoleAssign, administratorStrips, mutation.Rotations)

	// Broadcast role_assigned event
	serverUUID, _ := uuid.Parse(serverID)
	h.hub.BroadcastToServer(serverUUID, websocket.OutgoingMessage{
		Type: "role_assigned",
		Data: map[string]interface{}{
			"server_id": serverID,
			"user_id":   targetUserID,
			"role_id":   req.RoleID,
		},
	})

	c.JSON(http.StatusOK, gin.H{"message": "Role assigned"})
}

func (h *Handler) assignRoleTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID, actorID, targetUserID, roleID string,
	administratorStrips *[]administratorOverrideStrip,
) error {
	if lockErr := applyGuardLockTimeout(ctx, tx); lockErr != nil {
		return lockErr
	}
	if permissionErr := h.requireRoleMutationPermissionTx(ctx, tx, serverID, actorID, PermManageRolesAssign); permissionErr != nil {
		return permissionErr
	}
	// confersTargetRole: an assignment confers whatever the role CURRENTLY
	// carries, so the subset check must use the bitfield the guard re-read
	// under FOR SHARE — the same value this INSERT commits against.
	// AssignRole rejects neither flag, matching its pre-#2721 behaviour.
	guardRes, guardErr := h.authorizeRoleMutationTx(
		ctx, tx, serverID, actorID, roleID, confersTargetRole, 0,
	)
	if guardErr != nil {
		return guardErr
	}
	// The subset check above reads only roles.permissions; the role's
	// channel and category override allows confer bits too.
	if heldErr := h.requireRoleChannelConferralsHeldTx(ctx, tx, serverID, actorID, roleID); heldErr != nil {
		return heldErr
	}
	if catErr := h.requireRoleCategoryAllowsHeldTx(ctx, tx, serverID, actorID, roleID, guardRes.IsOwner); catErr != nil {
		return catErr
	}
	// After every verdict, before the role DML (#452 §7.1 "Role
	// writers"): the role's bit-62 allow would otherwise confer 62.
	var stripErr error
	if *administratorStrips, stripErr = h.stripRoleAdministratorOnServerTx(ctx, tx, serverID, roleID); stripErr != nil {
		return stripErr
	}
	result, execErr := tx.ExecContext(ctx,
		`INSERT INTO member_roles (server_id, user_id, role_id, assigned_by)
		 VALUES ($1, $2, $3, $4)
		 ON CONFLICT (server_id, user_id, role_id) DO NOTHING`,
		serverID, targetUserID, roleID, actorID,
	)
	if execErr != nil {
		return execErr
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return errChannelAuthorityMutationNoop
	}
	return nil
}

// loadUnassignableRole loads the role's hierarchy position after rejecting
// default roles, which cannot be unassigned. Returns false once a response has
// been written.
func (h *Handler) loadUnassignableRole(c *gin.Context, roleID, serverID string) (int, bool) {
	var isDefault bool
	var rolePosition int
	err := h.db.QueryRow(`SELECT is_default, position FROM roles WHERE id = $1 AND server_id = $2`, roleID, serverID).Scan(&isDefault, &rolePosition)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgRoleNotFound})
		return 0, false
	}
	if err != nil {
		h.log.Error(errMsgFailedQueryRole, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUnassignRole})
		return 0, false
	}
	if isDefault {
		c.JSON(http.StatusForbidden, gin.H{"error": "Cannot unassign default roles"})
		return 0, false
	}
	return rolePosition, true
}

// UnassignRole removes a role from a member
func (h *Handler) UnassignRole(c *gin.Context) {
	actorID := c.GetString("user_id")
	serverID, err := requestid.Param(c, "id")

	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}
	targetUserID, err := requestid.Param(c, "user_id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}
	roleID, err := requestid.Param(c, "role_id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRoleID})
		return
	}

	// Cheap pre-check only: rejects default roles without paying PrepareCapture's
	// cost. NOT authoritative — the position it returns is deliberately discarded;
	// the in-transaction guard re-reads it under FOR SHARE (#2721).
	if _, ok := h.loadUnassignableRole(c, roleID, serverID); !ok {
		return
	}
	const errMsgUnassignRoleHierarchy = "Cannot unassign a role with equal or higher position than your own"
	if preErr := h.preCheckRoleMutation(c.Request.Context(), serverID, actorID, roleID, confersNothing, 0); preErr != nil {
		h.mapGuardError(c, preErr,
			errMsgUnassignRoleHierarchy, errMsgFailedUnassignRole)
		return
	}
	if preErr := h.preCheckRoleDenyLift(c.Request.Context(), serverID, actorID, roleID, true); preErr != nil {
		h.mapGuardError(c, preErr,
			errMsgUnassignRoleHierarchy, errMsgFailedUnassignRole)
		return
	}

	// Remove role assignment
	// nil channelIDs = server scope; the phase-2 visibility-filter input is
	// bounded to the one affected user, except on a channel the bit-62 strip
	// changes and its linked chat, which are fenced for every user
	// (fenceAdministratorStrips).
	var administratorStrips []administratorOverrideStrip
	mutation, err := h.withServerChannelKeyAuthorityMutation(c.Request.Context(), serverID, actorID, middleware.TokenCredentialEpoch(c), &targetUserID, &administratorStrips,
		func(ctx context.Context, tx *sql.Tx) error {
			return h.unassignRoleTx(ctx, tx, serverID, actorID, targetUserID, roleID, &administratorStrips)
		},
	)
	if errors.Is(err, ErrChannelAuthorityChannelLimit) {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgChannelKeyCleanupLimit})
		return
	}
	if IsAmbiguousAuthorityCommit(err) {
		h.invalidateAmbiguousRolePermissionCache(c.Request.Context(), serverID, &targetUserID)
		h.FailClosedChannelAuthorityMutation(c.Request.Context(), serverID, mutation.ChannelIDs)
		h.logUnconfirmedAdministratorStrips(serverID, StripCauseRoleUnassign, administratorStrips)
	}
	// ORDER MATTERS. execRequiringRow returns a bare sql.ErrNoRows for "no such
	// ASSIGNMENT", while a missing ROLE surfaces as errRoleGone, which does NOT
	// wrap sql.ErrNoRows. Checking sql.ErrNoRows first therefore keeps the two
	// 404 bodies distinct; mapGuardError alone would collapse both to "Role not
	// found" and drift the wire contract.
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Role assignment not found"})
		return
	}
	if h.respondCredentialEpochError(c, err) || respondRoleMutationPermissionError(c, err) || h.mapGuardError(c, err,
		errMsgUnassignRoleHierarchy,
		errMsgFailedUnassignRole) {
		return
	}

	// Invalidate cache
	h.logIfErr(logMsgCacheInvalidateFailed, h.resolver.PublishPermissionInputChange(c.Request.Context(), UserPermissionChange(serverID, targetUserID)))
	h.CompleteChannelAuthorityMutationWithRotations(c.Request.Context(), serverID, mutation.ChannelIDs, mutation.Plan, mutation.Rotations, mutation.DeniedByChannel)

	// Audit log
	if h.audit != nil {
		h.logAudit(c.Request.Context(), serverID, &actorID, "role_unassigned", "member", &targetUserID,
			map[string]interface{}{"role_id": roleID})
	}
	// The completion above already invalidated and rechecked every locked
	// server channel for every user, which covers the stripped channels.
	h.logAdministratorStrips(c.Request.Context(), serverID, &actorID, StripCauseRoleUnassign, administratorStrips, mutation.Rotations)

	// Broadcast role_unassigned event
	serverUUID, _ := uuid.Parse(serverID)
	h.hub.BroadcastToServer(serverUUID, websocket.OutgoingMessage{
		Type: "role_unassigned",
		Data: map[string]interface{}{
			"server_id": serverID,
			"user_id":   targetUserID,
			"role_id":   roleID,
		},
	})

	c.JSON(http.StatusOK, gin.H{"message": "Role unassigned"})
}

func (h *Handler) unassignRoleTx(
	ctx context.Context, tx *sql.Tx, serverID, actorID, targetUserID, roleID string,
	administratorStrips *[]administratorOverrideStrip,
) error {
	if err := applyGuardLockTimeout(ctx, tx); err != nil {
		return err
	}
	if err := h.requireRoleMutationPermissionTx(ctx, tx, serverID, actorID, PermManageRolesAssign); err != nil {
		return err
	}
	// Position/hierarchy guard first; lifted DENY overrides checked at channel
	// scope (and category DENYs at server scope), plus RS4 for unenrolled owners.
	result, err := h.authorizeRoleMutationTx(ctx, tx, serverID, actorID, roleID, confersNothing, 0)
	if err != nil {
		return err
	}
	if err := rejectRoleFlags(result, "", "Cannot unassign default roles"); err != nil {
		return err
	}
	if err := h.requireRoleDenyLiftHeldTx(ctx, tx, serverID, actorID, roleID, result, true); err != nil {
		return err
	}
	// After every verdict, before the role DML (#452 §7.1 "Role writers"): an
	// unassigned role's bit-62 deny would otherwise stop masking another row's
	// bit-62 allow.
	if *administratorStrips, err = h.stripRoleAdministratorOnServerTx(ctx, tx, serverID, roleID); err != nil {
		return err
	}
	return execRequiringRow(ctx, tx,
		`DELETE FROM member_roles WHERE server_id = $1 AND user_id = $2 AND role_id = $3`,
		serverID, targetUserID, roleID,
	)
}

// myServerPermissionsResponse is GET /servers/:id/permissions' body.
type myServerPermissionsResponse struct {
	// #3406: a decimal string, like every RBAC bitfield on the wire; a
	// float64 reader loses the low bits once bit 62 is set.
	Permissions string `json:"permissions"`
	// MFARestricted is present, and true, only while the server's MFA
	// enforcement withholds a server-scope permission from the caller (#3454
	// X7, X18; see Resolver.ServerPermissionsWithMFARestriction). omitempty is the contract: every
	// other caller receives the body it received before #3454.
	MFARestricted bool `json:"mfa_restricted,omitempty"`
}

// GetMyServerPermissions returns the effective permissions bitfield for the authenticated user
func (h *Handler) GetMyServerPermissions(c *gin.Context) {
	userID := c.GetString("user_id")
	serverID := c.Param("id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}

	// Uncached: mfa_restricted needs the raw value the cache does not hold,
	// and one fresh read answers both fields consistently.
	perms, restricted, err := h.resolver.ServerPermissionsWithMFARestriction(c.Request.Context(), serverID, userID)
	if err != nil {
		h.log.Error("Failed to get permissions", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchPermissions})
		return
	}

	c.JSON(http.StatusOK, myServerPermissionsResponse{
		Permissions:   strconv.FormatInt(int64(perms), 10),
		MFARestricted: restricted,
	})
}

// GetAuditLog returns paginated audit log entries for a server
func (h *Handler) GetAuditLog(c *gin.Context) {
	serverID := c.Param("id")

	if _, err := uuid.Parse(serverID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidServerID})
		return
	}
	if h.serveAuditPage(c, serverID) {
		return
	}

	// Parse pagination params
	limit := 50
	offset := 0
	if limitStr := c.Query("limit"); limitStr != "" {
		if parsedLimit, err := strconv.Atoi(limitStr); err == nil && parsedLimit > 0 && parsedLimit <= 100 {
			limit = parsedLimit
		}
	}
	if offsetStr := c.Query("offset"); offsetStr != "" {
		if parsedOffset, err := strconv.Atoi(offsetStr); err == nil && parsedOffset >= 0 {
			offset = parsedOffset
		}
	}

	entries, err := h.audit.GetAuditLog(c.Request.Context(), serverID, limit, offset)
	if err != nil {
		h.log.Error("Failed to fetch audit log", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch audit log"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"entries": entries, "limit": limit, "offset": offset})
}

// ─────────────────────────────────────────────────────────────────────────────
// Channel Permission Overrides (SBAC Layer)
// ─────────────────────────────────────────────────────────────────────────────

// ChannelOverride represents a channel-specific permission override
type ChannelOverride struct {
	ID         string `json:"id"`
	ChannelID  string `json:"channel_id"`
	TargetType string `json:"target_type"` // "user" or "role"
	TargetID   string `json:"target_id"`
	Allow      int64  `json:"allow,string"` // #3406: decimal string on the wire (bit 62 exceeds 2^53)
	Deny       int64  `json:"deny,string"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

// UpsertOverrideRequest represents a request to create/update a permission override
type UpsertOverrideRequest struct {
	TargetType string `json:"target_type" binding:"required,oneof=user role"`
	TargetID   string `json:"target_id" binding:"required,uuid"`
	// #3406: allow/deny cross JSON as decimal strings, like role permissions;
	// a JSON number is refused with 400. `,string` still decodes "-1" to -1,
	// so gte=0 keeps refusing a negative bitfield (#2869).
	Allow int64 `json:"allow,string" binding:"gte=0"` // #2869: administrators skip the allow subset check
	Deny  int64 `json:"deny,string" binding:"gte=0"`  // #2869: deny is never subset-checked
	// MFACode confirms an override whose allow newly confers a dangerous grant
	// on an enforcing server (#3454 A-6); see CreateRoleRequest.MFACode.
	MFACode string `json:"mfa_code" binding:"max=256"`
}

// authorizeChannelOverrideRead is the authority to read a channel's overrides,
// shared by ListChannelOverrides and GetChannelOverrideEffective so the two
// cannot drift. On refusal it writes the 403 or 500 and
// returns false.
func (h *Handler) authorizeChannelOverrideRead(c *gin.Context, serverID, channelID, userID string) bool {
	// Require PermManageChannels to view overrides (prevents leaking access control info)
	hasPerm, permErr := h.resolver.HasPermission(c.Request.Context(), serverID, userID, "", PermManageChannels)
	if permErr == nil && !hasPerm {
		// Manage Permissions on this channel also reads its overrides.
		// Category lists stay server-scoped.
		hasPerm, permErr = h.holdsChannelManagePermissions(c.Request.Context(), serverID, userID, channelID)
	}
	if permErr != nil {
		h.log.Error(errMsgFailedCheckPermissions, "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPermissions})
		return false
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
		return false
	}
	return true
}

// ListChannelOverrides returns all permission overrides for a channel
func (h *Handler) ListChannelOverrides(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")

	if _, err := uuid.Parse(channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}

	// Verify channel exists and get server ID for membership check.
	var serverID string
	err := h.db.QueryRowContext(c.Request.Context(), `SELECT server_id FROM channels WHERE id = $1`, channelID).Scan(&serverID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFound})
		return
	}
	if err != nil {
		h.log.Error(errMsgFailedQueryChannel, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
		return
	}

	if !h.authorizeChannelOverrideRead(c, serverID, channelID, userID) {
		return
	}

	if h.serveChannelOverridePage(c, serverID, channelID, userID) {
		return
	}
	// One read-only REPEATABLE READ snapshot whose first statement re-reads
	// the channel, so a channel deleted after the lookup above is a 404, not
	// an empty list. The type it reads selects the catalog set the response
	// advertises.
	var set Permission
	overrides := []ChannelOverride{}
	if !h.withOverrideReadTx(c, "override list read", func(ctx context.Context, tx *sql.Tx) bool {
		var err error
		set, err = readOverrideScope(ctx, tx, serverID, effectiveScope{id: channelID})
		if errors.Is(err, errEffectiveScopeNotFound) {
			respondOverrideScopeNotFound(c, false)
			return false
		}
		if err != nil {
			h.log.Error(errMsgFailedQueryChannel, "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
			return false
		}

		// allow on the wire is the flag state: the two columns merged.
		query := `
		SELECT id, channel_id, target_type, target_id, allow, inactive_any_rank, deny, created_at, updated_at
		FROM channel_permission_overrides
		WHERE channel_id = $1
		ORDER BY target_type, created_at
	`

		rows, err := tx.QueryContext(ctx, query, channelID)
		if err != nil {
			h.log.Error("Failed to query overrides", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
			return false
		}
		defer rows.Close() //nolint:errcheck

		for rows.Next() {
			var override ChannelOverride
			var inactive int64
			if err := rows.Scan(
				&override.ID, &override.ChannelID, &override.TargetType, &override.TargetID,
				&override.Allow, &inactive, &override.Deny, &override.CreatedAt, &override.UpdatedAt,
			); err != nil {
				// A skipped row would answer 200 without it, hiding its stored
				// any-rank flag from a client that re-saves the list.
				h.log.Error("Failed to scan override", "error", err)
				c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
				return false
			}
			override.Allow = mergeAnyRank(override.Allow, inactive)
			overrides = append(overrides, override)
		}

		if err := rows.Err(); err != nil {
			h.log.Error("Failed to iterate overrides", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
			return false
		}
		return true
	}) {
		return
	}

	// #452 PR 2: the set this channel's overrides may hold, the same set the
	// upsert's type check accepts, and the capability flag.
	c.JSON(http.StatusOK, gin.H{
		"overrides":               overrides,
		"overridable_permissions": overridablePermissionsWire(set),
		"capabilities":            overrideListCapabilities(),
	})
}

// UpsertChannelOverride creates or updates a channel permission override
func (h *Handler) UpsertChannelOverride(c *gin.Context) {
	req, ok := h.loadAuthorizedChannelOverride(c)
	if !ok {
		return
	}
	// overrides.channel_upsert is always fresh (D-2): the charge reads no grace.
	if req.confirm, ok = h.chargeRoleGate(c, req.serverID, req.userID, stepup.PurposeChannelOverrideUpsert, req.request.MFACode); !ok {
		return
	}
	state := channelOverrideWriteState{override: ChannelOverride{
		ID: uuid.New().String(), ChannelID: req.channelID, TargetType: req.request.TargetType,
		TargetID: req.request.TargetID, Allow: req.request.Allow, Deny: req.request.Deny,
	}}
	// Channel scope: only this channel's overrides changed. nil onlyUserID =
	// the full candidate set (an override can change any member's visibility).
	principalIDs := []string{req.userID}
	lifecyclePrincipalIDs := []string{}
	if req.request.TargetType == "user" {
		principalIDs = append(principalIDs, req.request.TargetID)
		lifecyclePrincipalIDs = append(lifecyclePrincipalIDs, authorityLifecyclePrincipal(req.request.TargetID))
	}
	plan, err := h.withAuthorityCapture(c.Request.Context(), req.serverID, []string{req.channelID}, nil,
		func(ctx context.Context, tx *sql.Tx) error {
			return h.upsertChannelOverrideTx(ctx, tx, req, channelOverrideInsertQuery, &state)
		}, append(principalIDs, lifecyclePrincipalIDs...)...,
	)
	if err != nil {
		h.refundRoleGateIfBusy(c.Request.Context(), err, req.confirm) // the transaction has ended
		h.respondChannelOverrideWriteError(c, req.serverID, req.channelID, state, err)
		return
	}
	h.settleRoleGate(c.Request.Context(), state.gateOutcome, req.confirm, req.userID)
	h.completeChannelOverrideWrite(c.Request.Context(), req, plan, state)
	h.auditChannelOverrideWrite(c.Request.Context(), req, state)
	c.JSON(http.StatusOK, gin.H{"override": state.override})
}

// channelOverrideInsertQuery writes both halves of the split allow:
// $5 is the live allow and $8 its inactive_any_rank.
const channelOverrideInsertQuery = `
	INSERT INTO channel_permission_overrides
		(id, channel_id, target_type, target_id, allow, deny, inactive_any_rank, is_temporary, temporary_reason, granted_at)
	SELECT $1::uuid, $2::uuid, $3::varchar, $4::uuid, $5::bigint, $6::bigint, $8::bigint, FALSE, NULL, NULL
	WHERE $3::varchar <> 'role' OR EXISTS (
		SELECT 1 FROM roles WHERE id = $4::uuid AND server_id = $7::uuid
	)
	ON CONFLICT (channel_id, target_type, target_id) DO UPDATE
	SET allow = EXCLUDED.allow,
		deny = EXCLUDED.deny,
		inactive_any_rank = EXCLUDED.inactive_any_rank,
		is_temporary = FALSE,
		temporary_reason = NULL,
		granted_at = NULL,
		updated_at = NOW()
	RETURNING id, created_at, updated_at, (xmax = 0) AS is_insert
`

type channelOverrideRequest struct {
	userID          string
	credentialEpoch string
	channelID       string
	serverID        string
	channelType     string // pool read; the write transaction re-reads it under lock
	linkedChat      bool   // pool read, like channelType
	request         UpsertOverrideRequest
	confirm         roleGateConfirm
}

func (h *Handler) loadAuthorizedChannelOverride(c *gin.Context) (channelOverrideRequest, bool) {
	req := channelOverrideRequest{userID: c.GetString("user_id"), credentialEpoch: middleware.TokenCredentialEpoch(c), channelID: c.Param("id")}
	if _, err := uuid.Parse(req.channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return channelOverrideRequest{}, false
	}
	if err := c.ShouldBindJSON(&req.request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return channelOverrideRequest{}, false
	}
	// Stage A (#452): the catalog union, before any database read.
	if !rejectInvalidOverrideBits(c, req.request, ChannelOverridablePermissions) {
		return channelOverrideRequest{}, false
	}
	// A sub-permission cannot be denied, also before any read.
	if !rejectOverrideSubPermissionDeny(c, req.request) {
		return channelOverrideRequest{}, false
	}
	if !h.loadChannelOverrideServer(c, &req) {
		return channelOverrideRequest{}, false
	}
	// #452 §7.2: an actor without server-scope ManageChannels takes the
	// delegated pre-check, decided before chargeRoleGate and BeginTx (I2).
	delegated := func() bool { return h.preCheckDelegatedUpsert(c, req) }
	if !h.authorizeOverrideUpsert(c, req.serverID, req.userID, req.request, delegated) {
		return channelOverrideRequest{}, false
	}
	// A linked chat has no overrides of its own (#467, D8). Refused after the
	// authorization verdict, before the gate charge and the capture;
	// upsertChannelOverrideTx refuses it again under the channel lock.
	if h.refuseLinkedChatOnPool(c, req.linkedChat) {
		return channelOverrideRequest{}, false
	}
	// Stage B on the pool (D-M11): the channel type's set. It runs after the
	// authorization verdict, so a caller without access cannot tell a 400
	// from a 403 and learn the channel's type. upsertChannelOverrideTx repeats
	// it authoritatively under the channel lock.
	if !rejectInvalidOverrideBits(c, req.request, OverridablePermissionsForChannelType(req.channelType)) {
		return channelOverrideRequest{}, false
	}
	return req, true
}

func (h *Handler) loadChannelOverrideServer(c *gin.Context, req *channelOverrideRequest) bool {
	err := h.db.QueryRowContext(c.Request.Context(),
		`SELECT server_id, COALESCE(type, ''), linked_voice_channel_id IS NOT NULL FROM channels WHERE id = $1`, req.channelID,
	).Scan(&req.serverID, &req.channelType, &req.linkedChat)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFound})
		return false
	}
	if err != nil {
		h.log.Error(errMsgFailedQueryChannel, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSaveOverride})
		return false
	}
	return true
}

func (h *Handler) respondCredentialEpochError(c *gin.Context, err error) bool {
	if !errors.Is(err, credepoch.ErrEpochMismatch) && !errors.Is(err, credepoch.ErrBlocked) {
		return false
	}
	c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgAuthenticationRequired})
	return true
}

func (h *Handler) respondChannelOverrideWriteError(c *gin.Context, serverID, channelID string, state channelOverrideWriteState, err error) {
	var invalidForType errOverrideBitsInvalidForChannelType
	var anyRank anyRankRefusal
	switch {
	case isRoleGateError(err):
		// First: a gate or RS5 refusal carries its own status and body (#3454 §7).
		mfaenforce.WriteError(c, h.log, err, nil)
	case errors.Is(err, credepoch.ErrEpochMismatch), errors.Is(err, credepoch.ErrBlocked):
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgAuthenticationRequired})
	case errors.Is(err, errManageChannelsDenied), errors.Is(err, ErrNotMember), errors.Is(err, errDelegatedOverrideRefused):
		// A delegated refusal (#452 §7.2) is today's 403, byte for byte (I2).
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
	case errors.Is(err, errChannelOverrideSynced):
		respondChannelOverrideSynced(c)
	case errors.Is(err, errEscalationDenied):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgCannotGrantPerms})
	case errors.As(err, &anyRank):
		respondAnyRankRequiresAdministrator(c, anyRank.Invalid)
	case errors.Is(err, ErrOverrideTargetLimit):
		collection.LimitError(c, "channel_overrides", OverrideTargetLimit)
	case errors.Is(err, errInvalidOverrideTarget):
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidTarget})
	case errors.Is(err, errForeignRoleTarget):
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgForeignRoleTarget})
	case errors.Is(err, errLinkedVoiceChat):
		respondLinkedVoiceChat(c)
	case errors.As(err, &invalidForType):
		respondInvalidOverrideBits(c, invalidForType.invalid)
	case errors.Is(err, ErrChannelAuthorityChannelLimit):
		c.JSON(http.StatusConflict, gin.H{"error": errMsgChannelKeyCleanupLimit})
	default:
		if errors.Is(err, errAmbiguousAuthorityCommit) {
			if state.supersessionReady {
				h.completeAmbiguousSupersededTemporaryGrant(c.Request.Context(), serverID, channelID)
			} else {
				h.completeAmbiguousCategoryOverrideCommit(c.Request.Context(), serverID, []string{channelID})
			}
			h.logUnconfirmedAdministratorStrips(serverID, StripCauseOverrideUpsert, state.administratorStrips)
		}
		h.logOverrideWriteFailure("Failed to upsert override", err, serverID, channelID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSaveOverride})
	}
}

func (h *Handler) completeChannelOverrideWrite(ctx context.Context, req channelOverrideRequest, plan PresenceRecheckPlan, state channelOverrideWriteState) {
	if state.revocationReady && state.targetLostView {
		h.completeSupersededTemporaryGrant(ctx, req.serverID, req.channelID, req.request.TargetID, plan, state.rotation, state.chatRotation)
		h.AnnounceChannelPermissionsUpdated(ctx, req.serverID, []string{req.channelID})
		return
	}
	if !state.supersededTemporaryGrant {
		h.CompleteChannelAuthorityMutationWithRotations(ctx, req.serverID, []string{req.channelID}, plan, state.ordinaryRotations, state.ordinaryDeniedByChannel)
		h.AnnounceChannelPermissionsUpdated(ctx, req.serverID, []string{req.channelID})
		return
	}
	if err := h.resolver.PublishPermissionInputChange(ctx, ServerPermissionChange(req.serverID)); err != nil {
		h.log.Error("Failed to invalidate channel permissions", "error", err, "server_id", req.serverID, "channel_id", req.channelID)
	}
	h.recheckVoiceChannel(req.serverID, req.channelID)
	h.presenceExecute(plan)
	h.revalidateChannelSubscribers(req.serverID, req.channelID)
	h.AnnounceChannelPermissionsUpdated(ctx, req.serverID, []string{req.channelID})
}

func (h *Handler) auditChannelOverrideWrite(ctx context.Context, req channelOverrideRequest, state channelOverrideWriteState) {
	if h.audit == nil {
		return
	}
	action := "channel_override_updated"
	if state.isInsert {
		action = "channel_override_created"
	}
	authority := AuthorityServer
	if state.delegated {
		authority = AuthorityChannelDelegate
	}
	// Merged values: the request is the flag state, and
	// old_allow is the stored row's.
	h.logAudit(ctx, req.serverID, &req.userID, action, "channel", &req.channelID,
		map[string]interface{}{"target_type": req.request.TargetType, "target_id": req.request.TargetID, "allow": Permission(req.request.Allow), "deny": Permission(req.request.Deny), "authority": authority,
			"old_allow": Permission(state.priorMerged)})
	h.logAdministratorStrips(ctx, req.serverID, &req.userID, StripCauseOverrideUpsert, state.administratorStrips, state.ordinaryRotations)
}

type channelOverrideWriteState struct {
	override                 ChannelOverride
	isInsert                 bool
	supersededTemporaryGrant bool
	targetLostView           bool
	rotation                 *keyrotation.Rotation
	chatRotation             *keyrotation.Rotation // the linked chat's, when the target lost it too (#467, L8)
	ordinaryRotations        []keyrotation.Rotation
	ordinaryDeniedByChannel  map[string][]string
	// administratorStrips are the legacy bit-62 rows the ordinary path
	// stripped before its write (#452 §7.1), for the post-commit audit.
	administratorStrips []administratorOverrideStrip
	revocationReady     bool
	supersessionReady   bool
	// gateOutcome is what the dangerous-action gate decided, for
	// settleRoleGate after the commit.
	gateOutcome mfaenforce.Outcome
	// delegated is true when the channel-scoped delegated path wrote the
	// override (#452 §7.2), for the audit row's authority.
	delegated bool
	// priorMerged is the stored row's merged allow, allow | inactive_any_rank,
	// 0 when there was none, for the audit's old_allow.
	priorMerged int64
}

// upsertChannelOverrideTx is UpsertChannelOverride's write inside
// withAuthorityCapture. The gate (#3454 §4, A-8) runs in
// authorizeOverrideUpsertTx; then the channel lock, the temporary-grant lock,
// the prior allow and Require, all before the first write.
func (h *Handler) upsertChannelOverrideTx(
	ctx context.Context,
	tx *sql.Tx,
	req channelOverrideRequest,
	query string,
	state *channelOverrideWriteState,
) error {
	g, actorPerms, delegated, err := h.authorizeChannelOverrideUpsertTx(ctx, tx, req.serverID, req.userID, req.credentialEpoch, req.request.Allow, req.confirm)
	if err != nil {
		return err
	}
	if delegated {
		state.delegated = true
		return h.upsertDelegatedChannelOverrideTx(ctx, tx, req, query, state, g)
	}
	channelType, linkedChat, err := lockChannelOverrideAuthority(ctx, tx, req.channelID, req.serverID)
	if err != nil {
		return err
	}
	// The linked-chat refusal, authoritative (#467, D8): after the
	// authorization verdicts, before the gate and any write, against the row
	// this transaction now holds.
	if linkedChat {
		return errLinkedVoiceChat
	}
	superseded, err := isSupersededTemporaryChannelGrant(ctx, tx, req.channelID, req.request)
	if err != nil {
		return err
	}
	state.supersededTemporaryGrant = superseded
	// The any-rank verdict, after the escalation check and
	// before the gate, on the stored row read under the gate's own lock.
	if err := h.channelOverrideAnyRankVerdictTx(ctx, tx, req, g, actorPerms, state); err != nil {
		return err
	}
	// After the temporary-grant lock, which is FOR UPDATE on the same row. The
	// prior read here takes NO KEY UPDATE; on the ordinary path the bit-62
	// strip below may then take FOR UPDATE on that same row, upgrading the lock
	// inside this transaction. That is safe: no foreign key references
	// channel_permission_overrides and nothing takes KEY SHARE on it, and every
	// other writer of the row holds this channel's row lock first, so no other
	// transaction can hold a lock the upgrade would wait on.
	if state.gateOutcome, err = h.requireOverrideGate(ctx, tx, g, overrideGateInput{
		priorQuery: channelOverridePriorAllowQuery, parentID: req.channelID, req: req.request,
		actorID: req.userID, confirm: req.confirm,
	}); err != nil {
		return err
	}
	// Stage B, authoritative (#452 D-M11, U15): after the authorization and
	// gate verdicts, before any write, against the type that
	// lockChannelOverrideAuthority read under its FOR UPDATE lock on the
	// channel row. This transaction holds that row lock until commit, so the
	// type cannot change between this check and the write. The channel update
	// also refuses every type change (#452, 2026-11-29).
	if invalid := invalidOverrideBits(req.request.Allow, req.request.Deny, OverridablePermissionsForChannelType(channelType)); invalid != 0 {
		return errOverrideBitsInvalidForChannelType{invalid: invalid}
	}
	writeOverride := func() error { return writeChannelOverrideTx(ctx, tx, req, query, state) }
	if !superseded {
		// The legacy bit-62 strip runs first (#452 §7.1 inline strip): the
		// request cannot carry bit 62, so rewriting a user row that holds a
		// bit-62 deny would otherwise unmask a surviving bit-62 role allow.
		state.ordinaryRotations, state.ordinaryDeniedByChannel, err = h.FencePostStateLossTx(
			ctx, tx, req.serverID, req.userID, []string{req.channelID}, func() error {
				var stripErr error
				if state.administratorStrips, stripErr = stripChannelAdministratorBitsTx(ctx, tx, []string{req.channelID}); stripErr != nil {
					return stripErr
				}
				if writeErr := writeOverride(); writeErr != nil {
					return writeErr
				}
				// The upsert overwrote the target's row if the strip changed
				// it; its audit row shows the values the upsert wrote.
				setAdministratorStripFinalValues(state.administratorStrips, state.override.ID,
					Permission(req.request.Allow), Permission(req.request.Deny))
				return nil
			},
		)
		return err
	}
	if err := writeOverride(); err != nil {
		return err
	}
	return h.recordSupersededTemporaryGrantTx(
		ctx, tx, req.serverID, req.userID, req.channelID, req.request.TargetID, state,
	)
}

// channelOverrideAnyRankVerdictTx is the server-manager path's any-rank
// verdict: the request against the stored row's merged allow, read with
// channelOverridePriorRowQuery, which keeps state.priorMerged for the audit.
func (h *Handler) channelOverrideAnyRankVerdictTx(
	ctx context.Context, tx *sql.Tx, req channelOverrideRequest, g mfaenforce.Gate, actorPerms Permission,
	state *channelOverrideWriteState,
) error {
	prior, err := readOverridePriorRowTx(ctx, tx, channelOverridePriorRowQuery,
		req.channelID, req.request.TargetType, req.request.TargetID)
	if err != nil {
		return err
	}
	state.priorMerged = mergeAnyRank(prior.allow, prior.inactive)
	// user_id is canonical by the auth middleware's contract (canonicalUserID).
	// This call is here for the Security166 static guard, so the other owner
	// comparisons need no call.
	actorID, err := requestid.Canonical(req.userID)
	if err != nil {
		return fmt.Errorf("rbac: canonical actor for any-rank verdict: %w", err)
	}
	return overrideAnyRankVerdict(req.request.Allow, state.priorMerged, actorID == g.OwnerID, actorPerms)
}

// writeChannelOverrideTx is the upsert's DML, query, on both paths. A role
// target outside the server inserts nothing and is errForeignRoleTarget. The
// allow is written split.
func writeChannelOverrideTx(ctx context.Context, tx *sql.Tx, req channelOverrideRequest, query string, state *channelOverrideWriteState) error {
	live, inactive := splitAnyRank(req.request.Allow)
	if err := validateOverrideTargetTx(ctx, tx, req.serverID, req.request.TargetType, req.request.TargetID); err != nil {
		return err
	}
	if err := EnsureChannelOverrideCapacityTx(ctx, tx, req.channelID, req.request.TargetType, req.request.TargetID); err != nil {
		return err
	}
	err := tx.QueryRowContext(ctx, query,
		state.override.ID, req.channelID, req.request.TargetType, req.request.TargetID, live, req.request.Deny, req.serverID, inactive,
	).Scan(&state.override.ID, &state.override.CreatedAt, &state.override.UpdatedAt, &state.isInsert)
	if errors.Is(err, sql.ErrNoRows) {
		return errForeignRoleTarget
	}
	return err
}

// preCheckDelegatedUpsert is UpsertChannelOverride's delegated pre-check on
// the pool (#452 §7.2 upsert order, pool steps 4-7), for an actor the cached
// check found without server-scope bit 3. It runs before chargeRoleGate,
// PrepareCapture and BeginTx and takes no lock (I2): the bit-30 entry with
// RS5, the synced 409, the prior row read unlocked with its move-grant flag,
// then R1-R7 with the cached masked value as actorMasked. It returns false
// after writing a refusal. Any read it cannot complete falls through to the
// transaction.
func (h *Handler) preCheckDelegatedUpsert(c *gin.Context, req channelOverrideRequest) bool {
	ctx := c.Request.Context()
	actorMasked, err := h.preCheckDelegatedChannel(ctx, req.serverID, req.userID, req.channelID)
	if err != nil {
		return h.respondDelegatedPreCheck(c, err)
	}
	prior, supersedes, err := readChannelOverridePriorRowPreCheck(ctx, h.db,
		req.channelID, req.request.TargetType, req.request.TargetID)
	if err != nil {
		return true // I2: the transaction reads the row under its lock.
	}
	return h.respondDelegatedPreCheck(c, h.decideDelegatedOverride(ctx, h.db, delegatedRoleTargetPreCheckQuery, actorMasked,
		delegatedOverrideWrite{
			serverID: req.serverID, actorID: req.userID, channelID: req.channelID,
			targetType: req.request.TargetType, targetID: req.request.TargetID,
			prior: prior, next: requestedOverrideBits(req.request), supersedesTemporaryGrant: supersedes,
		}))
}

// upsertDelegatedChannelOverrideTx is the delegated upsert's write (#452 §7.2
// transaction steps 3-7), reached when authorizeChannelOverrideUpsertTx found
// no server-scope bit 3 on tx. It locks the channel (lockDelegatedChannelTx),
// then the temporary grant, which picks the branch. The ordinary path runs
// inside FencePostStateLossTx: the legacy bit-62 strip first, so the entry
// resolve, the bit-30 check, R4 and the simulation all read the state the
// write applies to, and the key revocation for any VIEW the strip removes is
// recorded (I3); then authorizeDelegatedEntryTx; then decideDelegatedUpsertTx;
// then the write. A superseded temporary grant takes no strip, as on the
// server-manager path, whose revocation there is the target's own
// (recordSupersededTemporaryGrantTx); with no strip, its entry resolve already
// reads the state its write applies to. It decides the same way before its
// write.
func (h *Handler) upsertDelegatedChannelOverrideTx(
	ctx context.Context, tx *sql.Tx, req channelOverrideRequest, query string, state *channelOverrideWriteState, g mfaenforce.Gate,
) error {
	lock, err := lockDelegatedChannelTx(ctx, tx, req.channelID, req.serverID)
	if err != nil {
		return err
	}
	superseded, err := isSupersededTemporaryChannelGrant(ctx, tx, req.channelID, req.request)
	if err != nil {
		return err
	}
	state.supersededTemporaryGrant = superseded
	if superseded {
		actorMasked, err := h.authorizeDelegatedEntryTx(ctx, tx, req.serverID, req.userID, req.channelID, lock)
		if err != nil {
			return err
		}
		if err := h.decideDelegatedUpsertTx(ctx, tx, req, lock.channelType, actorMasked, g, state); err != nil {
			return err
		}
		if err := writeChannelOverrideTx(ctx, tx, req, query, state); err != nil {
			return err
		}
		return h.recordSupersededTemporaryGrantTx(
			ctx, tx, req.serverID, req.userID, req.channelID, req.request.TargetID, state,
		)
	}
	state.ordinaryRotations, state.ordinaryDeniedByChannel, err = h.FencePostStateLossTx(
		ctx, tx, req.serverID, req.userID, []string{req.channelID}, func() error {
			return h.stripDecideWriteDelegatedUpsertTx(ctx, tx, req, delegatedUpsertInput{
				query: query, lock: lock,
			}, g, state)
		},
	)
	return err
}

// delegatedUpsertInput is what upsertDelegatedChannelOverrideTx hands its
// fenced write: the upsert statement, and what lockDelegatedChannelTx read
// under the channel lock.
type delegatedUpsertInput struct {
	query string
	lock  delegatedChannelLock
}

// stripDecideWriteDelegatedUpsertTx is the delegated upsert's fenced write on
// the ordinary path: the inline bit-62 strip (#452 §7.1), then the entry on
// the stripped state, the decision, then the upsert, which overwrites the
// target's row if the strip changed it.
func (h *Handler) stripDecideWriteDelegatedUpsertTx(
	ctx context.Context, tx *sql.Tx, req channelOverrideRequest, in delegatedUpsertInput,
	g mfaenforce.Gate, state *channelOverrideWriteState,
) error {
	strips, err := stripChannelAdministratorBitsTx(ctx, tx, []string{req.channelID})
	if err != nil {
		return err
	}
	state.administratorStrips = strips
	actorMasked, err := h.authorizeDelegatedEntryTx(ctx, tx, req.serverID, req.userID, req.channelID, in.lock)
	if err != nil {
		return err
	}
	if err := h.decideDelegatedUpsertTx(ctx, tx, req, in.lock.channelType, actorMasked, g, state); err != nil {
		return err
	}
	if err := writeChannelOverrideTx(ctx, tx, req, in.query, state); err != nil {
		return err
	}
	setAdministratorStripFinalValues(state.administratorStrips, state.override.ID,
		Permission(req.request.Allow), Permission(req.request.Deny))
	return nil
}

// decideDelegatedUpsertTx is the delegated upsert's verdicts on the locked
// state (#452 §7.2 transaction steps 5-7): the prior row FOR UPDATE, R1-R7 with
// actorMasked from authorizeDelegatedChannelTx and every target fact read on
// tx, then requireOverrideGate, then Stage B against the type read under the
// channel lock. A refusal returns before any write. Whether the write
// supersedes a move grant is state.supersededTemporaryGrant, the flag that
// picked the caller's branch, read under the same row lock: R4 then counts
// every bit of the proposed row except S, which the any-rank verdict decides.
func (h *Handler) decideDelegatedUpsertTx(
	ctx context.Context, tx *sql.Tx, req channelOverrideRequest, channelType string,
	actorMasked Permission, g mfaenforce.Gate, state *channelOverrideWriteState,
) error {
	prior, err := readChannelOverridePriorBits(ctx, tx, channelOverridePriorBitsLockQuery,
		req.channelID, req.request.TargetType, req.request.TargetID)
	if err != nil {
		return err
	}
	if err := h.decideDelegatedOverride(ctx, tx, delegatedRoleTargetQueryTx, actorMasked, delegatedOverrideWrite{
		serverID: req.serverID, actorID: req.userID, channelID: req.channelID,
		targetType: req.request.TargetType, targetID: req.request.TargetID,
		prior: prior, next: requestedOverrideBits(req.request), supersedesTemporaryGrant: state.supersededTemporaryGrant,
	}); err != nil {
		return err
	}
	state.priorMerged = int64(prior.allow)
	if err := h.delegatedAnyRankChangeTx(ctx, tx, req.serverID, req.userID, anyRankChanged(req.request.Allow, state.priorMerged)); err != nil {
		return err
	}
	if state.gateOutcome, err = h.requireOverrideGate(ctx, tx, g, overrideGateInput{
		priorQuery: channelOverridePriorAllowQuery, parentID: req.channelID, req: req.request,
		actorID: req.userID, confirm: req.confirm,
	}); err != nil {
		return err
	}
	if invalid := invalidOverrideBits(req.request.Allow, req.request.Deny, OverridablePermissionsForChannelType(channelType)); invalid != 0 {
		return errOverrideBitsInvalidForChannelType{invalid: invalid}
	}
	return nil
}

// delegatedAnyRankChangeTx is the delegated paths' any-rank verdict: a
// delegate holds no server-wide authority, so only a change to the merged
// any-rank bits resolves the actor's masked server-scope permissions, on tx,
// never the channel-scope value the delegated check read (RBACD 7), and asks
// requireAnyRankChangeTx.
func (h *Handler) delegatedAnyRankChangeTx(ctx context.Context, tx *sql.Tx, serverID, userID string, changed Permission) error {
	if changed == 0 {
		return nil
	}
	actorPerms, err := h.resolver.ResolveServerPermissionsTx(ctx, tx, serverID, userID)
	if err != nil {
		return err
	}
	return requireAnyRankChangeTx(ctx, tx, serverID, userID, actorPerms, changed)
}

// lockChannelOverrideAuthorityQuery locks the channel and, when it is a voice
// channel, its linked chat, in the one channel lock order (#467, D7, D16):
// every non-chat row first, then the chats, each group in id order. So the
// voice row is locked before its chat. A chat target locks only itself: a
// chat has no chat of its own.
const lockChannelOverrideAuthorityQuery = `
	SELECT id = $1, COALESCE(type, ''), linked_voice_channel_id IS NOT NULL
	FROM channels
	WHERE (id = $1 OR linked_voice_channel_id = $1) AND server_id = $2
	ORDER BY (linked_voice_channel_id IS NOT NULL), id
	FOR UPDATE`

// lockChannelOverrideAuthority locks the channel row, and its linked chat's
// row when it has one, and returns the channel's type and whether the channel
// is itself a linked chat, both read under that lock (#452 D-M11, #467 D7). A
// NULL type reads as "", which maps to C_text. A channel missing from serverID
// is a wrapped sql.ErrNoRows.
func lockChannelOverrideAuthority(ctx context.Context, tx *sql.Tx, channelID, serverID string) (channelType string, linkedChat bool, err error) {
	rows, err := tx.QueryContext(ctx, lockChannelOverrideAuthorityQuery, channelID, serverID)
	if err != nil {
		return "", false, fmt.Errorf("lock channel override authority: %w", err)
	}
	defer rows.Close() //nolint:errcheck // Err() is checked below
	found := false
	for rows.Next() {
		var (
			isTarget, linked bool
			rowType          string
		)
		if err := rows.Scan(&isTarget, &rowType, &linked); err != nil {
			return "", false, fmt.Errorf("scan channel override authority: %w", err)
		}
		if isTarget {
			found, channelType, linkedChat = true, rowType, linked
		}
	}
	if err := rows.Err(); err != nil {
		return "", false, fmt.Errorf("iterate channel override authority: %w", err)
	}
	if !found {
		return "", false, fmt.Errorf("lock channel override authority: %w", sql.ErrNoRows)
	}
	return channelType, linkedChat, nil
}

func isSupersededTemporaryChannelGrant(ctx context.Context, tx *sql.Tx, channelID string, req UpsertOverrideRequest) (bool, error) {
	if req.TargetType != "user" {
		return false, nil
	}
	var temporaryReason string
	err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(temporary_reason, '')
		FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'user' AND target_id = $2 AND is_temporary = true
		FOR UPDATE`, channelID, req.TargetID,
	).Scan(&temporaryReason)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("lock override temporary grant: %w", err)
	}
	return err == nil && temporaryReason == "move_granted", nil
}

func (h *Handler) recordSupersededTemporaryGrantTx(ctx context.Context, tx *sql.Tx, serverID, userID, channelID, targetID string, state *channelOverrideWriteState) error {
	viewers, err := h.resolver.FilterVisibleUserIDsForChannelTx(ctx, tx, serverID, channelID, []string{targetID})
	if err != nil {
		return fmt.Errorf("check superseded temporary grant visibility: %w", err)
	}
	state.targetLostView = len(viewers) == 0
	state.supersessionReady = true
	if !state.targetLostView {
		return nil
	}
	state.rotation, err = keyrotation.RecordKeyRevocationAndPurgeUserTx(
		ctx, tx, h.resolver.CanDistributeChannelKeyTx, channelID,
		"temp_access_revoked", userID, targetID,
	)
	if err != nil {
		return fmt.Errorf("revoke superseded temporary grant access: %w", err)
	}
	// The voice revocation holds the voice row, and lockChannelOverrideAuthority
	// already holds the chat after it (#467, D7, D16).
	state.chatRotation, err = h.resolver.RevokeLinkedChatKeyIfDeniedTx(
		ctx, tx, channelID, "temp_access_revoked", userID, targetID,
	)
	if err != nil {
		return fmt.Errorf("revoke superseded temporary grant linked chat access: %w", err)
	}
	state.revocationReady = true
	return nil
}

// DeleteChannelOverride removes a channel permission override
func (h *Handler) DeleteChannelOverride(c *gin.Context) {
	userID := c.GetString("user_id")
	tokenEpoch := middleware.TokenCredentialEpoch(c)
	channelID := c.Param("id")
	overrideID := c.Param("override_id")

	if _, err := uuid.Parse(channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}
	if _, err := uuid.Parse(overrideID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid override ID"})
		return
	}

	// Verify channel exists and get server ID for permission check
	var serverID string
	var linkedChat bool
	err := h.db.QueryRow(`SELECT server_id, linked_voice_channel_id IS NOT NULL FROM channels WHERE id = $1`, channelID).Scan(&serverID, &linkedChat)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFound})
		return
	}
	if err != nil {
		h.log.Error(errMsgFailedQueryChannel, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteOverride})
		return
	}

	// Check PermManageChannels
	hasPerm, permErr := h.resolver.HasPermission(c.Request.Context(), serverID, userID, "", PermManageChannels)
	if permErr != nil {
		h.log.Error(errMsgFailedCheckPermissions, "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPermissions})
		return
	}
	// #452 §7.2 Delete: without server-scope ManageChannels the delegated
	// pre-check decides, before PrepareCapture and BeginTx (I2).
	if !hasPerm && !h.preCheckDelegatedDelete(c, serverID, userID, channelID, overrideID) {
		return
	}
	// A linked chat has no overrides to delete (#467, D8): refused after the
	// authorization verdict, before the capture; deleteChannelOverrideTx
	// refuses it again under the channel lock.
	if h.refuseLinkedChatOnPool(c, linkedChat) {
		return
	}

	// Delete override
	// Channel scope; nil onlyUserID = the full candidate set.
	var rotations []keyrotation.Rotation
	var deniedByChannel map[string][]string
	var administratorStrips []administratorOverrideStrip
	var deleted deletedChannelOverride
	plan, err := h.withAuthorityCapture(c.Request.Context(), serverID, []string{channelID}, nil,
		func(ctx context.Context, tx *sql.Tx) error {
			if err := credepoch.GuardFamilyTx(ctx, tx, userID, tokenEpoch); err != nil {
				return err
			}
			var mutationErr error
			rotations, deniedByChannel, administratorStrips, mutationErr = h.deleteChannelOverrideTx(ctx, tx, serverID, userID, channelID, overrideID, &deleted)
			return mutationErr
		}, userID,
	)
	if err != nil {
		h.respondChannelOverrideDeleteError(c, serverID, channelID, administratorStrips, err)
		return
	}

	h.CompleteChannelAuthorityMutationWithRotations(c.Request.Context(), serverID, []string{channelID}, plan, rotations, deniedByChannel)
	h.AnnounceChannelPermissionsUpdated(c.Request.Context(), serverID, []string{channelID})

	// Audit log
	if h.audit != nil {
		h.logAudit(c.Request.Context(), serverID, &userID, "channel_override_deleted", "channel", &channelID,
			map[string]interface{}{
				"override_id": overrideID, "target_type": deleted.row.targetType, "target_id": deleted.row.targetID,
				"allow": deleted.row.bits.allow, "deny": deleted.row.bits.deny, "authority": deleted.authority,
			})
	}
	h.logAdministratorStrips(c.Request.Context(), serverID, &userID, StripCauseOverrideDelete, administratorStrips, rotations)

	c.JSON(http.StatusOK, gin.H{"message": "Override deleted"})
}

// preCheckDelegatedDelete is DeleteChannelOverride's delegated pre-check on
// the pool (#452 §7.2 Delete), for an actor the cached check found without
// server-scope bit 3: the bit-30 entry with RS5, the synced 409, then R1-R7
// with next = (0, 0) on the row read by id, unlocked. It returns false after
// writing a refusal. A missing row, like any read it cannot complete, falls
// through to the transaction, which answers 404 after its own entry check.
func (h *Handler) preCheckDelegatedDelete(c *gin.Context, serverID, userID, channelID, overrideID string) bool {
	ctx := c.Request.Context()
	actorMasked, err := h.preCheckDelegatedChannel(ctx, serverID, userID, channelID)
	if err != nil {
		return h.respondDelegatedPreCheck(c, err)
	}
	row, err := readChannelOverrideByID(ctx, h.db, channelOverrideByIDSelect, channelID, overrideID)
	if err != nil {
		return true
	}
	return h.respondDelegatedPreCheck(c, h.decideDelegatedOverride(ctx, h.db, delegatedRoleTargetPreCheckQuery, actorMasked,
		delegatedOverrideWrite{
			serverID: serverID, actorID: userID, channelID: channelID,
			targetType: row.targetType, targetID: row.targetID, prior: row.bits,
		}))
}

// respondChannelOverrideDeleteError maps a DeleteChannelOverride write error
// to its response. A delegated refusal is today's 403, byte for byte (I2); the
// delegated path's RS5 and synced 409 carry their own bodies. The rest is the
// server-manager path's mapping, unchanged.
func (h *Handler) respondChannelOverrideDeleteError(
	c *gin.Context, serverID, channelID string, administratorStrips []administratorOverrideStrip, err error,
) {
	var stepErr *stepup.Error
	var anyRank anyRankRefusal
	switch {
	case h.respondCredentialEpochError(c, err):
	case errors.As(err, &stepErr):
		mfaenforce.WriteError(c, h.log, err, nil)
	case errors.Is(err, errManageChannelsDenied), errors.Is(err, ErrNotMember), errors.Is(err, errDelegatedOverrideRefused):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
	case errors.As(err, &anyRank):
		respondAnyRankRequiresAdministrator(c, anyRank.Invalid)
	case errors.Is(err, errChannelOverrideSynced):
		respondChannelOverrideSynced(c)
	case errors.Is(err, errLinkedVoiceChat):
		respondLinkedVoiceChat(c)
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgOverrideNotFound})
	case errors.Is(err, errTemporaryChannelOverrideManaged):
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTemporaryOverrideManaged})
	default:
		if errors.Is(err, errAmbiguousAuthorityCommit) {
			h.completeAmbiguousCategoryOverrideCommit(c.Request.Context(), serverID, []string{channelID})
			h.logUnconfirmedAdministratorStrips(serverID, StripCauseOverrideDelete, administratorStrips)
		}
		h.logOverrideWriteFailure("Failed to delete override", err, serverID, channelID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteOverride})
	}
}

// GetMyChannelPermissions returns the effective permissions bitfield for the authenticated user in a channel
func (h *Handler) GetMyChannelPermissions(c *gin.Context) {
	userID := c.GetString("user_id")
	channelID := c.Param("id")

	if _, err := uuid.Parse(channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}

	// Get server ID
	var serverID string
	err := h.db.QueryRow(`SELECT server_id FROM channels WHERE id = $1`, channelID).Scan(&serverID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFound})
		return
	}
	if err != nil {
		h.log.Error(errMsgFailedQueryChannel, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchPermissions})
		return
	}

	perms, err := h.resolver.GetEffectivePermissions(c.Request.Context(), serverID, userID, channelID)
	if err != nil {
		h.log.Error("Failed to get channel permissions", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchPermissions})
		return
	}

	// #3406: a decimal string, like every RBAC bitfield on the wire; a
	// float64 reader loses the low bits once bit 62 is set. The capability
	// flag rides here too (#452 PR 2): a bit-3-only holder gets 403 on the
	// overrides GET and learns it from this route.
	c.JSON(http.StatusOK, gin.H{
		"permissions":  strconv.FormatInt(int64(perms), 10),
		"capabilities": channelScopedManagementCapability(),
	})
}

// ─────────────────────────────────────────────────────────────────────────────
// Category Permission Overrides (SBAC for channel groups / categories)
// ─────────────────────────────────────────────────────────────────────────────

// CategoryOverride represents a permission override for a category (channel group)
type CategoryOverride struct {
	ID         string `json:"id"`
	CategoryID string `json:"category_id"`
	TargetType string `json:"target_type"` // "user" or "role"
	TargetID   string `json:"target_id"`
	Allow      int64  `json:"allow,string"` // #3406: decimal string on the wire (bit 62 exceeds 2^53)
	Deny       int64  `json:"deny,string"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

// getCategoryServerID looks up the server_id for a category (channel_groups row)
func (h *Handler) getCategoryServerID(categoryID string) (string, error) {
	var serverID string
	err := h.db.QueryRow(`SELECT server_id FROM channel_groups WHERE id = $1`, categoryID).Scan(&serverID)
	return serverID, err
}

const categoryOverrideUpsertQuery = `
	INSERT INTO category_permission_overrides (id, category_id, target_type, target_id, allow, deny, inactive_any_rank)
	SELECT $1::uuid, $2::uuid, $3::varchar, $4::uuid, $5::bigint, $6::bigint, $8::bigint
	WHERE $3::varchar <> 'role' OR EXISTS (
		SELECT 1 FROM roles WHERE id = $4::uuid AND server_id = $7::uuid
	)
	ON CONFLICT (category_id, target_type, target_id) DO UPDATE
	SET allow = EXCLUDED.allow, deny = EXCLUDED.deny, inactive_any_rank = EXCLUDED.inactive_any_rank, updated_at = NOW()
	RETURNING id, created_at, updated_at, (xmax = 0) AS is_insert
`

type categoryOverrideWriteState struct {
	override        CategoryOverride
	isInsert        bool
	rotations       []keyrotation.Rotation
	deniedByChannel map[string][]string
	// administratorStrips are the synced children's bit-62 rows the copy
	// deleted (#452 §7.1, Phase 4 M4), for the post-commit audit.
	administratorStrips []administratorOverrideStrip
	// gateOutcome is what the dangerous-action gate decided on the attempt
	// that reached write, for settleRoleGate after the commit.
	gateOutcome mfaenforce.Outcome
	// priorMerged is the stored row's merged allow, 0 when
	// there was none, for the audit's old_allow.
	priorMerged int64
}

type categoryAuthorityRequest struct {
	serverID        string
	categoryID      string
	userID          string
	credentialEpoch string
	// administratorStrips, when set, receives the legacy bit-62 rows the
	// category-delete cascade stripped (#452 §7.1) for the post-commit audit.
	administratorStrips *[]administratorOverrideStrip
}

func newCategoryOverrideWriteState(categoryID string, req UpsertOverrideRequest) categoryOverrideWriteState {
	return categoryOverrideWriteState{override: CategoryOverride{
		ID:         uuid.New().String(),
		CategoryID: categoryID,
		TargetType: req.TargetType,
		TargetID:   req.TargetID,
		Allow:      req.Allow,
		Deny:       req.Deny,
	}}
}

// upsertCategoryOverrideWithAuthority runs the category upsert in the
// synced-category wrapper. The gate lives inside write (I-RETRY): the
// wrapper's retry sentinel returns before write runs, so a forced retry
// reaches the gate once, on the attempt that writes.
func (h *Handler) upsertCategoryOverrideWithAuthority(
	ctx context.Context,
	authority categoryAuthorityRequest,
	req UpsertOverrideRequest,
	confirm roleGateConfirm,
	state *categoryOverrideWriteState,
) (PresenceRecheckPlan, []string, error) {
	return h.withStableSyncedCategoryAuthority(ctx, authority.serverID, authority.categoryID,
		func(ctx context.Context, tx *sql.Tx, lockedChannelIDs []string) error {
			return h.upsertCategoryOverrideTx(ctx, tx, authority, req, confirm, lockedChannelIDs, state)
		}, authority.userID,
	)
}

// upsertCategoryOverrideTx is the category upsert's write: the gate and the
// route's verdicts (authorizeOverrideUpsertTx), the temporary-grant check,
// then the prior allow, the sync copy's conferral on the locked children, and
// one Require over both, all before the first write. A refusal therefore
// writes neither the category row nor any child row.
func (h *Handler) upsertCategoryOverrideTx(
	ctx context.Context,
	tx *sql.Tx,
	authority categoryAuthorityRequest,
	req UpsertOverrideRequest,
	confirm roleGateConfirm,
	lockedChannelIDs []string,
	state *categoryOverrideWriteState,
) error {
	// A retried attempt never carries the strips of a rolled-back one.
	state.administratorStrips = nil
	g, actorPerms, err := h.authorizeOverrideUpsertTx(ctx, tx, authority.serverID, authority.userID, authority.credentialEpoch, req.Allow, confirm)
	if err != nil {
		return err
	}
	conflict, err := hasTemporaryMoveGrantForChannelsTx(ctx, tx, lockedChannelIDs, "", "")
	if err != nil {
		return err
	}
	if conflict {
		return errTemporaryChannelOverrideManaged
	}
	// The any-rank verdict on the stored row, before the gate.
	prior, err := readOverridePriorRowTx(ctx, tx, categoryOverridePriorRowQuery, authority.categoryID, req.TargetType, req.TargetID)
	if err != nil {
		return err
	}
	state.priorMerged = mergeAnyRank(prior.allow, prior.inactive)
	if err := overrideAnyRankVerdict(req.Allow, state.priorMerged, authority.userID == g.OwnerID, actorPerms); err != nil {
		return err
	}
	if state.gateOutcome, err = h.requireOverrideGate(ctx, tx, g, overrideGateInput{
		priorQuery: categoryOverridePriorAllowQuery, parentID: authority.categoryID, req: req,
		actorID: authority.userID, confirm: confirm, syncedChildIDs: lockedChannelIDs,
	}); err != nil {
		return err
	}
	state.rotations, state.deniedByChannel, err = h.FencePostStateLossTx(
		ctx, tx, authority.serverID, authority.userID, lockedChannelIDs,
		func() error {
			return upsertCategoryOverrideRow(ctx, tx, authority.serverID, authority.categoryID, req, lockedChannelIDs, state)
		},
	)
	return err
}

func upsertCategoryOverrideRow(
	ctx context.Context,
	tx *sql.Tx,
	serverID, categoryID string,
	req UpsertOverrideRequest,
	lockedChannelIDs []string,
	state *categoryOverrideWriteState,
) error {
	live, inactive := splitAnyRank(req.Allow)
	if err := validateOverrideTargetTx(ctx, tx, serverID, req.TargetType, req.TargetID); err != nil {
		return err
	}
	if err := EnsureCategoryOverrideCapacityTx(ctx, tx, categoryID, req.TargetType, req.TargetID); err != nil {
		return err
	}
	if err := checkCategoryPropagationTx(ctx, tx, categoryID, lockedChannelIDs); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, categoryOverrideUpsertQuery,
		state.override.ID, categoryID, req.TargetType, req.TargetID, live, req.Deny, serverID, inactive,
	).Scan(&state.override.ID, &state.override.CreatedAt, &state.override.UpdatedAt, &state.isInsert); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errForeignRoleTarget
		}
		return fmt.Errorf("upsert category override: %w", err)
	}
	var err error
	state.administratorStrips, err = replaceCategoryOverridesForChannelsTx(ctx, tx, categoryID, lockedChannelIDs)
	return err
}

func (h *Handler) respondCategoryOverrideWriteError(
	c *gin.Context,
	err error,
	serverID string,
	channelIDs []string,
	administratorStrips []administratorOverrideStrip,
) {
	var anyRank anyRankRefusal
	switch {
	case isRoleGateError(err):
		// First: a gate or RS5 refusal carries its own status and body (#3454 §7).
		mfaenforce.WriteError(c, h.log, err, nil)
	case errors.Is(err, credepoch.ErrEpochMismatch), errors.Is(err, credepoch.ErrBlocked):
		c.JSON(http.StatusUnauthorized, gin.H{"error": errMsgAuthenticationRequired})
	case errors.Is(err, errManageChannelsDenied), errors.Is(err, ErrNotMember):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
	case errors.Is(err, errEscalationDenied):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgCannotGrantPerms})
	case errors.As(err, &anyRank):
		respondAnyRankRequiresAdministrator(c, anyRank.Invalid)
	case errors.Is(err, ErrOverrideTargetLimit):
		collection.LimitError(c, "category_overrides", OverrideTargetLimit)
	case errors.Is(err, errInvalidOverrideTarget):
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidTarget})
	case errors.Is(err, errForeignRoleTarget):
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgForeignRoleTarget})
	default:
		if errors.Is(err, errAmbiguousAuthorityCommit) {
			h.logUnconfirmedAdministratorStrips(serverID, StripCauseCategoryOverrideUpsert, administratorStrips)
		}
		h.respondCategoryOverrideMutationError(c, err, serverID, channelIDs, "Failed to upsert category override", errMsgFailedSaveOverride)
	}
}

// respondCategoryOverrideMutationError is the shared tail of the category
// override upsert and delete error mappings: the three 409 conflicts, then
// fail-closed recovery of an ambiguous commit, a log line and a 500.
func (h *Handler) respondCategoryOverrideMutationError(c *gin.Context, err error, serverID string, channelIDs []string, logMsg, body string) {
	switch {
	case errors.Is(err, errTemporaryChannelOverrideManaged):
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTemporaryOverrideManaged})
	case errors.Is(err, errCategorySyncSetChanged):
		c.JSON(http.StatusConflict, gin.H{"error": errMsgCategorySyncRetry})
	case errors.Is(err, ErrChannelAuthorityChannelLimit):
		c.JSON(http.StatusConflict, gin.H{"error": errMsgChannelKeyCleanupLimit})
	default:
		if errors.Is(err, errAmbiguousAuthorityCommit) {
			h.completeAmbiguousCategoryOverrideCommit(c.Request.Context(), serverID, channelIDs)
		}
		h.log.Error(logMsg, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": body})
	}
}

func (h *Handler) revalidateChannelSubscribers(serverID, channelID string) {
	serverUUID, serverErr := uuid.Parse(serverID)
	channelUUID, channelErr := uuid.Parse(channelID)
	if h.hub == nil || serverErr != nil || channelErr != nil {
		return
	}
	h.hub.RevalidateChannelSubscriptions(serverUUID, channelUUID)
}

// completeSupersededTemporaryGrant delivers effects only after the permanent
// override, key revocation, and user-key purge committed together. A non-nil
// chatRotation is the linked chat's revocation from the same transaction
// (#467, L8): the chat gets the same effects as the voice channel.
func (h *Handler) completeSupersededTemporaryGrant(
	ctx context.Context,
	serverID, channelID, userID string,
	plan PresenceRecheckPlan,
	rotation, chatRotation *keyrotation.Rotation,
) {
	safeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := h.resolver.PublishPermissionInputChange(safeCtx, ServerPermissionChange(serverID)); err != nil {
		h.log.Error("superseded temporary grant cache invalidate", "error", err, "server_id", serverID, "channel_id", channelID)
	}
	h.recheckVoiceChannel(serverID, channelID)
	h.presenceExecute(plan)
	h.revalidateChannelSubscribers(serverID, channelID)
	revokedChannelIDs := []string{channelID}
	rotations := make([]keyrotation.Rotation, 0, 2)
	if rotation != nil {
		rotations = append(rotations, *rotation)
	}
	if chatRotation != nil {
		h.revalidateChannelSubscribers(serverID, chatRotation.ChannelID)
		revokedChannelIDs = append(revokedChannelIDs, chatRotation.ChannelID)
		rotations = append(rotations, *chatRotation)
	}
	if len(rotations) > 0 {
		rotator := keyrotation.NewContextRotator(
			h.db, h.log, h.resolver.CanDistributeChannelKeyTx,
			websocket.KeyRevocationContextBroadcaster(h.hub),
		)
		for _, committed := range rotations {
			if err := rotator.BroadcastContext(safeCtx, committed); err != nil {
				h.log.Error("superseded temporary grant key revocation delivery failed", "failure_class", "key_revocation_delivery")
			}
		}
	}
	if h.hub == nil {
		return
	}
	userUUID, err := uuid.Parse(userID)
	if err != nil {
		h.log.Error("invalid superseded temporary grant user", "error", err, "user_id", userID)
		return
	}
	for _, revokedChannelID := range revokedChannelIDs {
		if !h.hub.BroadcastToUserContext(safeCtx, userUUID, websocket.OutgoingMessage{
			Type: "channel_access_revoked",
			Data: map[string]interface{}{
				"channel_id": revokedChannelID,
				"server_id":  serverID,
				"reason":     "temp_access_revoked",
			},
		}) {
			h.log.Error("superseded temporary grant directed delivery failed", "failure_class", "channel_access_revoked_delivery")
		}
	}
}

// completeAmbiguousSupersededTemporaryGrant runs only idempotent fail-closed
// effects: the transaction may have committed, but its local rotation must not
// be announced until a durable delivery rail exists. The linked chat's key may
// have been revoked too (#467, L8), so its subscribers are rechecked as well.
func (h *Handler) completeAmbiguousSupersededTemporaryGrant(ctx context.Context, serverID, channelID string) {
	safeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := h.resolver.PublishPermissionInputChange(safeCtx, ServerPermissionChange(serverID)); err != nil {
		h.log.Error("ambiguous superseded temporary grant cache invalidate", "error", err, "server_id", serverID, "channel_id", channelID)
	}
	h.recheckVoiceChannel(serverID, channelID)
	h.revalidateChannelSubscribers(serverID, channelID)
	h.revalidateLinkedChatSubscribers(safeCtx, serverID, []string{channelID})
}

func (h *Handler) revalidateServerSubscribers(serverID string) {
	serverUUID, err := uuid.Parse(serverID)
	if h.hub == nil || err != nil {
		return
	}
	h.hub.RevalidateServerSubscriptions(serverUUID)
}

// authorizeCategoryOverrideRead is the authority to read a category's
// overrides, shared by ListCategoryOverrides and GetCategoryOverrideEffective:
// server-scope Manage Channels only. On refusal it writes the 403 or 500 and
// returns false.
func (h *Handler) authorizeCategoryOverrideRead(c *gin.Context, serverID, userID string) bool {
	hasPerm, permErr := h.resolver.HasPermission(c.Request.Context(), serverID, userID, "", PermManageChannels)
	if permErr != nil {
		h.log.Error(errMsgFailedCheckPermissions, "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPermissions})
		return false
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
		return false
	}
	return true
}

// ListCategoryOverrides returns all permission overrides for a category
func (h *Handler) ListCategoryOverrides(c *gin.Context) {
	userID := c.GetString("user_id")
	categoryID := c.Param("id")

	if _, err := uuid.Parse(categoryID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidCategoryID})
		return
	}

	serverID, err := h.getCategoryServerID(categoryID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgCategoryNotFound})
		return
	}
	if err != nil {
		h.log.Error(errMsgFailedQueryCategory, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
		return
	}

	if !h.authorizeCategoryOverrideRead(c, serverID, userID) {
		return
	}

	// allow on the wire is the flag state, the two columns merged
	if h.serveCategoryOverridePage(c, serverID, categoryID, userID) {
		return
	}
	// (D-P31).
	query := `
		SELECT id, category_id, target_type, target_id, allow, inactive_any_rank, deny, created_at, updated_at
		FROM category_permission_overrides
		WHERE category_id = $1
		ORDER BY target_type, created_at
	`

	rows, err := h.db.Query(query, categoryID)
	if err != nil {
		h.log.Error("Failed to query category overrides", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
		return
	}
	defer rows.Close() //nolint:errcheck

	overrides := []CategoryOverride{}
	for rows.Next() {
		var override CategoryOverride
		var inactive int64
		if err := rows.Scan(
			&override.ID, &override.CategoryID, &override.TargetType, &override.TargetID,
			&override.Allow, &inactive, &override.Deny, &override.CreatedAt, &override.UpdatedAt,
		); err != nil {
			// A skipped row would answer 200 without it, hiding its stored
			// any-rank flag from a client that re-saves the list (D-P31).
			h.log.Error("Failed to scan category override", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
			return
		}
		override.Allow = mergeAnyRank(override.Allow, inactive)
		overrides = append(overrides, override)
	}

	if err := rows.Err(); err != nil {
		h.log.Error("Failed to iterate category overrides", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
		return
	}

	// #452 PR 2: a category override may hold the union C, the set the
	// category upsert accepts, and the per-type map shows which bits reach
	// which child types (D-M11).
	c.JSON(http.StatusOK, gin.H{
		"overrides":                       overrides,
		"overridable_permissions":         overridablePermissionsWire(ChannelOverridablePermissions),
		"overridable_permissions_by_type": overridablePermissionsByType(),
		"capabilities":                    overrideListCapabilities(),
	})
}

// UpsertCategoryOverride creates or updates a category permission override.
// When a category override changes, synced child channels are updated automatically.
func (h *Handler) UpsertCategoryOverride(c *gin.Context) {
	userID := c.GetString("user_id")
	tokenEpoch := middleware.TokenCredentialEpoch(c)
	categoryID := c.Param("id")

	if _, err := uuid.Parse(categoryID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidCategoryID})
		return
	}

	var req UpsertOverrideRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return
	}
	// Stage A (#452): a category accepts the union C, checked before any
	// database read. There is no stage B for a category.
	if !rejectInvalidOverrideBits(c, req, ChannelOverridablePermissions) {
		return
	}
	// A sub-permission cannot be denied, also before any read.
	if !rejectOverrideSubPermissionDeny(c, req) {
		return
	}

	serverID, err := h.getCategoryServerID(categoryID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgCategoryNotFound})
		return
	}
	if err != nil {
		h.log.Error(errMsgFailedQueryCategory, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedSaveOverride})
		return
	}

	if !h.authorizeOverrideUpsert(c, serverID, userID, req, nil) {
		return
	}
	// overrides.category_upsert is always fresh (D-2): the charge reads no
	// grace. It runs once per request, outside the wrapper's retry loop.
	confirm, ok := h.chargeRoleGate(c, serverID, userID, stepup.PurposeCategoryOverrideUpsert, req.MFACode)
	if !ok {
		return
	}

	state := newCategoryOverrideWriteState(categoryID, req)
	authority := categoryAuthorityRequest{
		serverID:        serverID,
		categoryID:      categoryID,
		userID:          userID,
		credentialEpoch: tokenEpoch,
	}
	plan, channelIDs, err := h.upsertCategoryOverrideWithAuthority(
		c.Request.Context(), authority, req, confirm, &state,
	)
	if err != nil {
		h.refundRoleGateIfBusy(c.Request.Context(), err, confirm) // the transaction has ended
		h.respondCategoryOverrideWriteError(c, err, serverID, channelIDs, state.administratorStrips)
		return
	}
	h.settleRoleGate(c.Request.Context(), state.gateOutcome, confirm, userID)
	h.CompleteChannelAuthorityMutationWithRotations(c.Request.Context(), serverID, channelIDs, plan, state.rotations, state.deniedByChannel)
	h.AnnounceChannelPermissionsUpdated(c.Request.Context(), serverID, channelIDs)

	// Audit log — xmax=0 means INSERT (new row), otherwise UPDATE (conflict)
	if h.audit != nil {
		action := "category_override_updated"
		if state.isInsert {
			action = "category_override_created"
		}
		catID := categoryID
		h.logAudit(c.Request.Context(), serverID, &userID, action, "category", &catID,
			map[string]interface{}{
				"target_type": req.TargetType,
				"target_id":   req.TargetID,
				"allow":       Permission(req.Allow),
				"deny":        Permission(req.Deny),
				// Merged values: old_allow is the stored row's.
				"old_allow": Permission(state.priorMerged),
			})
	}
	h.logAdministratorStrips(c.Request.Context(), serverID, &userID, StripCauseCategoryOverrideUpsert, state.administratorStrips, state.rotations)

	c.JSON(http.StatusOK, gin.H{"override": state.override})
}

// DeleteCategoryOverride removes a category permission override
func (h *Handler) DeleteCategoryOverride(c *gin.Context) {
	userID := c.GetString("user_id")
	tokenEpoch := middleware.TokenCredentialEpoch(c)
	categoryID := c.Param("id")
	overrideID := c.Param("override_id")

	if _, err := uuid.Parse(categoryID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidCategoryID})
		return
	}
	if _, err := uuid.Parse(overrideID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid override ID"})
		return
	}

	serverID, err := h.getCategoryServerID(categoryID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgCategoryNotFound})
		return
	}
	if err != nil {
		h.log.Error(errMsgFailedQueryCategory, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteOverride})
		return
	}

	hasPerm, permErr := h.resolver.HasPermission(c.Request.Context(), serverID, userID, "", PermManageChannels)
	if permErr != nil {
		h.log.Error(errMsgFailedCheckPermissions, "error", permErr)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPermissions})
		return
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
		return
	}

	// Get the override details before deleting (needed for cascade cleanup)
	var targetType, targetID string
	err = h.db.QueryRow(
		`SELECT target_type, target_id FROM category_permission_overrides WHERE id = $1 AND category_id = $2`,
		overrideID, categoryID,
	).Scan(&targetType, &targetID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgOverrideNotFound})
		return
	}
	if err != nil {
		h.log.Error("Failed to query override", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedDeleteOverride})
		return
	}

	// Delete the override and its mirrored child rows under one capture.
	// The error body is byte-identical to the query path above — a #1794
	// disclosure invariant, not a style choice.
	var rotations []keyrotation.Rotation
	var deniedByChannel map[string][]string
	var administratorStrips []administratorOverrideStrip
	authority := categoryAuthorityRequest{
		serverID:        serverID,
		categoryID:      categoryID,
		userID:          userID,
		credentialEpoch: tokenEpoch,
		// Collects the cascade's inline bit-62 strips for the audit below.
		administratorStrips: &administratorStrips,
	}
	plan, channelIDs, err := h.deleteCategoryOverrideWithCapture(
		c.Request.Context(), authority, overrideID, targetType, targetID,
		&rotations, &deniedByChannel,
	)
	if err != nil {
		if errors.Is(err, errAmbiguousAuthorityCommit) {
			h.logUnconfirmedAdministratorStrips(serverID, StripCauseCategoryOverrideDelete, administratorStrips)
		}
		h.respondCategoryOverrideDeleteError(c, err, serverID, channelIDs)
		return
	}

	h.CompleteChannelAuthorityMutationWithRotations(c.Request.Context(), serverID, channelIDs, plan, rotations, deniedByChannel)
	h.AnnounceChannelPermissionsUpdated(c.Request.Context(), serverID, channelIDs)

	// Audit log
	if h.audit != nil {
		catID := categoryID
		h.logAudit(c.Request.Context(), serverID, &userID, "category_override_deleted", "category", &catID,
			map[string]interface{}{"override_id": overrideID})
	}
	h.logAdministratorStrips(c.Request.Context(), serverID, &userID, StripCauseCategoryOverrideDelete, administratorStrips, rotations)

	c.JSON(http.StatusOK, gin.H{"message": "Override deleted"})
}

// respondCategoryOverrideDeleteError maps a deleteCategoryOverrideWithCapture
// error to its response. The 500 body matches the pre-delete query failure in
// DeleteCategoryOverride byte for byte (#1794).
func (h *Handler) respondCategoryOverrideDeleteError(c *gin.Context, err error, serverID string, channelIDs []string) {
	if h.respondCredentialEpochError(c, err) {
		return
	}
	var anyRank anyRankRefusal
	switch {
	case errors.Is(err, errManageChannelsDenied), errors.Is(err, ErrNotMember):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
	case errors.As(err, &anyRank):
		respondAnyRankRequiresAdministrator(c, anyRank.Invalid)
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgOverrideNotFound})
	default:
		h.respondCategoryOverrideMutationError(c, err, serverID, channelIDs, "Failed to delete category override", errMsgFailedDeleteOverride)
	}
}

// deleteChannelOverrideTx strips the channel's legacy bit-62 rows first,
// inside the fenced write (#452 §7.1 inline strip): deleting a user row that
// holds a bit-62 deny would otherwise unmask a surviving bit-62 role allow.
// The stripped rows are returned for the post-commit audit. Before the fenced
// write, a row carrying a flag takes the any-rank verdict.
func (h *Handler) deleteChannelOverrideTx(
	ctx context.Context,
	tx *sql.Tx,
	serverID, userID, channelID, overrideID string,
	deleted *deletedChannelOverride,
) ([]keyrotation.Rotation, map[string][]string, []administratorOverrideStrip, error) {
	actorPerms, err := h.resolveManageChannelsTx(ctx, tx, serverID, userID)
	if errors.Is(err, errManageChannelsDenied) {
		// #452 §7.2: no server-scope bit 3 on tx, so the delegated path decides.
		return h.deleteDelegatedChannelOverrideTx(ctx, tx, serverID, userID, channelID, overrideID, deleted)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	_, linkedChat, err := lockChannelOverrideAuthority(ctx, tx, channelID, serverID)
	if err != nil {
		return nil, nil, nil, err
	}
	// The linked-chat refusal, authoritative (#467, D8): after the
	// authorization verdicts, before any write.
	if linkedChat {
		return nil, nil, nil, errLinkedVoiceChat
	}
	row, err := rejectTemporaryChannelOverrideDelete(ctx, tx, channelID, overrideID)
	if err != nil {
		return nil, nil, nil, err
	}
	// D-P26: deleting the row clears its flags, read merged
	// under the row lock, after the move-grant 409.
	if err := requireAnyRankChangeTx(ctx, tx, serverID, userID, actorPerms, row.bits.allow&AnyRankPermissions); err != nil {
		return nil, nil, nil, err
	}
	*deleted = deletedChannelOverride{row: row, authority: AuthorityServer}
	var administratorStrips []administratorOverrideStrip
	rotations, deniedByChannel, err := h.FencePostStateLossTx(ctx, tx, serverID, userID, []string{channelID}, func() error {
		strips, err := stripChannelAdministratorBitsTx(ctx, tx, []string{channelID})
		if err != nil {
			return err
		}
		administratorStrips = strips
		return deleteChannelOverrideRowTx(ctx, tx, channelID, overrideID, administratorStrips)
	})
	return rotations, deniedByChannel, administratorStrips, err
}

// deleteDelegatedChannelOverrideTx is the delegated delete's write (#452 §7.2
// Delete), reached when deleteChannelOverrideTx found no server-scope bit 3
// on tx. It locks the channel (lockDelegatedChannelTx). Then, inside
// FencePostStateLossTx, the legacy bit-62 strip runs first, so the entry
// resolve, the bit-30 check (403, RS5 on tx), R4 and the row the decision
// reads are all the state the delete applies to, and the key revocation for
// any VIEW the strip removes is recorded (I3); then authorizeDelegatedEntryTx
// and the synced 409; then decideDelegatedDeleteTx; then the delete. A refusal
// returns from the fenced write before the DELETE, and the transaction rolls
// the strip back with it.
func (h *Handler) deleteDelegatedChannelOverrideTx(
	ctx context.Context, tx *sql.Tx, serverID, userID, channelID, overrideID string, deleted *deletedChannelOverride,
) ([]keyrotation.Rotation, map[string][]string, []administratorOverrideStrip, error) {
	lock, err := lockDelegatedChannelTx(ctx, tx, channelID, serverID)
	if err != nil {
		return nil, nil, nil, err
	}
	var administratorStrips []administratorOverrideStrip
	rotations, deniedByChannel, err := h.FencePostStateLossTx(ctx, tx, serverID, userID, []string{channelID}, func() error {
		strips, err := stripChannelAdministratorBitsTx(ctx, tx, []string{channelID})
		if err != nil {
			return err
		}
		administratorStrips = strips
		actorMasked, err := h.authorizeDelegatedEntryTx(ctx, tx, serverID, userID, channelID, lock)
		if err != nil {
			return err
		}
		decided, err := h.decideDelegatedDeleteTx(ctx, tx, serverID, userID, channelID, overrideID, actorMasked)
		*deleted = decided
		if err != nil {
			return err
		}
		return deleteChannelOverrideRowTx(ctx, tx, channelID, overrideID, administratorStrips)
	})
	return rotations, deniedByChannel, administratorStrips, err
}

// decideDelegatedDeleteTx is the delegated delete's verdicts on the locked row,
// after the entry check (403/RS5) and the synced 409: a missing row (404), then
// R1-R7 with next = (0, 0) (403), then the temporary move grant (409), then
// the any-rank verdict on the row's merged flags (D-P26; review
// finding B4), which R4 leaves to it. rejectTemporaryChannelOverrideDelete
// reads the row by id FOR UPDATE; a missing row has no target to decide on and
// returns sql.ErrNoRows. The target and the prior bits come from that locked
// row, never from the request.
func (h *Handler) decideDelegatedDeleteTx(
	ctx context.Context, tx *sql.Tx, serverID, userID, channelID, overrideID string, actorMasked Permission,
) (deletedChannelOverride, error) {
	row, err := rejectTemporaryChannelOverrideDelete(ctx, tx, channelID, overrideID)
	if err != nil && !errors.Is(err, errTemporaryChannelOverrideManaged) {
		return deletedChannelOverride{}, err
	}
	deleted := deletedChannelOverride{row: row, authority: AuthorityChannelDelegate}
	if decideErr := h.decideDelegatedOverride(ctx, tx, delegatedRoleTargetQueryTx, actorMasked, delegatedOverrideWrite{
		serverID: serverID, actorID: userID, channelID: channelID,
		targetType: row.targetType, targetID: row.targetID, prior: row.bits,
	}); decideErr != nil {
		return deleted, decideErr
	}
	if err != nil {
		return deleted, err
	}
	return deleted, h.delegatedAnyRankChangeTx(ctx, tx, serverID, userID, row.bits.allow&AnyRankPermissions)
}

// deleteChannelOverrideRowTx is the delete's DML on both paths: the row by id,
// sql.ErrNoRows when it is gone, then the strip audit marks it deleted.
func deleteChannelOverrideRowTx(
	ctx context.Context, tx *sql.Tx, channelID, overrideID string, administratorStrips []administratorOverrideStrip,
) error {
	result, err := tx.ExecContext(ctx,
		`DELETE FROM channel_permission_overrides WHERE id = $1 AND channel_id = $2`, overrideID, channelID,
	)
	if err != nil {
		return err
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rowsAffected == 0 {
		return sql.ErrNoRows
	}
	// The route accepts any uuid spelling; the strip holds the canonical id.
	deletedID, err := uuid.Parse(overrideID)
	if err != nil {
		return fmt.Errorf("parse deleted channel override id: %w", err)
	}
	markAdministratorStripsDeleted(administratorStrips, func(s administratorOverrideStrip) bool {
		return s.overrideID == deletedID.String()
	})
	return nil
}

// storedChannelOverride is a channel override row read by id: its target and
// bits, and its temporary-grant marker.
type storedChannelOverride struct {
	channelOverrideRow
	isTemporary     bool
	temporaryReason string
}

// deletedChannelOverride is what DeleteChannelOverride's audit row records:
// the row as read under lock before the delete, and the path that allowed it.
type deletedChannelOverride struct {
	row       storedChannelOverride
	authority string
}

const (
	// channelOverrideByIDSelect reads one row by id, unlocked on the delegated
	// delete's pre-check. Its allow is the merged value, inactive_any_rank
	// included, so every reader sees the row's flags: R1-R7 on
	// both delegated paths and the any-rank verdict on both delete paths.
	channelOverrideByIDSelect = `
		SELECT target_type, target_id, allow | inactive_any_rank, deny, is_temporary, COALESCE(temporary_reason, '')
		FROM channel_permission_overrides WHERE id = $1 AND channel_id = $2`
	// channelOverrideByIDLockQuery is the same read FOR UPDATE, the lock
	// rejectTemporaryChannelOverrideDelete has always taken.
	channelOverrideByIDLockQuery = channelOverrideByIDSelect + `
		FOR UPDATE`
)

func readChannelOverrideByID(ctx context.Context, q rowQuerier, query, channelID, overrideID string) (storedChannelOverride, error) {
	var row storedChannelOverride
	var allow, deny int64
	if err := q.QueryRowContext(ctx, query, overrideID, channelID).Scan(
		&row.targetType, &row.targetID, &allow, &deny, &row.isTemporary, &row.temporaryReason,
	); err != nil {
		return storedChannelOverride{}, err
	}
	row.bits = overrideBits{allow: Permission(allow), deny: Permission(deny)}
	return row, nil
}

// rejectTemporaryChannelOverrideDelete locks the row a delete removes FOR
// UPDATE and returns it, with errTemporaryChannelOverrideManaged when it is a
// lifecycle-owned temporary move grant. It also reads the row's target, merged
// allow and deny (#452 §7.2 Delete), so the delegated path decides R1-R7 on
// the locked row, and both paths take the any-rank verdict on its flags.
func rejectTemporaryChannelOverrideDelete(ctx context.Context, tx *sql.Tx, channelID, overrideID string) (storedChannelOverride, error) {
	row, err := readChannelOverrideByID(ctx, tx, channelOverrideByIDLockQuery, channelID, overrideID)
	if err != nil {
		return row, err
	}
	if row.targetType == "user" && row.isTemporary && row.temporaryReason == "move_granted" {
		return row, errTemporaryChannelOverrideManaged
	}
	return row, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Category ↔ Channel Permission Sync
// ─────────────────────────────────────────────────────────────────────────────

type channelSyncRequest struct {
	userID          string
	credentialEpoch string
	channelID       string
	serverID        string
	categoryID      *string
	isVoice         bool
	syncPermissions bool
	// administratorStrips, when set, receives the bit-62 rows an enable's copy
	// deleted (#452 §7.1, Phase 4 M4) for the post-commit audit.
	administratorStrips *[]administratorOverrideStrip
}

func (h *Handler) loadAuthorizedChannelSyncRequest(c *gin.Context) (channelSyncRequest, bool) {
	req := channelSyncRequest{userID: c.GetString("user_id"), credentialEpoch: middleware.TokenCredentialEpoch(c), channelID: c.Param("id")}
	if _, err := uuid.Parse(req.channelID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return channelSyncRequest{}, false
	}
	var body struct {
		SyncPermissions bool `json:"sync_permissions"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody})
		return channelSyncRequest{}, false
	}
	req.syncPermissions = body.SyncPermissions
	serverID, categoryID, isVoice, linkedChat, err := h.getChannelSyncInfo(req.channelID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": errMsgChannelNotFound})
		return channelSyncRequest{}, false
	}
	if err != nil {
		h.log.Error(errMsgFailedQueryChannel, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateSync})
		return channelSyncRequest{}, false
	}
	if req.syncPermissions && (categoryID == nil || *categoryID == "") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Channel is not in a category"})
		return channelSyncRequest{}, false
	}
	hasPerm, err := h.resolver.HasPermission(c.Request.Context(), serverID, req.userID, "", PermManageChannels)
	if err != nil {
		h.log.Error(errMsgFailedCheckPermissions, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPermissions})
		return channelSyncRequest{}, false
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
		return channelSyncRequest{}, false
	}
	// A linked chat is never synced to a category (#467, D8): enabling it is
	// refused after the authorization verdict, before the capture;
	// enableChannelPermissionSyncTx refuses it again under the channel lock.
	// Disabling writes no authority and stays allowed.
	if req.syncPermissions && h.refuseLinkedChatOnPool(c, linkedChat) {
		return channelSyncRequest{}, false
	}
	req.serverID, req.categoryID, req.isVoice = serverID, categoryID, isVoice
	return req, true
}

func (h *Handler) applyChannelPermissionSync(
	ctx context.Context,
	req channelSyncRequest,
) (PresenceRecheckPlan, []keyrotation.Rotation, map[string][]string, error) {
	if req.syncPermissions {
		return h.enableChannelPermissionSync(ctx, req)
	}
	plan, err := h.disableChannelPermissionSync(ctx, req.serverID, req.channelID, req.userID, req.credentialEpoch)
	return plan, nil, nil, err
}

func (h *Handler) respondChannelPermissionSyncError(c *gin.Context, req channelSyncRequest, err error, administratorStrips []administratorOverrideStrip) {
	if h.respondCredentialEpochError(c, err) {
		return
	}
	if errors.Is(err, ErrOverrideCopyExceedsActor) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgCannotGrantPerms})
		return
	}
	if errors.Is(err, errManageChannelsDenied) || errors.Is(err, ErrNotMember) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
		return
	}
	if errors.Is(err, errLinkedVoiceChat) {
		respondLinkedVoiceChat(c)
		return
	}
	var anyRank anyRankRefusal
	if errors.As(err, &anyRank) {
		respondAnyRankRequiresAdministrator(c, anyRank.Invalid)
		return
	}
	if req.syncPermissions && errors.Is(err, ErrOverrideTargetLimit) {
		collection.LimitError(c, "channel_overrides", OverrideTargetLimit)
		return
	}
	if req.syncPermissions && errors.Is(err, errTemporaryChannelOverrideManaged) {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgTemporaryOverrideManaged})
		return
	}
	if req.syncPermissions && errors.Is(err, errCategorySyncSetChanged) {
		c.JSON(http.StatusConflict, gin.H{"error": errMsgCategorySyncRetry})
		return
	}
	if errors.Is(err, errAmbiguousAuthorityCommit) {
		h.completeAmbiguousCategoryOverrideCommit(c.Request.Context(), req.serverID, []string{req.channelID})
		h.logUnconfirmedAdministratorStrips(req.serverID, StripCausePermissionSyncEnable, administratorStrips)
	}
	message := "Failed to disable sync flag"
	if req.syncPermissions {
		message = "Failed to sync category overrides to channel"
	}
	h.log.Error(message, "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedUpdateSync})
}

func (h *Handler) preCheckChannelPermissionSyncCopy(c *gin.Context, serverID, userID, channelID string, categoryID *string, syncPermissions bool) bool {
	if !syncPermissions || categoryID == nil {
		return true
	}
	actorPerms, pErr := h.resolver.GetEffectivePermissions(c.Request.Context(), serverID, userID, "")
	if pErr != nil {
		return true
	}
	copied, cErr := readCategoryCopiedAllowTx(c.Request.Context(), h.db, *categoryID, []string{channelID})
	if cErr != nil {
		return true
	}
	if authorizeOverrideCopy(actorPerms, copied) != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgCannotGrantPerms})
		return false
	}
	return true
}

// SetChannelPermissionSync enables or disables category permission sync for a channel.
// When sync is enabled, the channel's overrides are replaced with the parent category's overrides
// and kept in sync when the category changes.
func (h *Handler) SetChannelPermissionSync(c *gin.Context) {
	req, ok := h.loadAuthorizedChannelSyncRequest(c)
	if !ok {
		return
	}
	if !h.preCheckChannelPermissionSyncCopy(c, req.serverID, req.userID, req.channelID, req.categoryID, req.syncPermissions) {
		return
	}
	var administratorStrips []administratorOverrideStrip
	req.administratorStrips = &administratorStrips
	plan, rotations, deniedByChannel, err := h.applyChannelPermissionSync(c.Request.Context(), req)
	if err != nil {
		h.respondChannelPermissionSyncError(c, req, err, administratorStrips)
		return
	}
	if req.syncPermissions {
		h.CompleteChannelAuthorityMutationWithRotations(c.Request.Context(), req.serverID, []string{req.channelID}, plan, rotations, deniedByChannel)
	} else {
		h.presenceExecute(plan)
	}
	h.AnnounceChannelPermissionsUpdated(c.Request.Context(), req.serverID, []string{req.channelID})

	if h.audit != nil {
		chID := req.channelID
		h.logAudit(c.Request.Context(), req.serverID, &req.userID, "channel_sync_updated", "channel", &chID,
			map[string]interface{}{"sync_permissions": req.syncPermissions})
	}
	h.logAdministratorStrips(c.Request.Context(), req.serverID, &req.userID, StripCausePermissionSyncEnable, administratorStrips, rotations)

	c.JSON(http.StatusOK, gin.H{"sync_permissions": req.syncPermissions})
}

// enableChannelPermissionSync commits the sync flag and its child override
// replacement together. A system-managed move grant is a 409 rather than an
// implicit lifecycle/key revocation.
func (h *Handler) enableChannelPermissionSync(
	ctx context.Context,
	req channelSyncRequest,
) (PresenceRecheckPlan, []keyrotation.Rotation, map[string][]string, error) {
	administratorStrips := req.administratorStrips
	if administratorStrips == nil {
		administratorStrips = new([]administratorOverrideStrip)
	}
	for attempt := 0; attempt < 2; attempt++ {
		captureChannels := captureVoiceChannel(req.channelID, req.isVoice)
		if h.syncedCategoryPreflight != nil {
			h.syncedCategoryPreflight()
		}
		var rotations []keyrotation.Rotation
		var deniedByChannel map[string][]string
		plan, err := h.withAuthorityCapture(ctx, req.serverID, captureChannels, nil,
			func(ctx context.Context, tx *sql.Tx) error {
				// Each attempt starts from nothing, so a retry never carries
				// the strips of a rolled-back one.
				*administratorStrips = nil
				var mutationErr error
				rotations, deniedByChannel, mutationErr = h.enableChannelPermissionSyncTx(ctx, tx, req, administratorStrips)
				return mutationErr
			}, req.userID,
		)
		if !errors.Is(err, errCategorySyncSetChanged) {
			return plan, rotations, deniedByChannel, err
		}

		_, _, req.isVoice, _, err = h.getChannelSyncInfo(req.channelID)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("re-read channel before sync retry: %w", err)
		}
	}
	return nil, nil, nil, errCategorySyncSetChanged
}

func captureVoiceChannel(channelID string, isVoice bool) []string {
	if isVoice {
		return []string{channelID}
	}
	return []string{}
}

func (h *Handler) enableChannelPermissionSyncTx(
	ctx context.Context,
	tx *sql.Tx,
	req channelSyncRequest,
	administratorStrips *[]administratorOverrideStrip,
) ([]keyrotation.Rotation, map[string][]string, error) {
	if err := credepoch.GuardFamilyTx(ctx, tx, req.userID, req.credentialEpoch); err != nil {
		return nil, nil, err
	}
	linkedChat, err := revalidateChannelPermissionSyncTx(ctx, tx, req.serverID, req.channelID, *req.categoryID, req.isVoice)
	if err != nil {
		return nil, nil, err
	}
	actorPerms, err := h.resolveManageChannelsTx(ctx, tx, req.serverID, req.userID)
	if err != nil {
		return nil, nil, err
	}
	// The linked-chat refusal, authoritative (#467, D8): after the
	// authorization verdict, before any write, against the flag
	// revalidateChannelPermissionSyncTx read under the channel lock.
	if linkedChat {
		return nil, nil, errLinkedVoiceChat
	}
	conflict, err := hasTemporaryMoveGrantForChannelsTx(ctx, tx, []string{req.channelID}, "", "")
	if err != nil {
		return nil, nil, err
	}
	if conflict {
		return nil, nil, errTemporaryChannelOverrideManaged
	}
	// D-P26, LF: turning sync on deletes the channel's own rows,
	// so their merged flags take the verdict, read under the channel lock
	// before the flag flips. The copy-in adds nothing.
	ownAnyRank, err := unsyncedChannelAnyRankTx(ctx, tx, []string{req.channelID})
	if err != nil {
		return nil, nil, err
	}
	if err := requireAnyRankChangeTx(ctx, tx, req.serverID, req.userID, actorPerms, ownAnyRank); err != nil {
		return nil, nil, err
	}
	copiedAllow, err := readCategoryCopiedAllowTx(ctx, tx, *req.categoryID, []string{req.channelID})
	if err != nil {
		return nil, nil, err
	}
	if err := authorizeOverrideCopy(actorPerms, copiedAllow); err != nil {
		return nil, nil, err
	}
	return h.FencePostStateLossTx(ctx, tx, req.serverID, req.userID, []string{req.channelID}, func() error {
		var err error
		*administratorStrips, err = replaceChannelOverridesForSyncTx(ctx, tx, req.channelID, *req.categoryID)
		return err
	})
}

// revalidateChannelPermissionSyncTx locks the category and the channel, checks
// that neither the channel's category nor its type moved since the preflight,
// and returns whether the channel is a linked chat, read under the channel
// lock (#467). The caller refuses a linked chat after its authorization.
func revalidateChannelPermissionSyncTx(ctx context.Context, tx *sql.Tx, serverID, channelID, categoryID string, preflightVoice bool) (linkedChat bool, err error) {
	var lockedCategory string
	if err := tx.QueryRowContext(ctx,
		`SELECT id FROM channel_groups WHERE id = $1 AND server_id = $2 FOR KEY SHARE`, categoryID, serverID,
	).Scan(&lockedCategory); err != nil {
		return false, fmt.Errorf("lock sync category authority source: %w", err)
	}
	var lockedCategoryID *string
	var lockedVoice bool
	if err := tx.QueryRowContext(ctx,
		`SELECT group_id, type = 'voice', linked_voice_channel_id IS NOT NULL FROM channels WHERE id = $1 FOR UPDATE`, channelID,
	).Scan(&lockedCategoryID, &lockedVoice, &linkedChat); err != nil {
		return false, fmt.Errorf("re-read channel for sync: %w", err)
	}
	if lockedCategoryID == nil || *lockedCategoryID != categoryID || lockedVoice != preflightVoice {
		return false, errCategorySyncSetChanged
	}
	return linkedChat, nil
}

// replaceChannelOverridesForSyncTx replaces one channel's overrides with its
// category's rows. Each copied allow, deny and inactive_any_rank is masked to
// the child's type set (#452 D-M11, I9; D-P30): C_voice for a voice
// child, C_text for every other type, NULL included, so a text child holds no
// flag. The copy takes no any-rank verdict (LF). A row that masks to zero is
// kept. It returns the bit-62 rows
// it deleted, for the post-commit audit (Phase 4 M4); the caller has already
// refused with 409 while a move_granted row exists.
func replaceChannelOverridesForSyncTx(ctx context.Context, tx *sql.Tx, channelID, categoryID string) ([]administratorOverrideStrip, error) {
	if err := EnsureCategoryOverrideSyncCapacityTx(ctx, tx, categoryID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE channels SET sync_permissions = TRUE WHERE id = $1`, channelID); err != nil {
		return nil, fmt.Errorf("enable channel permission sync: %w", err)
	}
	strips, err := collectAdministratorOverrideRowsTx(ctx, tx, []string{channelID})
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM channel_permission_overrides WHERE channel_id = $1`, channelID); err != nil {
		return nil, fmt.Errorf("delete channel overrides for sync: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny, inactive_any_rank)
		SELECT gen_random_uuid(), $1, category.target_type, category.target_id,
			category.allow & CASE WHEN ch.type = 'voice' THEN $3::bigint ELSE $4::bigint END,
			category.deny & CASE WHEN ch.type = 'voice' THEN $3::bigint ELSE $4::bigint END,
			category.inactive_any_rank & CASE WHEN ch.type = 'voice' THEN $3::bigint ELSE $4::bigint END
		FROM category_permission_overrides AS category
		JOIN channels AS ch ON ch.id = $1
		WHERE category.category_id = $2
		  AND (category.target_type <> 'role' OR EXISTS (
			SELECT 1 FROM roles AS role
			JOIN channel_groups AS category_group ON category_group.server_id = role.server_id
			WHERE category_group.id = $2 AND role.id = category.target_id
		  ))
		  AND (category.target_type <> 'user' OR EXISTS (
			SELECT 1 FROM server_members AS member
			JOIN channel_groups AS category_group ON category_group.server_id = member.server_id
			WHERE category_group.id = $2 AND member.user_id = category.target_id
		  ))`, channelID, categoryID,
		int64(VoiceChannelOverridablePermissions), int64(TextChannelOverridablePermissions)); err != nil {
		return nil, fmt.Errorf("copy category overrides for sync: %w", err)
	}
	return strips, nil
}

// disableChannelPermissionSync serializes removal from a category's sync set
// with category cascades. It intentionally leaves existing overrides intact.
// The copied rows then become the channel's own, so their merged any-rank
// flags take the verdict first (D-P26, consequence 9).
func (h *Handler) disableChannelPermissionSync(ctx context.Context, serverID, channelID, userID, tokenEpoch string) (PresenceRecheckPlan, error) {
	return h.withAuthorityCapture(ctx, serverID, []string{channelID}, nil,
		func(ctx context.Context, tx *sql.Tx) error {
			if err := credepoch.GuardFamilyTx(ctx, tx, userID, tokenEpoch); err != nil {
				return err
			}
			actorPerms, err := h.resolveManageChannelsTx(ctx, tx, serverID, userID)
			if err != nil {
				return err
			}
			kept, err := syncedChannelCopiedAnyRankTx(ctx, tx, channelID)
			if err != nil {
				return err
			}
			if err := requireAnyRankChangeTx(ctx, tx, serverID, userID, actorPerms, kept); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE channels SET sync_permissions = FALSE WHERE id = $1`, channelID); err != nil {
				return fmt.Errorf("disable channel permission sync: %w", err)
			}
			return nil
		}, userID,
	)
}

// getChannelSyncInfo is the sync route's pool read: the channel's server,
// category, whether it is a voice channel, and whether it is a linked chat.
func (h *Handler) getChannelSyncInfo(channelID string) (serverID string, groupID *string, isVoice, linkedChat bool, err error) {
	err = h.db.QueryRow(
		`SELECT server_id, group_id, type = 'voice', linked_voice_channel_id IS NOT NULL FROM channels WHERE id = $1`, channelID,
	).Scan(&serverID, &groupID, &isVoice, &linkedChat)
	return serverID, groupID, isVoice, linkedChat, err
}

// deleteCategoryOverrideWithCapture removes a category override and the rows it
// mirrored onto every synced child channel, binding a pre-mutation Server Voice
// Rich Presence capture to the write (#2445).
//
// The cascade DELETE is a visibility-changing write:
// filterVisibleUserIDsForChannel reads channel_permission_overrides for both
// role and user targets, so removing an allow-override strictly narrows the
// viewer set on every synced child. It was unhooked and its error discarded
// (`_, _ = h.db.Exec`), so a viewer whose only sight of an occupied voice
// channel came from the category-synced allow kept the sender's live "in Server
// Voice" state until the ≤90 s ActivityStateTTL expired. The #2445 review's
// adversarial pass proved that with a proof-of-concept whose control arm — the
// identical narrowing routed through the already-hooked DeleteChannelOverride —
// did capture the victim, so the silence was a real gap and not a dead fixture.
//
// Both deletes now share one transaction, so the parent row and its mirrored
// children can no longer diverge: previously a failed cascade left the parent
// deleted, the children stale, and the API answering 200.
//
// The synced children's legacy bit-62 rows are stripped first inside the
// fenced write (#452 §7.1 inline strip): the cascade deletes the children's
// copy of the category row, and a bit-62 deny removed that way would otherwise
// unmask a surviving bit-62 role allow. When authority.administratorStrips is
// set it receives the stripped rows for the post-commit audit.
func (h *Handler) deleteCategoryOverrideWithCapture(
	ctx context.Context,
	authority categoryAuthorityRequest,
	overrideID, targetType, targetID string,
	rotations *[]keyrotation.Rotation,
	deniedByChannel *map[string][]string,
) (PresenceRecheckPlan, []string, error) {
	return h.withStableSyncedCategoryAuthority(ctx, authority.serverID, authority.categoryID,
		func(ctx context.Context, tx *sql.Tx, lockedChannelIDs []string) error {
			if err := credepoch.GuardFamilyTx(ctx, tx, authority.userID, authority.credentialEpoch); err != nil {
				return err
			}
			actorPerms, err := h.resolveManageChannelsTx(ctx, tx, authority.serverID, authority.userID)
			if err != nil {
				return err
			}
			locked, err := lockCategoryOverrideForDeleteTx(ctx, tx, overrideID, authority.categoryID, targetType, targetID)
			if err != nil {
				return err
			}
			conflict, err := hasTemporaryMoveGrantForChannelsTx(ctx, tx, lockedChannelIDs, locked.targetType, locked.targetID)
			if err != nil {
				return err
			}
			if conflict {
				return errTemporaryChannelOverrideManaged
			}
			// D-P26, LF: the category row's own merged flags
			// take the verdict; the child cascade deletes copies.
			if err := requireAnyRankChangeTx(ctx, tx, authority.serverID, authority.userID, actorPerms, locked.anyRank); err != nil {
				return err
			}
			var fenceErr error
			*rotations, *deniedByChannel, fenceErr = h.FencePostStateLossTx(ctx, tx, authority.serverID, authority.userID, lockedChannelIDs, func() error {
				if err := stripCategoryOverrideDeleteChannelsTx(ctx, tx, locked, lockedChannelIDs, authority.administratorStrips); err != nil {
					return err
				}
				return deleteCategoryOverrideCascadeTx(ctx, tx, locked, lockedChannelIDs)
			})
			return fenceErr
		}, authority.userID,
	)
}

// lockedCategoryOverride is the category override row a delete removes, with
// the target and the merged flags read under
// lockCategoryOverrideForDeleteTx's row lock.
type lockedCategoryOverride struct {
	id, categoryID       string
	targetType, targetID string
	anyRank              Permission
}

// lockCategoryOverrideForDeleteTx locks the category override row FOR UPDATE
// and requires the target read under that lock to be the caller's targetType
// and targetID. It also reads the row's merged allow, masked to S. A failed
// read returns the wrapped scan error; a different target returns
// sql.ErrNoRows.
func lockCategoryOverrideForDeleteTx(
	ctx context.Context, tx *sql.Tx, overrideID, categoryID, targetType, targetID string,
) (lockedCategoryOverride, error) {
	locked := lockedCategoryOverride{id: overrideID, categoryID: categoryID}
	var merged int64
	if err := tx.QueryRowContext(ctx, `
		SELECT target_type, target_id, allow | inactive_any_rank
		FROM category_permission_overrides
		WHERE id = $1 AND category_id = $2
		FOR UPDATE`, overrideID, categoryID,
	).Scan(&locked.targetType, &locked.targetID, &merged); err != nil {
		return lockedCategoryOverride{}, fmt.Errorf("lock category override for delete: %w", err)
	}
	locked.anyRank = Permission(merged) & AnyRankPermissions
	if locked.targetType != targetType || locked.targetID != targetID {
		return lockedCategoryOverride{}, sql.ErrNoRows
	}
	return locked, nil
}

// stripCategoryOverrideDeleteChannelsTx is a category override delete's inline
// bit-62 strip (#452 §7.1) on the synced children, run inside the fenced write
// before deleteCategoryOverrideCascadeTx. When administratorStrips is set it
// receives the stripped rows for the post-commit audit.
func stripCategoryOverrideDeleteChannelsTx(
	ctx context.Context, tx *sql.Tx, locked lockedCategoryOverride, channelIDs []string,
	administratorStrips *[]administratorOverrideStrip,
) error {
	strips, err := stripChannelAdministratorBitsTx(ctx, tx, channelIDs)
	if err != nil {
		return err
	}
	// The cascade in deleteCategoryOverrideCascadeTx deletes every synced
	// child row for the target, so a stripped one is audited as deleted.
	markAdministratorStripsDeleted(strips, func(s administratorOverrideStrip) bool {
		return s.targetType == locked.targetType && s.targetID == locked.targetID
	})
	if administratorStrips != nil {
		*administratorStrips = strips
	}
	return nil
}

// deleteCategoryOverrideCascadeTx deletes the locked category override row,
// then every synced child's channel override row for the same target. A
// category row that is no longer there is sql.ErrNoRows.
func deleteCategoryOverrideCascadeTx(
	ctx context.Context, tx *sql.Tx, locked lockedCategoryOverride, channelIDs []string,
) error {
	result, err := tx.ExecContext(ctx,
		`DELETE FROM category_permission_overrides WHERE id = $1 AND category_id = $2`,
		locked.id, locked.categoryID,
	)
	if err != nil {
		return fmt.Errorf("delete category override: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count deleted category override: %w", err)
	}
	if deleted != 1 {
		return sql.ErrNoRows
	}
	if len(channelIDs) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM channel_permission_overrides
		WHERE channel_id = ANY($1::uuid[]) AND target_type = $2 AND target_id = $3
	`, pq.Array(channelIDs), locked.targetType, locked.targetID); err != nil {
		return fmt.Errorf("cascade delete synced channel overrides: %w", err)
	}
	return nil
}

// syncedChannelsForCategory returns every sync_permissions child of a category
// and, separately, the voice subset. Callers rewrite overrides on all of them
// but capture Rich Presence on only the voice ones. A linked chat is never one
// of them, even with its flag set: it has no overrides of its own (#467). Its
// locked twin, syncedChannelsForCategoryTx, filters the same way.
//
// Errors propagate. The previous inline loop dropped per-row Scan errors and
// never checked rows.Err(), so a mid-iteration failure yielded a silently
// truncated list — the dropped channels kept their stale, more-permissive
// overrides while the caller reported success, defeating the "all channels
// update or none do" property the transaction below exists to provide.
func (h *Handler) syncedChannelsForCategory(
	ctx context.Context,
	categoryID string,
) (all []string, voice []string, err error) {
	rows, err := h.db.QueryContext(ctx, `
		SELECT id, type = 'voice' FROM channels
		WHERE group_id = $1 AND sync_permissions = TRUE AND linked_voice_channel_id IS NULL
		ORDER BY (linked_voice_channel_id IS NOT NULL), id
		LIMIT $2`, categoryID, maxChannelAuthorityChannels+1)
	if err != nil {
		return nil, nil, fmt.Errorf("query synced channels: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only scan; Err() is checked below

	for rows.Next() {
		var (
			chID    string
			isVoice bool
		)
		if scanErr := rows.Scan(&chID, &isVoice); scanErr != nil {
			return nil, nil, fmt.Errorf("scan synced channel: %w", scanErr)
		}
		all = append(all, chID)
		if isVoice {
			voice = append(voice, chID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("iterate synced channels: %w", err)
	}
	if len(all) > maxChannelAuthorityChannels {
		return nil, nil, ErrChannelAuthorityChannelLimit
	}
	return all, voice, nil
}

// replaceCategoryOverridesForChannelsTx replaces each listed child's overrides
// with the category's rows, masked per child to its type set like
// replaceChannelOverridesForSyncTx (#452 D-M11, I9), inactive_any_rank
// included (D-P30); the copy takes no any-rank verdict (LF). It
// returns the bit-62
// rows it deleted, for the post-commit audit (Phase 4 M4); every caller has
// already refused with 409 while a move_granted row exists on the children.
//
// The copy skips a linked chat (#467): internal/channels passes its own
// channel lists, so the filter is here and not only in the synced-set reads.
// The delete still covers every listed channel, so the strips it returns
// match the rows it removed.
func replaceCategoryOverridesForChannelsTx(ctx context.Context, tx *sql.Tx, categoryID string, channelIDs []string) ([]administratorOverrideStrip, error) {
	if len(channelIDs) == 0 {
		return nil, nil
	}
	if err := validateCategoryOverrideCopyChildren(channelIDs); err != nil {
		return nil, err
	}
	strips, err := collectAdministratorOverrideRowsTx(ctx, tx, channelIDs)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM channel_permission_overrides
		WHERE channel_id = ANY($1::uuid[])
	`, pq.Array(channelIDs)); err != nil {
		return nil, fmt.Errorf("replace synced category overrides: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO channel_permission_overrides (id, channel_id, target_type, target_id, allow, deny, inactive_any_rank)
		SELECT gen_random_uuid(), child.channel_id, category.target_type, category.target_id,
			category.allow & CASE WHEN ch.type = 'voice' THEN $3::bigint ELSE $4::bigint END,
			category.deny & CASE WHEN ch.type = 'voice' THEN $3::bigint ELSE $4::bigint END,
			category.inactive_any_rank & CASE WHEN ch.type = 'voice' THEN $3::bigint ELSE $4::bigint END
		FROM unnest($1::uuid[]) AS child(channel_id)
		JOIN channels AS ch ON ch.id = child.channel_id AND ch.linked_voice_channel_id IS NULL
		CROSS JOIN category_permission_overrides AS category
		WHERE category.category_id = $2
		  AND (category.target_type <> 'role' OR EXISTS (
			SELECT 1 FROM roles AS role
			JOIN channel_groups AS category_group ON category_group.server_id = role.server_id
			WHERE category_group.id = $2 AND role.id = category.target_id
		  ))
		  AND (category.target_type <> 'user' OR EXISTS (
			SELECT 1 FROM server_members AS member
			JOIN channel_groups AS category_group ON category_group.server_id = member.server_id
			WHERE category_group.id = $2 AND member.user_id = category.target_id
		  ))
	`, pq.Array(channelIDs), categoryID,
		int64(VoiceChannelOverridablePermissions), int64(TextChannelOverridablePermissions)); err != nil {
		return nil, fmt.Errorf("write synced category overrides: %w", err)
	}
	return strips, nil
}

// ErrUnauditedAdministratorOverrideDelete is ReplaceCategoryOverridesForChannelsTx's
// refusal to delete a bit-62 row its caller did not collect first.
var ErrUnauditedAdministratorOverrideDelete = errors.New("category copy would delete a bit-62 override row its caller did not collect")

// ReplaceCategoryOverridesForChannelsTx materializes one category's override
// rows on the exact synchronized child set already locked by the caller. Its
// callers in internal/channels (a synced channel move and a reorder that moves
// a synced channel) delete the channel's rows first, after collecting their
// bit-62 rows with CollectAdministratorOverrideRowsForDeleteTx, so the copy
// deletes none. It fails closed rather than delete a bit-62 row that no one
// collected, which would leave the grant's end unaudited (Phase 4 M4). The
// refusal comes before any DML, so it never relies on the caller's rollback.
func ReplaceCategoryOverridesForChannelsTx(ctx context.Context, tx *sql.Tx, categoryID string, channelIDs []string, actorPerms Permission) error {
	if err := EnsureCategoryOverrideSyncCapacityTx(ctx, tx, categoryID); err != nil {
		return err
	}
	copiedAllow, err := readCategoryCopiedAllowTx(ctx, tx, categoryID, channelIDs)
	if err != nil {
		return err
	}
	if err := authorizeOverrideCopy(actorPerms, copiedAllow); err != nil {
		return err
	}
	strips, err := collectAdministratorOverrideRowsTx(ctx, tx, channelIDs)
	if err != nil {
		return err
	}
	if len(strips) != 0 {
		return ErrUnauditedAdministratorOverrideDelete
	}
	// ponytail: the inner call collects again and finds nothing; one extra
	// locked read on a path whose callers have already deleted every row.
	_, err = replaceCategoryOverridesForChannelsTx(ctx, tx, categoryID, channelIDs)
	return err
}

// validateCategoryOverrideCopyChildren makes each propagation attempt bounded
// and destination-unique. Callers already hold the exact channel set; a
// duplicate would otherwise let the unnest copy process one destination twice.
func validateCategoryOverrideCopyChildren(channelIDs []string) error {
	if len(channelIDs) > maxChannelAuthorityChannels {
		return ErrChannelAuthorityChannelLimit
	}
	seen := make(map[string]struct{}, len(channelIDs))
	for _, channelID := range channelIDs {
		if _, exists := seen[channelID]; exists {
			return errCategorySyncSetChanged
		}
		seen[channelID] = struct{}{}
	}
	return nil
}

// invalidateSyncedChannelCaches applies post-commit effects to the exact child
// set captured under the visibility lock. Re-querying group membership here can
// miss a child that moved out after commit but received the permission rewrite.
func (h *Handler) invalidateSyncedChannelCaches(ctx context.Context, serverID string, channelIDs []string) {
	if err := h.resolver.PublishPermissionInputChange(ctx, ServerPermissionChange(serverID)); err != nil {
		h.log.Error("bump synced channel permission generation", "error", err, "server_id", serverID)
	}
	for _, channelID := range channelIDs {
		h.recheckVoiceChannel(serverID, channelID)
		h.revalidateChannelSubscribers(serverID, channelID)
	}
	h.revalidateLinkedChatSubscribers(ctx, serverID, channelIDs)
}

// revalidateLinkedChatSubscribers revalidates the WebSocket subscribers of the
// linked chats of channelIDs. A chat shares its voice channel's cache entry
// (D3), but its subscriptions are keyed by the chat's own ID, so a completion
// that names only the voice channel would leave them alone (#467, §6.11). A
// chat already in channelIDs was revalidated by the caller and is skipped. A
// failed lookup is logged and never fails the completion: the chat's keys
// were already fenced in the transaction.
func (h *Handler) revalidateLinkedChatSubscribers(ctx context.Context, serverID string, channelIDs []string) {
	if h.hub == nil || h.db == nil {
		return
	}
	listed := make(map[string]struct{}, len(channelIDs))
	lookupIDs := make([]string, 0, len(channelIDs))
	for _, channelID := range channelIDs {
		canonicalID, err := requestid.Canonical(channelID)
		if err != nil {
			continue
		}
		if _, duplicate := listed[canonicalID]; !duplicate {
			listed[canonicalID] = struct{}{}
			lookupIDs = append(lookupIDs, canonicalID)
		}
	}
	chatIDs, err := LinkedChatIDs(ctx, h.db, serverID, lookupIDs)
	if err != nil {
		h.log.Error("list linked chats for subscriber revalidation", "error", err, "failure_class", "linked_chat_lookup", "server_id", serverID)
		return
	}
	for _, chatID := range chatIDs {
		if _, revalidated := listed[chatID]; !revalidated {
			h.revalidateChannelSubscribers(serverID, chatID)
		}
	}
}
