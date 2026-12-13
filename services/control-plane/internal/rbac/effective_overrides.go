package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Effective-permissions values for the override editor.
//
// For one target on one channel or category the editor needs two values: what
// the target holds there without its own override row, and what it holds with
// it. Both come from the resolver's own layering, never a second precedence
// rule, so they cannot drift from what the resolver enforces:
//
//   - A member's row is the last layer channelOverrides.apply applies (role
//     allow, role deny, user allow, user deny), so "without" is the role
//     layers alone and "with" is all four. A role's value is its own
//     baseline, and its row is the only layer on top of it.
//   - The owner and a member whose raw role bits carry Administrator (bit 62)
//     skip overrides entirely, exactly as the resolver's bypasses do, and so
//     does a role whose own permissions carry it. For them both values are
//     equal and overrides_ignored is true.
//   - Every value is ANDed with the set an override there may hold, so it
//     never carries a bit the editor cannot show.
//   - Values are raw: no MFA mask applies, because the editor shows what the
//     roles and override rows grant, and enrollment is part of neither. So an
//     unenrolled target on an enforcing server reads the same as an enrolled
//     one.
//
//   - Values are live: every read takes the live permission columns, never
//     inactive_any_rank, so an any-rank flag stored inactive is in neither
//     value, as in every other computed permission.
//
// Together these make the client's draft formula exact: with_override ==
// (without_override | live) &^ deny for the stored row, because allow and
// deny sit inside the set and the row is applied last. live is the row's
// allow as the list GET returns it, less each any-rank flag whose base
// permission is off in that same allow (the inactive part splitAnyRank
// stores apart).

// effectiveUserValues returns a member's value on one channel or category
// without and with the member's own override row. o is the member's override
// aggregate there and raw the BIT_OR of their same-server roles.
func effectiveUserValues(isOwner bool, raw Permission, o channelOverrides, set Permission) (without, with Permission, ignored bool) {
	if isOwner {
		return OwnerPermissions & set, OwnerPermissions & set, true
	}
	// Bitwise on purpose: Has reads bit 62 as every permission, which is the
	// question here only because bit 62 is the one being asked about.
	if raw&PermAdministrator != 0 {
		return set, set, true
	}
	roleLayers := channelOverrides{roleAllow: o.roleAllow, roleDeny: o.roleDeny}
	return roleLayers.apply(raw) & set, o.apply(raw) & set, false
}

// effectiveRoleValues returns a role's value on one channel or category: its
// own baseline without its row, and the baseline with its row applied. Other
// roles' rows, @all's included, never enter it (L20).
func effectiveRoleValues(rolePerms, rowAllow, rowDeny, set Permission) (without, with Permission, ignored bool) {
	if rolePerms&PermAdministrator != 0 {
		return set, set, true
	}
	return rolePerms & set, ((rolePerms | rowAllow) &^ expandAnyRankDeny(rowDeny)) & set, false
}

// effectiveOverridesResponse is the 200 body of both effective endpoints.
// Every bitfield is a decimal string on the wire (#3406).
type effectiveOverridesResponse struct {
	TargetType             string     `json:"target_type"`
	TargetID               string     `json:"target_id"`
	OverridablePermissions Permission `json:"overridable_permissions,string"`
	WithoutOverride        Permission `json:"without_override,string"`
	WithOverride           Permission `json:"with_override,string"`
	OverridesIgnored       bool       `json:"overrides_ignored"`
}

// effectiveTargetQuery is a validated target: type "user" or "role" and a
// canonical (lower-case, hyphenated) UUID.
type effectiveTargetQuery struct{ targetType, targetID string }

// effectiveScope is where the values are computed: a channel, or a category
// when category is set, and the set its overrides may hold. readOverrideScope
// fills set inside the snapshot.
type effectiveScope struct {
	category bool
	id       string
	set      Permission
}

var (
	errEffectiveTargetNotFound = errors.New("effective target not found")
	errEffectiveScopeNotFound  = errors.New("effective scope not found")
)

const (
	overrideChannelScopeQuery  = `SELECT COALESCE(type, '') FROM channels WHERE id = $1 AND server_id = $2`
	overrideCategoryScopeQuery = `SELECT EXISTS(SELECT 1 FROM channel_groups WHERE id = $1 AND server_id = $2)`
)

// readOverrideScope re-reads scope s and returns the set its overrides may
// hold. Run it as the first statement of a REPEATABLE READ transaction:
// PostgreSQL takes the snapshot there, so a scope deleted after the handler's
// pool lookup is errEffectiveScopeNotFound, and one deleted later stays
// visible to every read after it. The set comes from the channel type read
// here, so it agrees with the rows read in the same snapshot.
func readOverrideScope(ctx context.Context, q rowQuerier, serverID string, s effectiveScope) (Permission, error) {
	if s.category {
		var exists bool
		if err := q.QueryRowContext(ctx, overrideCategoryScopeQuery, s.id, serverID).Scan(&exists); err != nil {
			return 0, fmt.Errorf("read override scope: %w", err)
		}
		if !exists {
			return 0, errEffectiveScopeNotFound
		}
		return ChannelOverridablePermissions, nil
	}
	var channelType string
	err := q.QueryRowContext(ctx, overrideChannelScopeQuery, s.id, serverID).Scan(&channelType)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, errEffectiveScopeNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("read override scope: %w", err)
	}
	return OverridablePermissionsForChannelType(channelType), nil
}

// respondOverrideScopeNotFound writes the route's own 404 for a scope that is
// gone.
func respondOverrideScopeNotFound(c *gin.Context, category bool) {
	msg := errMsgChannelNotFound
	if category {
		msg = errMsgCategoryNotFound
	}
	c.JSON(http.StatusNotFound, gin.H{"error": msg})
}

// parseEffectiveTargetQuery validates the target query without reading the
// database. Each parameter must appear exactly once, and target_id must be
// the canonical spelling, so the value echoed back and compared with stored
// ids is the one the caller sent. On failure it writes the 400.
func parseEffectiveTargetQuery(c *gin.Context) (effectiveTargetQuery, bool) {
	types, ids := c.QueryArray("target_type"), c.QueryArray("target_id")
	if len(types) == 1 && len(ids) == 1 && (types[0] == "user" || types[0] == "role") {
		if parsed, err := uuid.Parse(ids[0]); err == nil && parsed.String() == ids[0] {
			return effectiveTargetQuery{targetType: types[0], targetID: ids[0]}, true
		}
	}
	c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidTarget})
	return effectiveTargetQuery{}, false
}

const (
	effectiveMemberExistsQuery = `SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`
	effectiveServerOwnerQuery  = `SELECT owner_id FROM servers WHERE id = $1`
	effectiveRolePermsQuery    = `SELECT permissions FROM roles WHERE id = $1 AND server_id = $2`
	effectiveChannelRoleRow    = `SELECT allow, deny FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = 'role' AND target_id = $2`
	effectiveCategoryRoleRow = `SELECT allow, deny FROM category_permission_overrides
		WHERE category_id = $1 AND target_type = 'role' AND target_id = $2`
)

// loadEffectiveValues computes one target's values in scope s. It runs only
// after the caller is authorized. Its first statement re-reads the scope, so a
// scope that is gone is errEffectiveScopeNotFound, and a target that is not a
// member of, or a role of, serverID is errEffectiveTargetNotFound.
func loadEffectiveValues(ctx context.Context, q rowQuerier, serverID string, t effectiveTargetQuery, s effectiveScope) (effectiveOverridesResponse, error) {
	set, err := readOverrideScope(ctx, q, serverID, s)
	if err != nil {
		return effectiveOverridesResponse{}, err
	}
	s.set = set
	load := loadUserEffectiveValues
	if t.targetType == "role" {
		load = loadRoleEffectiveValues
	}
	without, with, ignored, err := load(ctx, q, serverID, t.targetID, s)
	if err != nil {
		return effectiveOverridesResponse{}, err
	}
	return effectiveOverridesResponse{
		TargetType:             t.targetType,
		TargetID:               t.targetID,
		OverridablePermissions: s.set,
		WithoutOverride:        without,
		WithOverride:           with,
		OverridesIgnored:       ignored,
	}, nil
}

func loadUserEffectiveValues(ctx context.Context, q rowQuerier, serverID, userID string, s effectiveScope) (Permission, Permission, bool, error) {
	var member bool
	if err := q.QueryRowContext(ctx, effectiveMemberExistsQuery, serverID, userID).Scan(&member); err != nil {
		return 0, 0, false, fmt.Errorf("read effective target membership: %w", err)
	}
	if !member {
		return 0, 0, false, errEffectiveTargetNotFound
	}
	var ownerID sql.NullString
	if err := q.QueryRowContext(ctx, effectiveServerOwnerQuery, serverID).Scan(&ownerID); err != nil {
		return 0, 0, false, fmt.Errorf("read effective target server owner: %w", err)
	}
	if ownerID.Valid && ownerID.String == userID {
		without, with, ignored := effectiveUserValues(true, 0, channelOverrides{}, s.set)
		return without, with, ignored, nil
	}
	raw, err := RawRolePermissions(ctx, q, serverID, userID)
	if err != nil {
		return 0, 0, false, fmt.Errorf("read effective target role permissions: %w", err)
	}
	var o channelOverrides
	if raw&PermAdministrator == 0 {
		if s.category {
			o, err = readCategoryOverrides(ctx, q, serverID, userID, s.id)
		} else {
			o, err = readChannelOverrides(ctx, q, serverID, userID, s.id)
		}
		if err != nil {
			return 0, 0, false, err
		}
	}
	without, with, ignored := effectiveUserValues(false, raw, o, s.set)
	return without, with, ignored, nil
}

func loadRoleEffectiveValues(ctx context.Context, q rowQuerier, serverID, roleID string, s effectiveScope) (Permission, Permission, bool, error) {
	var perms int64
	err := q.QueryRowContext(ctx, effectiveRolePermsQuery, roleID, serverID).Scan(&perms)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, errEffectiveTargetNotFound
	}
	if err != nil {
		return 0, 0, false, fmt.Errorf("read effective target role: %w", err)
	}
	var allow, deny int64
	if Permission(perms)&PermAdministrator == 0 {
		rowQuery := effectiveChannelRoleRow
		if s.category {
			rowQuery = effectiveCategoryRoleRow
		}
		err = q.QueryRowContext(ctx, rowQuery, s.id, roleID).Scan(&allow, &deny)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, 0, false, fmt.Errorf("read effective target role override: %w", err)
		}
	}
	without, with, ignored := effectiveRoleValues(Permission(perms), Permission(allow), Permission(deny), s.set)
	return without, with, ignored, nil
}

// withOverrideReadTx runs read in one read-only REPEATABLE READ transaction.
// read writes its own error response and returns false; the transaction then
// rolls back. When read returns true the transaction commits and the caller
// writes the 200. A begin or commit failure is a 500. what names the read in
// the log lines.
func (h *Handler) withOverrideReadTx(c *gin.Context, what string, read func(ctx context.Context, tx *sql.Tx) bool) bool {
	ctx := c.Request.Context()
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		h.log.Error("Failed to begin "+what, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
		return false
	}
	defer func() {
		if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
			h.log.Warn("Failed to roll back "+what, "error", rbErr)
		}
	}()
	if !read(ctx, tx) {
		return false
	}
	if err := tx.Commit(); err != nil {
		h.log.Error("Failed to commit "+what, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
		return false
	}
	return true
}

// respondEffectiveValues loads the values in one read-only REPEATABLE READ
// snapshot whose first statement re-checks the scope, so a channel or category
// deleted after the pool lookup is the route's own 404, and the scope,
// membership, role and override reads agree. It writes the 200, a 404 or a
// 500, and no cache entry and no audit row.
func (h *Handler) respondEffectiveValues(c *gin.Context, serverID string, t effectiveTargetQuery, s effectiveScope) {
	var resp effectiveOverridesResponse
	ok := h.withOverrideReadTx(c, "effective permissions read", func(ctx context.Context, tx *sql.Tx) bool {
		var err error
		resp, err = loadEffectiveValues(ctx, tx, serverID, t, s)
		switch {
		case errors.Is(err, errEffectiveScopeNotFound):
			respondOverrideScopeNotFound(c, s.category)
		case errors.Is(err, errEffectiveTargetNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": errMsgTargetNotFound, "target_not_found": true})
		case err != nil:
			h.log.Error("Failed to compute effective permissions", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedFetchOverrides})
		default:
			return true
		}
		return false
	})
	if ok {
		c.JSON(http.StatusOK, resp)
	}
}

// GetChannelOverrideEffective returns a target's values on a channel without
// and with its own override row. Order: path id, query
// (both 400 before any read), channel (404), the list GET's authorization,
// and only then the target (404).
func (h *Handler) GetChannelOverrideEffective(c *gin.Context) {
	userID := c.GetString("user_id")
	parsed, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidChannelID})
		return
	}
	channelID := parsed.String()
	target, ok := parseEffectiveTargetQuery(c)
	if !ok {
		return
	}

	// The type is read again inside the snapshot (readOverrideScope).
	var serverID string
	var linkedChat bool
	err = h.db.QueryRowContext(c.Request.Context(), `SELECT server_id, linked_voice_channel_id IS NOT NULL FROM channels WHERE id = $1`, channelID).Scan(&serverID, &linkedChat)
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
	// A linked chat's values are its voice channel's (#467), so the chat's
	// own empty rows would preview wrong values. Refused after authorization,
	// like the override writes. One stage is enough: the link column is
	// written only by INSERT, so this read cannot go stale.
	if linkedChat {
		respondLinkedVoiceChat(c)
		return
	}
	h.respondEffectiveValues(c, serverID, target, effectiveScope{id: channelID})
}

// GetCategoryOverrideEffective is GetChannelOverrideEffective for a category:
// the values use the union set C and the category's own rows, which is what a
// synced child resolves to before its type mask. Authorization is the
// category list GET's, server-scope Manage Channels.
func (h *Handler) GetCategoryOverrideEffective(c *gin.Context) {
	userID := c.GetString("user_id")
	parsed, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsgInvalidCategoryID})
		return
	}
	categoryID := parsed.String()
	target, ok := parseEffectiveTargetQuery(c)
	if !ok {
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
	h.respondEffectiveValues(c, serverID, target, effectiveScope{category: true, id: categoryID})
}
