package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

const roleCategoryOverrideAllowsQuery = `
	SELECT COALESCE(BIT_OR(o.allow), 0), COALESCE(BIT_OR(o.inactive_any_rank), 0)
	FROM category_permission_overrides o
	INNER JOIN channel_groups g ON g.id = o.category_id
	WHERE o.target_type = 'role' AND o.target_id = $1 AND g.server_id = $2`

const roleDenyOverridesQuery = `
	SELECT o.channel_id::text, ''::text AS category_id, o.deny
	FROM channel_permission_overrides o
	INNER JOIN channels c ON c.id = o.channel_id
	WHERE o.target_type = 'role' AND o.target_id = $1 AND c.server_id = $2
	  AND c.linked_voice_channel_id IS NULL AND o.deny <> 0
	UNION ALL
	SELECT ''::text AS channel_id, o.category_id::text, o.deny
	FROM category_permission_overrides o
	INNER JOIN channel_groups g ON g.id = o.category_id
	WHERE o.target_type = 'role' AND o.target_id = $1 AND g.server_id = $2
	  AND o.deny <> 0`

// roleDenyOverrideRow is one server-qualified DENY override attached to a role.
// Exactly one of ChannelID or CategoryID is non-empty.
type roleDenyOverrideRow struct {
	ChannelID  string
	CategoryID string
	Deny       Permission
}

// readRoleCategoryAllows reads the merged ALLOW and inactive any-rank flags
// across roleID's category overrides on serverID.
func readRoleCategoryAllows(ctx context.Context, q rowQuerier, serverID, roleID string) (allow, inactive Permission, err error) {
	if err := q.QueryRowContext(ctx, roleCategoryOverrideAllowsQuery, roleID, serverID).Scan(&allow, &inactive); err != nil {
		return 0, 0, fmt.Errorf("read role category override allows: %w", err)
	}
	return allow, inactive, nil
}

// readRoleDenyOverrides reads every non-zero DENY override attached to roleID
// on serverID (channel rows excluding linked chats, plus category rows).
func readRoleDenyOverrides(ctx context.Context, q rowsQuerier, serverID, roleID string) ([]roleDenyOverrideRow, error) {
	rows, err := q.QueryContext(ctx, roleDenyOverridesQuery, roleID, serverID)
	if err != nil {
		return nil, fmt.Errorf("read role deny overrides: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	var out []roleDenyOverrideRow
	for rows.Next() {
		var r roleDenyOverrideRow
		if err := rows.Scan(&r.ChannelID, &r.CategoryID, &r.Deny); err != nil {
			return nil, fmt.Errorf("scan role deny override: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate role deny overrides: %w", err)
	}
	return out, nil
}

// liftedDenyBits returns the OR of every DENY bit across rows.
func liftedDenyBits(rows []roleDenyOverrideRow) Permission {
	var bits Permission
	for _, r := range rows {
		bits |= r.Deny
	}
	return bits
}

func denyOverrideChannelIDs(rows []roleDenyOverrideRow) []string {
	var ids []string
	for _, r := range rows {
		if r.ChannelID != "" {
			ids = append(ids, r.ChannelID)
		}
	}
	return ids
}

// roleCategoryAllowVerdict refuses when a role's category ALLOW bits exceed
// actorServer (masked server-scope permissions). Administrator passes.
func roleCategoryAllowVerdict(allow, inactive Permission, actorServer Permission, includeInactive bool) error {
	if actorServer.Has(PermAdministrator) {
		return nil
	}
	required := roleChannelConferredBits(allow)
	if includeInactive {
		required |= inactive
	}
	if required&^actorServer != 0 {
		return errEscalationDenied
	}
	return nil
}

// roleDenyLiftVerdict refuses when removing or deleting a role would lift any
// channel DENY bit the actor lacks in that channel, or any category DENY bit
// the actor lacks at server scope. Administrator in actorServer passes.
// A channel absent from actorByChannel is judged against 0 (refuses).
func roleDenyLiftVerdict(rows []roleDenyOverrideRow, actorServer Permission, actorByChannel map[string]Permission) error {
	if actorServer.Has(PermAdministrator) {
		return nil
	}
	for _, r := range rows {
		if r.ChannelID != "" {
			have := actorByChannel[r.ChannelID]
			if have&PermAdministrator != 0 {
				continue
			}
			if r.Deny&^have != 0 {
				return errEscalationDenied
			}
			continue
		}
		if r.Deny&^actorServer != 0 {
			return errEscalationDenied
		}
	}
	return nil
}

// requireRoleCategoryAllowsHeldTx checks category ALLOW overrides for AssignRole
// inside the guard transaction. Owners bypass (RS4 already covers owner
// category allows via roleOverrideAllowsQuery).
func (h *Handler) requireRoleCategoryAllowsHeldTx(ctx context.Context, tx *sql.Tx, serverID, actorID, roleID string, isOwner bool) error {
	if isOwner {
		return nil
	}
	return h.evaluateRoleCategoryAllows(ctx, tx, serverID, actorID, roleID)
}

// preCheckRoleCategoryAllows is the pooled, refuse-only twin of
// requireRoleCategoryAllowsHeldTx. Any read error returns nil so the
// authoritative transaction re-decides.
func (h *Handler) preCheckRoleCategoryAllows(ctx context.Context, serverID, actorID, roleID string) error {
	err := h.evaluateRoleCategoryAllows(ctx, h.db, serverID, actorID, roleID)
	if errors.Is(err, errEscalationDenied) {
		return err
	}
	//nolint:nilerr // deliberate: pooled pre-check fails open on read errors.
	return nil
}

func (h *Handler) evaluateRoleCategoryAllows(ctx context.Context, q rowsQuerier, serverID, actorID, roleID string) error {
	allow, inactive, err := readRoleCategoryAllows(ctx, q, serverID, roleID)
	if err != nil {
		return err
	}
	if roleChannelConferredBits(allow) == 0 && inactive == 0 {
		return nil
	}
	basePerms, isOwner, mask, err := h.resolver.resolveServerPermissions(ctx, q, serverID, actorID)
	if err != nil {
		return err
	}
	if isOwner {
		return nil
	}
	actorServer := mask.Apply(basePerms)
	includeInactive := !actorServer.Has(PermAdministrator)
	return roleCategoryAllowVerdict(allow, inactive, actorServer, includeInactive)
}

// requireRoleDenyLiftHeldTx checks lifted DENY overrides for UnassignRole and
// DeleteRole inside the guard transaction. On an enforcing server, an
// unenrolled owner lifting dangerous DENY bits via UnassignRole receives
// stepup.EnrollmentRequired (checkOwnerRS4 controls whether RS4 applies;
// DeleteRole already runs requireRoleGate unconditionally).
type roleDenyLiftRequest struct {
	serverID      string
	actorID       string
	roleID        string
	isOwner       bool
	enforcing     bool
	checkOwnerRS4 bool
}

func (h *Handler) requireRoleDenyLiftHeldTx(
	ctx context.Context, tx *sql.Tx, serverID, actorID, roleID string, res roleGuardResult, checkOwnerRS4 bool,
) error {
	return h.evaluateRoleDenyLift(ctx, tx, roleDenyLiftRequest{
		serverID: serverID, actorID: actorID, roleID: roleID,
		isOwner: res.IsOwner, enforcing: res.EnforceMFADangerousActions, checkOwnerRS4: checkOwnerRS4,
	})
}

// preCheckRoleDenyLift is the pooled, refuse-only twin of
// requireRoleDenyLiftHeldTx. Read errors fail open to the transaction.
func (h *Handler) preCheckRoleDenyLift(
	ctx context.Context, serverID, actorID, roleID string, checkOwnerRS4 bool,
) error {
	res, err := h.evaluateRoleGuard(ctx, h.db, roleGuardRequest{
		Query: roleGuardPreCheckQuery, ServerID: serverID, ActorID: actorID, RoleID: roleID,
		Mode: confersNothing,
	})
	if err != nil {
		//nolint:nilerr // deliberate: preCheckRoleMutation already handled hierarchy/gone; read faults fail open.
		return nil
	}
	err = h.evaluateRoleDenyLift(ctx, h.db, roleDenyLiftRequest{
		serverID: serverID, actorID: actorID, roleID: roleID,
		isOwner: res.IsOwner, enforcing: res.EnforceMFADangerousActions, checkOwnerRS4: checkOwnerRS4,
	})
	if errors.Is(err, errEscalationDenied) {
		return err
	}
	var stepErr *stepup.Error
	if errors.As(err, &stepErr) && stepErr.Status == http.StatusForbidden {
		return err
	}
	//nolint:nilerr // deliberate: pooled pre-check fails open on read errors (including VerificationFailed).
	return nil
}

func (h *Handler) evaluateRoleDenyLift(ctx context.Context, q rowsQuerier, req roleDenyLiftRequest) error {
	rows, err := readRoleDenyOverrides(ctx, q, req.serverID, req.roleID)
	if err != nil || len(rows) == 0 {
		return err
	}
	if req.isOwner {
		if !req.checkOwnerRS4 || !req.enforcing {
			return nil
		}
		return unenrolledOwnerDenyLift(ctx, q, req.actorID, rows)
	}
	actorServer, err := h.resolver.ResolveServerPermissionsTx(ctx, q, req.serverID, req.actorID)
	if err != nil {
		return err
	}
	if actorServer.Has(PermAdministrator) {
		return nil
	}
	var actorByChannel map[string]Permission
	if chIDs := denyOverrideChannelIDs(rows); len(chIDs) > 0 {
		actorByChannel, _, err = h.resolver.conferrableChannelPermissions(ctx, q, req.serverID, req.actorID, chIDs)
		if err != nil {
			return err
		}
	}
	return roleDenyLiftVerdict(rows, actorServer, actorByChannel)
}

func unenrolledOwnerDenyLift(ctx context.Context, q rowQuerier, actorID string, rows []roleDenyOverrideRow) error {
	methods, err := stepup.InlineMFAMethods(ctx, q, actorID)
	if err != nil {
		return stepup.VerificationFailed(fmt.Errorf("rbac: read owner MFA enrollment: %w", err))
	}
	if len(methods) > 0 {
		return nil
	}
	return maskedOwnerConferral(int64(liftedDenyBits(rows)))
}
