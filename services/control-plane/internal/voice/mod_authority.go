package voice

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/rbac"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/voicecommand"
	"github.com/gin-gonic/gin"
)

// Voice moderation authority (#452 D-M6).
//
// The preamble authorizes the actor on the pool before any voice-state read,
// transaction or lock. Mute and Deafen keep a narrow-only gate: the
// server-scope bit stays necessary, and channel overrides can only refuse
// (D-M10). Move, Disconnect and Revoke Temporary Access have no server-scope
// permission step (skipServerScopePerm): Move Members is decided at the
// channels they touch, so a channel allow authorizes them and a channel deny
// refuses. For those three the refuse-only mayHoldMoveSomewhere takes the
// server-scope step's slot, so a member who can hold Move Members nowhere gets
// the same 403 before hierarchy or the body is read (I2). The refuse-only
// preflightMoveDestination and preflightRevokeChannelScope then refuse per
// channel before the transaction. Session actions and moves are decided at the
// channel they touch, with the uncached transaction resolvers, inside the
// transaction that commits the effect. "Holds" always means resolver
// semantics: the server owner and server Administrators are not narrowed by
// channel overrides.

// voiceModPreamble selects the server-scope checks authorizeVoiceModWith runs.
type voiceModPreamble struct {
	perm             rbac.Permission
	requireHierarchy bool
	// allowSelf exempts an actor acting on themselves from the permission and
	// hierarchy steps. Only ServerMove sets it; membership is still required.
	allowSelf bool
	// skipServerScopePerm drops the server-scope permission step, here and in
	// revalidateVoiceModAuthorityTx, for an action that channel scope alone
	// authorizes (#452 D-M6). Here mayHoldMoveSomewhere runs in its slot
	// instead, so only the three Move Members routes set it. perm still names
	// the action's permission: the channel helpers refuse a zero permission.
	skipServerScopePerm bool
}

// errVoiceModZeroPermission guards the channel helpers against a zero
// permission, which hasAllPerms would otherwise treat as held.
var errVoiceModZeroPermission = errors.New("voice moderation permission check called with no permission")

// authorizeVoiceModWith is the shared pool-side preamble. Order: path IDs (400)
// → membership (403 member) → permission (403 permission: server-scope perm,
// or mayHoldMoveSomewhere under skipServerScopePerm) → hierarchy (403). The
// caller parses any body after it. A self action on an allowSelf route skips
// the permission and hierarchy steps, so they are never called with a zero
// permission. Returns nil after writing the HTTP error response.
func (h *Handler) authorizeVoiceModWith(c *gin.Context, p voiceModPreamble) *voiceModContext {
	actorID := c.GetString("user_id")
	serverID, targetID, ok := canonicalVoiceModParams(c)
	if !ok {
		return nil
	}

	// Always verify actor is a member of the server
	if !h.checkMembership(c, serverID, actorID) {
		return nil
	}

	if p.allowSelf && sameVoiceModUser(actorID, targetID) {
		return &voiceModContext{serverID: serverID, targetID: targetID, self: true}
	}

	if !h.voiceModPoolPermission(c, p, serverID, actorID) {
		return nil
	}

	if p.requireHierarchy {
		if err := h.resolver.CheckHierarchy(c.Request.Context(), serverID, actorID, targetID); err != nil {
			if errors.Is(err, rbac.ErrHierarchyViolation) {
				c.JSON(http.StatusForbidden, gin.H{"error": errMsgHierarchyViolation})
				return nil
			}
			h.log.Error(errMsgFailedCheckPerms, "failure_class", "voice_mod_hierarchy_read", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPerms})
			return nil
		}
	}

	return &voiceModContext{serverID: serverID, targetID: targetID, skipServerScopePerm: p.skipServerScopePerm}
}

// voiceModPoolPermission is the preamble's permission step. A route that
// channel scope alone authorizes runs the refuse-only mayHoldMoveSomewhere;
// every other route requires p.perm at server scope. It writes the error
// response and returns false on a refusal.
func (h *Handler) voiceModPoolPermission(c *gin.Context, p voiceModPreamble, serverID, actorID string) bool {
	if p.skipServerScopePerm {
		return h.mayHoldMoveSomewhere(c, serverID, actorID)
	}
	hasPerm, err := h.resolver.HasPermission(c.Request.Context(), serverID, actorID, "", p.perm)
	if err != nil {
		h.log.Error(errMsgFailedCheckPerms, "error", err, "permission", p.perm)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPerms})
		return false
	}
	if !hasPerm {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	return true
}

// mayHoldMoveSomewhereQuery is true when member $2 may hold Move Members on
// some channel of server $1: they own it, one of their roles carries Move
// Members ($4) or raw Administrator ($3), or an override on a channel of this
// server allows Move Members to them or to one of their roles. It ignores
// denies, channel types and the MFA mask, so it over-approximates every
// channel decision resolveActorVoiceModChannelTx makes. An override allow of
// bit 62 does not count: that decision never reads one as Move Members. Every
// role join is server-qualified (backend.md § member_roles readers, #2869).
const mayHoldMoveSomewhereQuery = `
	SELECT COALESCE(s.owner_id = $2, FALSE)
		OR EXISTS (
			SELECT 1 FROM member_roles mr
			INNER JOIN roles r ON r.id = mr.role_id AND r.server_id = mr.server_id
			WHERE mr.server_id = $1 AND mr.user_id = $2
			  AND (r.permissions & ($3::bigint | $4::bigint)) <> 0
		)
		OR EXISTS (
			SELECT 1 FROM channel_permission_overrides o
			INNER JOIN channels c ON c.id = o.channel_id
			WHERE c.server_id = $1
			  AND (o.allow & $4::bigint) <> 0
			  AND (
			      (o.target_type = 'user' AND o.target_id = $2)
			      OR (o.target_type = 'role' AND o.target_id IN (
			          SELECT mr.role_id FROM member_roles mr
			          INNER JOIN roles r ON r.id = mr.role_id AND r.server_id = mr.server_id
			          WHERE mr.server_id = $1 AND mr.user_id = $2
			      ))
			  )
		)
	FROM servers s
	WHERE s.id = $1`

// mayHoldMoveSomewhere is the refuse-only, non-authoritative permission step
// of ServerMove, ServerDisconnect and RevokeTempAccess (#452 A5). It runs in
// the slot the server-scope Move step held: after membership, before
// hierarchy, before the body is parsed. A member who can hold Move Members
// nowhere therefore gets one byte-identical 403 whatever else is wrong with
// the request, and cannot probe whether a target outranks them (I2). It asks
// whether the actor could hold Move Members on any channel of this server and
// reads no voice state. When the actor cannot, it writes the 403 a missing
// server-scope Move gave and returns false. A lookup error falls through to
// the route's channel decision in the transaction, which stays the decision:
// this check can only save work, never grant it.
func (h *Handler) mayHoldMoveSomewhere(c *gin.Context, serverID, actorID string) bool {
	var may bool
	if err := h.db.QueryRowContext(c.Request.Context(), mayHoldMoveSomewhereQuery,
		serverID, actorID, int64(rbac.PermAdministrator), int64(rbac.PermMoveMembers)).Scan(&may); err != nil {
		return true
	}
	if !may {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	return true
}

// sameVoiceModUser compares an actor ID with an already-canonical target ID on
// canonical spellings. An actor ID that does not parse is never "self".
func sameVoiceModUser(actorID, canonicalTargetID string) bool {
	actor, err := requestid.Canonical(actorID)
	return err == nil && actor == canonicalTargetID
}

// hasAllPerms reports whether p holds every bit of required. Permission.Has is
// an any-of test and must not be used for a multi-bit requirement.
func hasAllPerms(p, required rbac.Permission) bool {
	return p&rbac.PermAdministrator != 0 || p&required == required
}

// poolHasVoiceModPerms is the pooled preflights' test on perms, the actor's
// cached, masked permissions on channelID. When hasAllPerms admits, it applies
// resolveActorVoiceModChannelTx's rule on raw pool reads: a bit 62 that comes
// from a channel override, not from the actor's roles, is dropped, so the pool
// refuses what the transaction refuses (#477 Phase 8). Use it only where the
// transaction resolves through resolveActorVoiceModChannelTx: a self-move's
// transaction keeps bit 62, so its preflight does not call this. A read error admits:
// the pool only refuses, and the transaction stays the decision.
//
// The raw reads run only when perms could carry an override bit 62: perms hold
// bit 62 (no mask applied), or perms hold every non-dangerous concrete bit,
// which is what the MFA mask expands a raw bit 62 into on an enforcing server.
// Any other value has no bit 62 behind it and is admitted with no read.
func (h *Handler) poolHasVoiceModPerms(ctx context.Context, perms rbac.Permission, serverID, actorID, channelID string, required rbac.Permission) bool {
	if !hasAllPerms(perms, required) {
		return false
	}
	const maskExpanded = rbac.ConcretePermissions &^ rbac.DangerousPermissions
	if perms&rbac.PermAdministrator == 0 && perms&maskExpanded != maskExpanded {
		return true
	}
	raw, err := h.resolver.RawChannelPermissions(ctx, h.db, serverID, actorID, channelID)
	if err != nil || raw&rbac.PermAdministrator == 0 {
		return true
	}
	base, err := rbac.RawRolePermissions(ctx, h.db, serverID, actorID)
	if err != nil || base&rbac.PermAdministrator != 0 {
		return true
	}
	return hasAllPerms(perms&(raw&^rbac.PermAdministrator), required)
}

// classifyVoiceChannelResolveErr maps a channel-scoped resolve error. It tests
// rbac.ErrChannelNotInServer first: that error wraps rbac.ErrNotMember, and a
// missing or foreign channel must read as absent, never as "Not a member".
func classifyVoiceChannelResolveErr(err error) (present bool, out error) {
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, rbac.ErrChannelNotInServer):
		return false, nil
	case errors.Is(err, rbac.ErrNotMember):
		return false, errVoiceModActorNotMember
	default:
		return false, fmt.Errorf("resolve actor voice channel permissions: %w", err)
	}
}

// actorVoiceChannelResolver resolves the actor's effective permissions on one
// channel inside tx, as resolveActorVoiceChannelTx and
// resolveActorVoiceModChannelTx do.
type actorVoiceChannelResolver func(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, channelID string,
) (perms rbac.Permission, present bool, err error)

// resolveActorVoiceChannelTx resolves the actor's effective permissions on
// channelID inside tx. present is false, with a nil error, when the channel is
// not a channel of serverID or is not a voice channel; callers map absence.
func resolveActorVoiceChannelTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, channelID string,
) (perms rbac.Permission, present bool, err error) {
	channelID, err = requestid.Canonical(channelID)
	if err != nil {
		return 0, false, fmt.Errorf("resolve actor voice channel: invalid channel ID: %w", err)
	}
	perms, err = r.ResolveChannelPermissionsTx(ctx, tx, serverID, actorID, channelID)
	if present, err = classifyVoiceChannelResolveErr(err); !present || err != nil {
		return 0, false, err
	}
	isVoice, err := isVoiceChannelInServerTx(ctx, tx, channelID, serverID)
	if err != nil {
		return 0, false, fmt.Errorf("resolve actor voice channel type: %w", err)
	}
	if !isVoice {
		return 0, false, nil
	}
	return perms, true, nil
}

// resolveActorVoiceModChannelTx is resolveActorVoiceChannelTx for the actions
// that channel scope alone authorizes (#452 D-M6): Move, Disconnect and Revoke
// Temporary Access. In its result bit 62 means a server Administrator and
// nothing else, so hasAllPerms tests every other actor's bits bitwise. A legacy
// channel-override allow of bit 62 folds into the channel value as a plain bit,
// which Permission.Has and hasAllPerms read as every permission and the MFA
// mask expands into every concrete bit; it is removed before the mask applies,
// so it never stands in for Move Members, VIEW or JOIN. The owner and
// Administrator bypasses are unchanged. Every read uses tx and skips the cache.
func resolveActorVoiceModChannelTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, channelID string,
) (perms rbac.Permission, present bool, err error) {
	channelID, err = requestid.Canonical(channelID)
	if err != nil {
		return 0, false, fmt.Errorf("resolve actor voice channel: invalid channel ID: %w", err)
	}
	// A nil candidate proposes nothing: raw is the stored state before the
	// mask, and masked is what ResolveChannelPermissionsTx returns.
	raw, _, masked, err := r.ChannelPermissionsWithCandidate(ctx, tx, serverID, actorID, channelID, nil)
	if present, err = classifyVoiceChannelResolveErr(err); !present || err != nil {
		return 0, false, err
	}
	isVoice, err := isVoiceChannelInServerTx(ctx, tx, channelID, serverID)
	if err != nil {
		return 0, false, fmt.Errorf("resolve actor voice channel type: %w", err)
	}
	if !isVoice {
		return 0, false, nil
	}
	if raw&rbac.PermAdministrator == 0 {
		return masked, true, nil
	}
	base, err := rbac.RawRolePermissions(ctx, tx, serverID, actorID)
	if err != nil {
		return 0, false, fmt.Errorf("resolve actor voice moderation base permissions: %w", err)
	}
	if base&rbac.PermAdministrator != 0 {
		// Raw base bit 62 is the resolver's own Administrator bypass.
		return masked, true, nil
	}
	// The bit came from a channel override. For a raw value without bit 62
	// the mask only removes bits, so this is the mask applied to raw &^ 62.
	return masked & (raw &^ rbac.PermAdministrator), true, nil
}

// findVoiceChannelsTx returns every voice channel of serverID the target has a
// participant row in, sorted so the first entry is deterministic. It takes no
// row lock: callers re-verify the source under the lifecycle lock.
func findVoiceChannelsTx(ctx context.Context, tx *sql.Tx, serverID, targetID string) (channelIDs []string, returnErr error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT vp.channel_id FROM voice_participants vp
		JOIN channels c ON c.id = vp.channel_id
		WHERE c.server_id = $1 AND vp.user_id = $2
		  AND vp.disconnected_at IS NULL
		ORDER BY vp.channel_id
	`, serverID, targetID)
	if err != nil {
		return nil, fmt.Errorf("find voice channels: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close voice channels: %w", closeErr))
		}
	}()
	for rows.Next() {
		var channelID string
		if err := rows.Scan(&channelID); err != nil {
			return nil, fmt.Errorf("scan voice channel: %w", err)
		}
		channelIDs = append(channelIDs, channelID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate voice channels: %w", err)
	}
	return channelIDs, nil
}

// moveDestinationRequired is what the actor must hold at a move destination:
// VIEW and JOIN, plus Move Members unless this is a self-move.
func moveDestinationRequired(selfMove bool) rbac.Permission {
	required := rbac.PermViewVoiceChannels | rbac.PermJoinVoice
	if !selfMove {
		required |= rbac.PermMoveMembers
	}
	return required
}

// authorizeMoveDestinationTx decides the move destination for the actor: it
// must be a voice channel of this server on which the actor holds VIEW and
// JOIN, plus Move Members unless this is a self-move. Every refusal, including
// a missing, non-voice or foreign channel, is errVoiceModPermission. The
// returned permissions are the actor's on the destination. A moderated move
// resolves with resolveActorVoiceModChannelTx; a self-move never had a
// server-scope step and keeps resolveActorVoiceChannelTx.
func authorizeMoveDestinationTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, destID string, selfMove bool,
) (rbac.Permission, error) {
	required := moveDestinationRequired(selfMove)
	resolve := resolveActorVoiceModChannelTx
	if selfMove {
		resolve = resolveActorVoiceChannelTx
	}
	perms, present, err := resolve(ctx, tx, r, serverID, actorID, destID)
	if err != nil {
		return 0, err
	}
	if !present || !hasAllPerms(perms, required) {
		return 0, errVoiceModPermission
	}
	return perms, nil
}

// authorizeMoveSourcesTx keeps the source channels the actor can see, in
// input order. A channel that is absent or that the actor cannot VIEW is
// dropped; a visible channel without Move Members refuses the whole move. Only
// a moderated move calls it, so it resolves with resolveActorVoiceModChannelTx.
func authorizeMoveSourcesTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string, sources []string,
) (visible []string, err error) {
	for _, sourceID := range sources {
		perms, present, err := resolveActorVoiceModChannelTx(ctx, tx, r, serverID, actorID, sourceID)
		if err != nil {
			return nil, err
		}
		if !present || !hasAllPerms(perms, rbac.PermViewVoiceChannels) {
			continue
		}
		if !hasAllPerms(perms, rbac.PermMoveMembers) {
			return nil, errVoiceModPermission
		}
		visible = append(visible, sourceID)
	}
	return visible, nil
}

// revalidateMoveActorTx repeats the actor's move preamble inside the decision
// transaction: membership only. A move has no server-scope permission step
// (#452 D-M6) and no hierarchy step (ADR-0023); Move Members is decided at the
// destination and source channels, which the caller checks next.
func revalidateMoveActorTx(ctx context.Context, tx *sql.Tx, serverID, actorID string) error {
	member, err := serverMemberExistsTx(ctx, tx, serverID, actorID)
	if err != nil {
		return fmt.Errorf("revalidate move membership: %w", err)
	}
	if !member {
		return errVoiceModActorNotMember
	}
	return nil
}

// revalidateVoiceMoveAuthorityTx is the only authority closure a moderated
// move passes to the temporary grant. Inside the grant transaction it
// recomposes the whole move decision for a non-self move: membership (no
// server-scope permission and no hierarchy step), the destination stage, that
// the actor holds everything the grant confers (tempGrantAllow), and the
// source stage on sourceID. A source the actor can no longer see maps to
// errTemporaryGrantSourceChanged; every permission refusal, including a
// destination deleted since the decision, is errVoiceModPermission.
func revalidateVoiceMoveAuthorityTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, sourceID, destID string,
) error {
	if err := revalidateMoveActorTx(ctx, tx, serverID, actorID); err != nil {
		return err
	}
	destPerms, err := authorizeMoveDestinationTx(ctx, tx, r, serverID, actorID, destID, false)
	if err != nil {
		return err
	}
	if !hasAllPerms(destPerms, tempGrantAllow) {
		return errVoiceModPermission
	}
	visible, err := authorizeMoveSourcesTx(ctx, tx, r, serverID, actorID, []string{sourceID})
	if err != nil {
		return err
	}
	if len(visible) == 0 {
		return errTemporaryGrantSourceChanged
	}
	return nil
}

// filterAuthorizedSessionSpecsTx keeps the session command specs whose channel
// the actor can see. For each distinct channel: absent or not VIEW drops its
// specs; VIEW without perm refuses the whole request, so an action is applied
// to every session the actor can see or refused. A spec without a channel ID
// is an internal error, never a pass. Mute and Deafen use it behind their
// server-scope step (D-M10).
func filterAuthorizedSessionSpecsTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string,
	perm rbac.Permission, specs []voicecommand.CommandSpec,
) ([]voicecommand.CommandSpec, error) {
	return filterSessionSpecsByChannelTx(ctx, tx, r, resolveActorVoiceChannelTx, serverID, actorID,
		sessionSpecAction{perm: perm, specs: specs})
}

// filterChannelScopedSessionSpecsTx is filterAuthorizedSessionSpecsTx for
// ServerDisconnect, which channel scope alone authorizes (#452 D-M6): it
// resolves with resolveActorVoiceModChannelTx.
func filterChannelScopedSessionSpecsTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string,
	perm rbac.Permission, specs []voicecommand.CommandSpec,
) ([]voicecommand.CommandSpec, error) {
	return filterSessionSpecsByChannelTx(ctx, tx, r, resolveActorVoiceModChannelTx, serverID, actorID,
		sessionSpecAction{perm: perm, specs: specs})
}

// sessionSpecAction is what a session filter decides: the session command
// specs, and the permission the actor must hold on each visible spec's channel.
type sessionSpecAction struct {
	perm  rbac.Permission
	specs []voicecommand.CommandSpec
}

// filterSessionSpecsByChannelTx is the shared body of the two session filters;
// resolve reads the actor's permissions on each distinct channel.
func filterSessionSpecsByChannelTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, resolve actorVoiceChannelResolver, serverID, actorID string,
	action sessionSpecAction,
) ([]voicecommand.CommandSpec, error) {
	perm, specs := action.perm, action.specs
	if perm == 0 {
		return nil, errVoiceModZeroPermission
	}
	for i, spec := range specs {
		if spec.ChannelID == nil || *spec.ChannelID == "" {
			return nil, fmt.Errorf("voice session command spec %d has no channel ID", i)
		}
	}
	visibleByChannel := make(map[string]bool, len(specs))
	kept := make([]voicecommand.CommandSpec, 0, len(specs))
	for _, spec := range specs {
		channelID := *spec.ChannelID
		visible, decided := visibleByChannel[channelID]
		if !decided {
			perms, present, err := resolve(ctx, tx, r, serverID, actorID, channelID)
			if err != nil {
				return nil, err
			}
			visible = present && hasAllPerms(perms, rbac.PermViewVoiceChannels)
			if visible && !hasAllPerms(perms, perm) {
				return nil, errVoiceModPermission
			}
			visibleByChannel[channelID] = visible
		}
		if visible {
			kept = append(kept, spec)
		}
	}
	return kept, nil
}

// requireActorVoiceChannelPermTx requires channelID to be a voice channel of
// this server on which the actor holds VIEW and perm. Every refusal is
// errVoiceModPermission. Only RevokeTempAccess calls it, which channel scope
// alone authorizes (#452 D-M6), so it resolves with
// resolveActorVoiceModChannelTx.
func requireActorVoiceChannelPermTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, channelID string, perm rbac.Permission,
) error {
	if perm == 0 {
		return errVoiceModZeroPermission
	}
	perms, present, err := resolveActorVoiceModChannelTx(ctx, tx, r, serverID, actorID, channelID)
	if err != nil {
		return err
	}
	if !present || !hasAllPerms(perms, rbac.PermViewVoiceChannels|perm) {
		return errVoiceModPermission
	}
	return nil
}
