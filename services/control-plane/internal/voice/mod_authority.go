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

// Voice moderation authority (voice moderation authority, #452 D-M6,
// voice any-rank).
//
// The preamble authorizes the actor on the pool before any voice-state read,
// transaction or lock. Each route names its action's permission (the parent),
// its any-rank bit (the sub) and a scope, and the scope decides which pool
// steps run. No step requires the parent at server scope for every action:
// only the persistent server mute and deafen (scopeServer) do (L10). They then
// rank the target on the same server-scope value (D-P9), and the transaction
// refuses a deny in any voice channel the target is in that the actor can see
// (L11, D-P11, refuseVisibleChannelDenyTx). The session
// mute and deafen (scopeSession), Disconnect (scopeDisconnect), Move
// (scopeMove) and Revoke Temporary Access (scopeRevoke) are decided by the
// voice-local rank rule (D-P8, D-P9, ADR-0023 Decision 5): an actor reaches a
// target of equal or lower rank with the parent, and every target with the
// parent and its any-rank bit. On the pool they run the refuse-only
// mayHoldVoicePermSomewhere (D-P10): an actor who can hold the parent on no
// voice channel gets the insufficient-permissions 403, and one who can hold
// the parent but not the rank's need gets the hierarchy 403 (A15), before the
// body or any voice state is read (I2). After the body, the refuse-only
// preflightMoveDestination and preflightRevokeChannelScope refuse per channel
// before the transaction, with the need the pool computed. Session actions,
// Disconnect, moves and revokes are decided at the channel they touch, inside
// the transaction that commits the effect, with the uncached
// resolveActorVoiceModChannelTx, which
// drops a channel override's bit 62 before the MFA mask can expand it; the
// transaction recomputes the rank and its need on its own snapshot. "Holds"
// always means resolver semantics: the server owner and server Administrators
// are not narrowed by channel overrides. Every test on a channel-scope value
// goes through voiceChannelHasAll, so a bit 62 in a channel value never
// satisfies a voice check, and each channel helper splits a refusal by the
// rank rule (voice any-rank D-P9, A15): without the parent permission it is
// errVoiceModPermission, with the parent but without the rank's need it is
// errVoiceModHierarchy.

// voiceModScope selects which authority steps a voice moderation route runs,
// on the pool and again in its transaction.
type voiceModScope uint8

const (
	// scopeSession is the session mute and deafen: the rank rule, decided at
	// every visible channel the target has a session in.
	scopeSession voiceModScope = iota + 1
	// scopeServer is the persistent server mute and deafen and their undo:
	// the parent at server scope, the rank rule tested on server-scope
	// values, then the rank's need at every visible voice channel the target
	// is in (L10, L11, L13).
	scopeServer
	// scopeMove is ServerMove: the rank rule (D-P8, D-P9), decided at the
	// destination and at every source channel the actor can see.
	scopeMove
	// scopeDisconnect is ServerDisconnect: the rank rule, decided at every
	// visible channel the target has a session in.
	scopeDisconnect
	// scopeRevoke is RevokeTempAccess: the rank rule, decided at the named
	// channel.
	scopeRevoke
)

// ranked reports whether the scope is decided by the voice-local rank rule on
// channel-scope values.
func (s voiceModScope) ranked() bool {
	return s == scopeSession || s == scopeDisconnect || s == scopeMove || s == scopeRevoke
}

// voiceModPreamble selects the checks authorizeVoiceModWith runs.
type voiceModPreamble struct {
	// parent is the action's permission and sub its any-rank bit. Every
	// scope requires both.
	parent, sub rbac.Permission
	scope       voiceModScope
	// allowSelf exempts an actor acting on themselves from the permission and
	// hierarchy steps. Only ServerMove sets it; membership is still required.
	allowSelf bool
}

// errVoiceModZeroPermission guards the channel helpers against a zero parent
// permission or need, which voiceChannelHasAll would otherwise treat as held.
var errVoiceModZeroPermission = errors.New("voice moderation permission check called with no permission")

// authorizeVoiceModWith is the shared pool-side preamble. Order: path IDs (400)
// → membership (403 member) → the scope's steps: for a ranked scope,
// voiceModPoolRank (the rank rule on mayHoldVoicePermSomewhere, 403
// permission or 403 hierarchy); for scopeServer, voiceModPoolServer (the
// server-scope parent, 403 permission, then the rank rule, 403 hierarchy). The
// caller parses any body after it. A self action on an allowSelf route skips
// every step after membership. A scope without a parent and a sub, or an
// unknown scope, is a 500 before any permission read: a zero sub would make
// every target reachable. The returned context carries the pool step's need
// in poolNeed. Returns nil after writing the HTTP error response.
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

	mod := &voiceModContext{serverID: serverID, targetID: targetID, parent: p.parent, sub: p.sub, scope: p.scope}
	if p.allowSelf && sameVoiceModUser(actorID, targetID) {
		mod.self = true
		return mod
	}

	need, ok := h.voiceModPoolSteps(c, p, serverID, actorID, targetID)
	if !ok {
		return nil
	}
	mod.poolNeed = need
	return mod
}

// voiceModPoolSteps runs the scope's pool steps after membership and returns
// the need the pool step computed (the parent for scopeServer, whose need no
// caller reads). It writes the error response and returns false on a
// refusal.
func (h *Handler) voiceModPoolSteps(c *gin.Context, p voiceModPreamble, serverID, actorID, targetID string) (rbac.Permission, bool) {
	switch {
	case p.scope.ranked() || p.scope == scopeServer:
		if p.parent == 0 || p.sub == 0 {
			h.log.Error(errMsgFailedCheckPerms, "failure_class", "voice_mod_zero_permission")
			c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPerms})
			return 0, false
		}
		if p.scope == scopeServer {
			return p.parent, h.voiceModPoolServer(c, p, serverID, actorID, targetID)
		}
		return h.voiceModPoolRank(c, p, serverID, actorID, targetID)
	default:
		h.log.Error(errMsgFailedCheckPerms, "failure_class", "voice_mod_invalid_scope")
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPerms})
		return 0, false
	}
}

// voiceModPoolServer is the refuse-only pool step of scopeServer (§7.2 route
// table, L10, L13). It reads the actor's cached server-scope permissions once
// and then:
//   - Without the parent at server scope the actor gets the
//     insufficient-permissions 403. A failed read is today's 500.
//   - RankSelf is the hierarchy 403 (D-P8 step 3).
//   - For a RankBelow target, a server-scope value without the parent and its
//     any-rank bit gets the hierarchy 403 (D-P9, A15).
//
// Both tests are hasAllPerms on a server-scope value (D-P9). It reads roles
// only, never voice state (I2), and it never grants: the transaction decides
// again on its own snapshot. A failed or invalid rank read is logged and
// skips the rank step, as in voiceModPoolRank.
func (h *Handler) voiceModPoolServer(c *gin.Context, p voiceModPreamble, serverID, actorID, targetID string) bool {
	ctx := c.Request.Context()
	perms, err := h.resolver.GetEffectivePermissions(ctx, serverID, actorID, "")
	if errors.Is(err, rbac.ErrNotMember) {
		// A member removed since the membership step holds nothing, as
		// HasPermission answered before.
		perms, err = 0, nil
	}
	if err != nil {
		h.log.Error(errMsgFailedCheckPerms, "failure_class", "voice_mod_pool_server_permission_read", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPerms})
		return false
	}
	if !hasAllPerms(perms, p.parent) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return false
	}
	rank, err := h.resolver.VoiceRank(ctx, serverID, actorID, targetID)
	if err != nil {
		h.log.Error("voice moderation pool rank check skipped", "failure_class", "voice_mod_pool_rank_read", "error", err)
		return true
	}
	need, err := voiceNeed(rank, p.parent, p.sub)
	if err != nil {
		if errors.Is(err, errVoiceModHierarchy) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgHierarchyViolation})
			return false
		}
		h.log.Error("voice moderation pool rank check skipped", "failure_class", "voice_mod_pool_rank_invalid", "error", err)
		return true
	}
	if !hasAllPerms(perms, need) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgHierarchyViolation})
		return false
	}
	return true
}

// voiceModPoolRank is the refuse-only pool step of a ranked scope (§7.2 route
// table). It ranks the target (VoiceRank, D-P8) and then:
//   - RankSelf is the hierarchy 403. The session routes answer a self target
//     with their own 400 before the preamble, and a self-move returns before
//     the pool steps, so only Disconnect and Revoke reach it.
//   - An actor who cannot hold the parent on any voice channel
//     (mayHoldVoicePermSomewhere) gets the insufficient-permissions 403.
//   - For a RankBelow target, an actor who cannot hold the parent with its
//     any-rank bit on any voice channel gets the hierarchy 403.
//
// It reads roles and overrides only, never voice state (I2), and it never
// grants: the transaction decides again on its own snapshot. A failed rank
// read is logged and the rank is unknown, so the need is the parent; a failed
// mayHold read is logged and that check is skipped. It returns the need, which
// the Move and Revoke preflights test on the named channel.
func (h *Handler) voiceModPoolRank(c *gin.Context, p voiceModPreamble, serverID, actorID, targetID string) (rbac.Permission, bool) {
	ctx := c.Request.Context()
	need := p.parent
	rank, err := h.resolver.VoiceRank(ctx, serverID, actorID, targetID)
	if err != nil {
		h.log.Error("voice moderation pool rank check skipped", "failure_class", "voice_mod_pool_rank_read", "error", err)
	} else if need, err = voiceNeed(rank, p.parent, p.sub); err != nil {
		if errors.Is(err, errVoiceModHierarchy) {
			c.JSON(http.StatusForbidden, gin.H{"error": errMsgHierarchyViolation})
			return 0, false
		}
		h.log.Error("voice moderation pool rank check skipped", "failure_class", "voice_mod_pool_rank_invalid", "error", err)
		need = p.parent
	}
	if !h.mayHoldVoicePermOrSkip(ctx, serverID, actorID, p.parent) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPerms})
		return 0, false
	}
	if need != p.parent && !h.mayHoldVoicePermOrSkip(ctx, serverID, actorID, need) {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgHierarchyViolation})
		return 0, false
	}
	return need, true
}

// mayHoldVoicePermOrSkip is mayHoldVoicePermSomewhere for a refuse-only pool
// step: a failed read is logged and answers true, so the transaction, which
// stays the decision, decides.
func (h *Handler) mayHoldVoicePermOrSkip(ctx context.Context, serverID, actorID string, bits rbac.Permission) bool {
	may, err := mayHoldVoicePermSomewhere(ctx, h.db, serverID, actorID, bits)
	if err != nil {
		h.log.Error("voice moderation pool permission check skipped", "failure_class", "voice_mod_pool_permission_read", "error", err)
		return true
	}
	return may
}

// mayHoldVoicePermSomewhereQuery is true when member $2 may hold every bit of
// $4 on some voice channel of server $1: they own it, their server-qualified
// roles together carry raw Administrator ($3) or every bit of $4, or one
// override row on a voice channel of this server allows every bit of $4 to
// them or to one of their server-qualified roles. @all is a role every member
// holds through member_roles, so its overrides are in the role arm, as they
// are in the resolver. It ignores denies and the MFA mask, so it
// over-approximates every channel decision the transaction makes when $4 is a
// voice parent permission or a parent with its any-rank bit (D-P10): the live
// CHECK keeps every stored any-rank bit beside its parent in the same row
// (D-P6), so any source of the any-rank bit carries the pair, and the query
// never reads inactive_any_rank (D-P25), where the flag stays set; it takes
// effect only while its base permission is on in the same row. An override
// allow of bit 62 does not count: no channel decision reads one as a voice
// permission (D-P9). It reads only servers, member_roles, roles, channels and
// channel_permission_overrides, never voice state. Every role join is
// server-qualified (backend.md § member_roles readers, #2869).
const mayHoldVoicePermSomewhereQuery = `
	SELECT COALESCE(s.owner_id = $2, FALSE)
		OR (rb.bits & $3::bigint) <> 0
		OR (rb.bits & $4::bigint) = $4::bigint
		OR EXISTS (
			SELECT 1 FROM channel_permission_overrides o
			INNER JOIN channels c ON c.id = o.channel_id
			WHERE c.server_id = $1 AND c.type = 'voice'
			  AND (o.allow & $4::bigint) = $4::bigint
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
	CROSS JOIN (
		SELECT COALESCE(BIT_OR(r.permissions), 0) AS bits
		FROM member_roles mr
		INNER JOIN roles r ON r.id = mr.role_id AND r.server_id = mr.server_id
		WHERE mr.server_id = $1 AND mr.user_id = $2
	) rb
	WHERE s.id = $1`

// mayHoldVoicePermSomewhere reports whether the actor could hold every bit of
// bits on some voice channel of serverID (mayHoldVoicePermSomewhereQuery). It
// is a refuse-only, non-authoritative pool check: false means no channel
// decision in the transaction can admit the actor, and true decides nothing.
// Callers pass a voice parent permission, or the parent with its any-rank bit
// for a target the actor does not reach. Zero bits is
// errVoiceModZeroPermission, and a failed read is an error, never an answer.
func mayHoldVoicePermSomewhere(ctx context.Context, db *sql.DB, serverID, actorID string, bits rbac.Permission) (bool, error) {
	if bits == 0 {
		return false, errVoiceModZeroPermission
	}
	var may bool
	if err := db.QueryRowContext(ctx, mayHoldVoicePermSomewhereQuery,
		serverID, actorID, int64(rbac.PermAdministrator), int64(bits)).Scan(&may); err != nil {
		return false, fmt.Errorf("may hold voice permission somewhere: %w", err)
	}
	return may, nil
}

// sameVoiceModUser compares an actor ID with an already-canonical target ID on
// canonical spellings. An actor ID that does not parse is never "self".
func sameVoiceModUser(actorID, canonicalTargetID string) bool {
	actor, err := requestid.Canonical(actorID)
	return err == nil && actor == canonicalTargetID
}

// hasAllPerms reports whether p holds every bit of required. Permission.Has is
// an any-of test and must not be used for a multi-bit requirement. It is the
// test for server-scope values, where bit 62 means a server Administrator; a
// channel-scope value uses voiceChannelHasAll.
func hasAllPerms(p, required rbac.Permission) bool {
	return p&rbac.PermAdministrator != 0 || p&required == required
}

// voiceNeed is the rank rule (voice any-rank D-P9): what an actor must hold to
// act on a target at rank, for a voice action whose permission is parent and
// whose any-rank bit is sub. A target the actor reaches (RankAtOrAbove) needs
// parent; a target the actor does not reach (RankBelow) needs parent|sub.
// RankSelf is the hierarchy refusal, errVoiceModHierarchy; the self actions
// that are allowed never ask. Any other value, the zero VoiceRank included,
// is an error that is not the hierarchy sentinel.
func voiceNeed(rank rbac.VoiceRank, parent, sub rbac.Permission) (rbac.Permission, error) {
	switch rank {
	case rbac.RankAtOrAbove:
		return parent, nil
	case rbac.RankBelow:
		return parent | sub, nil
	case rbac.RankSelf:
		return 0, errVoiceModHierarchy
	default:
		return 0, fmt.Errorf("voice moderation: invalid voice rank %d", rank)
	}
}

// voiceChannelHasAll is the test for every channel-scope value (D-P9): it
// reports whether p holds every bit of need with bit 62 removed from p. A
// channel value can carry bit 62 from a legacy channel override allow, which
// must never satisfy a voice check. actorAdmin is whether the actor's raw role
// permissions carry bit 62 (actorRawAdministratorTx, VoiceRank step 2's test):
// a real Administrator passes every channel check, as the resolver's
// Administrator bypass lets them today.
func voiceChannelHasAll(p, need rbac.Permission, actorAdmin bool) bool {
	return actorAdmin || (p&^rbac.PermAdministrator)&need == need
}

// voiceChannelSplit decides one channel by the rank rule (A15):
// errVoiceModPermission when p lacks parent, errVoiceModHierarchy when p holds
// parent but not need, nil when it holds both. Both tests are
// voiceChannelHasAll.
func voiceChannelSplit(p, parent, need rbac.Permission, actorAdmin bool) error {
	if !voiceChannelHasAll(p, parent, actorAdmin) {
		return errVoiceModPermission
	}
	if !voiceChannelHasAll(p, need, actorAdmin) {
		return errVoiceModHierarchy
	}
	return nil
}

// actorRawAdministratorTx reports, inside tx, whether the actor's raw
// server-qualified role permissions carry Administrator (bit 62): VoiceRank
// step 2's test and the resolver's own Administrator bypass. Each channel
// helper reads it once per call for voiceChannelHasAll's actorAdmin.
func actorRawAdministratorTx(ctx context.Context, tx *sql.Tx, serverID, actorID string) (bool, error) {
	base, err := rbac.RawRolePermissions(ctx, tx, serverID, actorID)
	if err != nil {
		return false, fmt.Errorf("resolve actor voice channel administrator: %w", err)
	}
	return base&rbac.PermAdministrator != 0, nil
}

// targetIsServerOwnerTx reports, inside tx, whether targetID owns serverID. It
// compares canonical spellings of the target and of servers.owner_id, so an
// uppercase or braced target ID is still the owner. The read takes no lock, as
// VoiceRankTx's owner read does not. A missing server is an error.
func targetIsServerOwnerTx(ctx context.Context, tx *sql.Tx, serverID, targetID string) (bool, error) {
	target, err := requestid.Canonical(targetID)
	if err != nil {
		return false, fmt.Errorf("server owner: invalid target ID: %w", err)
	}
	var ownerID string
	if err := tx.QueryRowContext(ctx, `SELECT owner_id FROM servers WHERE id = $1`, serverID).Scan(&ownerID); err != nil {
		return false, fmt.Errorf("read server owner: %w", err)
	}
	owner, err := requestid.Canonical(ownerID)
	if err != nil {
		return false, fmt.Errorf("server owner: invalid owner ID: %w", err)
	}
	return owner == target, nil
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

// resolveActorVoiceChannelTx keeps the ordinary join rules for a self-move.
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

// resolveActorVoiceModChannelTx resolves the actor's effective permissions on
// channelID inside tx for every channel-scope voice decision. present is
// false, with a nil error, when the channel is not a channel of serverID or is
// not a voice channel; callers map absence. In its result bit 62 means a
// server Administrator and nothing else. A legacy channel-override allow of
// bit 62 folds into the channel value as a plain bit, which the MFA mask
// expands into every non-dangerous concrete bit; it is removed before the mask
// applies, so it never stands in for VIEW, JOIN, a voice permission or an
// any-rank bit (D-P9). The owner and Administrator bypasses are unchanged.
// Every read uses tx and skips the cache.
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
// VIEW and JOIN, plus Move Members unless this is a self-move. It is the parent
// authorizeMoveDestinationTx tests before need, and the pool preflight's set.
func moveDestinationRequired(selfMove bool) rbac.Permission {
	required := rbac.PermViewVoiceChannels | rbac.PermJoinVoice
	if !selfMove {
		required |= rbac.PermMoveMembers
	}
	return required
}

// authorizeMoveDestinationTx decides the move destination for the actor: it
// must be a voice channel of this server on which the actor holds VIEW and
// JOIN, plus Move Members and need unless selfMove. A self-move passes need 0;
// a moderated move passes PermMoveMembers, or
// PermMoveMembers|PermMoveMembersAnyRank for a target the actor does not reach
// (voiceNeed). A self-move with a need, or a moderated move whose need lacks
// Move Members, is errVoiceModZeroPermission. A missing VIEW, JOIN or Move
// Members, including a missing, non-voice or foreign channel, is
// errVoiceModPermission; Move Members held without need is
// errVoiceModHierarchy (A15). Every test is voiceChannelHasAll. It returns the
// actor's permissions on the destination and the actorAdmin its tests used, so
// a caller's grant check reads the same values.
func authorizeMoveDestinationTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, destID string,
	selfMove bool, need rbac.Permission,
) (perms rbac.Permission, actorAdmin bool, err error) {
	if (selfMove && need != 0) || (!selfMove && need&rbac.PermMoveMembers == 0) {
		return 0, false, errVoiceModZeroPermission
	}
	if selfMove {
		perms, present, err := resolveActorVoiceChannelTx(ctx, tx, r, serverID, actorID, destID)
		if err != nil {
			return 0, false, err
		}
		if !present || !hasAllPerms(perms, moveDestinationRequired(true)) {
			return 0, false, errVoiceModPermission
		}
		return perms, false, nil
	}
	perms, present, err := resolveActorVoiceModChannelTx(ctx, tx, r, serverID, actorID, destID)
	if err != nil {
		return 0, false, err
	}
	if !present {
		return 0, false, errVoiceModPermission
	}
	actorAdmin, err = actorRawAdministratorTx(ctx, tx, serverID, actorID)
	if err != nil {
		return 0, false, err
	}
	if err := voiceChannelSplit(perms, moveDestinationRequired(selfMove), need, actorAdmin); err != nil {
		return 0, false, err
	}
	return perms, actorAdmin, nil
}

// authorizeMoveSourcesTx keeps the source channels the actor can see, in
// input order. A channel that is absent or that the actor cannot VIEW is
// dropped. A visible channel without Move Members refuses the whole move with
// errVoiceModPermission, and one with Move Members but without need refuses it
// with errVoiceModHierarchy (A15); need is PermMoveMembers, or
// PermMoveMembers|PermMoveMembersAnyRank for a target the actor does not
// reach. A need without Move Members is errVoiceModZeroPermission. Every test
// is voiceChannelHasAll.
func authorizeMoveSourcesTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string, need rbac.Permission, sources []string,
) (visible []string, err error) {
	if need&rbac.PermMoveMembers == 0 {
		return nil, errVoiceModZeroPermission
	}
	if len(sources) == 0 {
		return nil, nil
	}
	actorAdmin, err := actorRawAdministratorTx(ctx, tx, serverID, actorID)
	if err != nil {
		return nil, err
	}
	for _, sourceID := range sources {
		perms, present, err := resolveActorVoiceModChannelTx(ctx, tx, r, serverID, actorID, sourceID)
		if err != nil {
			return nil, err
		}
		if !present || !voiceChannelHasAll(perms, rbac.PermViewVoiceChannels, actorAdmin) {
			continue
		}
		if err := voiceChannelSplit(perms, rbac.PermMoveMembers, need, actorAdmin); err != nil {
			return nil, err
		}
		visible = append(visible, sourceID)
	}
	return visible, nil
}

// revalidateMoveActorTx repeats a self-move's preamble inside the decision
// transaction: membership only. A self-move has no permission or rank step;
// the caller then requires the actor's own VIEW and JOIN at the destination. A
// moderated move runs revalidateVoiceModAuthorityTx instead.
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
// recomposes the whole move decision for a non-self move: membership and the
// rank of targetID (revalidateVoiceModAuthorityTx, scopeMove, which sets the
// need), the destination stage with that need, that the actor holds
// everything the grant confers (tempGrantAllow), and the source stage on
// sourceID with that need (L15). A source the actor can no longer see maps to
// errTemporaryGrantSourceChanged. A permission refusal, including a
// destination deleted since the decision, is errVoiceModPermission; the parent
// held without the need is errVoiceModHierarchy. On success it returns the
// target's rank on the grant transaction's snapshot. The caller reads it only
// after that transaction commits, to record any_rank_used.
func revalidateVoiceMoveAuthorityTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, targetID, sourceID, destID string,
) (rbac.VoiceRank, error) {
	mod := &voiceModContext{
		serverID: serverID, targetID: targetID,
		parent: rbac.PermMoveMembers, sub: rbac.PermMoveMembersAnyRank, scope: scopeMove,
	}
	if err := revalidateVoiceModAuthorityTx(ctx, tx, r, mod, actorID); err != nil {
		return 0, err
	}
	destPerms, actorAdmin, err := authorizeMoveDestinationTx(ctx, tx, r, serverID, actorID, destID, false, mod.need)
	if err != nil {
		return 0, err
	}
	if !voiceChannelHasAll(destPerms, tempGrantAllow, actorAdmin) {
		return 0, errVoiceModPermission
	}
	visible, err := authorizeMoveSourcesTx(ctx, tx, r, serverID, actorID, mod.need, []string{sourceID})
	if err != nil {
		return 0, err
	}
	if len(visible) == 0 {
		return 0, errTemporaryGrantSourceChanged
	}
	return mod.rank, nil
}

// filterAuthorizedSessionSpecsTx keeps the session command specs whose channel
// the actor can see. For each distinct channel: absent or not VIEW drops its
// specs; VIEW without parent refuses the whole request with
// errVoiceModPermission, and VIEW and parent without need refuse it with
// errVoiceModHierarchy (A15), so an action is applied to every session the
// actor can see or refused. need is parent, or parent with its any-rank bit
// for a target the actor does not reach (voiceNeed). A zero parent or need is
// errVoiceModZeroPermission, and a spec without a channel ID is an internal
// error, never a pass. Every test is voiceChannelHasAll. The session mute and
// deafen and Disconnect decide here, with need recomputed in the transaction.
func filterAuthorizedSessionSpecsTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string,
	parent, need rbac.Permission, specs []voicecommand.CommandSpec,
) ([]voicecommand.CommandSpec, error) {
	return filterSessionSpecsByChannelTx(ctx, tx, r, serverID, actorID,
		sessionSpecAction{parent: parent, need: need, specs: specs})
}

// sessionSpecAction is what a session filter decides: the session command
// specs, and what the actor must hold on each visible spec's channel: parent,
// or else the refusal is errVoiceModPermission, and need, or else it is
// errVoiceModHierarchy.
type sessionSpecAction struct {
	parent, need rbac.Permission
	specs        []voicecommand.CommandSpec
}

// filterSessionSpecsByChannelTx is the body of filterAuthorizedSessionSpecsTx.
// It resolves the actor's permissions on each distinct channel with
// resolveActorVoiceModChannelTx, and reads the actor's raw Administrator once
// for every channel.
func filterSessionSpecsByChannelTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID string,
	action sessionSpecAction,
) ([]voicecommand.CommandSpec, error) {
	parent, need, specs := action.parent, action.need, action.specs
	if parent == 0 || need == 0 {
		return nil, errVoiceModZeroPermission
	}
	for i, spec := range specs {
		if spec.ChannelID == nil || *spec.ChannelID == "" {
			return nil, fmt.Errorf("voice session command spec %d has no channel ID", i)
		}
	}
	kept := make([]voicecommand.CommandSpec, 0, len(specs))
	if len(specs) == 0 {
		return kept, nil
	}
	actorAdmin, err := actorRawAdministratorTx(ctx, tx, serverID, actorID)
	if err != nil {
		return nil, err
	}
	// decide reports whether the actor can see channelID and, when they can,
	// refuses the request unless they hold parent and need there.
	decide := func(channelID string) (bool, error) {
		perms, present, err := resolveActorVoiceModChannelTx(ctx, tx, r, serverID, actorID, channelID)
		if err != nil {
			return false, err
		}
		if !present || !voiceChannelHasAll(perms, rbac.PermViewVoiceChannels, actorAdmin) {
			return false, nil
		}
		return true, voiceChannelSplit(perms, parent, need, actorAdmin)
	}
	visibleByChannel := make(map[string]bool, len(specs))
	for _, spec := range specs {
		channelID := *spec.ChannelID
		visible, decided := visibleByChannel[channelID]
		if !decided {
			if visible, err = decide(channelID); err != nil {
				return nil, err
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
// this server on which the actor holds VIEW, parent and need. A zero parent or
// need is errVoiceModZeroPermission. A missing VIEW or parent, including a
// missing, non-voice or foreign channel, is errVoiceModPermission; VIEW and
// parent without need is errVoiceModHierarchy (A15). Every test is
// voiceChannelHasAll. Only RevokeTempAccess calls it, which channel scope
// alone authorizes (#452 D-M6), with the rank's need (L14).
func requireActorVoiceChannelPermTx(
	ctx context.Context, tx *sql.Tx, r *rbac.Resolver, serverID, actorID, channelID string, parent, need rbac.Permission,
) error {
	if parent == 0 || need == 0 {
		return errVoiceModZeroPermission
	}
	perms, present, err := resolveActorVoiceModChannelTx(ctx, tx, r, serverID, actorID, channelID)
	if err != nil {
		return err
	}
	if !present {
		return errVoiceModPermission
	}
	actorAdmin, err := actorRawAdministratorTx(ctx, tx, serverID, actorID)
	if err != nil {
		return err
	}
	return voiceChannelSplit(perms, rbac.PermViewVoiceChannels|parent, need, actorAdmin)
}
