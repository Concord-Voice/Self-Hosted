package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

// The dangerous-action gates on the two override upserts (#3454 T8),
// UpsertChannelOverride and UpsertCategoryOverride. They reuse the role gate's
// helpers (role_gates.go) in the same order:
//
//  1. chargeRoleGate, before BeginTx. Both purposes are always fresh, so it
//     reads no grace;
//  2. inside the authority transaction's write, after the GuardTx the write
//     already runs (A-8): lockRoleGateTx at NO KEY UPDATE and servers FOR
//     UPDATE, both already held by withAuthorityCapture, so the gate adds no
//     lock edge; then the route's ManageChannels and escalation verdicts (I7);
//     then the row locks the write already took; then the prior allow, and
//     requireRoleGate when the new allow newly confers a dangerous bit;
//  3. after COMMIT, settleRoleGate.
//
// The gate fires on (new_allow &^ prior_allow) & D ≠ 0 (grantsDangerous), both
// merged values (D-P32). Denies are never gated: adding or
// removing one confers nothing. On an enforcing server the category upsert also
// fires when its own sync copy would newly confer a D bit other than the
// any-rank bits on a synced child, for ANY target (categoryCopyFires):
// the copy rewrites every child from every category row, so a request whose
// own row confers nothing can still restore another target's dangerous allow a
// child had diverged from. The copy that runs when a channel is created in, or
// moved into, a synced category stays ungated (C11).

// The prior allow is read FOR NO KEY UPDATE, the lock the upsert's own
// ON CONFLICT DO UPDATE takes anyway (it writes no key column), so it adds no
// lock strength. Under READ COMMITTED it reads the latest committed version; a
// row that does not exist yet, or was deleted concurrently, is prior 0, which
// can only over-gate (#3454 §4).
//
// It is the merged allow, inactive_any_rank included (D-P32), as
// the request is: setting an any-rank flag fires whether its base permission
// is on or off in the row, and turning the base permission on or off never
// does, because the merged flag state does not change.
const (
	channelOverridePriorAllowQuery = `
		SELECT allow | inactive_any_rank FROM channel_permission_overrides
		WHERE channel_id = $1 AND target_type = $2 AND target_id = $3
		FOR NO KEY UPDATE`
	categoryOverridePriorAllowQuery = `
		SELECT allow | inactive_any_rank FROM category_permission_overrides
		WHERE category_id = $1 AND target_type = $2 AND target_id = $3
		FOR NO KEY UPDATE`
)

// categoryCopyFiresQuery is the category upsert's copy arm in one statement:
// for each post-write category row (the category's current rows with the
// request's own row substituted or added) and each locked synced child,
// (cat_allow &^ child_allow) & D ≠ 0, a missing child row being 0. It takes no
// row lock, so it adds no upgrade ahead of the copy's own DELETE. The children
// are already held FOR UPDATE by withStableSyncedCategoryAuthority, the lock
// the channel override upsert and delete (lockChannelOverrideAuthority) and
// every category override write take before touching these rows, so under
// READ COMMITTED it reads what the copy will overwrite. A category row the
// copy would skip (a role outside the server) is still counted, which can
// only over-gate.
const categoryCopyFiresQuery = `
	SELECT EXISTS (
		SELECT 1
		FROM (
			SELECT target_type, target_id, allow FROM category_permission_overrides
			WHERE category_id = $1 AND NOT (target_type = $2 AND target_id = $3)
			UNION ALL
			SELECT $2::varchar, $3::uuid, $4::bigint
		) AS post
		CROSS JOIN unnest($5::uuid[]) AS child(channel_id)
		LEFT JOIN channel_permission_overrides AS cur
			ON cur.channel_id = child.channel_id
			AND cur.target_type = post.target_type AND cur.target_id = post.target_id
		WHERE ((post.allow & ~COALESCE(cur.allow, 0)) & $6::bigint) <> 0
	)`

// authorizeOverrideUpsert is both upserts' pooled pre-check: ManageChannels at
// server scope, then the escalation check on the requested allow. A
// ManageChannels denial the MFA mask caused is answered with RS5's
// mfa_enrollment_required (#3454 §14.1), read on the pool as the denial was
// decided; any other denial keeps the generic 403. It writes the response and
// returns false on any refusal.
//
// delegated is the channel route's delegated pre-check (#452 §7.2 pool step
// 4), which decides for an actor without server-scope ManageChannels in place
// of the refusal below. The category route passes nil: it stays server-scoped.
func (h *Handler) authorizeOverrideUpsert(
	c *gin.Context, serverID, userID string, req UpsertOverrideRequest, delegated func() bool,
) bool {
	ctx := c.Request.Context()
	hasPerm, err := h.resolver.HasPermission(ctx, serverID, userID, "", PermManageChannels)
	if err != nil {
		h.log.Error(errMsgFailedCheckPermissions, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPermissions})
		return false
	}
	if !hasPerm && delegated != nil {
		return delegated()
	}
	if !hasPerm {
		if e := EnrollmentDenial(ctx, h.db, serverID, "", userID, PermManageChannels); e != nil {
			mfaenforce.WriteError(c, h.log, e, nil)
			return false
		}
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
		return false
	}
	actorPerms, err := h.resolver.GetEffectivePermissions(ctx, serverID, userID, "")
	if err != nil {
		h.log.Error(errMsgFailedGetActorPerms, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errMsgFailedCheckPermissions})
		return false
	}
	if overrideUpsertEscalationVerdict(actorPerms, req.Allow) != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgCannotGrantPerms})
		return false
	}
	return true
}

// authorizeOverrideUpsertTx is the head of both upserts' write: GuardTx and
// its classification, unchanged (A-8); then the gate's locks; then the
// route's ManageChannels and escalation verdicts on tx (I7).
//
// A ManageChannels denial the mask caused is answered with RS5 on tx, at
// server scope like the check that made it. The escalation denial needs no
// RS5: ManageChannels is a masked bit, so an actor the mask binds has already
// been refused above.
//
// It also returns actorPerms, the masked server-scope value
// resolveManageChannelsTx read, for the caller's any-rank verdict.
func (h *Handler) authorizeOverrideUpsertTx(
	ctx context.Context, tx *sql.Tx, serverID, userID, tokenEpoch string, allow int64, confirm roleGateConfirm,
) (mfaenforce.Gate, Permission, error) {
	g, err := lockOverrideUpsertGateTx(ctx, tx, serverID, userID, tokenEpoch, confirm)
	if err != nil {
		return g, 0, err
	}
	actorPerms, err := h.resolveManageChannelsTx(ctx, tx, serverID, userID)
	if errors.Is(err, errManageChannelsDenied) {
		if e := EnrollmentDenial(ctx, tx, serverID, "", userID, PermManageChannels); e != nil {
			return g, 0, e
		}
	}
	if err != nil {
		return g, 0, err
	}
	return g, actorPerms, overrideUpsertEscalationVerdict(actorPerms, allow)
}

// authorizeChannelOverrideUpsertTx is authorizeOverrideUpsertTx for the
// channel route (#452 §7.2 transaction steps 1 and 2): the same GuardTx and
// gate locks, then ResolveServerPermissionsTx. With server-scope
// ManageChannels the escalation verdict runs unchanged and actorPerms is the
// masked server-scope value, for the any-rank verdict. Without it, delegated
// is true, actorPerms is 0, and the caller takes the delegated path, which
// decides the denial and its RS5 itself; no verdict is returned here.
func (h *Handler) authorizeChannelOverrideUpsertTx(
	ctx context.Context, tx *sql.Tx, serverID, userID, tokenEpoch string, allow int64, confirm roleGateConfirm,
) (g mfaenforce.Gate, actorPerms Permission, delegated bool, err error) {
	if g, err = lockOverrideUpsertGateTx(ctx, tx, serverID, userID, tokenEpoch, confirm); err != nil {
		return g, 0, false, err
	}
	actorPerms, err = h.resolveManageChannelsTx(ctx, tx, serverID, userID)
	if errors.Is(err, errManageChannelsDenied) {
		return g, 0, true, nil
	}
	if err != nil {
		return g, 0, false, err
	}
	return g, actorPerms, false, overrideUpsertEscalationVerdict(actorPerms, allow)
}

// lockOverrideUpsertGateTx is the head both upserts' writes share: GuardTx and
// its classification, unchanged (A-8), then the gate's locks.
func lockOverrideUpsertGateTx(
	ctx context.Context, tx *sql.Tx, serverID, userID, tokenEpoch string, confirm roleGateConfirm,
) (mfaenforce.Gate, error) {
	if err := credepoch.GuardFamilyTx(ctx, tx, userID, tokenEpoch); err != nil {
		return mfaenforce.Gate{}, err
	}
	return lockRoleGateTx(ctx, tx, serverID, userID, stepup.LockForNoKeyUpdate, mfaenforce.ServerForUpdate, confirm)
}

// ErrOverrideCopyExceedsActor is returned when copying category ALLOW
// overrides onto a channel would confer bits the actor lacks at server scope.
var ErrOverrideCopyExceedsActor = errors.New("copied overrides confer permissions the actor lacks")

// authorizeOverrideCopy checks whether actorPerms (masked server scope) covers
// copiedAllow. Administrator passes unconditionally.
func authorizeOverrideCopy(actorPerms Permission, copiedAllow int64) error {
	if actorPerms.Has(PermAdministrator) {
		return nil
	}
	if Permission(copiedAllow)&^actorPerms != 0 {
		return ErrOverrideCopyExceedsActor
	}
	return nil
}

// readCategoryCopiedAllowTx computes the BIT_OR of category ALLOW bits that
// would actually land on channelIDs after child type-masking and server-role
// validation (matching replaceChannelOverridesForSyncTx).
func readCategoryCopiedAllowTx(ctx context.Context, q rowQuerier, categoryID string, channelIDs []string) (int64, error) {
	if len(channelIDs) == 0 {
		return 0, nil
	}
	var copied int64
	if err := q.QueryRowContext(ctx, `
		SELECT COALESCE(BIT_OR(
			category.allow & CASE WHEN ch.type = 'voice' THEN $3::bigint ELSE $4::bigint END
		), 0)
		FROM category_permission_overrides AS category
		JOIN channels AS ch ON ch.id = ANY($2::uuid[])
		WHERE category.category_id = $1
		  AND (category.target_type <> 'role' OR EXISTS (
			SELECT 1 FROM roles AS role
			JOIN channel_groups AS category_group ON category_group.server_id = role.server_id
			WHERE category_group.id = $1 AND role.id = category.target_id
		  ))`,
		categoryID, pq.Array(channelIDs),
		int64(VoiceChannelOverridablePermissions), int64(TextChannelOverridablePermissions),
	).Scan(&copied); err != nil {
		return 0, fmt.Errorf("read copied category allow overrides: %w", err)
	}
	return copied, nil
}

// overrideUpsertEscalationVerdict is the server-manager path's escalation
// check on the requested allow: subsetEscalationVerdict, so an Administrator
// is exempt and anyone else may allow only bits they hold at server scope.
// The any-rank bits are left out here and never in subsetEscalationVerdict,
// which AssignRole's count of a role's flags shares (any-rank D-P28): the
// any-rank verdict governs them, after this check.
func overrideUpsertEscalationVerdict(actorPerms Permission, allow int64) error {
	return subsetEscalationVerdict(actorPerms, int64(Permission(allow)&^AnyRankPermissions))
}

// subsetEscalationVerdict is the one escalation subset check of the role and
// override writers: errEscalationDenied when conferred carries a bit
// actorPerms lacks, unless actorPerms carries Administrator (bit 62), which
// implies every other bit and bypasses permission gates by design (Mark,
// 2026-12-02). Every caller passes MASKED permissions: on an enforcing server
// MFAMask.Apply clears bit 62 from an unenrolled Administrator, who is then
// checked bitwise like anyone else.
func subsetEscalationVerdict(actorPerms Permission, conferred int64) error {
	if !actorPerms.Has(PermAdministrator) && Permission(conferred)&^actorPerms != 0 {
		return errEscalationDenied
	}
	return nil
}

// overrideGateInput is what requireOverrideGate decides over: the prior-allow
// read (priorQuery, keyed by parentID, the channel or the category), the
// request, the actor and their confirmation, and the category's locked synced
// child set. The channel upsert, which copies nothing, leaves syncedChildIDs
// nil.
type overrideGateInput struct {
	priorQuery, parentID string
	req                  UpsertOverrideRequest
	actorID              string
	confirm              roleGateConfirm
	syncedChildIDs       []string
}

// requireOverrideGate runs the gate when the requested allow newly confers a
// dangerous grant over the target row's prior allow, read with in.priorQuery
// (keyed by in.parentID, the channel or the category), or, for the category
// upsert, when its sync copy would (categoryCopyFires). in.syncedChildIDs is
// the category's locked synced child set; the channel upsert, which copies
// nothing, passes nil. Both arms feed the one Require. An allow that carries
// no dangerous bit cannot fire the first arm whatever the prior holds, so it
// skips the read and leaves the statement trace as it was before #3454. It
// runs after the route's verdicts and before any write, so a refusal writes
// nothing.
func (h *Handler) requireOverrideGate(
	ctx context.Context, tx *sql.Tx, g mfaenforce.Gate, in overrideGateInput,
) (mfaenforce.Outcome, error) {
	fires, err := overrideAllowFires(ctx, tx, in.priorQuery, in.parentID, in.req)
	if err != nil {
		return mfaenforce.Unconfirmed, err
	}
	// Require ignores fires off an enforcing server, so the copy arm is read
	// only where it can decide something.
	if !fires && g.Enforcing && len(in.syncedChildIDs) > 0 {
		if fires, err = categoryCopyFires(ctx, tx, in.parentID, in.req, in.syncedChildIDs); err != nil {
			return mfaenforce.Unconfirmed, err
		}
	}
	return h.requireRoleGate(ctx, tx, g, in.actorID, in.confirm, fires)
}

// overrideAllowFires is the request's own arm: grantsDangerous over the
// target row's merged prior allow, a missing row being prior 0. req.Allow is
// the merged wire value.
func overrideAllowFires(ctx context.Context, tx *sql.Tx, priorQuery, parentID string, req UpsertOverrideRequest) (bool, error) {
	if Permission(req.Allow)&dangerousGrantPermissions == 0 {
		return false, nil
	}
	var prior int64
	err := tx.QueryRowContext(ctx, priorQuery, parentID, req.TargetType, req.TargetID).Scan(&prior)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("read prior override allow: %w", err)
	}
	return grantsDangerous(prior, req.Allow), nil
}

// categoryCopyFires is the category upsert's copy arm: whether rewriting the
// locked synced children from the post-write category rows newly confers a
// dangerous grant on any target of any child (categoryCopyFiresQuery).
//
// The any-rank bits are masked out (LF, D-P32): a copy onto
// synced children never prompts for them, because the category's own row took
// the request arm when it was written. With bits 62, 25 and 4 outside the
// override catalog, the arm can no longer fire, as #452 found (D-P3).
func categoryCopyFires(
	ctx context.Context, tx *sql.Tx, categoryID string, req UpsertOverrideRequest, syncedChildIDs []string,
) (bool, error) {
	var fires bool
	if err := tx.QueryRowContext(ctx, categoryCopyFiresQuery, categoryID, req.TargetType, req.TargetID, req.Allow,
		pq.Array(syncedChildIDs), int64(dangerousGrantPermissions&^AnyRankPermissions)).Scan(&fires); err != nil {
		return false, fmt.Errorf("read category copy conferral: %w", err)
	}
	return fires, nil
}
