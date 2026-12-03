package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfaenforce"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/requestid"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
)

// The delegated override decision (#452 PR 2, spec §7.2, invariant I1). An
// actor without server-scope Manage Channels (bit 3) who holds Manage
// Permissions (bit 30) on a channel may edit that channel's overrides, but only
// within rules R1-R7. delegatedOverrideDecision is those rules and nothing
// else: it is pure, and every fact it needs is passed in. The caller decides
// who takes the delegated path, resolves the facts on the same q (the pool for
// the advisory pre-check, tx against the locked state), and maps every refusal
// to the existing 403 {"error": errMsgInsufficientPermissions}, byte for byte
// (I2). The sentinels below are internal: neither their text nor the rule that
// refused ever reaches the response.

// delegationManagerBits are the bits a delegated actor may neither change nor
// edit a row that carries (R2, R3): bit 3 (Manage Channels), bit 30 (Manage
// Permissions) and bit 62 (Administrator). A row that carries any of them is
// server-manager territory.
//
// Bit 62 is here for legacy state only (spec I7). The validator and the CHECK
// on the override tables already refuse bit 62 on every new write, but a bit-62
// row written before the cleanup runner reached its channel is still stored,
// and the resolver's override fold ORs a bit-62 allow into the actor's channel
// value as a plain bit. R4 alone would then let an actor who holds bit 62 that
// way remove another row's bit-62 deny, and a member whose bit-62 allow
// survives becomes a channel superuser (D-P1).
const delegationManagerBits = PermManageChannels | PermManageChannelPermissions | PermAdministrator

// errDelegatedOverrideRefused is the parent of every delegated refusal, so a
// caller maps them all to the one 403 with errors.Is. Each rule's sentinel
// wraps it, so a test can still assert which rule refused.
var errDelegatedOverrideRefused = errors.New("rbac: delegated override refused")

var (
	// errDelegationR2ChangesManagerBit: the write changes bit 3, 30 or 62, in
	// allow or deny.
	errDelegationR2ChangesManagerBit = fmt.Errorf("%w: R2 the write changes bit 3, 30 or 62", errDelegatedOverrideRefused)
	// errDelegationR3RowCarriesManagerBit: the stored row carries bit 3, 30 or
	// 62, in allow or deny.
	errDelegationR3RowCarriesManagerBit = fmt.Errorf("%w: R3 the stored row carries bit 3, 30 or 62", errDelegatedOverrideRefused)
	// errDelegationR4ChangedBitNotHeld: a changed bit is outside the actor's
	// masked channel permissions.
	errDelegationR4ChangedBitNotHeld = fmt.Errorf("%w: R4 the actor does not hold every changed bit", errDelegatedOverrideRefused)
	// errDelegationR5SelfGain: the write would give the actor a raw bit they do
	// not hold before it.
	errDelegationR5SelfGain = fmt.Errorf("%w: R5 the write gains the actor a permission", errDelegatedOverrideRefused)
	// errDelegationR6TargetIsActor: a user target is the acting user.
	errDelegationR6TargetIsActor = fmt.Errorf("%w: R6 the target user is the actor", errDelegatedOverrideRefused)
	// errDelegationR6TargetNotOutranked: the actor does not outrank a user
	// target.
	errDelegationR6TargetNotOutranked = fmt.Errorf("%w: R6 the actor does not outrank the target user", errDelegatedOverrideRefused)
	// errDelegationR6TargetNotMember: a user target is not a member of the
	// server, so there is no rank to outrank. CheckHierarchyTx would rank them
	// at position 0, below every positioned actor.
	errDelegationR6TargetNotMember = fmt.Errorf("%w: R6 the target user is not a member of this server", errDelegatedOverrideRefused)
	// errDelegationR7RoleNotBelowActor: a role target other than @all is not
	// strictly below the actor's highest role.
	errDelegationR7RoleNotBelowActor = fmt.Errorf("%w: R7 the target role is not below the actor's highest role", errDelegatedOverrideRefused)
	// errDelegationUnknownTargetType: the target is neither "user" nor "role",
	// so neither R6 nor R7 can hold. It is refused, never let through.
	errDelegationUnknownTargetType = fmt.Errorf("%w: unknown target type", errDelegatedOverrideRefused)
)

// overrideTarget is the hierarchy facts R6 and R7 read about the override row's
// target. The caller resolves them on the same q as the permission values.
// Only the facts for targetType are read; the others are ignored.
type overrideTarget struct {
	// targetType is "user" or "role", as candidateOverride spells it. Any other
	// value is refused.
	targetType string

	// isActor is true when a user target is the acting user (R6). The caller
	// compares canonical IDs.
	isActor bool
	// actorOutranks is true when CheckHierarchyTx(actor, target) returned nil
	// for a user target (R6). A caller that gets an operational error returns
	// it and does not decide. It never sets this true on an error.
	actorOutranks bool

	// isDefault is true when a role target is the server's @all role
	// (roles.is_default), which a delegated manager may always edit (R7,
	// D-M7).
	isDefault bool
	// position is a role target's roles.position (R7).
	position int
	// actorMaxPosition is the actor's highest role position on the server,
	// COALESCE(MAX(position), 0) over their member_roles, as CheckHierarchyTx
	// and roleGuardSelect compute it (R7).
	actorMaxPosition int
}

// delegatedOverrideDecision applies rules R1-R7 (spec §7.2) to one delegated
// override write and returns nil only when every rule passes. Otherwise it
// returns the sentinel of the first rule that refuses, in table order: R2, R3,
// R4, R5, then R6 or R7 by target type. R1 defines the changed bits and refuses
// nothing itself. Every rule runs on every write, a no-op included.
//
//   - actorMasked is the actor's channel permissions with the MFA mask, before
//     the write: the value the caller resolved for the bit-30 check (§7.2
//     upsert order, pool step 4 and transaction step 3) (D-P16).
//   - actorRawBefore and actorRawAfter are the actor's raw channel permissions
//     before and after the write: beforeRaw and afterRaw from
//     ChannelPermissionsWithCandidate (D-P16).
//   - prior is the stored row, or the zero value when no row exists.
//   - next is the proposed row. nil means delete, as in candidateOverride, and
//     a delete is decided as next = (0, 0) (§7.2 Delete).
//   - supersedesTemporaryGrant is true when the write replaces a live
//     move_granted row with a permanent one (R4 below). A delete never
//     supersedes.
//   - target is the row's target (R6, R7).
func delegatedOverrideDecision(
	actorMasked, actorRawBefore, actorRawAfter Permission, prior overrideBits, next *overrideBits,
	supersedesTemporaryGrant bool, target overrideTarget,
) error {
	var proposed overrideBits
	if next != nil {
		proposed = *next
	}

	// R1: changed := (prior.allow ^ next.allow) | (prior.deny ^ next.deny)
	changed := (prior.allow ^ proposed.allow) | (prior.deny ^ proposed.deny)
	// A supersession is a new permanent grant. The move grant's bits were the
	// mover's authority for the length of a visit, not this actor's, and the
	// upsert makes every bit of next permanent. So R4 counts each of them as
	// changed: a re-PUT of the grant's own bits would otherwise change nothing
	// and pass R4 while it made bits the actor lacks permanent. R2 and R3 stay
	// on the real prior row: R3 already refuses a prior row carrying a manager
	// bit, so any manager bit in next is in changed.
	r4Bits := changed
	if supersedesTemporaryGrant {
		r4Bits |= proposed.allow | proposed.deny
	}
	// R4 and R5 leave the any-rank bits to the any-rank verdict (Security#71,
	// D-P28). The mask goes on the final R4 bits, after the supersession OR,
	// which would otherwise add S back (review findings F4, B2); R1's changed
	// stays unmasked, since R2 reads it.
	r4Bits &^= AnyRankPermissions

	// R2: changed & (bit3|bit30) == 0, with bit 62 added for legacy rows (I7;
	// see delegationManagerBits).
	if changed&delegationManagerBits != 0 {
		return errDelegationR2ChangesManagerBit
	}
	// R3: (prior.allow|prior.deny) & (bit3|bit30) == 0, with bit 62 added for
	// legacy rows (I7). A row carrying any of them is server-manager territory.
	if (prior.allow|prior.deny)&delegationManagerBits != 0 {
		return errDelegationR3RowCarriesManagerBit
	}
	// R4: changed &^ actorMasked == 0. The actor holds every bit that changes,
	// in allow or deny, deletes included, S aside. On a supersession r4Bits is
	// (changed | next.allow | next.deny) &^ S (see above).
	// spec-ref §7.2: actorMasked is the holding before the write. The rule is
	// that the actor holds the bits, and §7.2 resolves the actor's channel
	// permissions before R1-R7 run. R4 is about authority over the bits being
	// changed; R5, on raw values, is what blocks self-gain. The test is
	// bitwise, so bit 62 in actorMasked confers no other bit here.
	if r4Bits&^actorMasked != 0 {
		return errDelegationR4ChangedBitNotHeld
	}
	// R5: no self-gain, actorRawAfter &^ actorRawBefore == 0 (D-M7, D-P16).
	// This blocks the #2724 self-unmute and an @all deny removal that frees
	// the actor. The gain excludes S (Security#71, D-P28): a set flag taking
	// effect with its base permission is not a gain, while gaining the base
	// permission still is.
	if (actorRawAfter&^actorRawBefore)&^AnyRankPermissions != 0 {
		return errDelegationR5SelfGain
	}

	switch target.targetType {
	case "user":
		// R6: refuse when the target is the actor, and require
		// CheckHierarchyTx(actor, target): the actor outranks the target.
		if target.isActor {
			return errDelegationR6TargetIsActor
		}
		if !target.actorOutranks {
			return errDelegationR6TargetNotOutranked
		}
	case "role":
		// R7: the role's position is strictly below the actor's highest role
		// position. @all passes.
		if !target.isDefault && target.position >= target.actorMaxPosition {
			return errDelegationR7RoleNotBelowActor
		}
	default:
		return errDelegationUnknownTargetType
	}
	return nil
}

// The delegated path's other outcomes (#452 §7.2). The two refusals wrap
// errDelegatedOverrideRefused, so every route maps them to the one 403 with
// the R1-R7 sentinels.
var (
	// errDelegationNoManagePermissions: the actor holds neither server-scope
	// bit 3 nor bit 30 on the channel, so neither path admits them (§7.2 "Who
	// takes the delegated path").
	errDelegationNoManagePermissions = fmt.Errorf("%w: the actor lacks Manage Permissions on the channel", errDelegatedOverrideRefused)
	// errDelegationRoleNotOnServer: a role target is not one of this server's
	// roles, so R7 has no position to compare. It is refused, never let
	// through.
	errDelegationRoleNotOnServer = fmt.Errorf("%w: the target role is not on this server", errDelegatedOverrideRefused)
	// errChannelOverrideSynced: a delegated write on a channel whose
	// permissions are synced with its category. It is the 409 of the PR 2 API
	// contract, never a 403.
	errChannelOverrideSynced = errors.New("rbac: channel permissions are synced with its category")
	// errDelegationCheckFailed is the text of every delegationCheckFailure.
	errDelegationCheckFailed = errors.New("rbac: delegated override check failed")
)

// errMsgChannelPermissionsSynced is the 409 body's error for
// errChannelOverrideSynced, beside "permissions_synced": true.
const errMsgChannelPermissionsSynced = "Channel permissions are synced with its category"

// delegationCheckFailure is a simulation or fact read that could not decide.
// Its text is always errDelegationCheckFailed's: the cause can echo a request
// value (uuid.Parse prints its input), and the routes log the error they get.
// Unwrap keeps the cause's class, so a lost membership still maps to the 403
// and a lock conflict to the busy refund. class names the read that failed,
// as a fixed failure_class for the route's log (logArgs).
type delegationCheckFailure struct {
	class string
	cause error
}

func (e delegationCheckFailure) Error() string { return errDelegationCheckFailed.Error() }

func (e delegationCheckFailure) Unwrap() []error { return []error{errDelegationCheckFailed, e.cause} }

// logArgs is what a route logs for the failure: its fixed failure_class and,
// for a database error, the SQLSTATE. Never the cause's text, which can echo
// a request value.
func (e delegationCheckFailure) logArgs() []any {
	args := []any{"failure_class", e.class}
	var pqErr *pq.Error
	if errors.As(e.cause, &pqErr) {
		args = append(args, "sqlstate", string(pqErr.Code))
	}
	return args
}

// delegatedRS5 is an EnrollmentDenial answer on the delegated path. A failed
// read (its 500) becomes a delegationCheckFailure, as the bit-30 probe's
// failure does, so one rule holds for every read that only chooses a refusal:
// the pool falls through to the transaction, which answers 500 (ruling 5).
func delegatedRS5(e *stepup.Error, class string) error {
	if e == nil {
		return nil
	}
	if e.Status == http.StatusInternalServerError {
		return delegationCheckFailure{class: class, cause: e.Cause}
	}
	return e
}

const (
	// delegatedRoleTargetSelect reads R7's facts in one statement: the target
	// role's is_default and position, and the actor's highest role position,
	// computed as roleGuardSelect computes actor_max_position. A role of
	// another server matches no row.
	delegatedRoleTargetSelect = `
	SELECT r.is_default, r.position,
	       (SELECT COALESCE(MAX(r2.position), 0)
	          FROM member_roles mr
	          INNER JOIN roles r2 ON mr.role_id = r2.id AND r2.server_id = mr.server_id
	         WHERE mr.server_id = $2 AND mr.user_id = $3) AS actor_max_position
	  FROM roles r
	 WHERE r.id = $1 AND r.server_id = $2`
	// delegatedRoleTargetQueryTx is the authoritative form, in the write
	// transaction: FOR SHARE OF r holds the target role's position and
	// is_default until commit, as roleGuardQuery does. Every writer of
	// roles.position takes the server visibility lock first, which this
	// transaction already holds, so the lock adds no cycle.
	delegatedRoleTargetQueryTx = delegatedRoleTargetSelect + `
	   FOR SHARE OF r`
	// delegatedRoleTargetPreCheckQuery is the pooled form. It carries no
	// locking clause, for the reason roleGuardPreCheckQuery gives.
	delegatedRoleTargetPreCheckQuery = delegatedRoleTargetSelect

	// channelOverridePriorBitsSelect reads the row a delegated upsert replaces
	// (§7.2 pool step 6). The pool reads it with its move-grant flag
	// (channelOverridePriorRowPreCheckQuery); the transaction locks it. Both
	// read the merged allow, inactive_any_rank included (Security#71), so R1
	// and the any-rank verdict compare merged values and an unchanged re-save
	// is never a change.
	channelOverridePriorBitsSelect = `
	SELECT allow | inactive_any_rank, deny FROM channel_permission_overrides
	WHERE channel_id = $1 AND target_type = $2 AND target_id = $3`
	// channelOverridePriorBitsLockQuery is the same read FOR UPDATE, in the
	// write transaction (§7.2 transaction step 5).
	channelOverridePriorBitsLockQuery = channelOverridePriorBitsSelect + `
	FOR UPDATE`
	// channelOverridePriorRowPreCheckQuery is the pool's prior-row read: the
	// bits, and whether the row is a live move grant the upsert would
	// supersede, under isSupersededTemporaryChannelGrant's predicate. It is
	// unlocked, and only refuses: the transaction decides on the flag it read
	// under the row lock (channelOverrideWriteState.supersededTemporaryGrant).
	channelOverridePriorRowPreCheckQuery = `
	SELECT allow | inactive_any_rank, deny,
	       target_type = 'user' AND is_temporary AND COALESCE(temporary_reason, '') = 'move_granted'
	FROM channel_permission_overrides
	WHERE channel_id = $1 AND target_type = $2 AND target_id = $3`

	// channelSyncedPreCheckQuery reads the sync flag on the pool (§7.2 pool
	// step 5).
	channelSyncedPreCheckQuery = `SELECT sync_permissions FROM channels WHERE id = $1`
	// delegatedChannelLockQuery locks the channel and reads its type, sync
	// flag and whether it is a linked chat under that lock (§7.2 transaction
	// step 3, #467 D8). A NULL type reads as "", which maps to C_text, as in
	// lockChannelOverrideAuthority. A voice channel's linked chat is locked
	// after it by FencePostStateLossTx, in the one channel lock order.
	delegatedChannelLockQuery = `
	SELECT COALESCE(type, ''), sync_permissions, linked_voice_channel_id IS NOT NULL FROM channels
	WHERE id = $1 AND server_id = $2
	FOR UPDATE`
)

// delegatedOverrideWrite is one delegated override write: the channel, the
// row's target, the stored row (the zero value when there is none), the
// proposed row (nil for a delete), and whether the write supersedes a live
// move grant (never on a delete).
type delegatedOverrideWrite struct {
	serverID, actorID, channelID string
	targetType, targetID         string
	prior                        overrideBits
	next                         *overrideBits
	supersedesTemporaryGrant     bool
}

// requestedOverrideBits is an upsert request's proposed row.
func requestedOverrideBits(req UpsertOverrideRequest) *overrideBits {
	return &overrideBits{allow: Permission(req.Allow), deny: Permission(req.Deny)}
}

// decideDelegatedOverride resolves on q the facts R5-R7 read and applies
// R1-R7 (delegatedOverrideDecision). actorMasked is the actor's masked channel
// permissions before the write, the value the caller's bit-30 check read: the
// cached value on the pool, ResolveChannelPermissionsTx in the transaction.
// The raw before and after values come from ChannelPermissionsWithCandidate on
// the same q; its afterMasked is not used (D-P16). roleTargetQuery is the
// pooled or the locked form of delegatedRoleTargetSelect.
//
// It returns nil, a refusal wrapping errDelegatedOverrideRefused, or a
// delegationCheckFailure when a read could not decide.
func (h *Handler) decideDelegatedOverride(
	ctx context.Context, q rowsQuerier, roleTargetQuery string, actorMasked Permission, w delegatedOverrideWrite,
) error {
	beforeRaw, afterRaw, _, err := h.resolver.ChannelPermissionsWithCandidate(ctx, q, w.serverID, w.actorID, w.channelID,
		&candidateOverride{targetType: w.targetType, targetID: w.targetID, next: w.next})
	if err != nil {
		return delegationCheckFailure{class: "delegated_simulation", cause: err}
	}
	target, err := h.delegatedOverrideTarget(ctx, q, roleTargetQuery, w)
	if err != nil {
		return err
	}
	return delegatedOverrideDecision(actorMasked, beforeRaw, afterRaw, w.prior, w.next, w.supersedesTemporaryGrant, target)
}

// delegatedOverrideTarget reads R6's or R7's facts about the row's target on
// q, from the database and never from the request. A user target compares
// canonical ids, and outranks only on a nil CheckHierarchyTx: a hierarchy
// violation leaves actorOutranks false, and any other error is a
// delegationCheckFailure. A user target who is not a member of the server is
// refused before the hierarchy is read, because CheckHierarchyTx ranks a
// non-member at position 0 and a positioned actor would outrank them. An
// unknown target type reads nothing, and the decision refuses it.
func (h *Handler) delegatedOverrideTarget(
	ctx context.Context, q rowQuerier, roleTargetQuery string, w delegatedOverrideWrite,
) (overrideTarget, error) {
	target := overrideTarget{targetType: w.targetType}
	switch w.targetType {
	case "user":
		actorID, err := requestid.Canonical(w.actorID)
		if err != nil {
			return target, delegationCheckFailure{class: "delegated_target_id", cause: err}
		}
		subjectID, err := requestid.Canonical(w.targetID)
		if err != nil {
			return target, delegationCheckFailure{class: "delegated_target_id", cause: err}
		}
		target.isActor = subjectID == actorID
		if target.isActor {
			return target, nil // R6 refuses; the hierarchy is not read.
		}
		var member bool
		if err := q.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)`,
			w.serverID, subjectID,
		).Scan(&member); err != nil {
			return target, delegationCheckFailure{class: "delegated_target_member", cause: err}
		}
		if !member {
			return target, errDelegationR6TargetNotMember
		}
		hierarchyErr := h.resolver.CheckHierarchyTx(ctx, q, w.serverID, actorID, subjectID)
		if hierarchyErr != nil && !errors.Is(hierarchyErr, ErrHierarchyViolation) {
			return target, delegationCheckFailure{class: "delegated_hierarchy", cause: hierarchyErr}
		}
		target.actorOutranks = hierarchyErr == nil
	case "role":
		err := q.QueryRowContext(ctx, roleTargetQuery, w.targetID, w.serverID, w.actorID).
			Scan(&target.isDefault, &target.position, &target.actorMaxPosition)
		if errors.Is(err, sql.ErrNoRows) {
			return target, errDelegationRoleNotOnServer
		}
		if err != nil {
			return target, delegationCheckFailure{class: "delegated_role_target", cause: err}
		}
	}
	return target, nil
}

// readChannelOverridePriorBits reads the stored row for one target with query,
// channelOverridePriorBitsSelect on the pool or channelOverridePriorBitsLockQuery
// in the transaction. A missing row is the zero value.
func readChannelOverridePriorBits(
	ctx context.Context, q rowQuerier, query, channelID, targetType, targetID string,
) (overrideBits, error) {
	var allow, deny int64
	err := q.QueryRowContext(ctx, query, channelID, targetType, targetID).Scan(&allow, &deny)
	if errors.Is(err, sql.ErrNoRows) {
		return overrideBits{}, nil
	}
	if err != nil {
		return overrideBits{}, delegationCheckFailure{class: "delegated_prior_row", cause: err}
	}
	return overrideBits{allow: Permission(allow), deny: Permission(deny)}, nil
}

// readChannelOverridePriorRowPreCheck is the pool's prior-row read
// (channelOverridePriorRowPreCheckQuery): the stored bits, and whether the
// upsert would supersede a live move grant. A missing row is the zero value
// and supersedes nothing.
func readChannelOverridePriorRowPreCheck(
	ctx context.Context, q rowQuerier, channelID, targetType, targetID string,
) (overrideBits, bool, error) {
	var allow, deny int64
	var supersedes bool
	err := q.QueryRowContext(ctx, channelOverridePriorRowPreCheckQuery, channelID, targetType, targetID).
		Scan(&allow, &deny, &supersedes)
	if errors.Is(err, sql.ErrNoRows) {
		return overrideBits{}, false, nil
	}
	if err != nil {
		return overrideBits{}, false, delegationCheckFailure{class: "delegated_prior_row", cause: err}
	}
	return overrideBits{allow: Permission(allow), deny: Permission(deny)}, supersedes, nil
}

// delegatedEntryDenial is RS5 for a delegated-path denial (§7.2 RS5): the
// enrollment answer when the MFA mask withheld server-scope bit 3, or bit 30
// on the channel, else nil for the generic 403. q is the querier the denial
// came from: the pool on the pre-check, tx in the transaction.
//
// The bit-30 answer is offered only when enrolling would lift the denial
// under lacksBit30's own rule (enrollmentCouldGrantManagePermissions).
// EnrollmentDenial reads raw bit 62 as every permission, so a legacy
// channel-override allow of bit 62 would otherwise earn the enrollment answer,
// and the member would still get the 403 after enrolling. That check runs
// first, on every bit-30 denial, and the bit-30 EnrollmentDenial only when it
// holds, as channelManageChannelsDenial orders them: the reads a denial makes
// then depend on the actor's own permissions, never on whether the server
// enforces MFA (A.7). A read failure in that check or in either
// EnrollmentDenial is a delegationCheckFailure: the pool falls through, the
// transaction answers 500.
func (h *Handler) delegatedEntryDenial(ctx context.Context, q rowsQuerier, serverID, channelID, actorID string) error {
	if err := delegatedRS5(EnrollmentDenial(ctx, q, serverID, "", actorID, PermManageChannels), "delegated_rs5_server_read"); err != nil {
		return err
	}
	lifts, err := h.enrollmentCouldGrantManagePermissions(ctx, q, serverID, channelID, actorID)
	if err != nil {
		return delegationCheckFailure{class: "delegated_rs5_probe", cause: err}
	}
	if !lifts {
		return nil
	}
	return delegatedRS5(EnrollmentDenial(ctx, q, serverID, channelID, actorID, PermManageChannelPermissions), "delegated_rs5_channel_read")
}

// enrollmentCouldGrantManagePermissions reports whether the actor would hold
// bit 30 on channelID under lacksBit30 once the MFA mask is lifted: as the
// owner (whose raw value, OwnerPermissions, carries bit 30), through a role
// base that holds bit 62 (the Administrator bypass), or through a raw channel
// value that holds bit 30 without counting bit 62. raw is the stored state
// before the mask, from RawChannelPermissions, which reads no enrollment, so
// this probe issues the same statements whether or not the server enforces
// MFA. Raw-only is sound here because the probe only chooses between two
// refusals after the masked entry check has denied. A non-member, or a channel
// outside the server (ErrChannelNotInServer wraps ErrNotMember), cannot lift.
// It runs only on a denial, on the querier the denial came from.
func (h *Handler) enrollmentCouldGrantManagePermissions(
	ctx context.Context, q rowsQuerier, serverID, channelID, actorID string,
) (bool, error) {
	raw, err := h.resolver.RawChannelPermissions(ctx, q, serverID, actorID, channelID)
	if errors.Is(err, ErrNotMember) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if (raw&^PermAdministrator)&PermManageChannelPermissions != 0 {
		return true, nil
	}
	if raw&PermAdministrator == 0 {
		return false, nil
	}
	base, err := RawRolePermissions(ctx, q, serverID, actorID)
	if err != nil {
		return false, err
	}
	return base&PermAdministrator != 0, nil
}

// preCheckDelegatedChannel is the delegated path's pooled entry (§7.2 upsert
// order, pool steps 4 and 5), for an actor the cached check found without
// server-scope bit 3. It reads the cached channel permissions: without bit 30
// (lacksBit30) it refuses, with RS5 when it applies; on a synced channel it
// returns the 409. Otherwise it returns the cached masked value, which R4
// reads. It runs no strip: the pool only refuses.
func (h *Handler) preCheckDelegatedChannel(ctx context.Context, serverID, actorID, channelID string) (Permission, error) {
	actorMasked, err := h.resolver.GetEffectivePermissions(ctx, serverID, actorID, channelID)
	if err != nil {
		return 0, delegationCheckFailure{class: "delegated_entry_resolve", cause: err}
	}
	if lacksBit30(actorMasked) {
		if err := h.delegatedEntryDenial(ctx, h.db, serverID, channelID, actorID); err != nil {
			return 0, err
		}
		return 0, errDelegationNoManagePermissions
	}
	var synced bool
	if err := h.db.QueryRowContext(ctx, channelSyncedPreCheckQuery, channelID).Scan(&synced); err != nil {
		return 0, delegationCheckFailure{class: "delegated_synced_read", cause: err}
	}
	if synced {
		return 0, errChannelOverrideSynced
	}
	return actorMasked, nil
}

// respondDelegatedPreCheck answers a pooled delegated verdict. It writes a
// refusal and returns false: RS5, the 403 (a rule, the bit-30 entry, or a
// lost membership), or the synced 409. It returns true to send the write on to
// its transaction, both when the pool admitted it and when the pool could not
// decide (I2: pool checks only refuse, and a pool error falls through to the
// authoritative check on the locked state).
func (h *Handler) respondDelegatedPreCheck(c *gin.Context, err error) bool {
	var stepErr *stepup.Error
	switch {
	case err == nil:
		return true
	case errors.As(err, &stepErr):
		mfaenforce.WriteError(c, h.log, err, nil)
	case errors.Is(err, errDelegatedOverrideRefused), errors.Is(err, ErrNotMember):
		c.JSON(http.StatusForbidden, gin.H{"error": errMsgInsufficientPermissions})
	case errors.Is(err, errChannelOverrideSynced):
		respondChannelOverrideSynced(c)
	default:
		return true
	}
	return false
}

// respondChannelOverrideSynced writes the PR 2 409 for errChannelOverrideSynced.
func respondChannelOverrideSynced(c *gin.Context) {
	c.JSON(http.StatusConflict, gin.H{"error": errMsgChannelPermissionsSynced, "permissions_synced": true})
}

// holdsChannelManagePermissions reports whether the actor's cached masked
// channel permissions carry bit 30, tested bitwise (see lacksBit30). A
// non-member holds nothing, as in HasPermission.
func (h *Handler) holdsChannelManagePermissions(ctx context.Context, serverID, actorID, channelID string) (bool, error) {
	perms, err := h.resolver.GetEffectivePermissions(ctx, serverID, actorID, channelID)
	if errors.Is(err, ErrNotMember) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return !lacksBit30(perms), nil
}

// lacksBit30 is every delegated entry check for bit 30, on the pool and in
// the transaction. It is bitwise on purpose: Permission.Has reads bit 62 as
// every permission, so a legacy channel-override allow of bit 62, which folds
// into the channel value as a plain bit, would admit an actor who holds no
// bit 30.
func lacksBit30(actorMasked Permission) bool {
	return actorMasked&PermManageChannelPermissions == 0
}

// lockDelegatedChannelTx is the delegated path's channel lock in the write
// transaction (§7.2 transaction step 3), after the caller found no
// server-scope bit 3 on tx: the channel row FOR UPDATE, with its type and
// sync and linked-chat flags read under that lock.
func lockDelegatedChannelTx(ctx context.Context, tx *sql.Tx, channelID, serverID string) (delegatedChannelLock, error) {
	var lock delegatedChannelLock
	if err := tx.QueryRowContext(ctx, delegatedChannelLockQuery, channelID, serverID).Scan(
		&lock.channelType, &lock.synced, &lock.linkedChat,
	); err != nil {
		return delegatedChannelLock{}, fmt.Errorf("lock channel override authority: %w", err)
	}
	return lock, nil
}

// delegatedChannelLock is what lockDelegatedChannelTx read under the channel
// lock.
type delegatedChannelLock struct {
	channelType        string
	synced, linkedChat bool
}

// authorizeDelegatedEntryTx is the delegated path's entry in the write
// transaction (§7.2 transaction steps 3 and 4). It resolves the actor's
// channel permissions on tx, cache-bypassing. Where the inline bit-62 strip
// runs, the caller runs it first, so this resolve, the bit-30 entry and R4 all
// read the state the write applies to. Without bit 30 (lacksBit30) it refuses,
// with RS5 on tx when it applies. A linked chat then returns the linked-chat
// refusal (#467 D8), and a synced channel the 409. It returns the masked
// value R4 reads as actorMasked.
func (h *Handler) authorizeDelegatedEntryTx(
	ctx context.Context, tx *sql.Tx, serverID, actorID, channelID string, lock delegatedChannelLock,
) (Permission, error) {
	actorMasked, err := h.resolver.ResolveChannelPermissionsTx(ctx, tx, serverID, actorID, channelID)
	if err != nil {
		return 0, delegationCheckFailure{class: "delegated_entry_resolve", cause: err}
	}
	if lacksBit30(actorMasked) {
		if err := h.delegatedEntryDenial(ctx, tx, serverID, channelID, actorID); err != nil {
			return 0, err
		}
		return 0, errDelegationNoManagePermissions
	}
	if lock.linkedChat {
		return 0, errLinkedVoiceChat
	}
	if lock.synced {
		return 0, errChannelOverrideSynced
	}
	return actorMasked, nil
}
