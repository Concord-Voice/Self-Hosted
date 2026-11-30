package rbac

import (
	"errors"
	"fmt"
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

// The decision has no caller until the delegated upsert and delete paths
// (#452 Task 2.6) call it. This reference keeps the unused linter quiet until
// then; Task 2.6 removes it in the commit that adds the first caller.
var _ = delegatedOverrideDecision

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
//   - target is the row's target (R6, R7).
func delegatedOverrideDecision(
	actorMasked, actorRawBefore, actorRawAfter Permission, prior overrideBits, next *overrideBits, target overrideTarget,
) error {
	var proposed overrideBits
	if next != nil {
		proposed = *next
	}

	// R1: changed := (prior.allow ^ next.allow) | (prior.deny ^ next.deny)
	changed := (prior.allow ^ proposed.allow) | (prior.deny ^ proposed.deny)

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
	// in allow or deny, deletes included.
	// spec-ref §7.2: actorMasked is the holding before the write. The rule is
	// that the actor holds the bits, and §7.2 resolves the actor's channel
	// permissions before R1-R7 run. R4 is about authority over the bits being
	// changed; R5, on raw values, is what blocks self-gain. The test is
	// bitwise, so bit 62 in actorMasked confers no other bit here.
	if changed&^actorMasked != 0 {
		return errDelegationR4ChangedBitNotHeld
	}
	// R5: no self-gain, actorRawAfter &^ actorRawBefore == 0 (D-M7, D-P16).
	// This blocks the #2724 self-unmute and an @all deny removal that frees
	// the actor.
	if actorRawAfter&^actorRawBefore != 0 {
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
