package rbac

// Effective-permissions values for the override editor (Security#71 §7.3).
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
//     skip overrides entirely, exactly as the resolver's bypasses do, so for
//     them both values are equal and overrides_ignored is true.
//   - Every value is ANDed with the set an override there may hold, so it
//     never carries a bit the editor cannot show.
//   - Values are raw: no MFA mask applies (D-P13), so an unenrolled target on
//     an enforcing server reads the same as an enrolled one.
//
// Together these make the client's draft formula exact: with_override ==
// (without_override | allow) &^ deny for the stored row, because allow and
// deny sit inside the set and the row is applied last.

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
	return rolePerms & set, ((rolePerms | rowAllow) &^ rowDeny) & set, false
}
