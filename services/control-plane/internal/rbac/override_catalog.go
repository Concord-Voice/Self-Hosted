package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
)

// errMsgInvalidOverrideBits is the 400 body's error string for an override
// that carries a bit outside the catalog set that applies to it (#452).
const errMsgInvalidOverrideBits = "Override contains permissions that cannot be set on a channel"

// invalidOverrideBits returns the request bits, allow and deny together, that
// fall outside accepted (#452 §7.1). Zero means the override is acceptable.
func invalidOverrideBits(allow, deny int64, accepted Permission) int64 {
	return (allow | deny) &^ int64(accepted)
}

// acceptedChannelOverrideBits is what a channel override write accepts in PR 1:
// the channel type's catalog set without bit 30 (D-M11, I9).
func acceptedChannelOverrideBits(channelType string) Permission {
	return OverridablePermissionsForChannelType(channelType) & acceptedOverrideBitsPR1
}

// respondInvalidOverrideBits writes the catalog 400. invalid_bits is the
// decimal string of the refused bits, like every bitfield on the wire (#3406).
func respondInvalidOverrideBits(c *gin.Context, invalid int64) {
	c.JSON(http.StatusBadRequest, gin.H{
		"error":                 errMsgInvalidOverrideBits,
		"invalid_override_bits": true,
		"invalid_bits":          strconv.FormatInt(invalid, 10),
	})
}

// rejectInvalidOverrideBits writes the 400 and returns false when the request
// carries a bit outside accepted.
func rejectInvalidOverrideBits(c *gin.Context, req UpsertOverrideRequest, accepted Permission) bool {
	if invalid := invalidOverrideBits(req.Allow, req.Deny, accepted); invalid != 0 {
		respondInvalidOverrideBits(c, invalid)
		return false
	}
	return true
}

// errOverrideBitsInvalidForChannelType is the authoritative stage-B refusal
// inside the write transaction: the request carries a bit outside the locked
// channel's type set. respondChannelOverrideWriteError maps it to the same 400
// as the pool checks.
type errOverrideBitsInvalidForChannelType struct {
	invalid int64
}

func (e errOverrideBitsInvalidForChannelType) Error() string {
	return fmt.Sprintf("override bits invalid for channel type: %d", e.invalid)
}

// typeChangeOverrideRowsQuery locks every override row on one channel except a
// protected move_granted row, which its own lifecycle owns (backend.md,
// protected predicate). That skip is unreachable on the type-change path,
// because prepareSyncedChannelMoveTx refuses the change while such a row
// exists; it stays as defence. Every other row is read, bit-62 rows included,
// so the rewrite clears bit 62 from every row on the channel together (D-P1,
// I7).
//
// When $2, the synced category, is set, each row is matched with the category
// row for its target (D-P24). UNIQUE(category_id, target_type, target_id)
// (000036) lets at most one category row join, and the foreign-role filter is
// the one the copy statements use, so k is exactly the row a re-copy would
// write. Only the channel rows are locked: the category rows are stable under
// the server visibility lock and the caller's lockChannelGroupsTx row lock.
const typeChangeOverrideRowsQuery = `
	SELECT o.id, o.target_type, o.target_id, o.allow, o.deny, k.allow, k.deny
	FROM channel_permission_overrides o
	LEFT JOIN category_permission_overrides k
	  ON $2::uuid IS NOT NULL AND k.category_id = $2
	 AND k.target_type::text = o.target_type::text AND k.target_id = o.target_id
	 AND (k.target_type <> 'role' OR EXISTS (
	       SELECT 1 FROM roles r JOIN channel_groups g ON g.server_id = r.server_id
	       WHERE g.id = $2 AND r.id = k.target_id))
	WHERE o.channel_id = $1::uuid
	  AND NOT (o.target_type = 'user' AND o.is_temporary AND COALESCE(o.temporary_reason, '') = 'move_granted')
	ORDER BY o.id
	FOR UPDATE OF o`

// typeChangeViewBits returns the view bit of the old type and of the new type
// for a change across the voice boundary to newType: bit 10 and bit 9 for a
// change to voice, bit 9 and bit 10 for a change to text or bulletin.
func typeChangeViewBits(newType string) (vOld, vNew Permission) {
	if newType == "voice" {
		return PermViewTextChannels, PermViewVoiceChannels
	}
	return PermViewVoiceChannels, PermViewTextChannels
}

// oldTypeFor is the catalog type a change across the voice boundary to newType
// comes from: text for a change to voice, voice for a change to any other type.
func oldTypeFor(newType string) string {
	if newType == "voice" {
		return "text"
	}
	return "voice"
}

// translateOverrideToType applies the D-P20 rule to one row for a change across
// the voice boundary to newType. The new type's view bit in allow is replaced
// by the old type's, so an inert allow of the new view bit is not activated.
// The new type's view bit in deny is OR'd with the old type's, so a deny that
// already holds it stays. Both columns are then masked to the new type's set
// without bit 62, which clears bit 62 from every row together.
func translateOverrideToType(allow, deny Permission, newType string) (Permission, Permission) {
	vOld, vNew := typeChangeViewBits(newType)
	keep := OverridablePermissionsForChannelType(newType) &^ PermAdministrator
	carriedAllow := allow &^ vNew
	if allow&vOld != 0 {
		carriedAllow |= vNew
	}
	carriedDeny := deny
	if deny&vOld != 0 {
		carriedDeny |= vNew
	}
	return carriedAllow & keep, carriedDeny & keep
}

// mergeOverrideToType is the per-row rule of an in-place type change across
// the voice boundary to newType (D-P20, D-P24). category is the synced
// category's row for the same target, or nil when there is none.
//
//   - No category row (a local row, or any row of an unsynced channel): the
//     D-P20 translation.
//   - A row equal to the category row masked to the old type (an unedited
//     copy): the category row masked to the new type, exactly as a re-copy
//     writes it.
//   - Any other row (an edited copy): the D-P20 translation, plus the category
//     row's denies of the bits the new type adds (C_new &^ C_old). Its allows
//     of those bits are not added: merging them would undo a local view
//     removal, for example bring back bit 9 that an edit to allow 0 removed
//     from a category allow of 9|10. Leaving them out only narrows.
//
// A copy that 000209 masked compares as unedited. A legacy copy that carries
// bit 62 does not equal its masked category row, so it is an edited copy:
// translated, stripped and audited. No result carries bit 62.
func mergeOverrideToType(allow, deny Permission, category *[2]Permission, newType string) (Permission, Permission) {
	a, d := translateOverrideToType(allow, deny, newType)
	if category == nil {
		return a, d
	}
	oldKeep := OverridablePermissionsForChannelType(oldTypeFor(newType))
	newKeep := OverridablePermissionsForChannelType(newType) &^ PermAdministrator
	kAllow, kDeny := category[0], category[1]
	if allow == kAllow&oldKeep && deny == kDeny&oldKeep {
		return kAllow & newKeep, kDeny & newKeep
	}
	return a, d | (kDeny & (newKeep &^ oldKeep))
}

// RewriteChannelOverridesToTypeTx rewrites a channel's override rows for an
// in-place type change across the voice boundary, in either direction, to
// newType (#452 §7.1 "Type change", D-M11, D-M12, D-P20, D-P24). The caller
// calls it inside its authority transaction, after the type UPDATE, and holds
// the server visibility lock, the channel row and, when syncedCategoryID is
// set, the category row (lockChannelGroupsTx).
//
// syncedCategoryID is the channel's group_id when the channel is synced to a
// category, and nil otherwise: an unsynced channel, one whose sync was
// disabled, and a synced one whose category was deleted. With nil, every row
// takes the pure D-P20 translation.
//
// No row is deleted and no category row is re-created. The override PUT
// leaves sync on, so a synced channel can hold local rows that are not in its
// category; deleting its rows and re-copying the category would erase them,
// which main never did (Phase 4 red-team E1). Each row takes
// mergeOverrideToType instead: a local row keeps its translation, an unedited
// copy follows the category masked to the new type, and an edited copy keeps
// its translation and adds the category's denies of the bits the new type
// adds.
//
// A channel's own rows hold only its current type's view bit, so a plain mask
// would turn a private voice channel's deny 9 into deny 0 on text (final
// review C1). The translation keeps a member that a local or edited row hid
// hidden, and a member such a row showed the channel keeps it, unless the
// only row showing it was an inert allow of the new view bit. Bits that were
// inert on the old type are not recovered on a local or edited row (D-P21).
//
// Every non-move_granted row is locked and every changed row is written in one
// unnest UPDATE, so no bit-62 allow loses its paired deny alone (D-P1, I7). Do
// not split this into stripChannelAdministratorBitsTx plus a second statement:
// that helper masks to channels.type as it reads it, which after the type
// UPDATE erases the old view bit before any translation. The caller records
// any key revocation in the same transaction (I3) and, after a confirmed
// commit, writes the audit rows with LogAdministratorOverrideStrips (cause
// type_change).
func RewriteChannelOverridesToTypeTx(ctx context.Context, tx *sql.Tx, channelID, newType string, syncedCategoryID *string) (AdministratorOverrideStrips, error) {
	changed, err := typeChangeRewrites(ctx, tx, channelID, newType, syncedCategoryID)
	if err != nil || len(changed) == 0 {
		return AdministratorOverrideStrips{}, err
	}
	ids := make([]string, len(changed))
	allows := make([]int64, len(changed))
	denies := make([]int64, len(changed))
	var strips AdministratorOverrideStrips
	for i, s := range changed {
		ids[i], allows[i], denies[i] = s.overrideID, int64(s.allow), int64(s.deny)
		if (s.allowBefore|s.denyBefore)&PermAdministrator != 0 {
			strips.administrator = append(strips.administrator, s)
		}
	}
	result, err := tx.ExecContext(ctx, stripAdministratorOverrideRowsUpdate, pq.Array(ids), pq.Array(allows), pq.Array(denies))
	if err != nil {
		return AdministratorOverrideStrips{}, fmt.Errorf("rewrite channel overrides for type change: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return AdministratorOverrideStrips{}, fmt.Errorf("count channel overrides rewritten for type change: %w", err)
	}
	if updated != int64(len(changed)) {
		return AdministratorOverrideStrips{}, fmt.Errorf("rewrite channel overrides for type change: updated %d of %d locked rows", updated, len(changed))
	}
	strips.Changed = updated
	return strips, nil
}

// typeChangeRewrites locks the channel's rows with their category rows
// (typeChangeOverrideRowsQuery) and returns each row whose merged values
// differ from its stored ones, carrying both.
func typeChangeRewrites(ctx context.Context, tx *sql.Tx, channelID, newType string, syncedCategoryID *string) ([]administratorOverrideStrip, error) {
	rows, err := tx.QueryContext(ctx, typeChangeOverrideRowsQuery, channelID, syncedCategoryID)
	if err != nil {
		return nil, fmt.Errorf("lock channel overrides for type change: %w", err)
	}
	var changed []administratorOverrideStrip
	for rows.Next() {
		s := administratorOverrideStrip{channelID: channelID}
		var (
			allow, deny   int64
			kAllow, kDeny sql.NullInt64
		)
		if err := rows.Scan(&s.overrideID, &s.targetType, &s.targetID, &allow, &deny, &kAllow, &kDeny); err != nil {
			return nil, fmt.Errorf("scan channel override for type change: %w", errors.Join(err, rows.Close()))
		}
		var category *[2]Permission
		if kAllow.Valid && kDeny.Valid {
			category = &[2]Permission{Permission(kAllow.Int64), Permission(kDeny.Int64)}
		}
		s.allowBefore, s.denyBefore = Permission(allow), Permission(deny)
		s.allow, s.deny = mergeOverrideToType(s.allowBefore, s.denyBefore, category, newType)
		if s.allow != s.allowBefore || s.deny != s.denyBefore {
			changed = append(changed, s)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate channel overrides for type change: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close channel overrides for type change: %w", err)
	}
	return changed, nil
}
