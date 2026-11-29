package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keyrotation"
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
// so the D-P20 rewrite clears bit 62 from every row on the channel together
// (D-P1, I7).
const typeChangeOverrideRowsQuery = `
	SELECT o.id, o.target_type, o.target_id, o.allow, o.deny
	FROM channel_permission_overrides o
	WHERE o.channel_id = $1::uuid
	  AND NOT (o.target_type = 'user' AND o.is_temporary AND COALESCE(o.temporary_reason, '') = 'move_granted')
	ORDER BY o.id
	FOR UPDATE OF o`

// TypeChangeOverrideStrips is what StripChannelOverridesToTypeTx changed: the
// number of rows it rewrote, and the rewritten rows that held bit 62, for the
// channel_override_administrator_revoked audit rows written after commit.
type TypeChangeOverrideStrips struct {
	// Changed is the number of override rows the type change rewrote.
	Changed       int64
	administrator []administratorOverrideStrip
}

// AdministratorRows is the number of rewritten rows that held bit 62.
func (s TypeChangeOverrideStrips) AdministratorRows() int {
	return len(s.administrator)
}

// typeChangeViewBits returns the view bit of the old type and of the new type
// for a change across the voice boundary to newType: bit 10 and bit 9 for a
// change to voice, bit 9 and bit 10 for a change to text or bulletin.
func typeChangeViewBits(newType string) (vOld, vNew Permission) {
	if newType == "voice" {
		return PermViewTextChannels, PermViewVoiceChannels
	}
	return PermViewVoiceChannels, PermViewTextChannels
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

// StripChannelOverridesToTypeTx rewrites a channel's own override rows for an
// in-place type change across the voice boundary, in either direction, to
// newType (#452 §7.1 "Type change", D-M11, D-M12, D-P20). The caller calls it
// inside its authority transaction, after the type UPDATE, and holds the
// channel row.
//
// A channel's own rows hold only its current type's view bit: a masked category
// copy kept after sync was disabled, rows that 000209 masked, and rows written
// since all lack the other type's view bit. Masking alone would turn a private
// voice channel's deny 9 into deny 0 on text and show the channel to every
// member its overrides hid (final review C1). So each row is translated first:
// the new type's view bit takes the old type's (allow replaced, deny OR'd),
// then the row is masked to the new type's set (translateOverrideToType). Bits
// 9 and 10 are the only bits with a twin across the boundary, and resolution
// is bitwise per bit (channel_viewers.go), so a member hidden by the overrides
// before the change stays hidden, and a member they showed the channel keeps
// it, unless the only row showing it was an inert allow of the new view bit.
// Bits that were inert on the old type are not recovered (D-P21).
//
// Every non-move_granted row is locked and written in one unnest UPDATE, so no
// bit-62 allow loses its paired deny alone (D-P1, I7). Do not split this into
// stripChannelAdministratorBitsTx plus a second statement: that helper masks
// to channels.type as it reads it, which after the type UPDATE erases the old
// view bit before any translation.
//
// Call it only for a channel whose rows are its own: an unsynced channel, or a
// synced one whose category was deleted. A synced channel in a category is
// re-copied from the category instead (ReplaceCategoryOverridesForChannelsTx).
// The caller records any key revocation in the same transaction (I3) and,
// after commit, writes the audit rows with LogTypeChangeAdministratorStrips.
func StripChannelOverridesToTypeTx(ctx context.Context, tx *sql.Tx, channelID, newType string) (TypeChangeOverrideStrips, error) {
	rows, err := tx.QueryContext(ctx, typeChangeOverrideRowsQuery, channelID)
	if err != nil {
		return TypeChangeOverrideStrips{}, fmt.Errorf("lock channel overrides for type change: %w", err)
	}
	var changed []administratorOverrideStrip
	for rows.Next() {
		s := administratorOverrideStrip{channelID: channelID}
		var allow, deny int64
		if err := rows.Scan(&s.overrideID, &s.targetType, &s.targetID, &allow, &deny); err != nil {
			return TypeChangeOverrideStrips{}, fmt.Errorf("scan channel override for type change: %w", errors.Join(err, rows.Close()))
		}
		s.allowBefore, s.denyBefore = Permission(allow), Permission(deny)
		s.allow, s.deny = translateOverrideToType(s.allowBefore, s.denyBefore, newType)
		if s.allow != s.allowBefore || s.deny != s.denyBefore {
			changed = append(changed, s)
		}
	}
	if err := rows.Err(); err != nil {
		return TypeChangeOverrideStrips{}, fmt.Errorf("iterate channel overrides for type change: %w", errors.Join(err, rows.Close()))
	}
	if err := rows.Close(); err != nil {
		return TypeChangeOverrideStrips{}, fmt.Errorf("close channel overrides for type change: %w", err)
	}
	if len(changed) == 0 {
		return TypeChangeOverrideStrips{}, nil
	}
	ids := make([]string, len(changed))
	allows := make([]int64, len(changed))
	denies := make([]int64, len(changed))
	var strips TypeChangeOverrideStrips
	for i, s := range changed {
		ids[i], allows[i], denies[i] = s.overrideID, int64(s.allow), int64(s.deny)
		if (s.allowBefore|s.denyBefore)&PermAdministrator != 0 {
			strips.administrator = append(strips.administrator, s)
		}
	}
	result, err := tx.ExecContext(ctx, stripAdministratorOverrideRowsUpdate, pq.Array(ids), pq.Array(allows), pq.Array(denies))
	if err != nil {
		return TypeChangeOverrideStrips{}, fmt.Errorf("rewrite channel overrides for type change: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return TypeChangeOverrideStrips{}, fmt.Errorf("count channel overrides rewritten for type change: %w", err)
	}
	if updated != int64(len(changed)) {
		return TypeChangeOverrideStrips{}, fmt.Errorf("rewrite channel overrides for type change: updated %d of %d locked rows", updated, len(changed))
	}
	strips.Changed = updated
	return strips, nil
}

// LogTypeChangeAdministratorStrips writes one
// channel_override_administrator_revoked row, with the acting user, for each
// bit-62 row a committed type change rewrote (#452 §7.1, D-P20). The type
// change is the fourth inline-strip channel writer. Its change has already
// committed, so a failure is logged, not returned. The caller does not call it
// after an ambiguous commit.
func (h *Handler) LogTypeChangeAdministratorStrips(ctx context.Context, serverID, actorID string, s TypeChangeOverrideStrips, rotations []keyrotation.Rotation) {
	if len(s.administrator) == 0 {
		return
	}
	actor := actorID
	h.logAdministratorStrips(ctx, serverID, &actor, s.administrator, rotations)
}
