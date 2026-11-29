package rbac

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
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

// stripChannelOverridesToTypeQuery masks allow and deny of one channel's
// override rows to the type set $2. It skips two kinds of row: a row that
// carries bit 62 ($3), and a protected move_granted row, which its own
// lifecycle owns. The type mask never holds bit 62, so the NOT VALID CHECK
// would not fire on this UPDATE; the bit-62 skip is what keeps a type change
// from clearing bit 62 outside the audited administrator override cleanup
// runner, which removes a bit-62 allow and its paired deny together.
const stripChannelOverridesToTypeQuery = `
	UPDATE channel_permission_overrides
	   SET allow = allow & $2::bigint, deny = deny & $2::bigint, updated_at = NOW()
	 WHERE channel_id = $1::uuid
	   AND ((allow | deny) & ~$2::bigint) <> 0
	   AND ((allow | deny) & $3::bigint) = 0
	   AND NOT (target_type = 'user' AND is_temporary AND COALESCE(temporary_reason, '') = 'move_granted')`

// StripChannelOverridesToTypeTx masks every override row on channelID to the
// overridable set of channelType (#452 §7.1 "Type change", D-M11). It returns
// the number of rows it changed. A type change across the voice boundary, in
// either direction, calls it inside its authority transaction, after the type
// UPDATE, with the new type: a non-voice channel keeps no voice-only bit, and
// a voice channel keeps no text-only bit such as bit 10 (D-M12).
//
// Call it only for a channel whose rows are its own: an unsynced channel, or a
// synced one whose category was deleted. A synced channel in a category is
// re-copied from the category instead (ReplaceCategoryOverridesForChannelsTx).
// Its rows are a copy masked to the old type and lack the category's bits for
// the new type, so stripping them could widen access: a private category's
// deny of 9|10 would become deny 0 on a voice-to-text change (#452 I9).
//
// On a channel's own rows every bit it drops is inert on the new type, so it
// never widens access there. On a text or bulletin channel visibility reads
// only bit 10, which C_text holds, and no voice-only bit is checked against a
// non-voice channel. On a voice channel visibility reads bit 9, which C_voice
// holds, and bit 10 is not checked there. The caller holds the channel row and
// records any key revocation in the same transaction (I3).
func StripChannelOverridesToTypeTx(ctx context.Context, tx *sql.Tx, channelID, channelType string) (int64, error) {
	result, err := tx.ExecContext(ctx, stripChannelOverridesToTypeQuery,
		channelID, int64(OverridablePermissionsForChannelType(channelType)), int64(PermAdministrator))
	if err != nil {
		return 0, fmt.Errorf("strip channel overrides to type: %w", err)
	}
	stripped, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count channel overrides stripped to type: %w", err)
	}
	return stripped, nil
}
