package rbac

import (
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
