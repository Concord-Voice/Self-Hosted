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

// overridablePermissionsWire is a catalog set's wire form: a decimal string,
// like every bitfield on the wire (#3406).
func overridablePermissionsWire(set Permission) string {
	return strconv.FormatInt(int64(set), 10)
}

// overridablePermissionsByType maps each channel type to the set a channel
// override of that type may hold (#452, D-M11), so the category editor can
// show which bits reach which child types.
func overridablePermissionsByType() map[string]string {
	return map[string]string{
		"text":     overridablePermissionsWire(OverridablePermissionsForChannelType("text")),
		"bulletin": overridablePermissionsWire(OverridablePermissionsForChannelType("bulletin")),
		"voice":    overridablePermissionsWire(OverridablePermissionsForChannelType("voice")),
	}
}

// channelScopedManagementCapability is the capabilities object on the override
// list GETs and GET /channels/{id}/permissions (#452, D-P7 as amended). It says
// this binary decides Manage Channels (bit 3) and Manage Permissions (bit 30)
// per channel, so it is the same for every caller who gets the 200. A server
// without channel-scoped management omits it, and Desktop reads that as "not
// supported".
func channelScopedManagementCapability() map[string]bool {
	return map[string]bool{"channel_scoped_management": true}
}

// overrideListCapabilities is the capabilities object on the two override
// list GETs only (Desktop voice-any-rank spec D1): channel_scoped_management
// plus the flags for features those GETs lead to. effective_permissions says
// this binary serves GET /channels/{id}/overrides/effective and GET
// /categories/{id}/overrides/effective. GET /channels/{id}/permissions keeps
// channelScopedManagementCapability, so it never advertises a feature it does
// not have.
func overrideListCapabilities() map[string]bool {
	caps := channelScopedManagementCapability()
	caps["effective_permissions"] = true
	return caps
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
