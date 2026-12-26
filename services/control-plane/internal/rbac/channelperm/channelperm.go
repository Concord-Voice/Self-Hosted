// Package channelperm defines the single shared predicate and SQL rules for
// channel visibility and content-read authorization.
//
// This is a leaf package: it imports only the standard library and
// github.com/lib/pq so rbac, websocket, keyrotation, and users can share the
// exact same bit constants, channel-type mapping, and SQL viewer query without
// introducing import cycles.
package channelperm

// Permission bit values shared across rbac and leaf consumers.
const (
	ViewVoiceChannels  int64 = 1 << 9
	ViewTextChannels   int64 = 1 << 10
	SendMessages       int64 = 1 << 11
	ReadMessageHistory int64 = 1 << 12
	Administrator      int64 = 1 << 62
)

// ExpandedChannelDenySQL expands denies of Mute (18), Deafen (19), and Move (20)
// to their corresponding any-rank sub-permission bits (33-35) before aggregating
// override rows.
const ExpandedChannelDenySQL = "(cpo.deny | (((cpo.deny >> 18) & 7) << 33))"

// ViewBit maps a known channel type to the view permission bit that gates it.
// Unknown types return (0, false) and callers must fail closed.
func ViewBit(channelType string) (int64, bool) {
	switch channelType {
	case "text", "bulletin":
		return ViewTextChannels, true
	case "voice":
		return ViewVoiceChannels, true
	default:
		return 0, false
	}
}

// Has reports whether perms grants the single permission bit (with the
// Administrator bypass). Zero bits never match, preventing accidental empty or
// OR-ed mask checks.
func Has(perms, bit int64) bool {
	if bit == 0 {
		return false
	}
	if perms&Administrator != 0 {
		return true
	}
	return (perms & bit) == bit
}

// CanView reports whether perms allows viewing a channel of channelType.
// Unknown channel types return false before inspecting perms, so owners and
// administrators are denied as well.
func CanView(perms int64, channelType string) bool {
	bit, ok := ViewBit(channelType)
	if !ok {
		return false
	}
	return Has(perms, bit)
}

// CanReadContent reports whether perms allows reading content (history, bulk
// history, pins, reactions, typing) in a channel of channelType. Both the
// channel type's view bit and ReadMessageHistory are required, tested
// separately.
func CanReadContent(perms int64, channelType string) bool {
	return CanView(perms, channelType) && Has(perms, ReadMessageHistory)
}
