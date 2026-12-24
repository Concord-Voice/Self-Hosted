package credfile

import (
	"encoding/binary"
	"errors"
)

// The POSIX ACL xattr layout (linux/posix_acl_xattr.h): a u32 version, then
// entries of u16 tag, u16 perm, u32 id, little-endian.
const (
	aclXattr       = "system.posix_acl_access"
	aclVersion     = 2
	aclTagUser     = 0x02
	aclTagGroupObj = 0x04
	aclTagGroup    = 0x08
)

// checkACL is F2's ACL rule: no named user but euid, no named group, and not
// the owning group (ACL_GROUP_OBJ) holds any permission. The mask is ignored,
// because a later chmod can widen it: under an extended ACL the mode's group
// bits are the mask, so group::r-- with mask::--- reads as no group access
// and FileRule passes it, and a later chmod g+r grants the owning group the
// read (CWE-732).
func checkACL(b []byte, euid uint32) error {
	if len(b) < 4 || (len(b)-4)%8 != 0 || binary.LittleEndian.Uint32(b) != aclVersion {
		return errors.New("the ACL does not parse")
	}
	for e := b[4:]; len(e) > 0; e = e[8:] {
		tag, perm, id := binary.LittleEndian.Uint16(e), binary.LittleEndian.Uint16(e[2:]), binary.LittleEndian.Uint32(e[4:])
		if perm != 0 && (tag == aclTagGroup || tag == aclTagGroupObj || tag == aclTagUser && id != euid) {
			return errors.New("an ACL entry grants another principal")
		}
	}
	return nil
}
