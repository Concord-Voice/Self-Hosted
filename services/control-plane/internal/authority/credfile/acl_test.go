package credfile

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"math"
	"testing"
)

// u16 narrows an ACL tag or permission; the fixtures hold only small values.
func u16(v uint32) uint16 {
	if v > math.MaxUint16 {
		panic("an ACL tag or permission is a u16")
	}
	return uint16(v)
}

func aclBytes(entries ...[3]uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, aclVersion)
	for _, e := range entries {
		b = binary.LittleEndian.AppendUint16(b, u16(e[0]))
		b = binary.LittleEndian.AppendUint16(b, u16(e[1]))
		b = binary.LittleEndian.AppendUint32(b, e[2])
	}
	return b
}

func TestCheckACL(t *testing.T) {
	const euid, undef = 1000, 0xffffffff
	obj := [][3]uint32{{0x01, 4, undef}, {0x04, 0, undef}, {0x10, 0, undef}, {0x20, 0, undef}}
	with := func(extra ...[3]uint32) []byte { return aclBytes(append(append([][3]uint32{}, obj...), extra...)...) }
	for _, c := range []struct {
		name string
		b    []byte
		ok   bool
	}{
		{"no named entries", with(), true},
		{"the euid named", with([3]uint32{aclTagUser, 4, euid}), true},
		{"another user with read", with([3]uint32{aclTagUser, 4, 1001}), false},
		{"another user with no permission", with([3]uint32{aclTagUser, 0, 1001}), true},
		{"a named group with read", with([3]uint32{aclTagGroup, 4, 50}), false},
		// group::r-- under mask::--- shows no group bit in the
		// mode, and a later chmod g+r grants the owning group the read.
		{"the owning group with read under an empty mask",
			aclBytes([3]uint32{0x01, 4, undef}, [3]uint32{aclTagGroupObj, 4, undef}, [3]uint32{0x10, 0, undef}, [3]uint32{0x20, 0, undef}), false},
		{"wrong version", append([]byte{1, 0, 0, 0}, with()[4:]...), false},
		{"truncated", with()[:9], false},
	} {
		if err := checkACL(c.b, euid); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// credentialRule's two layouts (F2). The root-owned rows are the files
// systemd 255's LoadCredential= writes on its tmpfs: root, 0400 plus a read
// entry for the service user, so the mode reads 0440.
func TestCredentialRule(t *testing.T) {
	const euid, undef = 1000, 0xffffffff
	acl := func(entries ...[3]uint32) []byte { return aclBytes(entries...) }
	systemd := acl([3]uint32{0x01, 4, undef}, [3]uint32{aclTagUser, 4, euid}, [3]uint32{aclTagGroupObj, 0, undef}, [3]uint32{0x10, 4, undef}, [3]uint32{0x20, 0, undef})
	for _, c := range []struct {
		name string
		mode fs.FileMode
		uid  uint32
		acl  []byte
		ok   bool
	}{
		{"owned by the euid, no ACL", 0o400, euid, nil, true},
		{"owned by the euid, an ACL naming another user", 0o400, euid,
			acl([3]uint32{0x01, 4, undef}, [3]uint32{aclTagUser, 4, 1001}, [3]uint32{aclTagGroupObj, 0, undef}, [3]uint32{0x10, 0, undef}, [3]uint32{0x20, 0, undef}), false},
		{"owned by the euid, group-readable", 0o440, euid, nil, false},
		{"systemd's layout", 0o440, 0, systemd, true},
		{"systemd's layout before the mask is set", 0o400, 0, systemd, true},
		{"owned by root, no ACL", 0o400, 0, nil, false},
		{"owned by root, the euid named with no permission", 0o400, 0,
			acl([3]uint32{0x01, 4, undef}, [3]uint32{aclTagUser, 0, euid}, [3]uint32{aclTagGroupObj, 0, undef}, [3]uint32{0x10, 0, undef}, [3]uint32{0x20, 0, undef}), false},
		{"owned by root, another user named", 0o440, 0,
			acl([3]uint32{0x01, 4, undef}, [3]uint32{aclTagUser, 4, euid}, [3]uint32{aclTagUser, 4, 1001}, [3]uint32{aclTagGroupObj, 0, undef}, [3]uint32{0x10, 4, undef}, [3]uint32{0x20, 0, undef}), false},
		{"owned by root, the owning group with read", 0o440, 0,
			acl([3]uint32{0x01, 4, undef}, [3]uint32{aclTagUser, 4, euid}, [3]uint32{aclTagGroupObj, 4, undef}, [3]uint32{0x10, 4, undef}, [3]uint32{0x20, 0, undef}), false},
		{"owned by root, other-readable", 0o444, 0, systemd, false},
		{"owned by root, a writable mask", 0o460, 0, systemd, false},
		{"owned by root, owner-writable", 0o640, 0, systemd, false},
		{"owned by another user", 0o400, 1001, systemd, false},
		{"a directory owned by root", fs.ModeDir | 0o440, 0, systemd, false},
	} {
		if err := credentialRule(c.mode, c.uid, euid, func() ([]byte, error) { return c.acl, nil }); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// A root-owned file whose ACL cannot be read is refused, never passed.
	if euid != 0 {
		if err := credentialRule(0o400, 0, euid, func() ([]byte, error) { return nil, errors.New("unreadable") }); err == nil {
			t.Error("a root-owned file with an unreadable ACL passed")
		}
	}
}
