//go:build linux

package credfile

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// F2's ACL rule through a real system.posix_acl_access (DoR:1649, 1651). It MUST
// NOT skip in CI: a filesystem without ACLs fails the test.
func TestCredentialACLIsEnforced(t *testing.T) {
	dir := t.TempDir()
	euid, err := Geteuid()
	if err != nil {
		t.Fatal(err)
	}
	const undef = 0xffffffff
	set := func(name string, named ...[3]uint32) {
		writeCred(t, dir, name, []byte("key"), 0o400)
		entries := append([][3]uint32{{0x01, 4, undef}, {0x04, 0, undef}, {0x10, 0, undef}, {0x20, 0, undef}}, named...)
		// The kernel refuses an ACL out of tag order (posix_acl_valid):
		// USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER is ascending tag value.
		slices.SortFunc(entries, func(a, b [3]uint32) int { return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[2], b[2])) })
		if err := syscall.Setxattr(filepath.Join(dir, name), aclXattr, aclBytes(entries...), 0); err != nil {
			t.Fatalf("setxattr: %v (the test filesystem must support POSIX ACLs)", err)
		}
	}
	set("own", [3]uint32{aclTagUser, 4, euid})
	if _, err := readCredential(dir, "own"); err != nil {
		t.Fatalf("an ACL naming only the euid: %v", err)
	}
	set("other", [3]uint32{aclTagUser, 4, euid + 1})
	if _, err := readCredential(dir, "other"); err == nil {
		t.Fatal("an ACL granting another user passed")
	}
	set("group", [3]uint32{aclTagGroup, 4, 0})
	if _, err := readCredential(dir, "group"); err == nil {
		t.Fatal("an ACL granting a named group passed")
	}
	// group::r-- under mask::--- leaves the mode's group bits
	// clear, so only the ACL rule refuses it.
	writeCred(t, dir, "groupobj", []byte("key"), 0o400)
	if err := syscall.Setxattr(filepath.Join(dir, "groupobj"), aclXattr,
		aclBytes([3]uint32{0x01, 4, undef}, [3]uint32{aclTagGroupObj, 4, undef}, [3]uint32{0x10, 0, undef}, [3]uint32{0x20, 0, undef}), 0); err != nil {
		t.Fatalf("setxattr: %v", err)
	}
	if _, err := readCredential(dir, "groupobj"); err == nil {
		t.Fatal("an ACL granting the owning group under an empty mask passed")
	}
	// A long ACL is read whole and judged, not refused for its length: 200
	// named entries make an xattr far past a small fixed buffer. Each names a
	// user with no permission, so the rule passes it, and the last entry that
	// grants another user must still be found.
	long := make([][3]uint32, 0, 201)
	for i := range uint32(200) {
		long = append(long, [3]uint32{aclTagUser, 0, euid + 100 + i})
	}
	set("long", long...)
	if _, err := readCredential(dir, "long"); err != nil {
		t.Fatalf("a long ACL granting nobody else: %v", err)
	}
	set("longother", append(long, [3]uint32{aclTagUser, 4, euid + 1000})...)
	if _, err := readCredential(dir, "longother"); err == nil {
		t.Fatal("a long ACL granting another user passed")
	}
}

// ACLOnlyOwner on a real descriptor: no ACL passes, an ACL granting another
// user is refused, and a descriptor whose ACL cannot be read is refused.
func TestACLOnlyOwner(t *testing.T) {
	dir := t.TempDir()
	euid, err := Geteuid()
	if err != nil {
		t.Fatal(err)
	}
	const undef = 0xffffffff
	open := func(name string) *os.File {
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	writeCred(t, dir, "plain", []byte("key"), 0o400)
	if err := ACLOnlyOwner(open("plain"), euid); err != nil {
		t.Fatalf("a file with no ACL: %v", err)
	}
	writeCred(t, dir, "other", []byte("key"), 0o400)
	if err := syscall.Setxattr(filepath.Join(dir, "other"), aclXattr,
		aclBytes([3]uint32{0x01, 4, undef}, [3]uint32{aclTagUser, 4, euid + 1}, [3]uint32{aclTagGroupObj, 0, undef}, [3]uint32{0x10, 4, undef}, [3]uint32{0x20, 0, undef}), 0); err != nil {
		t.Fatalf("setxattr: %v (the test filesystem must support POSIX ACLs)", err)
	}
	if err := ACLOnlyOwner(open("other"), euid); err == nil {
		t.Fatal("an ACL granting another user passed")
	}
	closed := open("plain")
	_ = closed.Close()
	if err := ACLOnlyOwner(closed, euid); err == nil {
		t.Fatal("a closed descriptor passed")
	}
}
