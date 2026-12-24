//go:build linux

package credfile

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// ACLOnlyOwner reads the open file's ACL through /proc/self/fd, so the check
// and the read are the same file. No ACL, or a filesystem without ACLs,
// passes.
func ACLOnlyOwner(f *os.File, euid uint32) error {
	b, err := readACL(f)
	if err != nil || b == nil {
		return err
	}
	return checkACL(b, euid)
}

// readACL is the open file's system.posix_acl_access, read through
// /proc/self/fd; nil when it has none or the filesystem has no ACLs. The
// buffer is sized by a probe, and an ACL that grows between the probe and the
// read (ERANGE) is probed again, so a long ACL is judged, not refused.
func readACL(f *os.File) ([]byte, error) {
	p := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	for range 3 {
		sz, err := syscall.Getxattr(p, aclXattr, nil)
		if errors.Is(err, syscall.ENODATA) || errors.Is(err, syscall.ENOTSUP) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("the ACL: %w", err)
		}
		buf := make([]byte, sz)
		n, err := syscall.Getxattr(p, aclXattr, buf)
		if errors.Is(err, syscall.ERANGE) {
			continue
		}
		if errors.Is(err, syscall.ENODATA) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("the ACL: %w", err)
		}
		return buf[:n], nil
	}
	return nil, errors.New("the ACL kept changing while it was read")
}
