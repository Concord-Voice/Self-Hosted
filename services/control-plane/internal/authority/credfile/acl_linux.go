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
	buf := make([]byte, 1024)
	n, err := syscall.Getxattr(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), aclXattr, buf)
	if errors.Is(err, syscall.ENODATA) || errors.Is(err, syscall.ENOTSUP) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("the ACL: %w", err)
	}
	return checkACL(buf[:n], euid)
}
