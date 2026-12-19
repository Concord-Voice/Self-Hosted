//go:build linux

package server

import (
	"cmp"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/credfile"
)

// The POSIX ACL xattr layout (linux/posix_acl_xattr.h), which credfile reads:
// the passfile fixtures below are written in the kernel's own format, not
// through credfile's constants.
const (
	aclXattr   = "system.posix_acl_access"
	aclVersion = 2
	aclTagUser = 0x02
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

// The passfile is judged as the credentials are, ACL included.
// Each ACL keeps the mask empty, so the mode reads 0600 and only the ACL rule
// can refuse; the euid-only ACL is the control. It MUST NOT skip in CI.
func TestPassfileACLIsEnforced(t *testing.T) {
	dir := t.TempDir()
	euid, err := credfile.Geteuid()
	if err != nil {
		t.Fatal(err)
	}
	const undef = 0xffffffff
	put := func(name string, extra ...[3]uint32) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("*:*:*:authority_app:x\n"), 0o600); err != nil { // pragma: allowlist secret
			t.Fatal(err)
		}
		entries := append([][3]uint32{{0x01, 6, undef}, {0x04, 0, undef}, {0x10, 0, undef}, {0x20, 0, undef}}, extra...)
		slices.SortFunc(entries, func(a, b [3]uint32) int { return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[2], b[2])) })
		if err := syscall.Setxattr(p, aclXattr, aclBytes(entries...), 0); err != nil {
			t.Fatalf("setxattr: %v (the test filesystem must support POSIX ACLs)", err)
		}
		return p
	}
	if err := checkPassfile(put("own", [3]uint32{aclTagUser, 6, euid})); err != nil {
		t.Fatalf("control: an ACL naming only the euid: %v", err)
	}
	if err := checkPassfile(put("other", [3]uint32{aclTagUser, 4, euid + 1})); err == nil ||
		!strings.Contains(err.Error(), "ACL") || strings.Contains(err.Error(), dir) {
		t.Fatalf("an ACL granting another user: %v, want an ACL refusal without the path", err)
	}
}

func TestStatfsAndClock(t *testing.T) {
	avail, total, err := statfs(t.TempDir())
	if err != nil || total == 0 || avail > total {
		t.Fatalf("statfs: %d of %d, %v", avail, total, err)
	}
	if _, err := clockSynced(); err != nil { // the value depends on the runner; the read must not fail
		t.Fatalf("clockSynced: %v", err)
	}
}

// prGetDumpable is <linux/prctl.h>'s PR_GET_DUMPABLE.
const prGetDumpable = 3

// serve's start, Open, leaves the process non-dumpable, and the
// credentials it then reads through /proc/self/fd still pass (a
// non-dumpable process's /proc entries turn root-owned; its own fds stay
// readable to it). The test process stays non-dumpable afterwards.
func TestOpenMakesTheProcessUndumpable(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	_, closeFn, err := Open(openConfig(t), quiet)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer closeFn()
	r, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	if e != 0 || r != 0 {
		t.Fatalf("PR_GET_DUMPABLE after Open: %d, %v; want 0", r, e)
	}
}
