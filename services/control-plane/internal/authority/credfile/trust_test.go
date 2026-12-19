package credfile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadTrustFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- a public file's directory
		t.Fatal(err)
	}
	put := func(name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const limit = 64
	ok := map[string]string{
		"world-readable": put("public", []byte("ok"), 0o644),
		"owner only":     put("private", []byte("ok"), 0o600),
		"at the cap":     put("full", make([]byte, limit), 0o644),
	}
	if etc, err := filepath.EvalSymlinks("/etc"); err == nil {
		ok["owned by root"] = filepath.Join(etc, "hosts")
	}
	for name, p := range ok {
		if _, err := ReadTrustFile("V", p, 1<<20); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if b, err := ReadTrustFile("V", ok["at the cap"], limit); err != nil || len(b) != limit {
		t.Errorf("at the cap: %d bytes, %v", len(b), err)
	}
	if err := os.Symlink(ok["owner only"], filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"over the cap":        put("over", make([]byte, limit+1), 0o644),
		"group-writable":      put("gw", []byte("x"), 0o664),
		"other-writable":      put("ow", []byte("x"), 0o646),
		"a symlink":           filepath.Join(dir, "link"),
		"a directory":         filepath.Join(dir, "sub"),
		"missing":             filepath.Join(dir, "missing"),
		"a FIFO (no block)":   fifo(t, dir),
		"under a missing dir": filepath.Join(dir, "nodir", "f"),
	}
	for name, p := range bad {
		done := make(chan error, 1)
		go func() { _, err := ReadTrustFile("V", p, limit); done <- err }()
		select {
		case err := <-done:
			if err == nil || !strings.HasPrefix(err.Error(), "V") || strings.Contains(err.Error(), dir) {
				t.Errorf("%s: %v, want a refusal naming V and no path", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: the read blocked", name)
		}
	}
	if err := os.Chmod(dir, 0o775); err != nil { // #nosec G302 -- the group-writable parent is the case under test
		t.Fatal(err)
	}
	if _, err := ReadTrustFile("V", ok["world-readable"], limit); err == nil {
		t.Error("a group-writable parent passed")
	}
}

// trustFileRule judges a file another uid owns, which a test cannot create.
func TestTrustFileRule(t *testing.T) {
	const euid = 1000
	for _, c := range []struct {
		name string
		mode os.FileMode
		uid  uint32
		ok   bool
	}{
		{"euid, 0644", 0o644, euid, true},
		{"root, 0444", 0o444, 0, true},
		{"another uid", 0o644, 1001, false},
		{"group write", 0o664, euid, false},
		{"other write", 0o646, euid, false},
		{"a directory", os.ModeDir | 0o755, euid, false},
	} {
		if err := trustFileRule(c.mode, c.uid, euid); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func fifo(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
