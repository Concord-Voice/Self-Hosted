package credfile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestFileAndDirRules(t *testing.T) {
	const euid = 1000
	for _, c := range []struct {
		name    string
		mode    fs.FileMode
		uid     uint32
		noWrite bool
		ok      bool
	}{
		{"0400 owned", 0o400, euid, true, true},
		{"owned by another user", 0o400, 1001, true, false},
		{"owned by root", 0o400, 0, true, false},
		{"group-readable", 0o440, euid, true, false},
		{"other-readable", 0o404, euid, true, false},
		{"writable credential", 0o600, euid, true, false},
		{"writable passfile", 0o600, euid, false, true},
		{"a directory", fs.ModeDir | 0o700, euid, true, false},
		{"a symlink", fs.ModeSymlink | 0o400, euid, true, false},
	} {
		if err := FileRule(c.mode, c.uid, euid, c.noWrite); (err == nil) != c.ok {
			t.Errorf("file %s: %v", c.name, err)
		}
	}
	for _, c := range []struct {
		name string
		mode fs.FileMode
		uid  uint32
		ok   bool
	}{
		{"0700 owned by the euid", fs.ModeDir | 0o700, euid, true},
		{"0755 owned by root (compose /run/secrets)", fs.ModeDir | 0o755, 0, true},
		{"owned by another user", fs.ModeDir | 0o700, 1001, false},
		{"group-writable", fs.ModeDir | 0o770, euid, false},
		{"other-writable", fs.ModeDir | fs.ModeSticky | 0o777, 0, false},
		{"not a directory", 0o700, euid, false},
	} {
		if err := dirRule(c.mode, c.uid, euid); (err == nil) != c.ok {
			t.Errorf("dir %s: %v", c.name, err)
		}
	}
}

func writeCred(t *testing.T, dir, name string, b []byte, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func TestReadCredential(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a credentials directory is 0700
		t.Fatal(err)
	}
	writeCred(t, dir, "rsk", []byte("key"), 0o400)
	b, err := readCredential(dir, "rsk")
	if runtime.GOOS == "linux" {
		if err != nil || string(b) != "key" {
			t.Fatalf("a valid credential: %q %v", b, err)
		}
	} else if err == nil {
		t.Fatal("serve's credential check passed on a non-Linux OS (B2-D16)")
	}
	writeCred(t, dir, "loose", []byte("key"), 0o440)
	writeCred(t, dir, "big", make([]byte, credMax+1), 0o400)
	if err := os.Symlink(filepath.Join(dir, "rsk"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"loose", "big", "link", "missing"} {
		if _, err := readCredential(dir, name); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	etc, _ := filepath.EvalSymlinks("/etc")
	if os.Geteuid() != 0 {
		if _, err := readCredential(etc, "hosts"); err == nil || !strings.Contains(err.Error(), "owned") {
			t.Errorf("a root-owned file: %v, want an ownership refusal", err)
		}
	}
	if err := os.Chmod(dir, 0o770); err != nil { // #nosec G302 -- the group-writable parent is the case under test
		t.Fatal(err)
	}
	if _, err := readCredential(dir, "rsk"); err == nil {
		t.Error("a group-writable parent passed")
	}
}

func TestParseKey(t *testing.T) {
	der := func(k any) []byte {
		b, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	k256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	krsa, _ := rsa.GenerateKey(rand.Reader, 2048)
	if k, err := parseKey(der(k384)); err != nil || !k.Equal(k384) {
		t.Fatalf("P-384 PKCS#8: %v", err)
	}
	pemForm := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der(k384)})
	for name, b := range map[string][]byte{"P-256": der(k256), "RSA": der(krsa), "PEM": pemForm, "garbage": []byte("x")} {
		if _, err := parseKey(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// S4: a FIFO in place of a credential blocks a plain open(2) until a writer
// appears, before any file-type check runs, so serve would hang before READY=1.
func TestReadCredentialRefusesAFIFOPromptly(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a credentials directory is 0700
		t.Fatal(err)
	}
	p := filepath.Join(dir, "rsk")
	if err := syscall.Mkfifo(p, 0o400); err != nil {
		t.Fatal(err)
	}
	// A reader stuck in open(2) is released when a writer opens the FIFO. An
	// O_WRONLY|O_NONBLOCK open fails (ENXIO) while that reader is still
	// blocked, because it is not yet registered as a reader; an O_RDWR open
	// never blocks on Linux and counts as the writer, so it releases it.
	t.Cleanup(func() {
		if w, err := os.OpenFile(p, os.O_RDWR, 0); err == nil { // #nosec G304 -- the test's own FIFO
			_ = w.Close()
		}
	})
	done := make(chan error, 1)
	go func() { _, err := readCredential(dir, "rsk"); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "regular") {
			t.Fatalf("a FIFO: %v, want a regular-file refusal", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readCredential hung on a FIFO")
	}
}

// C1 and §3.6: a loader error names the variable, never its value, and a
// credential path is CREDENTIALS_DIRECTORY's value.
func TestReadCredentialErrorsCarryNoPath(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a credentials directory is 0700
		t.Fatal(err)
	}
	writeCred(t, dir, "loose", []byte("key"), 0o440)
	if err := os.Symlink(filepath.Join(dir, "loose"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"missing", "loose", "link"} {
		_, err := readCredential(dir, name)
		if err == nil {
			t.Fatalf("%s: read", name)
		}
		if strings.Contains(err.Error(), dir) {
			t.Errorf("%s: the error carries the path: %v", name, err)
		}
	}
	if _, err := readCredential(filepath.Join(dir, "absent"), "rsk"); err == nil || strings.Contains(err.Error(), dir) {
		t.Errorf("a missing directory: %v, want a refusal without the path", err)
	}
}

// The cap holds a PKCS#8 P-384 key many times over.
func TestCredentialCapHoldsAP384Key(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("a P-384 PKCS#8 DER key is %d bytes; credMax is %d", len(der), credMax)
	if len(der)*8 > credMax {
		t.Fatalf("a P-384 PKCS#8 key is %d bytes; credMax %d leaves under 8x headroom", len(der), credMax)
	}
}
