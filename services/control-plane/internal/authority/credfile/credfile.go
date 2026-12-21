// Package credfile is the shared reader for P-384 PKCS#8 credential files and
// for public trust files. Both are opened the same way: through their parent
// directory, which must be a directory owned by root or the effective uid that
// neither group nor other can write, judged both before and after it is
// opened. The file itself must not be a symlink, must be the file the
// directory listed when it was checked, and is opened without blocking, so a
// FIFO is refused rather than waited on.
//
// A credential must then be a regular file owned by the effective uid, closed
// to group and other, with no write bit and no ACL entry that grants another
// user or any group, or the root-owned file systemd's LoadCredential= writes
// (see credentialRule), and it is read up to a fixed cap. A trust file is public:
// it must be a regular file owned by root or the effective uid that neither
// group nor other can write, and it is read up to the caller's limit.
//
// Credentials are read only on Linux, where the ACL can be read from the open
// descriptor; elsewhere every credential read refuses. Trust files are read on
// any OS. No error carries a path. The package imports only the standard
// library, so every binary that holds a key reads it under the same rules.
package credfile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"syscall"
)

// FileRule is F2's file half (DoR:1649): a regular file owned by euid with no
// group or other bit, and, for a credential, no write bit.
func FileRule(mode fs.FileMode, uid, euid uint32, noWrite bool) error {
	switch {
	case !mode.IsRegular():
		return errors.New("not a regular file")
	case uid != euid:
		return errors.New("not owned by the euid")
	case mode.Perm()&0o077 != 0:
		return errors.New("open to group or other")
	case noWrite && mode.Perm()&0o222 != 0:
		return errors.New("writable")
	}
	return nil
}

// credentialRule is F2 for a credential, on the open file's mode and owner,
// then its ACL, which acl reads (nil when it has none) only once the mode and
// owner pass. Owned by the euid, it is FileRule and the ACL rule. Owned by root, it is the layout systemd's LoadCredential= writes where
// the credential filesystem has ACLs (v255 write_credential: mode 0400, then a
// read entry for the service user): an ACL that passes the ACL rule and names
// the euid with read, and a mode with no write and no other bit. The group
// bits are then the mask, which only that euid entry uses, since the owning
// group grants nothing; and the euid, not owning the file, cannot chmod it.
func credentialRule(mode fs.FileMode, uid, euid uint32, readACL func() ([]byte, error)) error {
	if uid != 0 || euid == 0 {
		if err := FileRule(mode, uid, euid, true); err != nil {
			return err
		}
		acl, err := readACL()
		if err != nil || acl == nil {
			return err
		}
		return checkACL(acl, euid)
	}
	switch {
	case !mode.IsRegular():
		return errors.New("not a regular file")
	case mode.Perm()&^0o440 != 0:
		return errors.New("owned by root and writable or open to other")
	}
	acl, err := readACL()
	if err != nil {
		return err
	}
	if acl == nil {
		return errors.New("owned by root with no ACL naming the euid")
	}
	if err := checkACL(acl, euid); err != nil {
		return err
	}
	for e := acl[4:]; len(e) > 0; e = e[8:] {
		if binary.LittleEndian.Uint16(e) == aclTagUser && binary.LittleEndian.Uint32(e[4:]) == euid &&
			binary.LittleEndian.Uint16(e[2:])&4 != 0 {
			return nil
		}
	}
	return errors.New("owned by root with no ACL naming the euid")
}

// dirRule is F2's parent half: only the immediate parent, owned by root or
// euid, with no group or other write bit. systemd's credential directory,
// compose's /run/secrets (0755, root) and a t.TempDir() all pass.
func dirRule(mode fs.FileMode, uid, euid uint32) error {
	switch {
	case !mode.IsDir():
		return errors.New("not a directory")
	case uid != 0 && uid != euid:
		return errors.New("not owned by root or the euid")
	case mode.Perm()&0o022 != 0:
		return errors.New("writable by group or other")
	}
	return nil
}

// Geteuid is the effective uid as the kernel's uid_t. A value outside it,
// which no Unix kernel reports, is an error, never an owner a rule compares.
// So is MaxUint32 ((uid_t)-1, never a real uid), which OwnerOf returns for a
// file whose owner is unknown, so that owner can never equal the euid.
func Geteuid() (uint32, error) {
	id := os.Geteuid()
	if id < 0 || id >= math.MaxUint32 { // MaxUint32 is OwnerOf's no-owner value
		return 0, errors.New("the euid is outside uid_t")
	}
	return uint32(id), nil
}

// OwnerOf is the file's uid; an OS that reports none yields an owner no rule
// accepts.
func OwnerOf(fi fs.FileInfo) uint32 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid
	}
	return math.MaxUint32
}

// credMax caps a read: a P-384 PKCS#8 DER key is 185 bytes, and the cap
// leaves room for any encoding of one without reading an unbounded file.
const credMax = 4096

// swapHook is a test seam between a check and the open it guards.
var swapHook = func(string) {
	// Production does nothing between the check and the open; tests swap the path here.
}

var (
	errDirSwapped  = errors.New("the directory changed between its check and its open")
	errFileSwapped = errors.New("the file changed between its check and its open")
)

// OpenJudged opens dir/name read-only for a reader that judges the open file
// (F2, S3) and returns it with its fstat; the caller applies the file rule.
// The parent must pass dirRule as Lstat sees it, so a symlinked parent is
// refused. It is then opened as an os.Root that must be the same directory,
// judged again on its own stat, so a parent swapped between the check and
// the open is refused rather than read through (M4). name must not be a
// symlink, and the open file must be the one Lstat saw: os.Root follows an
// in-root symlink that O_NOFOLLOW alone would refuse. The open cannot block
// (O_NONBLOCK): a plain open(2) of a FIFO waits for a writer before any
// check runs, and serve would hang before READY=1 (S4). O_NOCTTY keeps a
// terminal from becoming serve's controlling one. Errors carry no path.
//
// OpenJudged applies only the opener's half of the rules: the caller must
// still judge the open file (FileRule and ACLOnlyOwner for a private file).
// Only the account authority's passfile check calls it from outside this
// package, and a test keeps it that way; a key is read only by ReadKey.
func OpenJudged(dir, name string, euid uint32) (*os.File, fs.FileInfo, error) {
	root, err := openDir(dir, euid)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }() // a file opened through root outlives it
	li, err := root.Lstat(name)
	if err != nil {
		return nil, nil, Pathless(err)
	}
	if li.Mode()&fs.ModeSymlink != 0 {
		return nil, nil, errors.New("a symlink")
	}
	swapHook("file")
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, Pathless(err)
	}
	fi, err := f.Stat()
	if err == nil && !os.SameFile(li, fi) {
		err = errFileSwapped
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, Pathless(err)
	}
	return f, fi, nil
}

// openDir is OpenJudged's parent half: Lstat and dirRule, then the open,
// which must be the directory Lstat saw and pass dirRule on its own stat.
func openDir(dir string, euid uint32) (*os.Root, error) {
	di, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("its directory: %w", Pathless(err))
	}
	if err := dirRule(di.Mode(), OwnerOf(di), euid); err != nil {
		return nil, fmt.Errorf("its directory is %w", err)
	}
	swapHook("dir")
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("its directory: %w", Pathless(err))
	}
	ri, err := root.Stat(".")
	switch {
	case err != nil:
		err = fmt.Errorf("its directory: %w", Pathless(err))
	case !os.SameFile(di, ri):
		err = errDirSwapped
	default:
		if rerr := dirRule(ri.Mode(), OwnerOf(ri), euid); rerr != nil {
			err = fmt.Errorf("its directory is %w", rerr)
		}
	}
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}

// readCredential reads dir/name under F2, opened by OpenJudged. The checks
// judge the open file, and the read stops at credMax. Errors carry no path,
// which is CREDENTIALS_DIRECTORY's value (§3.6).
func readCredential(dir, name string) ([]byte, error) {
	euid, err := Geteuid()
	if err != nil {
		return nil, err
	}
	f, fi, err := OpenJudged(dir, name, euid)
	if err != nil {
		return nil, fmt.Errorf("credential %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	if err := credentialRule(fi.Mode(), OwnerOf(fi), euid, func() ([]byte, error) { return readACL(f) }); err != nil {
		return nil, fmt.Errorf("credential %s: %w", name, err)
	}
	b, err := io.ReadAll(io.LimitReader(f, credMax+1))
	if err != nil {
		return nil, fmt.Errorf("credential %s: %w", name, Pathless(err))
	}
	if len(b) > credMax {
		return nil, fmt.Errorf("credential %s is larger than %d bytes", name, credMax)
	}
	return b, nil
}

// Pathless reduces an *fs.PathError to its Op and Err. A loader error names
// the variable, never its value (C1, §3.6), and a path is a value.
func Pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s: %w", pe.Op, pe.Err)
	}
	return err
}

// parseKey reads an unencrypted PKCS#8 DER ECDSA P-384 key (B2-D11).
func parseKey(der []byte) (*ecdsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("not a PKCS#8 DER key")
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P384() {
		return nil, errors.New("not an ECDSA P-384 key")
	}
	return ek, nil
}

// ReadKey reads the credential dir/name under the rules above and parses it
// as an unencrypted PKCS#8 DER ECDSA P-384 key. The DER is cleared once it is
// parsed. A refusal names the credential, never the directory.
func ReadKey(dir, name string) (*ecdsa.PrivateKey, error) {
	der, err := readCredential(dir, name)
	if err != nil {
		return nil, err
	}
	defer clear(der) // the parsed key holds its own copy; no second copy of the DER stays in the heap (CWE-226)
	k, err := parseKey(der)
	if err != nil {
		return nil, fmt.Errorf("credential %s: %w", name, err)
	}
	return k, nil
}
