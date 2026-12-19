package credfile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
)

// ReadTrustFile reads path, variable v's value, under the credentials'
// integrity rule (S3): on an empty database nothing else stands between
// serve and substituted anchors, which would let a trust file of their
// choosing install as the realm's. The file is opened by OpenJudged, the
// credentials' opener, so the parent passes dirRule as opened and the file
// is judged as opened; and the read stops at limit. The files are public, so
// only writing is refused: trustFileRule. A refusal names v, never the path.
//
// Never read a secret with it: the rule allows a file that root owns or that
// group and other can read, skips the ACL check and works off Linux. A key
// is read only by ReadKey.
func ReadTrustFile(v, path string, limit int) ([]byte, error) {
	euid, err := Geteuid()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", v, err)
	}
	f, fi, err := OpenJudged(filepath.Dir(path), filepath.Base(path), euid)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", v, err)
	}
	defer func() { _ = f.Close() }()
	if err := trustFileRule(fi.Mode(), OwnerOf(fi), euid); err != nil {
		return nil, fmt.Errorf("%s is %w", v, err)
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", v, Pathless(err))
	}
	if len(b) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", v, limit)
	}
	return b, nil
}

// trustFileRule is S3's file half: a regular file owned by root or euid that
// neither group nor other can write. Under a POSIX ACL the group bits are the
// mask, which caps every named entry, so a clear group write bit means no
// named user or group can write either.
func trustFileRule(mode fs.FileMode, uid, euid uint32) error {
	switch {
	case !mode.IsRegular():
		return errors.New("not a regular file")
	case uid != 0 && uid != euid:
		return errors.New("not owned by root or the euid")
	case mode.Perm()&0o022 != 0:
		return errors.New("writable by group or other")
	}
	return nil
}
