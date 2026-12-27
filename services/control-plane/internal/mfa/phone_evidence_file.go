package mfa

import (
	"bytes"
	"errors"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const (
	phoneEvidenceDir          = "/var/log/concord-security/control-plane"
	maxPhoneEvidenceLineBytes = 512
	maxPhoneEvidenceFileBytes = 20 << 20
)

var errPhoneEvidenceUnavailable = errors.New("phone evidence unavailable")

type phoneEvidenceStore struct {
	dir      string
	uid, gid uint32
}

func appendPhoneEvidence(name string, line []byte) error {
	return phoneEvidenceStore{dir: phoneEvidenceDir, uid: 0, gid: 10001}.append(name, line)
}

func (s phoneEvidenceStore) append(name string, line []byte) (result error) {
	if (name != phoneDispatchFile && name != phoneRefusalFile) ||
		len(line) == 0 || len(line) > maxPhoneEvidenceLineBytes ||
		line[len(line)-1] != '\n' || bytes.Count(line, []byte{'\n'}) != 1 {
		return errPhoneEvidenceUnavailable
	}

	// The service group may traverse the protected directory but cannot
	// list it. Verify the directory identity around each fresh append open.
	var before unix.Stat_t
	if unix.Lstat(s.dir, &before) != nil || !s.safeDir(before) {
		return errPhoneEvidenceUnavailable
	}

	fd, err := unix.Open(filepath.Join(s.dir, name), unix.O_WRONLY|unix.O_APPEND|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errPhoneEvidenceUnavailable
	}
	defer func() {
		if unix.Close(fd) != nil {
			result = errPhoneEvidenceUnavailable
		}
	}()

	var after unix.Stat_t
	if unix.Lstat(s.dir, &after) != nil || !s.safeDir(after) ||
		before.Dev != after.Dev || before.Ino != after.Ino ||
		unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errPhoneEvidenceUnavailable
	}

	var fileStat unix.Stat_t
	if unix.Fstat(fd, &fileStat) != nil || fileStat.Mode&unix.S_IFMT != unix.S_IFREG || fileStat.Nlink != 1 ||
		fileStat.Uid != s.uid || fileStat.Gid != s.gid || fileStat.Mode&0o7777 != 0o620 ||
		fileStat.Size < 0 || fileStat.Size > maxPhoneEvidenceFileBytes-int64(len(line)) {
		return errPhoneEvidenceUnavailable
	}

	written, err := unix.Write(fd, line)
	if err != nil || written != len(line) {
		return errPhoneEvidenceUnavailable
	}
	if unix.Fsync(fd) != nil {
		return errPhoneEvidenceUnavailable
	}
	return nil
}

func (s phoneEvidenceStore) safeDir(stat unix.Stat_t) bool {
	return stat.Mode&unix.S_IFMT == unix.S_IFDIR && stat.Uid == s.uid && stat.Gid == s.gid && stat.Mode&0o7777 == 0o2710
}
