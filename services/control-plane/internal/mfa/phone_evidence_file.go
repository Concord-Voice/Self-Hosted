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

type phoneEvidenceIO struct {
	write    func(int, []byte) (int, error)
	truncate func(int, int64) error
}

func (s phoneEvidenceStore) append(name string, line []byte) error {
	return s.appendWith(name, line, phoneEvidenceIO{write: unix.Write, truncate: unix.Ftruncate})
}

func (s phoneEvidenceStore) appendWith(name string, line []byte, ops phoneEvidenceIO) (result error) {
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
		fileStat.Size < 0 || fileStat.Size > maxPhoneEvidenceFileBytes-maxPhoneEvidenceLineBytes ||
		fileStat.Size%maxPhoneEvidenceLineBytes != 0 {
		return errPhoneEvidenceUnavailable
	}

	return ops.writeLocked(fd, line, fileStat.Size)
}

// Fixed-width JSON lines let a write-only process detect a torn tail by
// size alone, even after a crash or a failed rollback in another process.
func (ops phoneEvidenceIO) writeLocked(fd int, line []byte, size int64) error {
	var record [maxPhoneEvidenceLineBytes]byte
	n := copy(record[:], line[:len(line)-1])
	for i := n; i < len(record)-1; i++ {
		record[i] = ' '
	}
	record[len(record)-1] = '\n'

	written, err := ops.write(fd, record[:])
	if written > 0 && written < len(record) {
		// Still under the exclusive lock. Undo only our own prefix.
		var after unix.Stat_t
		if unix.Fstat(fd, &after) != nil || after.Size != size+int64(written) || ops.truncate(fd, size) != nil {
			return errPhoneEvidenceUnavailable
		}
	}
	// Sync a successful rollback too. A partial write is always a failure.
	if written <= 0 || unix.Fsync(fd) != nil || err != nil || written != len(record) {
		return errPhoneEvidenceUnavailable
	}
	return nil
}

func (s phoneEvidenceStore) safeDir(stat unix.Stat_t) bool {
	return stat.Mode&unix.S_IFMT == unix.S_IFDIR && stat.Uid == s.uid && stat.Gid == s.gid && stat.Mode&0o7777 == 0o2710
}
