package mfa

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func newPhoneEvidenceStore(t *testing.T) (phoneEvidenceStore, *os.Root) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	require.NoError(t, root.Chmod(".", os.ModeSetgid|0o710))
	var stat unix.Stat_t
	require.NoError(t, unix.Lstat(dir, &stat))
	return phoneEvidenceStore{dir: dir, uid: stat.Uid, gid: stat.Gid}, root
}

func preparePhoneEvidence(t *testing.T, root *os.Root, name string) {
	t.Helper()
	require.NoError(t, root.WriteFile(name, nil, 0o600))
	require.NoError(t, root.Chmod(name, 0o620))
}

func TestPhoneEvidenceStoreRotatesWithoutChangingOriginalTime(t *testing.T) {
	for _, name := range []string{"phone-dispatch.jsonl", "phone-refusal.jsonl"} {
		t.Run(name, func(t *testing.T) {
			store, root := newPhoneEvidenceStore(t)
			preparePhoneEvidence(t, root, name)
			oldLine := []byte("{\"time\":\"2026-12-20T00:00:03Z\"}\n")
			newLine := []byte("{\"time\":\"2026-12-21T00:00:04Z\"}\n")
			require.NoError(t, store.append(name, oldLine))
			require.NoError(t, root.Rename(name, name+".1"))
			preparePhoneEvidence(t, root, name)
			restarted := phoneEvidenceStore{dir: store.dir, uid: store.uid, gid: store.gid}
			require.NoError(t, restarted.append(name, newLine))
			for file, want := range map[string][]byte{name + ".1": oldLine, name: newLine} {
				got, err := root.ReadFile(file)
				require.NoError(t, err)
				requirePhoneEvidenceLines(t, got, want)
			}
			file, err := root.OpenFile(name, os.O_WRONLY, 0)
			require.NoError(t, err)
			require.NoError(t, file.Truncate((20<<20)-512))
			require.NoError(t, file.Close())
			require.NoError(t, restarted.append(name, newLine))
			assert.Error(t, restarted.append(name, newLine))
			info, err := root.Stat(name)
			require.NoError(t, err)
			assert.EqualValues(t, 20<<20, info.Size())
		})
	}
}

func requirePhoneEvidenceLines(t *testing.T, got []byte, lines ...[]byte) {
	t.Helper()
	require.Len(t, got, 512*len(lines))
	for _, line := range lines {
		assert.Equal(t, byte('\n'), got[511])
		assert.Equal(t, line[:len(line)-1], bytes.TrimRight(got[:511], " "))
		got = got[512:]
	}
}

func writePhoneEvidencePrefix(fd int, line []byte) (int, error) {
	return unix.Write(fd, line[:5])
}

func TestPhoneEvidenceStoreShortWritePreservesRecordBoundaries(t *testing.T) {
	for _, name := range []string{phoneDispatchFile, phoneRefusalFile} {
		t.Run(name, func(t *testing.T) {
			store, root := newPhoneEvidenceStore(t)
			preparePhoneEvidence(t, root, name)
			first := []byte("{\"n\":1}\n")
			last := []byte("{\"n\":3}\n")
			require.NoError(t, store.append(name, first))
			err := store.appendWith(name, []byte("{\"n\":2}\n"), phoneEvidenceIO{write: writePhoneEvidencePrefix, truncate: unix.Ftruncate})
			require.ErrorIs(t, err, errPhoneEvidenceUnavailable)
			require.NoError(t, store.append(name, last))
			got, err := root.ReadFile(name)
			require.NoError(t, err)
			requirePhoneEvidenceLines(t, got, first, last)
		})
	}
}

func TestPhoneEvidenceStoreFailedRepairIsolatesDamagedFile(t *testing.T) {
	store, root := newPhoneEvidenceStore(t)
	preparePhoneEvidence(t, root, phoneDispatchFile)
	preparePhoneEvidence(t, root, phoneRefusalFile)
	line := []byte("{\"n\":1}\n")
	failTruncate := func(int, int64) error { return unix.EIO }
	err := store.appendWith(phoneDispatchFile, line, phoneEvidenceIO{write: writePhoneEvidencePrefix, truncate: failTruncate})
	require.ErrorIs(t, err, errPhoneEvidenceUnavailable)
	require.ErrorIs(t, store.append(phoneDispatchFile, line), errPhoneEvidenceUnavailable)
	restarted := phoneEvidenceStore{dir: store.dir, uid: store.uid, gid: store.gid}
	require.ErrorIs(t, restarted.append(phoneDispatchFile, line), errPhoneEvidenceUnavailable)
	got, err := root.ReadFile(phoneDispatchFile)
	require.NoError(t, err)
	assert.Equal(t, line[:5], got)
	require.NoError(t, store.append(phoneRefusalFile, line))

	require.NoError(t, root.Rename(phoneDispatchFile, phoneDispatchFile+".1"))
	preparePhoneEvidence(t, root, phoneDispatchFile)
	require.NoError(t, restarted.append(phoneDispatchFile, line))
	got, err = root.ReadFile(phoneDispatchFile)
	require.NoError(t, err)
	requirePhoneEvidenceLines(t, got, line)
}

func TestPhoneEvidenceStoreRefusesUnsafeDestinations(t *testing.T) {
	const name = "phone-dispatch.jsonl"
	line := []byte("event\n")
	store, root := newPhoneEvidenceStore(t)
	assert.Error(t, store.append(name, line))
	_, err := root.Lstat(name)
	assert.ErrorIs(t, err, os.ErrNotExist)
	preparePhoneEvidence(t, root, name)
	for _, invalid := range [][]byte{nil, []byte("no-newline"), []byte("two\nlines\n"), append(bytes.Repeat([]byte("x"), 512), '\n')} {
		assert.Error(t, store.append(name, invalid))
	}
	for _, other := range []string{"events.jsonl", "../phone-dispatch.jsonl"} {
		assert.Error(t, store.append(other, line))
	}
	_, err = root.Lstat("events.jsonl")
	assert.ErrorIs(t, err, os.ErrNotExist)
	wrongOwner := store
	wrongOwner.uid++
	assert.Error(t, wrongOwner.append(name, line))
	wrongGroup := store
	wrongGroup.gid++
	assert.Error(t, wrongGroup.append(name, line))
	require.NoError(t, root.Chmod(".", 0o710))
	assert.Error(t, store.append(name, line))
	require.NoError(t, root.Chmod(".", os.ModeSetgid|0o710))
	require.NoError(t, root.Chmod(name, 0o640))
	assert.Error(t, store.append(name, line))
	require.NoError(t, root.Chmod(name, 0o620))
	const target = "target"
	require.NoError(t, root.Rename(name, target))
	require.NoError(t, root.Symlink(target, name))
	assert.Error(t, store.append(name, line))
	require.NoError(t, root.Remove(name))
	require.NoError(t, root.Link(target, name))
	assert.Error(t, store.append(name, line))
	got, err := root.ReadFile(target)
	require.NoError(t, err)
	assert.Empty(t, got)
}
