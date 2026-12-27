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
				assert.Equal(t, want, got)
			}
			file, err := root.OpenFile(name, os.O_WRONLY, 0)
			require.NoError(t, err)
			require.NoError(t, file.Truncate((20<<20)-int64(len(newLine))))
			require.NoError(t, file.Close())
			require.NoError(t, restarted.append(name, newLine))
			assert.Error(t, restarted.append(name, newLine))
			info, err := root.Stat(name)
			require.NoError(t, err)
			assert.EqualValues(t, 20<<20, info.Size())
		})
	}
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
