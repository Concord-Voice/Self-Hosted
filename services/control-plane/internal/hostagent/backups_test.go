package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBackupListShowsOnlyArchivesNewestFirst(t *testing.T) {
	s, dir := writeServer(t, &fakeRunner{})
	for _, name := range []string{
		"concord-backup-20261101T010203Z.tar.gz",
		"concord-backup-20261105T010203Z.tar.gz",
		"notes.txt",
		"concord-backup-bad.tar.gz",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A directory and a symlink with archive names are not archives.
	if err := os.Mkdir(filepath.Join(dir, "concord-backup-20261106T010203Z.tar.gz"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "concord-backup-20261107T010203Z.tar.gz")); err != nil {
		t.Fatal(err)
	}
	rec := get(t, s, http.MethodGet, "/v1/backups")
	var body struct{ Backups []Backup }
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	if len(body.Backups) != 2 || body.Backups[0].Name != "concord-backup-20261105T010203Z.tar.gz" ||
		body.Backups[1].Name != "concord-backup-20261101T010203Z.tar.gz" || body.Backups[0].Size != 1 {
		t.Fatalf("got %+v", body.Backups)
	}
}

func TestBackupListMissingFolderIsEmptyAndUntrustedIsRefused(t *testing.T) {
	s, dir := writeServer(t, &fakeRunner{})
	s.writes.backups = filepath.Join(dir, "missing")
	if rec := get(t, s, http.MethodGet, "/v1/backups"); rec.Code != http.StatusOK || rec.Body.String() != "{\"backups\":[],\"sealed\":[]}\n" {
		t.Fatalf("missing: got %d %s", rec.Code, rec.Body)
	}
	// A symlink in place of the folder is refused, as restore refuses it.
	link := filepath.Join(t.TempDir(), "backups")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	s.writes.backups = link
	if rec := get(t, s, http.MethodGet, "/v1/backups"); rec.Code != http.StatusConflict {
		t.Fatalf("untrusted: got %d %s", rec.Code, rec.Body)
	}
	if rec := post(t, s, "/v1/backups", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("post: got %d", rec.Code)
	}
}

func TestApplianceManagedRefusesEveryWrite(t *testing.T) {
	s, _ := writeServer(t, &fakeRunner{})
	if s.SetManagedBy("someos") || s.managedBy != "" || s.writes == nil {
		t.Fatal("an unknown appliance changed the server")
	}
	if !s.SetManagedBy("truenas") {
		t.Fatal("truenas refused")
	}
	for _, p := range []string{"/v1/actions/stop", "/v1/jobs", "/v1/jobs/0123456789abcdef0123456789abcdef", "/v1/backups"} {
		rec := post(t, s, p, "")
		if rec.Code != http.StatusConflict || rec.Body.String() != "{\"appliance\":\"truenas\",\"error\":\"appliance_managed\"}\n" {
			t.Errorf("%s: got %d %s", p, rec.Code, rec.Body)
		}
	}
	// Reads still work.
	if rec := get(t, s, http.MethodGet, "/v1/status"); rec.Code != http.StatusOK {
		t.Errorf("status: got %d", rec.Code)
	}
}

const testSealedName = "concord-backup-20261106T071500Z.tar.gz.sealed"

func sealedHeader(expires time.Time, wrapped string) string {
	return fmt.Sprintf("%s{\"captured_at\":\"2026-11-06T07:15:00Z\",\"expires_at\":%q,\"key_id\":\""+strings.Repeat("0a", 32)+"\",\"wrapped_key\":%q}\ntag\nbody", sealedMagic, expires.UTC().Format(time.RFC3339), wrapped)
}

func TestBackupListShowsEncryptedArchivesInTheirOwnField(t *testing.T) {
	s, dir := writeServer(t, &fakeRunner{})
	wrapped, later := strings.Repeat("A", 684), time.Now().Add(time.Hour)
	for name, body := range map[string]string{
		testSealedName: sealedHeader(later, wrapped),
		"concord-backup-20261107T071500Z.tar.gz.sealed": sealedHeader(later, wrapped),
		// None of these can be restored, so none is offered.
		"concord-backup-20261108T071500Z.tar.gz.sealed": sealedHeader(time.Now().Add(-time.Hour), wrapped),
		"concord-backup-20261109T071500Z.tar.gz.sealed": sealedHeader(later, "$(id)"+wrapped),
		"concord-backup-20261113T071500Z.tar.gz.sealed": strings.Replace(sealedHeader(later, wrapped), "0a0a", "$(id)", 1),
		"concord-backup-20261110T071500Z.tar.gz.sealed": sealedMagic + strings.Repeat("x", 2*maxSealedHeader),
		"concord-backup-20261111T071500Z.tar.gz.sealed": "another format\n{}\n",
		"concord-backup-20261112T071500Z.tar.gz.sealed": "",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
	}
	rec := get(t, s, http.MethodGet, "/v1/backups")
	require.Equal(t, http.StatusOK, rec.Code)
	var body struct {
		Backups []Backup
		Sealed  []SealedBackup
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Empty(t, body.Backups, "an older console rejects the whole list for a name it does not know")
	require.Len(t, body.Sealed, 2)
	require.Equal(t, "concord-backup-20261107T071500Z.tar.gz.sealed", body.Sealed[0].Name)
	require.Equal(t, wrapped, body.Sealed[1].WrappedKey)
	require.Equal(t, strings.Repeat("0a", 32), body.Sealed[1].KeyID)
	require.Equal(t, "2026-11-06T07:15:00Z", body.Sealed[1].Modified.Format(time.RFC3339), "a copy has a new file time")
	require.WithinDuration(t, later, body.Sealed[1].Expires, time.Second)
}

func TestEncryptedRestoreGetsItsKeyOnStandardInputOnly(t *testing.T) {
	key := strings.Repeat("ab", 32)
	for name, c := range map[string]struct {
		archive, field string
		code           int
	}{
		"right key":               {testSealedName, `,"archive_key":"` + key + `"`, http.StatusAccepted},
		"no key":                  {testSealedName, "", http.StatusBadRequest},
		"malformed key":           {testSealedName, `,"archive_key":"--help"`, http.StatusBadRequest},
		"key for a plain archive": {strings.TrimSuffix(testSealedName, sealedSuffix), `,"archive_key":"` + key + `"`, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			runner := &fakeRunner{}
			s, dir := writeServer(t, runner)
			require.NoError(t, os.WriteFile(filepath.Join(dir, c.archive), []byte("x"), 0o600))
			list, err := s.authorizations.authorizers.List()
			require.NoError(t, err)
			handle, _, err := s.authorizations.Begin(list[0].AdminID, "restore", actionRequest{Archive: c.archive})
			require.NoError(t, err)
			rec := post(t, s, "/v1/actions/restore", fmt.Sprintf(`{"handle":%q,"assertion":{"test":true}%s}`, handle, c.field))
			require.Equal(t, c.code, rec.Code, rec.Body.String())
			if c.code != http.StatusAccepted {
				require.Empty(t, runner.args)
				return
			}
			waitJob(t, s, started(t, rec).ID)
			require.Equal(t, []string{key}, runner.in)
			require.Equal(t, [][]string{{"restore", filepath.Join(dir, c.archive), "--confirm", "--json"}}, runner.args)
			audit, err := os.ReadFile(s.audit.path)
			require.NoError(t, err)
			require.Contains(t, string(audit), c.archive)
			require.NotContains(t, string(audit), key)
		})
	}
}

func TestEncryptedBackupJobNamesItsArchiveInItsOwnField(t *testing.T) {
	s, _ := writeServer(t, &fakeRunner{out: `{"schema":1,"ok":true,"archive":"` + testSealedName + `"}` + "\n"})
	job := waitJob(t, s, started(t, postAuthorized(t, s, "/v1/actions/backup", `{}`)).ID)
	require.Equal(t, testSealedName, job.SealedArchive)
	require.Empty(t, job.Archive)
}

func TestRunInputReachesStandardInput(t *testing.T) {
	cli := filepath.Join(trustedDir(t), "cli")
	require.NoError(t, os.WriteFile(cli, []byte("#!/bin/sh\nread -r line; echo \"$# $line\"\n"), 0o700)) //nolint:gosec // test CLI
	var out strings.Builder
	require.NoError(t, ExecRunner{CLI: cli}.RunInput(context.Background(), []string{"restore"}, "secret", &out))
	require.Equal(t, "1 secret\n", out.String())
}
