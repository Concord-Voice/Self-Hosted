package fixture

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGenerateRenewsExpiredCertificatesWithoutChangingDeveloperIdentities(t *testing.T) {
	directory := t.TempDir()
	fixture, err := Generate(directory)
	require.NoError(t, err)

	identityFiles := make([]string, 0, 3+3*len(services))
	identityFiles = append(identityFiles, fixture.KeyringFile, filepath.Join(directory, "nats.env"), fixture.ServerKeyFile)
	certificateFiles := certificatePaths(fixture)
	for _, service := range services {
		credential := fixture.Services[service]
		identityFiles = append(identityFiles, credential.SeedFile, filepath.Join(filepath.Dir(credential.SeedFile), publicKeyFile), credential.KeyFile)
	}
	identityBefore := readFixtureFiles(t, directory, identityFiles)
	certificatesBefore := readFixtureFiles(t, directory, certificateFiles)

	previousNow := certificateNow
	expiredAt := time.Now().Add(25 * time.Hour)
	certificateNow = func() time.Time { return expiredAt }
	t.Cleanup(func() { certificateNow = previousNow })

	renewed, err := Generate(directory)
	require.NoError(t, err)
	require.Equal(t, fixture, renewed)
	require.Equal(t, identityBefore, readFixtureFiles(t, directory, identityFiles))
	for _, path := range certificateFiles {
		require.NotEqual(t, certificatesBefore[path], readFixtureFiles(t, directory, []string{path})[path], "certificate %s must be renewed", path)
		certificate, err := readCertificate(directory, path)
		require.NoError(t, err)
		require.True(t, certificate.NotAfter.After(expiredAt), "renewed certificate %s must be valid at the renewal time", path)
	}
}

func TestGenerateReusesValidCertificateMaterial(t *testing.T) {
	directory := t.TempDir()
	fixture, err := Generate(directory)
	require.NoError(t, err)

	paths := append(certificatePaths(fixture), fixture.ServerKeyFile, fixture.KeyringFile)
	for _, service := range services {
		credential := fixture.Services[service]
		paths = append(paths, credential.KeyFile, credential.SeedFile, filepath.Join(filepath.Dir(credential.SeedFile), publicKeyFile))
	}
	before := readFixtureFiles(t, directory, paths)

	again, err := Generate(directory)
	require.NoError(t, err)
	require.Equal(t, fixture, again)
	require.Equal(t, before, readFixtureFiles(t, directory, paths))
}

func TestRenewalMarkerMakesFixtureFailClosed(t *testing.T) {
	directory := t.TempDir()
	fixture, err := Generate(directory)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(directory, certificateRenewalMarkerFile), []byte("interrupted\n"), 0o600))

	_, err = Load(directory)
	require.ErrorContains(t, err, "incomplete")
	_, err = Generate(directory)
	require.ErrorContains(t, err, "incomplete")
	require.FileExists(t, fixture.CAFile)
}

func TestExpiredFixtureWithUnreadableKeyIsNotModified(t *testing.T) {
	directory := t.TempDir()
	fixture, err := Generate(directory)
	require.NoError(t, err)
	caBefore, err := os.ReadFile(fixture.CAFile)
	require.NoError(t, err)
	serverCertificateBefore, err := os.ReadFile(fixture.ServerCertFile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fixture.ServerKeyFile, []byte("not a private key\n"), 0o600))

	_, err = refreshExpiredCertificates(fixture, time.Now().Add(25*time.Hour))
	require.ErrorContains(t, err, "parse NATS private key")
	caAfter, err := os.ReadFile(fixture.CAFile)
	require.NoError(t, err)
	serverCertificateAfter, err := os.ReadFile(fixture.ServerCertFile)
	require.NoError(t, err)
	require.Equal(t, caBefore, caAfter)
	require.Equal(t, serverCertificateBefore, serverCertificateAfter)
	require.NoFileExists(t, filepath.Join(directory, certificateRenewalMarkerFile))
}

func TestCertificateReplacementDoesNotOverwriteAnActiveRenewal(t *testing.T) {
	directory := t.TempDir()
	marker := filepath.Join(directory, certificateRenewalMarkerFile)
	require.NoError(t, os.WriteFile(marker, []byte("active\n"), 0o600))
	target := filepath.Join(directory, "cert.pem")
	require.NoError(t, os.WriteFile(target, []byte("original\n"), 0o600))

	err := replaceCertificates(directory, []certificateUpdate{{path: target, data: []byte("replacement\n")}})
	require.Error(t, err)
	value := readFixtureFiles(t, directory, []string{target})[target]
	require.Equal(t, []byte("original\n"), value)
	require.FileExists(t, marker)
}

func readFixtureFiles(t *testing.T, directory string, paths []string) map[string][]byte {
	t.Helper()
	root, err := os.OpenRoot(directory)
	require.NoError(t, err)
	defer func() { require.NoError(t, root.Close()) }()
	files := make(map[string][]byte, len(paths))
	for _, path := range paths {
		relative, err := filepath.Rel(directory, path)
		require.NoError(t, err)
		value, err := root.ReadFile(relative)
		require.NoError(t, err)
		files[path] = value
	}
	return files
}

func TestPartialCertificateReplacementKeepsMarker(t *testing.T) {
	directory := t.TempDir()
	fixture, err := Generate(directory)
	require.NoError(t, err)
	err = replaceCertificates(directory, []certificateUpdate{
		{path: fixture.ServerCertFile, data: []byte("staged")},
		{path: filepath.Join(directory, "missing", "cert.pem"), data: []byte("unreachable")},
	})
	require.ErrorContains(t, err, "replace NATS certificate")
	require.DirExists(t, filepath.Join(directory, certificateRenewalMarkerFile))
	_, err = Generate(directory)
	require.ErrorContains(t, err, "incomplete")
}
