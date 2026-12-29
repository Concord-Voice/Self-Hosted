package natstest

import (
	"os"
	"path/filepath"
	"testing"

	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/stretchr/testify/require"
)

func TestGenerateCreatesCompleteReusableFixture(t *testing.T) {
	directory := t.TempDir()

	fixture, err := Generate(directory)
	require.NoError(t, err)
	loaded, err := Load(directory)
	require.NoError(t, err)
	require.Equal(t, fixture, loaded)

	for _, role := range services {
		credentials, err := CredentialsForRole(fixture, role)
		require.NoError(t, err)
		require.NotEmpty(t, credentials.NKeySeed)
		require.NoError(t, natsclient.ValidateCredentials("tls://nats:4222", mustIdentity(t, role), credentials))
	}

	info, err := os.Stat(fixture.KeyringFile)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	for _, role := range services {
		info, err = os.Stat(fixture.Services[role].SeedFile)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	files, err := os.OpenRoot(directory)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, files.Close()) })
	environment, err := files.ReadFile("nats.env")
	require.NoError(t, err)
	require.Contains(t, string(environment), "BUS_MAC_KEYRING=dev:")
	require.NotContains(t, string(environment), "NATS_NKEY_SEED=")
	require.Contains(t, string(environment), "NATS_CONTROL_PLANE_NKEY_SEED_FILE=")

	again, err := Generate(directory)
	require.NoError(t, err)
	require.Equal(t, fixture, again)
}

func TestGenerateRejectsIncompleteFixture(t *testing.T) {
	directory := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(directory, "partial"), []byte("x"), 0o600))

	_, err := Generate(directory)
	require.EqualError(t, err, "NATS fixture is incomplete")
}

func TestLoadFromEnvironmentAndCredentialsForRoleDoNotMutateEnvironment(t *testing.T) {
	fixture, err := Generate(t.TempDir())
	require.NoError(t, err)
	t.Setenv("NATS_TEST_FIXTURE_DIR", fixture.Directory)
	t.Setenv("NATS_NKEY_SEED", "sentinel")

	loaded, err := LoadFromEnvironment()
	require.NoError(t, err)
	credentials, err := CredentialsForRole(loaded, ServiceMediaPlane)
	require.NoError(t, err)
	require.NotEqual(t, "sentinel", credentials.NKeySeed)
	require.Equal(t, "sentinel", os.Getenv("NATS_NKEY_SEED"))
}

func TestGenerateRequiresAnAbsoluteDirectory(t *testing.T) {
	_, err := Generate("relative")
	require.EqualError(t, err, "NATS fixture directory must be absolute")
}

func mustIdentity(t *testing.T, role string) natsclient.Identity {
	t.Helper()
	identity, err := identityForRole(role)
	require.NoError(t, err)
	return identity
}
