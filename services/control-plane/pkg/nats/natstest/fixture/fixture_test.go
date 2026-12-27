package fixture_test

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest/fixture"
	"github.com/nats-io/nats.go"
	"github.com/stretchr/testify/require"
)

func TestFixtureIdentitiesAndReuse(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "service identities")
	f, err := fixture.Generate(dir)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	ca, err := os.ReadFile(f.CAFile)
	require.NoError(t, err)
	require.True(t, roots.AppendCertsFromPEM(ca))

	server, err := tls.LoadX509KeyPair(f.ServerCertFile, f.ServerKeyFile)
	require.NoError(t, err)
	for _, host := range []string{"127.0.0.1", "localhost", "nats", "concordvoice-nats"} {
		_, err = server.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host})
		require.NoError(t, err, "server certificate for %s", host)
	}

	roles := fixture.ServiceRoles()
	require.ElementsMatch(t, []string{"control-plane", "media-plane", "ops-agent"}, roles)
	seen := make(map[string]bool)
	for _, role := range roles {
		service := f.Services[role]
		cert, err := tls.LoadX509KeyPair(service.CertFile, service.KeyFile)
		require.NoError(t, err)
		require.Equal(t, role, cert.Leaf.Subject.CommonName)
		_, err = cert.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		require.NoError(t, err)
		require.NotEmpty(t, service.PublicKey)
		require.False(t, seen[service.PublicKey], "role %s must have its own identity", role)
		seen[service.PublicKey] = true
	}
	t.Setenv("NATS_TEST_FIXTURE_DIR", " "+dir+" ")
	loaded, err := fixture.LoadFromEnvironment()
	require.NoError(t, err)
	require.Equal(t, f, loaded)
	again, err := fixture.Generate(dir)
	require.NoError(t, err)
	require.Equal(t, f, again)
}

func TestPartialFixtureIsNeverRegenerated(t *testing.T) {
	dir := t.TempDir()
	f, err := fixture.Generate(dir)
	require.NoError(t, err)
	caBefore, err := os.ReadFile(f.CAFile)
	require.NoError(t, err)
	role := f.Services[fixture.ServiceMediaPlane]
	require.NoError(t, os.Remove(role.KeyFile))

	_, err = fixture.Load(dir)
	require.ErrorContains(t, err, "incomplete")
	_, err = fixture.Generate(dir)
	require.ErrorContains(t, err, "incomplete")
	require.NoFileExists(t, role.KeyFile)
	caAfter, err := os.ReadFile(f.CAFile)
	require.NoError(t, err)
	require.Equal(t, caBefore, caAfter)
}

func TestFixturePathsMustSelectAnExistingCompleteLayout(t *testing.T) {
	t.Setenv("NATS_TEST_FIXTURE_DIR", "  ")
	_, err := fixture.LoadFromEnvironment()
	require.ErrorContains(t, err, "unset")
	_, err = fixture.Load("relative")
	require.ErrorContains(t, err, "absolute")
	_, err = fixture.Generate("relative")
	require.ErrorContains(t, err, "absolute")

	missing := filepath.Join(t.TempDir(), "missing")
	_, err = fixture.Load(missing)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoDirExists(t, missing)
	require.NoError(t, os.WriteFile(missing, nil, 0o600))
	_, err = fixture.Generate(missing)
	require.Error(t, err)
}

func TestIsolatedBrokerAcceptsFixtureIdentities(t *testing.T) {
	address, f := fixture.StartBroker(t)
	endpoint, err := url.Parse(address)
	require.NoError(t, err)
	require.Equal(t, "tls", endpoint.Scheme)
	require.True(t, net.ParseIP(endpoint.Hostname()).IsLoopback())
	require.NotEmpty(t, endpoint.Port())

	for _, role := range fixture.ServiceRoles() {
		t.Run(role, func(t *testing.T) {
			service := f.Services[role]
			identity, err := nats.NkeyOptionFromSeed(service.SeedFile)
			require.NoError(t, err)
			conn, err := nats.Connect(address, identity, nats.RootCAs(f.CAFile),
				nats.ClientCert(service.CertFile, service.KeyFile), nats.NoReconnect())
			require.NoError(t, err)
			t.Cleanup(conn.Close)
			require.NoError(t, conn.FlushTimeout(2*time.Second))
			state, err := conn.TLSConnectionState()
			require.NoError(t, err)
			require.Equal(t, uint16(tls.VersionTLS13), state.Version)
			require.NotEmpty(t, state.VerifiedChains)
		})
	}
}

func TestBrokerOperatorLifetime(t *testing.T) {
	var operator *nats.Conn
	var dir string
	t.Run("setup", func(t *testing.T) {
		address, f, conn := fixture.StartBrokerWithOperator(t)
		operator, dir = conn, f.Directory
		require.Equal(t, address, conn.ConnectedUrl())
		js, err := conn.JetStream(nats.MaxWait(2 * time.Second))
		require.NoError(t, err)
		info, err := js.AccountInfo()
		require.NoError(t, err)
		require.Zero(t, info.Streams, "the broker must start with a private empty store")
		files, err := os.OpenRoot(dir)
		require.NoError(t, err)
		defer func() { require.NoError(t, files.Close()) }()
		env, err := files.ReadFile("nats.env")
		require.NoError(t, err)
		require.False(t, strings.Contains(string(env), "NATS_TEST_OPERATOR"), "operator must remain ephemeral")
	})
	require.NotNil(t, operator)
	require.True(t, operator.IsClosed())
	require.NoDirExists(t, dir)
}
