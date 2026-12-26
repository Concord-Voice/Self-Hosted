package natstest

import (
	"context"
	"os"
	"strings"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/busmac"
	fixtureleaf "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest/fixture"
	"github.com/nats-io/nats.go"
)

type brokerTest interface {
	TB
	TempDir() string
	Context() context.Context
	Errorf(string, ...any)
}

type environmentTest interface {
	TB
	Setenv(string, string)
}

// SetControlPlaneEnv configures production constructors for this non-parallel test.
// Tests that need several identities at once use ConnectRole or SDK instead.
func SetControlPlaneEnv(t environmentTest, fixture Fixture) {
	t.Helper()
	c, err := CredentialsForRole(fixture, ServiceControlPlane)
	if err != nil {
		t.Fatalf("load control-plane test identity: %v", err)
		return
	}
	keyring, err := os.ReadFile(fixture.KeyringFile)
	if err != nil {
		t.Fatalf("read test bus keyring: %v", err)
		return
	}
	t.Setenv("NATS_TEST_FIXTURE_DIR", fixture.Directory)
	t.Setenv("NATS_NKEY_SEED", c.NKeySeed)
	t.Setenv("NATS_TLS_CA_FILE", c.TLSCAFile)
	t.Setenv("NATS_TLS_CERT_FILE", c.TLSCertFile)
	t.Setenv("NATS_TLS_KEY_FILE", c.TLSKeyFile)
	t.Setenv("BUS_MAC_KEYRING", strings.TrimSpace(string(keyring)))
}

// SDK opens a raw SDK client for tests that need JetStream or message replies.
func SDK(t TB, address string, fixture Fixture, role string) *nats.Conn {
	t.Helper()
	identity, err := identityForRole(role)
	if err != nil {
		t.Fatalf("unknown test identity")
		return nil
	}
	credentials, err := CredentialsForRole(fixture, role)
	if err != nil {
		t.Fatalf("load NATS fixture: %v", err)
		return nil
	}
	opts, err := credentials.Options(address, identity)
	if err != nil {
		t.Fatalf("configure NATS fixture: %v", err)
		return nil
	}
	conn, err := nats.Connect(address, append(opts, nats.NoReconnect())...)
	if err != nil {
		t.Fatalf("connect NATS fixture as %s: %v", role, err)
		return nil
	}
	t.Cleanup(conn.Close)
	return conn
}

// StartBroker runs the shipped policy on loopback with broker-assigned ports,
// an empty JetStream store, and a unique CA. No client secrets go to the broker.
func StartBroker(t brokerTest) (string, Fixture) {
	t.Helper()
	return fixtureleaf.StartBroker(t)
}

// StartBrokerWithOperator provisions an isolated test-only identity for setup
// that administers JetStream resources. Production actions use service grants.
func StartBrokerWithOperator(t brokerTest) (string, Fixture, *nats.Conn) {
	t.Helper()
	return fixtureleaf.StartBrokerWithOperator(t)
}

// Integration selects the dedicated broker configured by the dev or CI harness.
// With no broker, keep the repository's local skip and required CI behavior.
func Integration(t TB) (string, Fixture) {
	t.Helper()
	address := strings.TrimSpace(os.Getenv("NATS_URL"))
	if address == "" {
		Unavailable(t, "NATS_URL is unset")
		return "", Fixture{}
	}
	fixture, err := LoadFromEnvironment()
	if err != nil {
		t.Fatalf("load NATS_TEST_FIXTURE_DIR: %v", err)
		return "", Fixture{}
	}
	return address, fixture
}

// Disconnected configures a real identity for a refused loopback endpoint.
// This preserves tests of reconnecting clients without using a shared broker.
func Disconnected(t interface {
	environmentTest
	TempDir() string
}) string {
	t.Helper()
	fixture, err := Generate(t.TempDir())
	if err != nil {
		t.Fatalf("generate NATS test client: %v", err)
		return ""
	}
	SetControlPlaneEnv(t, fixture)
	return "tls://127.0.0.1:1"
}

// DisconnectedBus pairs the refused endpoint with the signing keys from the
// same fixture for tests that construct a router without loading its config.
func DisconnectedBus(t interface {
	environmentTest
	TempDir() string
}) (string, *busmac.Keyring) {
	t.Helper()
	address := Disconnected(t)
	keys, err := busmac.ParseKeyring(os.Getenv("BUS_MAC_KEYRING"))
	if err != nil {
		t.Fatalf("parse test bus keyring: %v", err)
	}
	return address, keys
}
