package natstest

import (
	"errors"
	"fmt"
	"os"
	"strings"

	natsclient "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest/fixture"
)

// The service constants identify roles in the shared fixture.
const (
	ServiceControlPlane = fixture.ServiceControlPlane
	ServiceMediaPlane   = fixture.ServiceMediaPlane
	ServiceOpsAgent     = fixture.ServiceOpsAgent
)

var services = fixture.ServiceRoles()

// Fixture describes generated paths without retaining any private material.
type Fixture = fixture.Fixture

// ServiceCredential identifies one service's files and public NKey.
type ServiceCredential = fixture.ServiceCredential

// Generate creates one private development fixture.
func Generate(directory string) (Fixture, error) { return fixture.Generate(directory) }

// Load reads a complete generated fixture without modifying it.
func Load(directory string) (Fixture, error) { return fixture.Load(directory) }

// LoadFromEnvironment reads the test fixture selected by NATS_TEST_FIXTURE_DIR.
func LoadFromEnvironment() (Fixture, error) { return fixture.LoadFromEnvironment() }

// CredentialsForRole returns literal service credentials without mutating the
// process environment. The returned seed belongs only in the NATS client call.
func CredentialsForRole(fixture Fixture, role string) (natsclient.Credentials, error) {
	credential, ok := fixture.Services[role]
	if !ok {
		return natsclient.Credentials{}, fmt.Errorf("unknown NATS fixture role %q", role)
	}
	seed, err := os.ReadFile(credential.SeedFile)
	if err != nil {
		return natsclient.Credentials{}, fmt.Errorf("read NATS fixture seed: %w", err)
	}
	return natsclient.Credentials{
		NKeySeed:    strings.TrimSpace(string(seed)),
		TLSCAFile:   fixture.CAFile,
		TLSCertFile: credential.CertFile,
		TLSKeyFile:  credential.KeyFile,
	}, nil
}

// ConnectRole establishes an authenticated test client with the requested
// service identity. A local broker outage follows the existing test skip policy.
func ConnectRole(t TB, urlText string, fixture Fixture, role string) *natsclient.Client {
	t.Helper()
	identity, err := identityForRole(role)
	if err != nil {
		t.Fatalf("invalid NATS fixture role")
		return nil
	}
	credentials, err := CredentialsForRole(fixture, role)
	if err != nil {
		t.Fatalf("invalid NATS fixture credentials")
		return nil
	}
	client, err := natsclient.ConnectWithIdentity(urlText, identity, credentials)
	if err != nil {
		t.Fatalf("the NATS client refused its fixture configuration")
		return nil
	}
	if !client.IsConnected() {
		if closeErr := client.Close(); closeErr != nil {
			t.Fatalf("close unavailable NATS fixture client: %v", closeErr)
			return nil
		}
		Unavailable(t, "not connected after the first dial")
		return nil
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func identityForRole(role string) (natsclient.Identity, error) {
	switch role {
	case ServiceControlPlane:
		return natsclient.IdentityControlPlane, nil
	case ServiceMediaPlane:
		return natsclient.IdentityMediaPlane, nil
	case ServiceOpsAgent:
		return natsclient.IdentityOpsAgent, nil
	default:
		return "", errors.New("unknown NATS fixture role")
	}
}
