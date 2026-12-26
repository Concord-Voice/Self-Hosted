package nats

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

// Identity selects a service-scoped NATS identity and reply inbox prefix.
// The broker policy assigns each identity only the subjects it needs.
type Identity string

// Service identities select the corresponding reply namespace.
const (
	IdentityControlPlane Identity = "control-plane"
	IdentityMediaPlane   Identity = "media-plane"
	IdentityOpsAgent     Identity = "ops-agent"
)

const (
	natsNKeySeedEnv    = "NATS_NKEY_SEED"
	natsTLSCAFileEnv   = "NATS_TLS_CA_FILE"
	natsTLSCertFileEnv = "NATS_TLS_CERT_FILE"
	natsTLSKeyFileEnv  = "NATS_TLS_KEY_FILE"
)

// Credentials holds the literal NKey seed and file paths to the service's
// broker identity material. Callers must not log or persist its seed.
type Credentials struct {
	NKeySeed    string
	TLSCAFile   string
	TLSCertFile string
	TLSKeyFile  string
}

// CredentialsFromEnvironment reads the standard service-specific NATS credential
// paths. The deployment mounts different values of these names for each service.
func CredentialsFromEnvironment() (Credentials, error) {
	credentials := Credentials{
		NKeySeed:    strings.TrimSpace(os.Getenv(natsNKeySeedEnv)),
		TLSCAFile:   strings.TrimSpace(os.Getenv(natsTLSCAFileEnv)),
		TLSCertFile: strings.TrimSpace(os.Getenv(natsTLSCertFileEnv)),
		TLSKeyFile:  strings.TrimSpace(os.Getenv(natsTLSKeyFileEnv)),
	}
	if credentials.NKeySeed == "" || credentials.TLSCAFile == "" ||
		credentials.TLSCertFile == "" || credentials.TLSKeyFile == "" {
		return Credentials{}, errors.New("NATS service credentials are incomplete")
	}
	return credentials, nil
}

// ValidateEnvironment confirms that this service can construct its required
// authenticated transport before startup accepts a reconnecting broker client.
// It performs no dial.
func ValidateEnvironment(urlText string, identity Identity) error {
	credentials, err := CredentialsFromEnvironment()
	if err != nil {
		return err
	}
	return ValidateCredentials(urlText, identity, credentials)
}

// ValidateCredentials confirms URL, NKey and mTLS inputs without connecting.
func ValidateCredentials(urlText string, identity Identity, credentials Credentials) error {
	_, err := credentials.Options(urlText, identity)
	return err
}

// Options returns the mandatory NKey, mTLS and scoped-inbox options for a
// direct SDK connection. It performs no dial, so callers can reject invalid
// credentials before they start a retrying client.
func (credentials Credentials) Options(urlText string, identity Identity) ([]nats.Option, error) {
	return credentials.options(urlText, identity)
}

func inboxPrefix(identity Identity) (string, error) {
	switch identity {
	case IdentityControlPlane:
		return "_INBOX.cp", nil
	case IdentityMediaPlane:
		return "_INBOX.mp", nil
	case IdentityOpsAgent:
		return "_INBOX.ops", nil
	default:
		return "", fmt.Errorf("unknown NATS service identity %q", identity)
	}
}

func (credentials Credentials) options(urlText string, identity Identity) ([]nats.Option, error) {
	endpoint, err := url.Parse(urlText)
	if err != nil || endpoint.Scheme != "tls" || endpoint.Hostname() == "" || endpoint.User != nil ||
		endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errors.New("NATS_URL must be a credential-free tls URL with a host")
	}
	if _, err := inboxPrefix(identity); err != nil {
		return nil, err
	}

	seed := []byte(credentials.NKeySeed)
	defer clear(seed)
	keyPair, err := nkeys.FromSeed(seed)
	if err != nil {
		return nil, errors.New("parse NATS NKey seed")
	}
	publicKey, err := keyPair.PublicKey()
	if err != nil || !nkeys.IsValidPublicUserKey(publicKey) {
		return nil, errors.New("NATS NKey seed is not a user seed")
	}

	caPEM, err := os.ReadFile(credentials.TLSCAFile)
	if err != nil {
		return nil, fmt.Errorf("read NATS TLS CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("parse NATS TLS CA")
	}
	certificate, err := tls.LoadX509KeyPair(credentials.TLSCertFile, credentials.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load NATS TLS client certificate: %w", err)
	}
	prefix, err := inboxPrefix(identity)
	if err != nil {
		return nil, err
	}

	return []nats.Option{
		nats.Nkey(publicKey, keyPair.Sign),
		nats.Secure(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      roots,
			Certificates: []tls.Certificate{certificate},
		}),
		nats.CustomInboxPrefix(prefix),
	}, nil
}
