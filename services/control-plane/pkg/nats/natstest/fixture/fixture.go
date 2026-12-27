// Package fixture provides isolated, authenticated NATS fixtures for tests,
// local development and CI. It never produces a production credential.
package fixture

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	natsgo "github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

// These roles match the service identities in the shipped broker configuration.
const (
	ServiceControlPlane = "control-plane"
	ServiceMediaPlane   = "media-plane"
	ServiceOpsAgent     = "ops-agent"
)

const publicKeyFile = "nkey.pub"

// certificateRenewalMarkerFile makes a failed certificate replacement fail
// closed. The NKey identities are intentionally long lived, while the TLS
// certificate material is deliberately short lived for development fixtures.
const certificateRenewalMarkerFile = ".certificate-renewal-in-progress"

var (
	services       = []string{ServiceControlPlane, ServiceMediaPlane, ServiceOpsAgent}
	certificateNow = time.Now
)

// ServiceRoles returns the service identities represented in every fixture.
func ServiceRoles() []string {
	return append([]string(nil), services...)
}

// Fixture describes generated paths without retaining any private material.
type Fixture struct {
	Directory      string
	CAFile         string
	KeyringFile    string
	ServerCertFile string
	ServerKeyFile  string
	Services       map[string]ServiceCredential
}

// ServiceCredential identifies one service's files and public NKey.
type ServiceCredential struct {
	CertFile  string
	KeyFile   string
	SeedFile  string
	PublicKey string
}

// Generate creates one private development fixture. Repeating the call for a
// complete fixture returns its existing public layout unchanged. A partial
// fixture fails closed instead of mixing credentials from separate generations.
func Generate(directory string) (Fixture, error) {
	if !filepath.IsAbs(directory) {
		return Fixture{}, errors.New("NATS fixture directory must be absolute")
	}
	if err := os.MkdirAll(directory, 0o750); err != nil {
		return Fixture{}, fmt.Errorf("create NATS fixture directory: %w", err)
	}
	fixture, complete, err := inspect(directory)
	if err != nil {
		return Fixture{}, err
	}
	if complete {
		refreshed, err := refreshExpiredCertificates(fixture, certificateNow())
		if err != nil {
			return Fixture{}, err
		}
		if !refreshed {
			return fixture, nil
		}
		fixture, complete, err = inspect(directory)
		if err != nil {
			return Fixture{}, err
		}
		if !complete {
			return Fixture{}, errors.New("NATS fixture is incomplete after certificate renewal")
		}
		return fixture, nil
	}
	if fixtureHasFiles(directory) {
		return Fixture{}, errors.New("NATS fixture is incomplete")
	}
	return generate(directory)
}

// Load reads a complete generated fixture without modifying it.
func Load(directory string) (Fixture, error) {
	if !filepath.IsAbs(directory) {
		return Fixture{}, errors.New("NATS fixture directory must be absolute")
	}
	fixture, complete, err := inspect(directory)
	if err != nil {
		return Fixture{}, err
	}
	if !complete {
		return Fixture{}, errors.New("NATS fixture is incomplete")
	}
	return fixture, nil
}

// LoadFromEnvironment reads the test fixture selected by NATS_TEST_FIXTURE_DIR.
func LoadFromEnvironment() (Fixture, error) {
	directory := strings.TrimSpace(os.Getenv("NATS_TEST_FIXTURE_DIR"))
	if directory == "" {
		return Fixture{}, errors.New("NATS_TEST_FIXTURE_DIR is unset")
	}
	return Load(directory)
}

func inspect(directory string) (Fixture, bool, error) {
	fixture := Fixture{
		Directory:      directory,
		CAFile:         filepath.Join(directory, "ca", "ca.crt"),
		KeyringFile:    filepath.Join(directory, "bus_mac_keyring"),
		ServerCertFile: filepath.Join(directory, "server", "cert.pem"),
		ServerKeyFile:  filepath.Join(directory, "server", "key.pem"),
		Services:       make(map[string]ServiceCredential, len(services)),
	}
	for _, service := range services {
		serviceDir := filepath.Join(directory, service)
		fixture.Services[service] = ServiceCredential{
			CertFile: filepath.Join(serviceDir, "cert.pem"),
			KeyFile:  filepath.Join(serviceDir, "key.pem"),
			SeedFile: filepath.Join(serviceDir, "nkey.seed"),
		}
	}
	files, err := os.OpenRoot(directory)
	if err != nil {
		return Fixture{}, false, fmt.Errorf("open NATS fixture: %w", err)
	}
	defer func() { _ = files.Close() }()
	if _, err := files.Stat(certificateRenewalMarkerFile); err == nil {
		return fixture, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Fixture{}, false, fmt.Errorf("stat NATS fixture renewal marker: %w", err)
	}
	for _, service := range services {
		credential := fixture.Services[service]
		publicKey, err := files.ReadFile(filepath.Join(service, publicKeyFile))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fixture, false, nil
			}
			return Fixture{}, false, fmt.Errorf("read NATS public key: %w", err)
		}
		credential.PublicKey = string(bytesTrimSpace(publicKey))
		fixture.Services[service] = credential
	}
	for _, filename := range fixturePaths(fixture) {
		if _, err := os.Stat(filename); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fixture, false, nil
			}
			return Fixture{}, false, fmt.Errorf("stat NATS fixture: %w", err)
		}
	}
	return fixture, true, nil
}

func fixtureHasFiles(directory string) bool {
	entries, err := os.ReadDir(directory)
	return err == nil && len(entries) != 0
}

func generate(directory string) (Fixture, error) {
	fixture, _, err := inspect(directory)
	if err != nil {
		return Fixture{}, err
	}
	caCertificate, caKey, err := generateCA()
	if err != nil {
		return Fixture{}, err
	}
	if err := writeCertificate(fixture.CAFile, caCertificate.Raw); err != nil {
		return Fixture{}, err
	}
	if err := generateLeaf(fixture.ServerCertFile, fixture.ServerKeyFile, caCertificate, caKey, "nats", true); err != nil {
		return Fixture{}, err
	}
	for _, service := range services {
		credential := fixture.Services[service]
		if err := generateLeaf(credential.CertFile, credential.KeyFile, caCertificate, caKey, service, false); err != nil {
			return Fixture{}, err
		}
		keyPair, err := nkeys.CreateUser()
		if err != nil {
			return Fixture{}, fmt.Errorf("create NATS user key: %w", err)
		}
		seed, err := keyPair.Seed()
		if err != nil {
			return Fixture{}, fmt.Errorf("encode NATS user seed: %w", err)
		}
		if err := writePrivate(credential.SeedFile, seed); err != nil {
			return Fixture{}, err
		}
		publicKey, err := keyPair.PublicKey()
		if err != nil {
			return Fixture{}, fmt.Errorf("read NATS user public key: %w", err)
		}
		credential.PublicKey = publicKey
		if err := writePublic(filepath.Join(filepath.Dir(credential.SeedFile), publicKeyFile), []byte(publicKey+"\n")); err != nil {
			return Fixture{}, err
		}
		fixture.Services[service] = credential
	}
	keyring, err := generateKeyring()
	if err != nil {
		return Fixture{}, err
	}
	if err := writePrivate(fixture.KeyringFile, []byte(keyring+"\n")); err != nil {
		return Fixture{}, err
	}
	if err := writeEnvironment(filepath.Join(directory, "nats.env"), fixture, keyring); err != nil {
		return Fixture{}, err
	}
	return fixture, nil
}

func generateCA() (*x509.Certificate, ed25519.PrivateKey, error) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate NATS CA key: %w", err)
	}
	template, err := certificateTemplate("Concord Voice NATS test CA", true)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, privateKey.Public(), privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create NATS CA certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse NATS CA certificate: %w", err)
	}
	return certificate, privateKey, nil
}

func generateLeaf(certPath, keyPath string, issuer *x509.Certificate, issuerKey ed25519.PrivateKey, commonName string, server bool) error {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate NATS leaf key: %w", err)
	}
	der, err := issueLeafCertificate(issuer, issuerKey, privateKey, commonName, server)
	if err != nil {
		return err
	}
	if err := writeCertificate(certPath, der); err != nil {
		return err
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return fmt.Errorf("marshal NATS leaf key: %w", err)
	}
	return writePrivate(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER}))
}

func issueLeafCertificate(issuer *x509.Certificate, issuerKey, privateKey ed25519.PrivateKey, commonName string, server bool) ([]byte, error) {
	template, err := certificateTemplate(commonName, false)
	if err != nil {
		return nil, err
	}
	if server {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		template.DNSNames = []string{"nats", "concordvoice-nats", "localhost"}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, privateKey.Public(), issuerKey)
	if err != nil {
		return nil, fmt.Errorf("create NATS leaf certificate: %w", err)
	}
	return der, nil
}

func certificateTemplate(commonName string, isCA bool) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate NATS certificate serial: %w", err)
	}
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             certificateNow().Add(-time.Minute),
		NotAfter:              certificateNow().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}, nil
}

type certificateUpdate struct {
	path string
	data []byte
}

// refreshExpiredCertificates renews only the TLS certificates. It retains the
// NKey seeds, public keys, keyring and TLS private keys so development clients
// do not receive an unexpected identity change when their 24-hour fixture
// certificate expires.
func refreshExpiredCertificates(fixture Fixture, now time.Time) (bool, error) {
	paths := certificatePaths(fixture)
	expired := false
	for _, path := range paths {
		certificate, err := readCertificate(fixture.Directory, path)
		if err != nil {
			return false, err
		}
		if !now.Before(certificate.NotAfter) {
			expired = true
		}
	}
	if !expired {
		return false, nil
	}

	caCertificate, caKey, err := generateCA()
	if err != nil {
		return false, err
	}
	updates := []certificateUpdate{{path: fixture.CAFile, data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCertificate.Raw})}}
	serverKey, err := readEd25519PrivateKey(fixture.Directory, fixture.ServerKeyFile)
	if err != nil {
		return false, err
	}
	serverCertificate, err := issueLeafCertificate(caCertificate, caKey, serverKey, "nats", true)
	if err != nil {
		return false, err
	}
	updates = append(updates, certificateUpdate{path: fixture.ServerCertFile, data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCertificate})})
	for _, service := range services {
		credential := fixture.Services[service]
		privateKey, err := readEd25519PrivateKey(fixture.Directory, credential.KeyFile)
		if err != nil {
			return false, err
		}
		certificate, err := issueLeafCertificate(caCertificate, caKey, privateKey, service, false)
		if err != nil {
			return false, err
		}
		updates = append(updates, certificateUpdate{path: credential.CertFile, data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})})
	}
	if err := replaceCertificates(fixture.Directory, updates); err != nil {
		return false, err
	}
	return true, nil
}

func certificatePaths(fixture Fixture) []string {
	paths := make([]string, 0, 2+len(services))
	paths = append(paths, fixture.CAFile, fixture.ServerCertFile)
	for _, service := range services {
		paths = append(paths, fixture.Services[service].CertFile)
	}
	return paths
}

func readFixturePEM(directory, path, kind string) ([]byte, error) {
	files, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("open NATS fixture: %w", err)
	}
	defer func() { _ = files.Close() }()
	name, err := filepath.Rel(directory, path)
	if err != nil {
		return nil, err
	}
	encoded, err := files.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("read NATS fixture PEM: %w", err)
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != kind || len(bytesTrimSpace(rest)) != 0 {
		return nil, errors.New("unexpected PEM content")
	}
	return block.Bytes, nil
}

func readCertificate(directory, path string) (*x509.Certificate, error) {
	encoded, err := readFixturePEM(directory, path, "CERTIFICATE")
	if err != nil {
		return nil, fmt.Errorf("parse NATS certificate %q: %w", path, err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		return nil, fmt.Errorf("parse NATS certificate %q: %w", path, err)
	}
	return certificate, nil
}

func readEd25519PrivateKey(directory, path string) (ed25519.PrivateKey, error) {
	encoded, err := readFixturePEM(directory, path, "PRIVATE KEY")
	if err != nil {
		return nil, fmt.Errorf("parse NATS private key %q: %w", path, err)
	}
	key, err := x509.ParsePKCS8PrivateKey(encoded)
	if err != nil {
		return nil, fmt.Errorf("parse NATS private key %q: %w", path, err)
	}
	privateKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("NATS private key %q is not Ed25519", path)
	}
	return privateKey, nil
}

// Stage the whole chain inside the fixture. The staging directory doubles
// as an exclusive marker. After a partial rename, leave the marker in place
// so neither Load nor Generate can present a mixed certificate chain.
func replaceCertificates(directory string, updates []certificateUpdate) error {
	files, err := os.OpenRoot(directory)
	if err != nil {
		return fmt.Errorf("open NATS fixture: %w", err)
	}
	defer func() { _ = files.Close() }()
	const marker = certificateRenewalMarkerFile
	if err := files.Mkdir(marker, 0o700); err != nil {
		return fmt.Errorf("mark NATS certificate renewal: %w", err)
	}
	staged := make([]string, len(updates))
	for i, update := range updates {
		staged[i] = filepath.Join(marker, strconv.Itoa(i))
		if err := stageCertificate(files, staged[i], update.data); err != nil {
			for _, name := range staged[:i+1] {
				_ = files.Remove(name)
			}
			_ = files.Remove(marker)
			return fmt.Errorf("stage NATS certificate: %w", err)
		}
	}
	for i, update := range updates {
		target, err := filepath.Rel(directory, update.path)
		if err != nil {
			return fmt.Errorf("resolve NATS certificate: %w", err)
		}
		if err := files.Rename(staged[i], target); err != nil {
			return fmt.Errorf("replace NATS certificate: %w", err)
		}
	}
	if err := files.Remove(marker); err != nil {
		return fmt.Errorf("complete NATS certificate renewal: %w", err)
	}
	return nil
}

func stageCertificate(files *os.Root, name string, data []byte) error {
	file, err := files.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err == nil {
		err = file.Chmod(0o644)
	}
	return errors.Join(err, file.Close())
}

func writeCertificate(filename string, der []byte) error {
	return writePublic(filename, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func writePrivate(filename string, value []byte) error {
	return writeFile(filename, value, 0o600)
}

func writePublic(filename string, value []byte) error {
	return writeFile(filename, value, 0o644)
}

func writeFile(filename string, value []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(filename), 0o750); err != nil {
		return fmt.Errorf("create NATS fixture parent: %w", err)
	}
	if err := os.WriteFile(filename, value, mode); err != nil {
		return fmt.Errorf("write NATS fixture: %w", err)
	}
	return os.Chmod(filename, mode)
}

func writeEnvironment(filename string, fixture Fixture, keyring string) error {
	lines := make([]string, 0, 2+4*len(services))
	lines = append(lines, "BUS_MAC_KEYRING="+keyring, "NATS_CERTS_DIR="+strconv.Quote(fixture.Directory))
	for _, service := range services {
		credential := fixture.Services[service]
		name := stringsToEnvName(service)
		lines = append(lines,
			"NATS_"+name+"_NKEY_PUBLIC="+credential.PublicKey,
			"NATS_"+name+"_TLS_CERT_FILE="+strconv.Quote(credential.CertFile),
			"NATS_"+name+"_TLS_KEY_FILE="+strconv.Quote(credential.KeyFile),
			"NATS_"+name+"_NKEY_SEED_FILE="+strconv.Quote(credential.SeedFile),
		)
	}
	sort.Strings(lines)
	return writePrivate(filename, []byte(strings.Join(lines, "\n")+"\n"))
}

func stringsToEnvName(service string) string {
	return strings.ToUpper(strings.ReplaceAll(service, "-", "_"))
}

func fixturePaths(fixture Fixture) []string {
	paths := make([]string, 0, 5+4*len(services))
	paths = append(paths, fixture.CAFile, fixture.KeyringFile, fixture.ServerCertFile, fixture.ServerKeyFile, filepath.Join(fixture.Directory, "nats.env"))
	for _, service := range services {
		credential := fixture.Services[service]
		paths = append(paths, credential.CertFile, credential.KeyFile, credential.SeedFile, filepath.Join(filepath.Dir(credential.SeedFile), publicKeyFile))
	}
	return paths
}

func generateKeyring() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate NATS bus MAC key: %w", err)
	}
	return "dev:" + base64.RawURLEncoding.EncodeToString(value), nil
}

func bytesTrimSpace(value []byte) []byte {
	start, end := 0, len(value)
	for start < end && (value[start] == ' ' || value[start] == '\n' || value[start] == '\r' || value[start] == '\t') {
		start++
	}
	for end > start && (value[end-1] == ' ' || value[end-1] == '\n' || value[end-1] == '\r' || value[end-1] == '\t') {
		end--
	}
	return value[start:end]
}

// BrokerTest is the testing surface needed to run an isolated broker.
type BrokerTest interface {
	Helper()
	Cleanup(func())
	TempDir() string
	Context() context.Context
	Errorf(string, ...any)
	Fatalf(string, ...any)
}

// StartBroker runs the shipped NATS policy with fixture material and a private
// JetStream store. It does not create a privileged test operator.
func StartBroker(t BrokerTest) (string, Fixture) {
	return startBroker(t, "")
}

// StartBrokerWithOperator adds one ephemeral fixture-only identity for JetStream setup.
func StartBrokerWithOperator(t BrokerTest) (string, Fixture, *natsgo.Conn) {
	t.Helper()
	key, err := nkeys.CreateUser()
	if err != nil {
		t.Fatalf("create fixture operator: %v", err)
		return "", Fixture{}, nil
	}
	t.Cleanup(key.Wipe)
	publicKey, err := key.PublicKey()
	if err != nil {
		t.Fatalf("derive fixture operator identity: %v", err)
		return "", Fixture{}, nil
	}
	address, fixture := startBroker(t, publicKey)
	certificate, err := tls.LoadX509KeyPair(fixture.Services[ServiceControlPlane].CertFile, fixture.Services[ServiceControlPlane].KeyFile)
	if err != nil {
		t.Fatalf("load fixture operator TLS identity: %v", err)
		return "", Fixture{}, nil
	}
	caPEM, err := os.ReadFile(fixture.CAFile)
	if err != nil {
		t.Fatalf("read fixture operator CA: %v", err)
		return "", Fixture{}, nil
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatalf("parse fixture operator CA")
		return "", Fixture{}, nil
	}
	connection, err := natsgo.Connect(address, natsgo.Nkey(publicKey, key.Sign), natsgo.Secure(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{certificate}}), natsgo.CustomInboxPrefix("_INBOX.cp"), natsgo.NoReconnect())
	if err != nil {
		t.Fatalf("connect fixture operator: %v", err)
		return "", Fixture{}, nil
	}
	t.Cleanup(connection.Close)
	return address, fixture, connection
}

// startBroker starts the shipped policy, optionally adding a test-only setup
// operator to its isolated configuration.
func startBroker(t BrokerTest, operatorPublic string) (string, Fixture) {
	t.Helper()
	dir, err := filepath.Abs(t.TempDir())
	if err != nil {
		t.Fatalf("locate broker work directory: %v", err)
		return "", Fixture{}
	}
	fixture, err := Generate(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatalf("generate broker identities: %v", err)
		return "", Fixture{}
	}
	root, err := repositoryRoot()
	if err != nil {
		t.Fatalf("locate repository: %v", err)
		return "", Fixture{}
	}
	if err := stageBroker(t.Context(), root, dir); err != nil {
		t.Fatalf("stage test broker: %v", err)
		return "", Fixture{}
	}
	repository, err := os.OpenRoot(root)
	if err != nil {
		t.Fatalf("open repository: %v", err)
		return "", Fixture{}
	}
	defer func() { _ = repository.Close() }()
	raw, err := repository.ReadFile("infrastructure/docker/nats/nats-cluster.conf")
	if err != nil {
		t.Fatalf("read broker configuration: %v", err)
		return "", Fixture{}
	}
	isolated := strings.NewReplacer(
		`"/data/jetstream"`, strconv.Quote(filepath.Join(dir, "store")),
		`"/dev/stdout"`, strconv.Quote(filepath.Join(dir, "broker.log")),
		"127.0.0.1:8222", "127.0.0.1:-1",
	).Replace(string(raw))
	if operatorPublic != "" {
		isolated = strings.Replace(isolated, "users: [", `users: [
    { nkey: $NATS_TEST_OPERATOR_PUBLIC, permissions: {
      publish: [">"]
      subscribe: ["_INBOX.cp.>"]
    } }`, 1)
	}
	work, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("open broker work directory: %v", err)
		return "", Fixture{}
	}
	defer func() { _ = work.Close() }()
	if err = work.WriteFile("nats.conf", []byte(isolated), 0o600); err != nil {
		t.Fatalf("write isolated broker configuration: %v", err)
		return "", Fixture{}
	}
	// The resolver verifies the private copy before we start it. Never use
	// resolver output or PATH to choose the process that receives fixture keys.
	cmd := exec.Command("./bin/nats-server", "-c", "nats.conf", "-a", "127.0.0.1", "-p", "-1", "-js", "--ports_file_dir", ".")
	cmd.Dir = dir
	cmd.Env = []string{"NATS_SERVER_TLS_CA=" + fixture.CAFile, "NATS_SERVER_TLS_CERT=" + fixture.ServerCertFile, "NATS_SERVER_TLS_KEY=" + fixture.ServerKeyFile}
	for _, role := range services {
		cmd.Env = append(cmd.Env, "NATS_"+stringsToEnvName(role)+"_NKEY_PUBLIC="+fixture.Services[role].PublicKey)
	}
	if operatorPublic != "" {
		cmd.Env = append(cmd.Env, "NATS_TEST_OPERATOR_PUBLIC="+operatorPublic)
	}
	if err = cmd.Start(); err != nil {
		t.Fatalf("start isolated NATS: %v", err)
		return "", Fixture{}
	}
	done := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		if err := cmd.Process.Signal(os.Interrupt); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Errorf("stop NATS: %v", err)
		}
		select {
		case <-done:
			if waitErr != nil {
				t.Errorf("isolated NATS exited: %v", waitErr)
			}
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Errorf("isolated NATS did not stop within deadline")
		}
	})
	ports := fmt.Sprintf("nats-server_%d.ports", cmd.Process.Pid)
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(15 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			t.Fatalf("NATS exited before readiness: %v", waitErr)
			return "", Fixture{}
		case <-deadline.C:
			t.Fatalf("NATS did not announce a loopback listener")
			return "", Fixture{}
		case <-tick.C:
			var listeners struct {
				NATS []string `json:"nats"`
			}
			value, readErr := work.ReadFile(ports)
			if readErr != nil || json.Unmarshal(value, &listeners) != nil || len(listeners.NATS) != 1 {
				continue
			}
			address, parseErr := url.Parse(listeners.NATS[0])
			if parseErr == nil && net.ParseIP(address.Hostname()).IsLoopback() && address.Port() != "" {
				return "tls://" + address.Host, fixture
			}
		}
	}
}

func repositoryRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for ; dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "scripts/test-tools/nats-server.sh")); err == nil {
			return dir, nil
		}
	}
	return "", errors.New("missing NATS test server resolver")
}

func stageBroker(ctx context.Context, root, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, 115*time.Second)
	defer cancel()
	resolver := exec.CommandContext(ctx, "/bin/bash", "scripts/test-tools/nats-server.sh", "--stage-fixture")
	resolver.Dir = root
	resolver.Env = append(resolver.Environ(), "NATS_TEST_STAGE_DIR="+dir)
	resolver.Cancel = func() error { return resolver.Process.Signal(syscall.SIGTERM) }
	resolver.WaitDelay = 5 * time.Second
	return resolver.Run()
}
