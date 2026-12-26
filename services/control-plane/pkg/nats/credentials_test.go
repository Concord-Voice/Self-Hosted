package nats

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

func TestCredentialsFromEnvironmentRequiresEveryInput(t *testing.T) {
	for _, key := range []string{natsNKeySeedEnv, natsTLSCAFileEnv, natsTLSCertFileEnv, natsTLSKeyFileEnv} {
		t.Setenv(key, "")
	}

	_, err := CredentialsFromEnvironment()
	require.Error(t, err)
}

func TestValidateCredentialsRejectsUnsafeURLAndUnknownIdentity(t *testing.T) {
	credentials := testCredentials(t)

	require.Error(t, ValidateCredentials("nats://nats:4222", IdentityControlPlane, credentials))
	require.Error(t, ValidateCredentials("tls://user:password@nats:4222", IdentityControlPlane, credentials))
	require.Error(t, ValidateCredentials("tls://nats:4222", Identity("other"), credentials))
}

func TestValidateCredentialsAcceptsTLSUserNKeyCredentials(t *testing.T) {
	credentials := testCredentials(t)

	require.NoError(t, ValidateCredentials("tls://nats:4222", IdentityControlPlane, credentials))
	require.NoError(t, ValidateCredentials("tls://nats:4222", IdentityOpsAgent, credentials))
}

func testCredentials(t *testing.T) Credentials {
	t.Helper()
	directory := t.TempDir()

	seedKeyPair, err := nkeys.CreateUser()
	require.NoError(t, err)
	seed, err := seedKeyPair.Seed()
	require.NoError(t, err)
	defer seedKeyPair.Wipe()
	defer clear(seed)

	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	caTemplate := certificateTemplate(t, true)
	caTemplate.Subject = pkix.Name{CommonName: "test NATS CA"}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	require.NoError(t, err)

	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	clientTemplate := certificateTemplate(t, false)
	clientTemplate.Subject = pkix.Name{CommonName: "test control plane"}
	clientTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caTemplate, clientKey.Public(), caKey)
	require.NoError(t, err)

	caPath := filepath.Join(directory, "ca.pem")
	certPath := filepath.Join(directory, "client.pem")
	keyPath := filepath.Join(directory, "client.key")
	require.NoError(t, os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600))
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}), 0o600))
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER}), 0o600))

	return Credentials{NKeySeed: string(seed), TLSCAFile: caPath, TLSCertFile: certPath, TLSKeyFile: keyPath}
}

func certificateTemplate(t *testing.T, isCA bool) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	return &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
}
