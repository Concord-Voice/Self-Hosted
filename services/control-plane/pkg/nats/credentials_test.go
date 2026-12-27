package nats

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
	withUserInfo := url.URL{Scheme: "tls", Host: "nats:4222", User: url.UserPassword("user", t.Name())}
	require.Error(t, ValidateCredentials(withUserInfo.String(), IdentityControlPlane, credentials))
	require.Error(t, ValidateCredentials("tls://nats:4222", Identity("other"), credentials))
}

func TestValidateCredentialsAcceptsTLSUserNKeyCredentials(t *testing.T) {
	credentials := testCredentials(t)

	require.NoError(t, ValidateCredentials("tls://nats:4222", IdentityControlPlane, credentials))
	require.NoError(t, ValidateCredentials("tls://nats:4222", IdentityOpsAgent, credentials))
}

func TestValidateEnvironmentChecksFilesBeforeDial(t *testing.T) {
	const endpoint = "tls://127.0.0.1:1"
	c := testCredentials(t)
	t.Setenv(natsNKeySeedEnv, c.NKeySeed)
	t.Setenv(natsTLSCAFileEnv, c.TLSCAFile)
	t.Setenv(natsTLSCertFileEnv, c.TLSCertFile)
	t.Setenv(natsTLSKeyFileEnv, c.TLSKeyFile)
	require.NoError(t, ValidateEnvironment(endpoint, IdentityMediaPlane))

	for _, tc := range []struct{ key, value, message string }{
		{natsNKeySeedEnv, " ", "incomplete"},
		{natsNKeySeedEnv, "invalid", "parse NATS NKey seed"},
		{natsTLSCAFileEnv, filepath.Join(t.TempDir(), "missing"), "read NATS TLS CA"},
		{natsTLSCAFileEnv, c.TLSKeyFile, "parse NATS TLS CA"},
		{natsTLSKeyFileEnv, c.TLSCertFile, "load NATS TLS client certificate"},
	} {
		t.Run(tc.message, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			err := ValidateEnvironment(endpoint, IdentityMediaPlane)
			require.ErrorContains(t, err, tc.message)
			require.False(t, strings.Contains(err.Error(), c.NKeySeed), "must not log the service seed")
		})
	}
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
