package authoritytest

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/tlspin"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// SignerServer is a fake account authority node on tlspin.ServerConfig. It
// answers GET /v1/signer as the node that runs the delegation it was last
// told to, and counts those reads. Its certificate can be switched while it
// runs.
type SignerServer struct {
	// URL is the node's base URL.
	URL string

	r     *Realm
	srv   *httptest.Server
	reads atomic.Int64

	mu     sync.Mutex
	cert   tls.Certificate
	signer []byte
}

// NewSignerServer starts a node for r that runs r's current delegation over
// r's authority TLS key. routes adds handlers by pattern, such as
// "POST /v1/transactions"; it may be nil. The node stops when the test ends.
func NewSignerServer(t testing.TB, r *Realm, routes map[string]http.HandlerFunc) *SignerServer {
	t.Helper()
	s := &SignerServer{r: r, cert: mintServerCert(t, r.TLSKey)}
	s.Runs(t, r.Current)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/signer", func(w http.ResponseWriter, _ *http.Request) {
		s.reads.Add(1)
		s.mu.Lock()
		body := s.signer
		s.mu.Unlock()
		_, _ = w.Write(body)
	})
	for pattern, h := range routes {
		mux.HandleFunc(pattern, h)
	}
	s.srv = httptest.NewUnstartedServer(mux)
	s.srv.TLS = tlspin.ServerConfig(s.cert)
	// The client names the server, so GetCertificate picks the key.
	s.srv.TLS.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		c := s.cert
		return &c, nil
	}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	s.URL = s.srv.URL
	return s
}

// Runs makes the node report sd as the delegation it has installed.
func (s *SignerServer) Runs(t testing.TB, sd SignedDelegation) {
	t.Helper()
	body := ac.Signer{RealmID: s.r.ID, ProductRootGen: sd.D.ProductRootGen, DelegationSerial: sd.D.Serial,
		Reconciled: 1, PopulationDigest: make([]byte, 48), Role: "leader", RSKDigest: ac.KeyDigest(s.r.RSK.PublicKey()),
		DiskReady: 1, ArchiveOK: 1, ClockSynced: 1, SubmitLayouts: []string{"layout"},
		Trust: ac.TrustEnvelope{Items: [][]byte{sd.Signed}}.Encode()}.Encode()
	require.NotNil(t, body, "the fake signer encodes")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signer = body
}

// Presents restarts the node on key: it presents that certificate from now
// on and drops every open connection, as a restart does.
func (s *SignerServer) Presents(t testing.TB, key *ecdsa.PrivateKey) {
	t.Helper()
	cert := mintServerCert(t, key)
	s.mu.Lock()
	s.cert = cert
	s.mu.Unlock()
	s.srv.CloseClientConnections()
}

// Reads is how many GET /v1/signer requests the node has answered.
func (s *SignerServer) Reads() int64 { return s.reads.Load() }

func mintServerCert(t testing.TB, key *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	cert, err := tlspin.Mint(key, x509.ExtKeyUsageServerAuth)
	require.NoError(t, err)
	return cert
}

// WriteKey stores k as dir/name, a 0400 PKCS#8 credential, replacing any
// file already there.
func WriteKey(t testing.TB, dir, name string, k *ecdsa.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	p := filepath.Join(dir, name)
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		require.NoError(t, err)
	}
	require.NoError(t, os.WriteFile(p, der, 0o600))
	require.NoError(t, os.Chmod(p, 0o400))
}

// ClientRealm is a realm whose delegation no longer grants enroll_existing, as
// a realm's must before its client starts.
func ClientRealm(t testing.TB) *Realm {
	t.Helper()
	return NewRealm(t, func(d *ac.Delegation) {
		d.Scope = slices.DeleteFunc(d.Scope, func(s string) bool { return s == ac.OpEnrollExisting })
	})
}

// ClientEnv writes r's anchors, trust file and credentials, and returns the
// client environment that names them, with url as the one authority.
func (r *Realm) ClientEnv(t testing.TB, url string) map[string]string {
	t.Helper()
	pub, creds := t.TempDir(), t.TempDir()
	require.NoError(t, os.Chmod(creds, 0o700)) // #nosec G302 -- a credentials directory is 0700
	WriteKey(t, creds, "cak", r.CAK)
	WriteKey(t, creds, "cp-tls-key", r.CPTLS)
	public := func(name string, b []byte) string {
		p := filepath.Join(pub, name)
		require.NoError(t, os.WriteFile(p, b, 0o644)) // #nosec G306 -- a trust file is public
		return p
	}
	return map[string]string{
		"ACCOUNT_AUTHORITY_URLS":            url,
		"ACCOUNT_AUTHORITY_ANCHORS_PATH":    public("anchors", r.AnchorBytes),
		"ACCOUNT_AUTHORITY_TRUST_PATH":      public("trust", ac.TrustEnvelope{Items: [][]byte{r.Current.Signed}}.Encode()),
		"ACCOUNT_AUTHORITY_CREDENTIALS_DIR": creds,
	}
}
