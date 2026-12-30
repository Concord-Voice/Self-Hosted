package testhelpers

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"golang.org/x/crypto/argon2"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
)

// SplitCredential is one credential of a split account: what a client that
// knows the password derives and sends.
type SplitCredential struct {
	splitcredential.Descriptor
	Auth string
}

// NewSplitCredential makes a credential for this server's realm.
func (ts *TestServer) NewSplitCredential(t *testing.T, generation int64) SplitCredential {
	t.Helper()
	random := make([]byte, 80)
	_, _ = rand.Read(random)
	c := SplitCredential{
		Descriptor: splitcredential.Descriptor{Generation: generation},
		Auth:       base64.RawURLEncoding.EncodeToString(random[:32]),
	}
	copy(c.Subject[:], random[32:64])
	copy(c.Salt[:], random[64:])
	if err := ts.DB.QueryRow(`SELECT credential_realm FROM server_identity`).Scan(&c.Realm); err != nil {
		t.Fatalf("testhelpers: read server identity: %v", err)
	}
	return c
}

// SplitAccount moves a test user to the split credential c by direct SQL.
func (ts *TestServer) SplitAccount(t *testing.T, userID string, c SplitCredential) {
	t.Helper()
	hash, err := auth.HashPassword(c.Auth)
	if err != nil {
		t.Fatalf("testhelpers: hash split credential: %v", err)
	}
	if _, err := ts.DB.Exec(`UPDATE users SET password_hash = $1, credential_protocol = $2,
		credential_descriptor = $3, credential_generation = $4 WHERE id = $5`,
		hash, splitcredential.Protocol, c.String(), c.Generation, userID); err != nil {
		t.Fatalf("testhelpers: split account: %v", err)
	}
	if _, err := ts.DB.Exec(`UPDATE user_keys SET key_derivation_alg = $1, key_derivation_salt = $2 WHERE user_id = $3`,
		splitcredential.Protocol, c.Salt[:], userID); err != nil {
		t.Fatalf("testhelpers: split account keys: %v", err)
	}
}

// SignInSettings is the answer of POST /auth/credential-settings, as an app
// reads it.
type SignInSettings struct {
	Descriptor string `json:"credential_descriptor"`
	LegacySalt []byte `json:"legacy_salt"`
	KDF        struct {
		Alg         string `json:"alg"`
		MemoryKiB   uint32 `json:"memory_kib"`
		Iterations  uint32 `json:"iterations"`
		Parallelism uint8  `json:"parallelism"`
	} `json:"legacy_kdf"`
	Nonce []byte `json:"nonce"`
}

// SignInSettings asks for the settings of an email address.
func (ts *TestServer) SignInSettings(t *testing.T, email string) SignInSettings {
	t.Helper()
	w := ts.DoRequest(http.MethodPost, "/api/v1/auth/credential-settings", map[string]any{"email": email}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("testhelpers: credential settings: %d %s", w.Code, w.Body.String())
	}
	var s SignInSettings
	ParseJSON(t, w, &s)
	return s
}

// The labels and field order below repeat ADR-0051 and call none of the
// server's code, so a server that changes them fails these tests.

func splitMAC(key []byte, label string, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(label + "\x00"))
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// LegacyProof is what an app sends for a legacy account in place of its
// password.
func (s SignInSettings) LegacyProof(t *testing.T, email, password string) string {
	t.Helper()
	var fields []any
	if err := json.Unmarshal([]byte(s.Descriptor), &fields); err != nil || len(fields) < 5 {
		t.Fatalf("testhelpers: descriptor %q: %v", s.Descriptor, err)
	}
	realm, _ := fields[1].(string)
	subjectText, _ := fields[2].(string)
	subject, err := base64.StdEncoding.DecodeString(subjectText)
	if err != nil {
		t.Fatalf("testhelpers: descriptor subject: %v", err)
	}
	verifier := argon2.IDKey([]byte(password), s.LegacySalt, s.KDF.Iterations, s.KDF.MemoryKiB, s.KDF.Parallelism, 32)
	digest := sha256.Sum256([]byte(email))
	return base64.StdEncoding.EncodeToString(
		splitMAC(verifier, "concord-legacy-login-v1", []byte(realm), subject, digest[:], s.Nonce))
}

// ProofLoginBody is a sign-in request without the password. The app does not
// know which of the two values the account needs, so it sends both.
func ProofLoginBody(email, authText, legacyProof string, nonce []byte) map[string]any {
	return map[string]any{
		"email": email, "auth": authText, "legacy_proof": legacyProof,
		"nonce": base64.StdEncoding.EncodeToString(nonce),
	}
}

// ProofLogin signs in without the password. authText may be empty for a legacy
// account, and then is random, as an app's would be useless.
func (ts *TestServer) ProofLogin(t *testing.T, email, password, authText string) *httptest.ResponseRecorder {
	t.Helper()
	s := ts.SignInSettings(t, email)
	if authText == "" {
		authText = ts.NewSplitCredential(t, 1).Auth
	}
	return ts.DoRequest(http.MethodPost, "/api/v1/auth/login",
		ProofLoginBody(email, authText, s.LegacyProof(t, email, password), s.Nonce), nil)
}

// accountKey is one key pair for the whole run: making an RSA-4096 key is slow.
var accountKey = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 4096) })

// GiveAccountKey replaces the user's fixture public key with one whose private
// key the test has.
func (ts *TestServer) GiveAccountKey(t *testing.T, userID string) *rsa.PrivateKey {
	t.Helper()
	key, err := accountKey()
	if err != nil {
		t.Fatalf("testhelpers: account key: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("testhelpers: account public key: %v", err)
	}
	if _, err := ts.DB.Exec(`UPDATE public_keys SET public_key = $1 WHERE user_id = $2`, spki, userID); err != nil {
		t.Fatalf("testhelpers: store account public key: %v", err)
	}
	return key
}

// UpgradeBody is the submission that an app makes from an offer: the private
// key wrapped again, and every blob in blobs replaced. A blob that is not named
// stays as it is.
func UpgradeBody(t *testing.T, key *rsa.PrivateKey, o splitcredential.Offer, c SplitCredential, blobs map[string]string) map[string]any {
	t.Helper()
	_, wrapped, _ := E2EETestKeys()
	stored := []struct{ name, version string }{
		{"preferences", o.Preferences.Version}, {"saved_gifs", o.SavedGifs.Version},
		{"friend_organization", o.FriendOrganization.Version}, {"link_preview_policy", o.LinkPreviewPolicy.Version},
		{"presence_overrides", o.PresenceOverrides.Version},
	}
	body := map[string]any{
		"ticket": o.Ticket, "account_id": o.AccountID, "credential_descriptor": c.String(), "auth": c.Auth,
		"wrapped_private_key": wrapped,
	}
	fields := make([]string, 0, 4+2*len(stored))
	fields = append(fields, o.AccountID, c.String(), c.Auth, wrapped)
	for _, b := range stored {
		body[b.name] = map[string]any{"expected_version": b.version, "encrypted_data": blobs[b.name]}
		fields = append(fields, b.version, blobs[b.name])
	}

	ticket, err := base64.StdEncoding.DecodeString(o.Ticket)
	if err != nil {
		t.Fatalf("testhelpers: ticket: %v", err)
	}
	challenge, err := base64.StdEncoding.DecodeString(o.Challenge)
	if err != nil {
		t.Fatalf("testhelpers: challenge: %v", err)
	}
	ticketDigest := sha256.Sum256(ticket)
	plain, err := rsa.DecryptOAEP(sha256.New(), nil, key, challenge, nil)
	prefix := append([]byte("concord-upgrade-challenge-v1\x00"), ticketDigest[:]...)
	if err != nil || len(plain) != len(prefix)+32 || string(plain[:len(prefix)]) != string(prefix) {
		t.Fatalf("testhelpers: open challenge: %v", err)
	}
	h := sha256.New()
	h.Write([]byte("concord-upgrade-submission-v1\x00"))
	for _, f := range fields {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(f)))) //nolint:gosec // test values are short
		h.Write([]byte(f))
	}
	body["upgrade_proof"] = base64.StdEncoding.EncodeToString(
		splitMAC(plain[len(prefix):], "concord-upgrade-proof-v1", ticketDigest[:], h.Sum(nil)))
	return body
}
