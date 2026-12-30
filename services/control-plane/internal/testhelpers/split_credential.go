package testhelpers

import (
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/database"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
)

// SplitCredential is one credential of a split account: what a client that
// knows the password derives and sends.
type SplitCredential struct {
	splitcredential.Descriptor
	Auth string
}

// NewSplitCredential makes a credential for this server's realm, and the
// server identity itself on the first call.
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
	id, err := database.EnsureServerIdentity(t.Context(), ts.DB, "")
	if err != nil {
		t.Fatalf("testhelpers: seed server identity: %v", err)
	}
	c.Realm = id.CredentialRealm.String()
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
