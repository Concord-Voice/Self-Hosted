package testhelpers

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/google/uuid"
)

const (
	bodyKeyWrappedKeys        = "wrapped_keys"
	bodyKeyWrappedKeyVersions = "wrapped_key_versions"
)

// WrappedKeyVersions returns the wrapped_key_versions map a well-formed client
// sends with wrapped: each recipient's CURRENT public_keys.key_version, read
// from the database, so a test never manufactures staleness by accident after
// rotating a key. A recipient that is not a UUID, or that has no public key,
// maps to 1, the version every fixture user is seeded with.
func (ts *TestServer) WrappedKeyVersions(t *testing.T, wrapped map[string]string) map[string]int {
	t.Helper()
	versions := make(map[string]int, len(wrapped))
	for recipientID := range wrapped {
		versions[recipientID] = 1
		if _, err := uuid.Parse(recipientID); err != nil {
			continue
		}
		var version int
		err := ts.DB.QueryRow(
			`SELECT key_version FROM public_keys WHERE user_id = $1 ORDER BY key_version DESC LIMIT 1`,
			recipientID,
		).Scan(&version)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			t.Fatalf("testhelpers: read current public key version: %v", err)
		}
		versions[recipientID] = version
	}
	return versions
}

// WithWrappedKeyVersions sets body["wrapped_key_versions"] from
// body["wrapped_keys"] (WrappedKeyVersions) and returns body. A body that
// already carries wrapped_key_versions, or carries no wrapped_keys, is
// returned unchanged, so a test that means to send an incomplete map says so
// explicitly.
func (ts *TestServer) WithWrappedKeyVersions(t *testing.T, body map[string]interface{}) map[string]interface{} {
	t.Helper()
	if _, set := body[bodyKeyWrappedKeyVersions]; set {
		return body
	}
	raw, present := body[bodyKeyWrappedKeys]
	if !present || raw == nil {
		return body
	}
	wrapped, ok := raw.(map[string]string)
	if !ok {
		t.Fatalf("testhelpers: wrapped_keys is %T, want map[string]string", raw)
	}
	body[bodyKeyWrappedKeyVersions] = ts.WrappedKeyVersions(t, wrapped)
	return body
}
