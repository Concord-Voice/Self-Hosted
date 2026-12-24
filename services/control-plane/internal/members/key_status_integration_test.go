package members_test

// GET /api/v1/servers/{id}/member-public-keys reports each member's binding
// status as an additive key_status (spec decision 4, § 5.6). No member is
// dropped for its status: a pending, active, blocked or superseded key is
// still a recipient, and the read takes no lock on the binding.

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// ksBind writes userID's binding in status through the owner pool, walking
// the transitions the transition trigger admits from the unenrolled marker.
func ksBind(t *testing.T, userID, status string) {
	t.Helper()
	owner := testhelpers.AdminDB(t)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := owner.Exec(query, append([]any{userID}, args...)...)
		require.NoError(t, err)
	}
	exec(`INSERT INTO account_key_bindings (user_id, status, registered_at) VALUES ($1, 'unenrolled', NOW())`)
	if status == "unenrolled" {
		return
	}
	digest := bytes.Repeat([]byte{0x2a}, 48)
	exec(`UPDATE account_key_bindings
		SET status = 'pending', realm_id = $2, request_id = $3, intent_digest = $4, root_digest = $4,
		    ek_binding_digest = $4, key_version = 1, credential_epoch_digest = $5, updated_at = NOW()
		WHERE user_id = $1`, uuid.New(), uuid.New(), digest, []byte{})
	switch status {
	case "pending":
		return
	case "blocked":
		exec(`UPDATE account_key_bindings
			SET status = 'blocked', receipt = 'verified', blocked_reason = 'credential_moved', updated_at = NOW()
			WHERE user_id = $1`)
		return
	case "active", "superseded":
	default:
		t.Fatalf("ksBind: no fixture for status %q", status)
	}
	exec(`UPDATE account_key_bindings
		SET status = 'active', receipt = 'verified', activated_at = NOW(), updated_at = NOW()
		WHERE user_id = $1`)
	if status == "superseded" {
		exec(`UPDATE account_key_bindings SET status = 'superseded', updated_at = NOW() WHERE user_id = $1`)
	}
}

// ksMemberKey is one decoded entry of the batch read.
type ksMemberKey struct {
	UserID     string `json:"user_id"`
	PublicKey  string `json:"public_key"`
	KeyVersion int    `json:"key_version"`
	KeyStatus  string `json:"key_status"`
}

func ksListKeys(t *testing.T, ts *testhelpers.TestServer, serverID, token string) []ksMemberKey {
	t.Helper()
	w := ts.DoRequest("GET", memberPublicKeysPath(serverID), nil, testhelpers.AuthHeaders(token))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		Members []ksMemberKey `json:"members"`
	}
	testhelpers.ParseJSON(t, w, &body)
	return body.Members
}

func TestListMemberPublicKeysReturnsEveryMember(t *testing.T) {
	ts := setupTS(t)
	statuses := []string{"unenrolled", "pending", "active", "blocked", "superseded"}
	want := map[string]string{}
	wantKey := map[string]string{}

	// The owner is the unenrolled member, through a marker row.
	owner := ts.CreateTestUser(t, "ksowner")
	serverID := ts.CreateTestServer(t, owner.ID, "KeyStatusServer")
	ksBind(t, owner.ID, statuses[0])
	want[owner.ID] = statuses[0]
	for _, status := range statuses[1:] {
		member := ts.CreateTestUser(t, "ksm_"+status)
		ts.AddMemberToServer(t, serverID, member.ID, "member")
		ksBind(t, member.ID, status)
		want[member.ID] = status
	}
	for id := range want {
		var pk []byte
		require.NoError(t, ts.DB.QueryRow(`SELECT public_key FROM public_keys WHERE user_id = $1`, id).Scan(&pk))
		wantKey[id] = base64.StdEncoding.EncodeToString(pk)
	}

	keys := ksListKeys(t, ts, serverID, owner.AccessToken)
	require.Len(t, keys, len(statuses), "no member is dropped for its key status")
	for _, key := range keys {
		status, ok := want[key.UserID]
		require.True(t, ok, "unexpected member %s", key.UserID)
		assert.Equal(t, status, key.KeyStatus)
		assert.Equal(t, wantKey[key.UserID], key.PublicKey, "the key bytes are returned in every status")
		assert.Positive(t, key.KeyVersion)
		delete(want, key.UserID)
	}
	assert.Empty(t, want, "every member comes back once")
}

func TestListMemberPublicKeysWithoutBindingReadsUnenrolled(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "ksnorowowner")
	serverID := ts.CreateTestServer(t, owner.ID, "KeyStatusNoRow")

	keys := ksListKeys(t, ts, serverID, owner.AccessToken)
	require.Len(t, keys, 1)
	assert.Equal(t, "unenrolled", keys[0].KeyStatus)
}

func TestKeyReadsTakeNoBindingLock(t *testing.T) {
	ts := setupTS(t)
	owner := ts.CreateTestUser(t, "kslockowner")
	member := ts.CreateTestUser(t, "kslockmember")
	serverID := ts.CreateTestServer(t, owner.ID, "KeyStatusLock")
	ts.AddMemberToServer(t, serverID, member.ID, "member")
	ksBind(t, member.ID, "active")

	// tx A holds the binding FOR UPDATE for the whole read.
	ctx := context.Background()
	txA, err := testhelpers.AdminDB(t).BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = txA.Rollback() })
	var held string
	require.NoError(t, txA.QueryRowContext(ctx,
		`SELECT status FROM account_key_bindings WHERE user_id = $1 FOR UPDATE`, member.ID).Scan(&held))
	require.Equal(t, "active", held)

	done := make(chan int, 1)
	go func() {
		w := ts.DoRequest("GET", memberPublicKeysPath(serverID), nil, testhelpers.AuthHeaders(owner.AccessToken))
		done <- w.Code
	}()
	select {
	case code := <-done:
		assert.Equal(t, http.StatusOK, code)
	case <-time.After(time.Second):
		t.Fatal("GET /servers/{id}/member-public-keys waited on the binding lock")
	}
}
