package users_test

// GET /api/v1/users/{user_id}/public-key reports the key's binding status as
// an additive key_status (spec decision 4, § 5.6). The key bytes are returned
// in every status, so a bound, blocked or superseded key never drops a
// recipient, and the read takes no lock on the binding.

import (
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// ksWritten is every status a binding can be written in. suspended is
// reserved and never written.
var ksWritten = []keystatus.Status{
	keystatus.Unenrolled, keystatus.Pending, keystatus.Active, keystatus.Blocked, keystatus.Superseded,
}

func TestGetPublicKeyReportsEachStatus(t *testing.T) {
	ts := setupTS(t)
	requester := ts.CreateTestUser(t, "ksrequester")

	check := func(t *testing.T, targetID, want string) {
		t.Helper()
		before := kbSnapshot(t, ts.DB, targetID)
		w := ts.DoRequest("GET", pathPublicKey(targetID), nil, testhelpers.AuthHeaders(requester.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body map[string]interface{}
		testhelpers.ParseJSON(t, w, &body)
		assert.Equal(t, targetID, body["user_id"])
		assert.Equal(t, base64.StdEncoding.EncodeToString(before.publicKey), body["public_key"], "the key bytes are returned in every status")
		assert.Equal(t, float64(before.pkVersion), body["key_version"])
		assert.Equal(t, want, body["key_status"])
	}

	t.Run("no binding row", func(t *testing.T) {
		target := ts.CreateTestUser(t, "ksnorow")
		_, ok := kbStatus(t, target.ID)
		require.False(t, ok)
		check(t, target.ID, "unenrolled")
	})
	for _, status := range ksWritten {
		t.Run(string(status), func(t *testing.T) {
			target := ts.CreateTestUser(t, "ks_"+string(status))
			kbBind(t, target.ID, status)
			check(t, target.ID, string(status))
		})
	}
}

func TestGetPublicKeyNoKeyIsStill404(t *testing.T) {
	ts := setupTS(t)
	requester := ts.CreateTestUser(t, "ks404requester")
	w := ts.DoRequest("GET", pathPublicKey("00000000-0000-0000-0000-000000000099"), nil, testhelpers.AuthHeaders(requester.AccessToken))
	require.Equal(t, http.StatusNotFound, w.Code)
	assert.NotContains(t, w.Body.String(), "key_status", "a keyless answer emits no status")
}

func TestKeyReadsTakeNoBindingLock(t *testing.T) {
	ts := setupTS(t)
	requester := ts.CreateTestUser(t, "kslockrequester")
	target := ts.CreateTestUser(t, "kslocktarget")
	kbBind(t, target.ID, keystatus.Active)

	// tx A holds the binding FOR UPDATE for the whole read.
	ctx := context.Background()
	txA, err := testhelpers.AdminDB(t).BeginTx(ctx, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = txA.Rollback() })
	var held string
	require.NoError(t, txA.QueryRowContext(ctx,
		`SELECT status FROM account_key_bindings WHERE user_id = $1 FOR UPDATE`, target.ID).Scan(&held))
	require.Equal(t, "active", held)

	done := make(chan int, 1)
	go func() {
		w := ts.DoRequest("GET", pathPublicKey(target.ID), nil, testhelpers.AuthHeaders(requester.AccessToken))
		done <- w.Code
	}()
	select {
	case code := <-done:
		assert.Equal(t, http.StatusOK, code)
	case <-time.After(time.Second):
		t.Fatal("GET /users/{id}/public-key waited on the binding lock")
	}
}
