package users_test

// PUT /api/v1/users/me/keys answers 409 authority_key_bound while the key is
// bound to an authority enrollment (spec § 5.5, decision 21: pending, active,
// blocked). The pool pre-check refuses before a factor is charged; the
// transaction's check refuses again under the users lock; the public_keys
// fence trigger refuses the write if both are dropped.

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/users"
)

// Wire values, spelled out so the test does not agree with a renamed constant.
const (
	kbCode    = "authority_key_bound"
	kbMessage = "Your key is enrolled with the account authority and cannot be replaced yet"
	kbMFACode = "000000"
)

// kbBoundStatuses is the bound set written out, so the test never takes its
// expectation from keystatus.Status.Bound.
var kbBoundStatuses = []keystatus.Status{keystatus.Pending, keystatus.Active, keystatus.Blocked}

// kbBind writes userID's binding in status through the owner pool. The
// transition trigger admits only an unenrolled INSERT, so the fixture writes
// the marker and walks the transitions the application makes.
func kbBind(t *testing.T, userID string, status keystatus.Status) {
	t.Helper()
	owner := testhelpers.AdminDB(t)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := owner.Exec(query, append([]any{userID}, args...)...)
		require.NoError(t, err)
	}
	exec(`INSERT INTO account_key_bindings (user_id, status, registered_at) VALUES ($1, 'unenrolled', NOW())`)
	if status == keystatus.Unenrolled {
		return
	}
	digest := bytes.Repeat([]byte{0x2a}, 48)
	exec(`UPDATE account_key_bindings
		SET status = 'pending', realm_id = $2, request_id = $3, intent_digest = $4, root_digest = $4,
		    ek_binding_digest = $4, key_version = 1, credential_epoch_digest = $5, updated_at = NOW()
		WHERE user_id = $1`, uuid.New(), uuid.New(), digest, []byte{})
	switch status {
	case keystatus.Pending:
		return
	case keystatus.Blocked:
		exec(`UPDATE account_key_bindings
			SET status = 'blocked', receipt = 'verified', blocked_reason = 'credential_moved', updated_at = NOW()
			WHERE user_id = $1`)
		return
	case keystatus.Active, keystatus.Superseded:
	default:
		t.Fatalf("kbBind: no fixture for status %q", status)
	}
	exec(`UPDATE account_key_bindings
		SET status = 'active', receipt = 'verified', activated_at = NOW(), updated_at = NOW()
		WHERE user_id = $1`)
	if status == keystatus.Superseded {
		exec(`UPDATE account_key_bindings SET status = 'superseded', updated_at = NOW() WHERE user_id = $1`)
	}
}

// kbKeys is the key state a refused replacement must leave unchanged.
type kbKeys struct {
	publicKey  []byte
	pkVersion  int
	wrapped    []byte
	ukVersion  int
	credential sql.NullString
}

func kbSnapshot(t *testing.T, db *sql.DB, userID string) kbKeys {
	t.Helper()
	var k kbKeys
	require.NoError(t, db.QueryRow(`SELECT public_key, key_version FROM public_keys WHERE user_id = $1`, userID).
		Scan(&k.publicKey, &k.pkVersion))
	require.NoError(t, db.QueryRow(`SELECT wrapped_private_key, key_version FROM user_keys WHERE user_id = $1`, userID).
		Scan(&k.wrapped, &k.ukVersion))
	require.NoError(t, db.QueryRow(`SELECT credential_epoch FROM users WHERE id = $1`, userID).Scan(&k.credential))
	return k
}

func kbStatus(t *testing.T, userID string) (string, bool) {
	t.Helper()
	var status string
	err := testhelpers.AdminDB(t).QueryRow(`SELECT status FROM account_key_bindings WHERE user_id = $1`, userID).Scan(&status)
	if err == sql.ErrNoRows {
		return "", false
	}
	require.NoError(t, err)
	return status, true
}

func kbReplace(ts *testhelpers.TestServer, user testhelpers.TestUser, mfaCode string) *httptest.ResponseRecorder {
	pub, wrapped, salt := testhelpers.E2EETestKeys()
	body := map[string]interface{}{
		keyWrappedPrivateKey:    wrapped,
		keyKeyDerivationSalt:    salt,
		"public_key":            pub,
		"acknowledge_data_loss": true,
		keyCurrentPassword:      user.Password,
	}
	if mfaCode != "" {
		body["mfa_code"] = mfaCode
	}
	return ts.DoRequest("PUT", urlUsersMeKeys, body, testhelpers.AuthHeaders(user.AccessToken))
}

func kbRequireRefused(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	var body map[string]interface{}
	testhelpers.ParseJSON(t, w, &body)
	assert.Equal(t, kbCode, body["code"])
	assert.Equal(t, kbMessage, body["error"])
}

// kbCharges reads the dangerous-action budget counter; 0 when never charged.
func kbCharges(t *testing.T, ts *testhelpers.TestServer, userID string) int {
	t.Helper()
	n, err := ts.Redis.Get(context.Background(), stepup.DangerousActionBudget(ts.Redis).Key(userID)).Int()
	if err == redis.Nil {
		return 0
	}
	require.NoError(t, err)
	return n
}

// kbWithFactor gives userID an inline MFA factor, so a request carrying a code
// charges the budget (chargeDangerousMFA charges only then).
func kbWithFactor(t *testing.T, ts *testhelpers.TestServer, userID string) {
	t.Helper()
	krNewAuthenticator(t, ts.DB, userID)
	_, err := ts.DB.Exec(`UPDATE users SET mfa_enabled = true, mfa_methods = ARRAY['webauthn'] WHERE id = $1`, userID)
	require.NoError(t, err)
}

func TestReplaceMyKeysRefusedWhileBound(t *testing.T) {
	for _, status := range kbBoundStatuses {
		t.Run(string(status), func(t *testing.T) {
			ts := setupTS(t)
			user := ts.CreateTestUser(t, "kbbound_"+string(status))
			kbWithFactor(t, ts, user.ID)
			kbBind(t, user.ID, status)
			before := kbSnapshot(t, ts.DB, user.ID)

			kbRequireRefused(t, kbReplace(ts, user, kbMFACode))

			assert.Equal(t, before, kbSnapshot(t, ts.DB, user.ID), "public_keys, user_keys and credential_epoch must not move")
			assert.Zero(t, kbCharges(t, ts, user.ID), "a certain refusal must spend no factor")
			got, ok := kbStatus(t, user.ID)
			require.True(t, ok)
			assert.Equal(t, string(status), got)
		})
	}
}

func TestReplaceMyKeysAllowedWhenNotBound(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status keystatus.Status // "" writes no binding row
	}{
		{"unenrolled", keystatus.Unenrolled},
		{"superseded", keystatus.Superseded},
		{"no row", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := setupTS(t)
			user := ts.CreateTestUser(t, "kbfree_"+string(tc.status))
			if tc.status != "" {
				kbBind(t, user.ID, tc.status)
			}
			before := kbSnapshot(t, ts.DB, user.ID)

			w := kbReplace(ts, user, "")
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			after := kbSnapshot(t, ts.DB, user.ID)
			assert.Equal(t, before.pkVersion+1, after.pkVersion, "the replacement must write public_keys")
			got, ok := kbStatus(t, user.ID)
			assert.Equal(t, tc.status != "", ok)
			assert.Equal(t, string(tc.status), got, "a replacement never moves the binding")
		})
	}
}

// With the pool pre-check gone, the transaction's own check still answers the
// 409. Without it the request would reach the public_keys write, where the
// fence trigger answers 500.
func TestReplaceMyKeysTxRefusalWithoutPreCheck(t *testing.T) {
	users.SkipBindingPreCheckForTest(t)
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "kbtxonly")
	kbBind(t, user.ID, keystatus.Active)
	before := kbSnapshot(t, ts.DB, user.ID)

	kbRequireRefused(t, kbReplace(ts, user, ""))

	assert.Equal(t, before, kbSnapshot(t, ts.DB, user.ID))
	// The refusal rolled the credential fence back: the session still works.
	w := ts.DoRequest("GET", urlUsersMe, nil, testhelpers.AuthHeaders(user.AccessToken))
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())

	// Positive control for the charge assertion of TestReplaceMyKeysRefusedWhileBound:
	// without the pre-check, a request carrying a code is charged before the
	// transaction refuses it.
	kbWithFactor(t, ts, user.ID)
	kbRequireRefused(t, kbReplace(ts, user, kbMFACode))
	assert.Equal(t, 1, kbCharges(t, ts, user.ID), "without the pre-check the charge runs before the transaction")
	assert.Equal(t, before, kbSnapshot(t, ts.DB, user.ID))
}

// Review Focus 3: the client is unset after an account went pending. The test
// server wires no enroller, so the enrollment route does not answer, and the
// key replacement is still refused.
func TestReplaceMyKeysRefusedWhilePendingWithClientUnset(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "kbunset")
	kbBind(t, user.ID, keystatus.Pending)
	before := kbSnapshot(t, ts.DB, user.ID)

	w := ts.DoRequest("POST", "/api/v1/users/me/keys/enrollment", map[string]interface{}{}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())

	kbRequireRefused(t, kbReplace(ts, user, ""))
	assert.Equal(t, before, kbSnapshot(t, ts.DB, user.ID))
}

// The receipt's check depends on a password change moving the credential
// epoch while leaving public_keys alone (spec § 5.5).
func TestChangePasswordMovesTheCredentialEpoch(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "kbchangepw")
	kbBind(t, user.ID, keystatus.Active)
	before := kbSnapshot(t, ts.DB, user.ID)

	_, wrapped, salt := testhelpers.E2EETestKeys()
	w := ts.DoRequest("POST", urlUsersMePassword, map[string]interface{}{
		keyCurrentPassword:   user.Password,
		keyNewPassword:       "NewStrongPassword456!",
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
	}, testhelpers.AuthHeaders(user.AccessToken))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	after := kbSnapshot(t, ts.DB, user.ID)
	require.True(t, after.credential.Valid && after.credential.String != "")
	assert.NotEqual(t, before.credential, after.credential, "the password change must move credential_epoch")
	assert.Equal(t, before.publicKey, after.publicKey)
	assert.Equal(t, before.pkVersion, after.pkVersion, "the password change must not touch public_keys")
	got, _ := kbStatus(t, user.ID)
	assert.Equal(t, string(keystatus.Active), got)
}
