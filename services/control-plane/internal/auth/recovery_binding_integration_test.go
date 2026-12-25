package auth_test

// RecoveryResetAccount replaces the key, so it moves a bound binding (pending,
// active, blocked) to superseded inside its transaction, keeping the request
// fields; the public_keys UPDATE then passes the fence trigger (spec § 5.5).
// RecoveryResetPassword keeps the key: it moves the credential epoch, which
// blocks a pending activation, and leaves public_keys and the binding alone.

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

// rbBoundStatuses is the bound set written out (decision 21), so the test
// never takes its expectation from keystatus.Status.Bound.
var rbBoundStatuses = []keystatus.Status{keystatus.Pending, keystatus.Active, keystatus.Blocked}

// rbBind writes userID's binding in status through the owner pool, walking the
// transitions the application makes (the trigger admits only an unenrolled
// INSERT). It returns the binding's request id, "" for unenrolled.
func rbBind(t *testing.T, userID string, status keystatus.Status) string {
	t.Helper()
	owner := testhelpers.AdminDB(t)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := owner.Exec(query, append([]any{userID}, args...)...)
		require.NoError(t, err)
	}
	exec(`INSERT INTO account_key_bindings (user_id, status, registered_at) VALUES ($1, 'unenrolled', NOW())`)
	if status == keystatus.Unenrolled {
		return ""
	}
	requestID := uuid.NewString()
	digest := bytes.Repeat([]byte{0x2a}, 48)
	exec(`UPDATE account_key_bindings
		SET status = 'pending', realm_id = $2, request_id = $3, intent_digest = $4, root_digest = $4,
		    ek_binding_digest = $4, key_version = 1, credential_epoch_digest = $5, updated_at = NOW()
		WHERE user_id = $1`, uuid.New(), requestID, digest, []byte{})
	switch status {
	case keystatus.Pending:
	case keystatus.Active:
		exec(`UPDATE account_key_bindings
			SET status = 'active', receipt = 'verified', activated_at = NOW(), updated_at = NOW()
			WHERE user_id = $1`)
	case keystatus.Blocked:
		exec(`UPDATE account_key_bindings
			SET status = 'blocked', receipt = 'verified', blocked_reason = 'credential_moved', updated_at = NOW()
			WHERE user_id = $1`)
	default:
		t.Fatalf("rbBind: no fixture for status %q", status)
	}
	return requestID
}

type rbBinding struct {
	present   bool
	status    string
	requestID sql.NullString
	reason    sql.NullString
}

func rbReadBinding(t *testing.T, userID string) rbBinding {
	t.Helper()
	b := rbBinding{present: true}
	err := testhelpers.AdminDB(t).QueryRow(
		`SELECT status, request_id::text, blocked_reason FROM account_key_bindings WHERE user_id = $1`, userID,
	).Scan(&b.status, &b.requestID, &b.reason)
	if err == sql.ErrNoRows {
		return rbBinding{}
	}
	require.NoError(t, err)
	return b
}

type rbKey struct {
	publicKey []byte
	version   int
	epoch     sql.NullString
}

func rbReadKey(t *testing.T, db *sql.DB, userID string) rbKey {
	t.Helper()
	var k rbKey
	require.NoError(t, db.QueryRow(`SELECT public_key, key_version FROM public_keys WHERE user_id = $1`, userID).
		Scan(&k.publicKey, &k.version))
	require.NoError(t, db.QueryRow(`SELECT credential_epoch FROM users WHERE id = $1`, userID).Scan(&k.epoch))
	return k
}

func rbResetAccount(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser) (int, string) {
	t.Helper()
	pub, wrappedKey, salt := testhelpers.E2EETestKeys()
	w := ts.DoRequest("POST", pathRecoveryResetAcct, map[string]interface{}{
		"recovery_token":        recoveryTokenFor(t, ts, user),
		"new_password":          credEpochNewPass,
		"wrapped_private_key":   wrappedKey,
		"key_derivation_salt":   salt,
		"key_derivation_alg":    "argon2id",
		"public_key":            pub,
		"acknowledge_data_loss": true,
	}, nil)
	return w.Code, w.Body.String()
}

func TestRecoveryResetAccountSupersedesABoundBinding(t *testing.T) {
	for _, status := range rbBoundStatuses {
		t.Run(string(status), func(t *testing.T) {
			ts := setupTS(t)
			user := ts.CreateTestUser(t, "rbsupersede_"+string(status))
			requestID := rbBind(t, user.ID, status)
			before := rbReadKey(t, ts.DB, user.ID)

			code, body := rbResetAccount(t, ts, user)
			require.Equal(t, http.StatusOK, code, body)

			got := rbReadBinding(t, user.ID)
			assert.Equal(t, string(keystatus.Superseded), got.status)
			assert.Equal(t, requestID, got.requestID.String, "a superseded binding keeps its request id")
			assert.False(t, got.reason.Valid, "only a blocked binding carries a blocked_reason")
			assert.Equal(t, before.version+1, rbReadKey(t, ts.DB, user.ID).version, "the reset must write public_keys past the fence")
		})
	}
}

func TestRecoveryResetAccountLeavesAnUnboundBinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status keystatus.Status // "" writes no binding row
	}{
		{"unenrolled", keystatus.Unenrolled},
		{"no row", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := setupTS(t)
			user := ts.CreateTestUser(t, "rbunbound_"+string(tc.status))
			if tc.status != "" {
				rbBind(t, user.ID, tc.status)
			}
			before := rbReadKey(t, ts.DB, user.ID)

			code, body := rbResetAccount(t, ts, user)
			require.Equal(t, http.StatusOK, code, body)

			got := rbReadBinding(t, user.ID)
			assert.Equal(t, tc.status != "", got.present)
			assert.Equal(t, string(tc.status), got.status)
			assert.Equal(t, before.version+1, rbReadKey(t, ts.DB, user.ID).version)
		})
	}
}

// rbRefuseDMKeyDeletes makes the reset's DELETE FROM dm_channel_keys (an op
// after the public_keys UPDATE) raise. The trigger is statement-level, so it
// fires with no rows to delete.
func rbRefuseDMKeyDeletes(t *testing.T) {
	t.Helper()
	owner := testhelpers.AdminDB(t)
	t.Cleanup(func() {
		_, err := owner.Exec(`DROP TRIGGER IF EXISTS auth_rb_test_refuse ON dm_channel_keys;
			DROP FUNCTION IF EXISTS auth_rb_test_refuse()`)
		assert.NoError(t, err)
	})
	_, err := owner.Exec(`CREATE OR REPLACE FUNCTION auth_rb_test_refuse() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'auth_rb_test_refuse'; END $$`)
	require.NoError(t, err)
	_, err = owner.Exec(`CREATE TRIGGER auth_rb_test_refuse BEFORE DELETE ON dm_channel_keys
		FOR EACH STATEMENT EXECUTE FUNCTION auth_rb_test_refuse()`)
	require.NoError(t, err)
}

func TestRecoveryResetAccountRollsBackTheSupersede(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "rbrollback")
	requestID := rbBind(t, user.ID, keystatus.Active)
	before := rbReadKey(t, ts.DB, user.ID)
	rbRefuseDMKeyDeletes(t)

	code, body := rbResetAccount(t, ts, user)
	require.NotEqual(t, http.StatusOK, code, body)

	got := rbReadBinding(t, user.ID)
	assert.Equal(t, string(keystatus.Active), got.status, "a rolled-back reset leaves the binding bound")
	assert.Equal(t, requestID, got.requestID.String)
	assert.Equal(t, before, rbReadKey(t, ts.DB, user.ID))
}

// rbEvents records the router's security events.
type rbEvents struct {
	mu     sync.Mutex
	events []securityevent.Event
}

func (r *rbEvents) Emit(_ context.Context, e securityevent.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *rbEvents) all() []securityevent.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]securityevent.Event(nil), r.events...)
}

func (r *rbEvents) withReason(reason securityevent.ReasonCode) []securityevent.Event {
	var out []securityevent.Event
	for _, e := range r.all() {
		if e.ReasonCode == reason {
			out = append(out, e)
		}
	}
	return out
}

// rbSetupEvents is setupTS with the router's security events recorded.
func rbSetupEvents(t *testing.T) (*testhelpers.TestServer, *rbEvents) {
	t.Helper()
	events := &rbEvents{}
	ts := testhelpers.SetupTestServerWithSecurityEvents(t, events)
	_, err := ts.DB.Exec(`DELETE FROM pending_registrations`)
	require.NoError(t, err)
	return ts, events
}

// rbSuperseded is the one event a definite reset of a bound binding raises.
func rbSuperseded(requestID string) []securityevent.Event {
	return []securityevent.Event{{
		EventType: securityevent.EventSecurityControl, Outcome: securityevent.OutcomeSuccess,
		Severity: securityevent.SeverityHigh, ReasonCode: securityevent.ReasonAuthorityKeyBindingSuperseded,
		EvidenceRef: requestID,
	}}
}

func TestRecoveryResetAccountRaisesSupersededAfterCommit(t *testing.T) {
	for _, status := range rbBoundStatuses {
		t.Run(string(status), func(t *testing.T) {
			ts, events := rbSetupEvents(t)
			user := ts.CreateTestUser(t, "rbraise_"+string(status))
			requestID := rbBind(t, user.ID, status)

			code, body := rbResetAccount(t, ts, user)
			require.Equal(t, http.StatusOK, code, body)

			// Mutation: drop the event, or give it the account id as evidence.
			assert.Equal(t, rbSuperseded(requestID), events.withReason(securityevent.ReasonAuthorityKeyBindingSuperseded))
			for _, e := range events.all() {
				assert.NotEqual(t, user.ID, e.EvidenceRef, "no event carries the account id")
			}
		})
	}
}

func TestRecoveryResetAccountRaisesNothingWhenNotBound(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status keystatus.Status // "" writes no binding row
	}{
		{"unenrolled", keystatus.Unenrolled},
		{"no row", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, events := rbSetupEvents(t)
			user := ts.CreateTestUser(t, "rbquiet_"+string(tc.status))
			if tc.status != "" {
				rbBind(t, user.ID, tc.status)
			}

			code, body := rbResetAccount(t, ts, user)
			require.Equal(t, http.StatusOK, code, body)

			assert.Empty(t, events.withReason(securityevent.ReasonAuthorityKeyBindingSuperseded))
			assert.Len(t, events.withReason(securityevent.ReasonRecoveryReset), 1, "control: the recorder sees the route's events")
		})
	}
}

func TestRecoveryResetAccountRaisesNothingOnRollback(t *testing.T) {
	ts, events := rbSetupEvents(t)
	user := ts.CreateTestUser(t, "rbquietrollback")
	requestID := rbBind(t, user.ID, keystatus.Active)
	rbRefuseDMKeyDeletes(t)

	code, body := rbResetAccount(t, ts, user)
	require.NotEqual(t, http.StatusOK, code, body)
	// Mutation: raise the event once SupersedeTx returns, before the commit.
	assert.Empty(t, events.withReason(securityevent.ReasonAuthorityKeyBindingSuperseded), "a rolled-back reset raises nothing")
	assert.Equal(t, string(keystatus.Active), rbReadBinding(t, user.ID).status)

	// Control: the same binding, reset once the op succeeds, raises the event.
	_, err := testhelpers.AdminDB(t).Exec(`DROP TRIGGER auth_rb_test_refuse ON dm_channel_keys`)
	require.NoError(t, err)
	code, body = rbResetAccount(t, ts, user)
	require.Equal(t, http.StatusOK, code, body)
	assert.Equal(t, rbSuperseded(requestID), events.withReason(securityevent.ReasonAuthorityKeyBindingSuperseded))
}

// The receipt's check depends on the password reset moving the credential
// epoch; the reset keeps the key, so neither public_keys nor the binding move.
func TestRecoveryResetPasswordMovesTheCredentialEpoch(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "rbresetpw")
	requestID := rbBind(t, user.ID, keystatus.Active)
	before := rbReadKey(t, ts.DB, user.ID)

	_, wrappedKey, salt := testhelpers.E2EETestKeys()
	w := ts.DoRequest("POST", pathRecoveryResetPwd, map[string]interface{}{
		"recovery_token":      recoveryTokenFor(t, ts, user),
		"new_password":        credEpochNewPass,
		"wrapped_private_key": wrappedKey,
		"key_derivation_salt": salt,
		"key_derivation_alg":  "argon2id",
	}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	after := rbReadKey(t, ts.DB, user.ID)
	require.True(t, after.epoch.Valid && after.epoch.String != "")
	assert.NotEqual(t, before.epoch, after.epoch, "the password reset must move credential_epoch")
	assert.Equal(t, before.publicKey, after.publicKey)
	assert.Equal(t, before.version, after.version, "the password reset must not touch public_keys")
	got := rbReadBinding(t, user.ID)
	assert.Equal(t, string(keystatus.Active), got.status)
	assert.Equal(t, requestID, got.requestID.String)
}
