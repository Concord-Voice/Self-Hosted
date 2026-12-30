package users_test

import (
	"database/sql"
	"encoding/base64"
	"maps"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

func TestCredentialUpgrade(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	u := testhelpers.NewUpgrader(t, ts, "upgrade")
	b64 := base64.StdEncoding.EncodeToString
	for _, query := range []string{
		`INSERT INTO user_preferences (user_id, encrypted_data, version) VALUES ($1, 'b2xkcHJlZnM=', 4)`,
		`INSERT INTO saved_gifs (user_id, encrypted_data, version) VALUES ($1, 'dW5yZWFkYWJsZQ==', 2)`,
		`INSERT INTO presence_override_preferences (user_id, category, encrypted_data, version) VALUES ($1, 'custom_text', 'b2xkdGV4dA==', 3)`,
		`INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, 'upgrade-session', NOW() + INTERVAL '1 day')`,
		`UPDATE users SET password_matures_at = NOW() - INTERVAL '1 year', password_enrolled_at = NOW() - INTERVAL '2 years' WHERE id = $1`,
	} {
		_, err := ts.DB.Exec(query, u.ID)
		require.NoError(t, err, query)
	}
	passwordAge := func() (age struct{ Matures, Enrolled sql.NullTime }) {
		require.NoError(t, ts.DB.QueryRow(`SELECT password_matures_at, password_enrolled_at FROM users WHERE id = $1`, u.ID).
			Scan(&age.Matures, &age.Enrolled))
		return age
	}
	ageBefore := passwordAge()

	keyGeneration := ts.CredentialState(t, u.ID).AccountKeyGeneration
	offer := u.Offer(t)
	require.Equal(t, splitcredential.StoredBlob{Version: "4", EncryptedData: "b2xkcHJlZnM="}, offer.Preferences)
	require.Equal(t, splitcredential.StoredBlob{Version: "0"}, offer.FriendOrganization)
	require.EqualValues(t, 1, offer.NextGeneration)

	credential := ts.NewSplitCredential(t, 1)
	body := testhelpers.UpgradeBody(t, u.Key, offer, credential, map[string]string{
		"preferences": b64([]byte("new prefs")), "presence_overrides": b64([]byte("new text")),
	})
	code, answer := ts.SubmitUpgrade(t, body)
	require.Equal(t, http.StatusOK, code, answer)
	require.Equal(t, "completed", answer)

	state := ts.CredentialState(t, u.ID)
	require.Equal(t, credential.String(), state.Descriptor)
	require.Equal(t, keyGeneration, state.AccountKeyGeneration, "the key is the same one")
	require.True(t, ts.PasswordMatches(t, u.ID, credential.Auth))
	require.Equal(t, ageBefore, passwordAge(), "the password is the same one")

	var data, alg string
	var version, live int
	var salt, wrapped []byte
	require.NoError(t, ts.DB.QueryRow(`SELECT encrypted_data, version FROM user_preferences WHERE user_id = $1`, u.ID).Scan(&data, &version))
	require.Equal(t, []any{b64([]byte("new prefs")), 5}, []any{data, version})
	require.NoError(t, ts.DB.QueryRow(`SELECT encrypted_data FROM saved_gifs WHERE user_id = $1`, u.ID).Scan(&data))
	require.Equal(t, "dW5yZWFkYWJsZQ==", data, "a blob the app could not read stays")
	require.NoError(t, ts.DB.QueryRow(`SELECT encrypted_data FROM presence_override_preferences WHERE user_id = $1`, u.ID).Scan(&data))
	require.Equal(t, b64([]byte("new text")), data)
	require.NoError(t, ts.DB.QueryRow(`SELECT key_derivation_alg, key_derivation_salt, wrapped_private_key FROM user_keys WHERE user_id = $1`, u.ID).
		Scan(&alg, &salt, &wrapped))
	require.Equal(t, splitcredential.Protocol, alg)
	require.Equal(t, credential.Salt[:], salt)
	require.Equal(t, body["wrapped_private_key"], b64(wrapped))
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL`, u.ID).Scan(&live))
	require.Zero(t, live, "every session ends")
	w := ts.DoRequest(http.MethodGet, "/api/v1/users/me", nil, testhelpers.AuthHeaders(u.AccessToken))
	require.Equal(t, http.StatusUnauthorized, w.Code, "every access token ends")

	// The answer was lost: the same submission completes again and writes nothing.
	code, answer = ts.SubmitUpgrade(t, body)
	require.Equal(t, http.StatusOK, code, answer)
	require.Equal(t, "completed", answer)
	code, answer = ts.SubmitUpgrade(t, testhelpers.UpgradeBody(t, u.Key, offer, ts.NewSplitCredential(t, 1), nil))
	require.Equal(t, http.StatusConflict, code)
	require.Equal(t, "upgrade_conflict", answer)
	require.Equal(t, state, ts.CredentialState(t, u.ID))

	w = ts.ProofLogin(t, u.Email, u.Password, credential.Auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "access_token")
}

// Two devices upgrade at once: one completes, and the other must sign in again.
func TestConcurrentUpgrades(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	u := testhelpers.NewUpgrader(t, ts, "twoupgrades")
	offer := u.Offer(t)
	credentials := [2]testhelpers.SplitCredential{ts.NewSplitCredential(t, 1), ts.NewSplitCredential(t, 1)}
	var codes [2]int
	var answers [2]string
	bodies := [2]map[string]any{}
	for i, c := range credentials {
		bodies[i] = testhelpers.UpgradeBody(t, u.Key, offer, c, nil)
	}
	var wg sync.WaitGroup
	for i := range bodies {
		wg.Go(func() { codes[i], answers[i] = ts.SubmitUpgrade(t, bodies[i]) })
	}
	wg.Wait()
	winner := 0
	if codes[1] == http.StatusOK {
		winner = 1
	}
	require.Equal(t, "completed", answers[winner], answers)
	require.Equal(t, http.StatusConflict, codes[1-winner])
	require.Equal(t, "upgrade_conflict", answers[1-winner])
	require.Equal(t, credentials[winner].String(), ts.CredentialState(t, u.ID).Descriptor)
	require.True(t, ts.PasswordMatches(t, u.ID, credentials[winner].Auth))
}

// A submission that is refused changes nothing.
func TestCredentialUpgradeRefusals(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	exec := func(query string) func(t *testing.T, u testhelpers.Upgrader) {
		return func(t *testing.T, u testhelpers.Upgrader) {
			_, err := ts.DB.Exec(query, u.ID)
			require.NoError(t, err)
		}
	}
	set := func(field string, value any) func(body map[string]any) {
		return func(body map[string]any) { body[field] = value }
	}
	zeros := base64.StdEncoding.EncodeToString(make([]byte, 32))
	other := ts.CreateTestUser(t, "otherupgrade")
	for _, tc := range []struct {
		name   string
		before func(t *testing.T, u testhelpers.Upgrader) // after the offer
		change func(body map[string]any)                  // after the proof
		code   int
		answer string
	}{
		{name: "wrong proof", change: set("upgrade_proof", zeros), code: 401, answer: "upgrade_refused"},
		{name: "unknown ticket", change: set("ticket", zeros), code: 401, answer: "upgrade_refused"},
		{name: "another account", change: set("account_id", other.ID), code: 401, answer: "upgrade_refused"},
		{name: "another auth", change: set("auth", ts.NewSplitCredential(t, 1).Auth), code: 401, answer: "upgrade_refused"},
		{name: "another descriptor", change: set("credential_descriptor", ts.NewSplitCredential(t, 1).String()), code: 401, answer: "upgrade_refused"},
		{name: "another wrapped key", change: set("wrapped_private_key", zeros), code: 401, answer: "upgrade_refused"},
		{name: "another blob", change: set("preferences", map[string]any{"expected_version": "1", "encrypted_data": zeros}), code: 401, answer: "upgrade_refused"},
		{name: "a password as auth", change: set("auth", "Another-Passw0rd!"), code: 400, answer: "invalid_credential"}, // pragma: allowlist secret
		{name: "a version above every stored one", change: set("preferences", map[string]any{"expected_version": "2147483648", "encrypted_data": zeros}), code: 400, answer: "invalid_credential"},
		{name: "a version that is not canonical", change: set("preferences", map[string]any{"expected_version": "00", "encrypted_data": ""}), code: 400, answer: "invalid_credential"},
		{name: "expired", before: exec(`UPDATE credential_upgrade_tickets SET expires_at = NOW() - INTERVAL '1 second' WHERE user_id = $1`), code: 401, answer: "upgrade_refused"},
		{name: "a reset in between", before: exec(`UPDATE users SET credential_epoch = gen_random_uuid()::text WHERE id = $1`), code: 401, answer: "upgrade_refused"},
		{name: "MFA turned on in between", before: exec(`UPDATE users SET mfa_enabled_at = NOW() WHERE id = $1`), code: 401, answer: "upgrade_refused"},
		{name: "disabled in between", before: exec(`UPDATE users SET disabled = TRUE WHERE id = $1`), code: 401, answer: "upgrade_refused"},
		{name: "another key in between", before: exec(`UPDATE public_keys SET key_version = key_version + 1 WHERE user_id = $1`), code: 409, answer: "credential_changed"},
		{name: "a ticket that is not base64", change: set("ticket", "?"), code: 400, answer: "invalid_credential"},
		{name: "a proof that is not base64", change: set("upgrade_proof", "?"), code: 400, answer: "invalid_credential"},
		{name: "an account ID that is not one", change: set("account_id", "me"), code: 400, answer: "invalid_credential"},
		{name: "no wrapped key", change: set("wrapped_private_key", ""), code: 400, answer: "invalid_credential"},
		{name: "a wrapped key without a tag", change: set("wrapped_private_key", base64.StdEncoding.EncodeToString(make([]byte, 28))), code: 400, answer: "invalid_credential"},
		{name: "a wrapped key that is too long", change: set("wrapped_private_key", base64.StdEncoding.EncodeToString(make([]byte, auth.MaxWrappedPrivateKeyDecoded+1))), code: 400, answer: "invalid_credential"},
		{name: "a key enrollment in between", before: func(t *testing.T, u testhelpers.Upgrader) {
			_, err := ts.DB.Exec(`INSERT INTO account_key_bindings (user_id, status, registered_at) VALUES ($1, 'unenrolled', NOW())
				ON CONFLICT DO NOTHING`, u.ID)
			require.NoError(t, err)
			_, err = ts.DB.Exec(`UPDATE account_key_bindings SET status = 'pending', realm_id = $2, request_id = $2,
				intent_digest = $3, root_digest = $3, ek_binding_digest = $3, key_version = 1,
				credential_epoch_digest = $3, updated_at = NOW() WHERE user_id = $1`, u.ID, uuid.New(), make([]byte, 48))
			require.NoError(t, err)
		}, code: 409, answer: "key_enrollment_pending"},
		{name: "erased in between", before: exec(`DELETE FROM users WHERE id = $1`), code: 401, answer: "upgrade_refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts.ClearRateLimits(t)
			u := testhelpers.NewUpgrader(t, ts, "refused"+uuid.NewString()[:8])
			body := testhelpers.UpgradeBody(t, u.Key, u.Offer(t), ts.NewSplitCredential(t, 1), nil)
			if tc.before != nil {
				tc.before(t, u)
			}
			if tc.change != nil {
				tc.change(body)
			}
			code, answer := ts.SubmitUpgrade(t, body)
			require.Equal(t, tc.code, code, answer)
			require.Equal(t, tc.answer, answer)
			var split int
			require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM users WHERE id = $1 AND credential_protocol <> 'legacy'`, u.ID).Scan(&split))
			require.Zero(t, split)
		})
	}

	t.Run("split in between", func(t *testing.T) {
		ts.ClearRateLimits(t)
		u := testhelpers.NewUpgrader(t, ts, "splitbetween")
		body := testhelpers.UpgradeBody(t, u.Key, u.Offer(t), ts.NewSplitCredential(t, 1), nil)
		c := ts.NewSplitCredential(t, 1)
		ts.SplitAccount(t, u.ID, c)
		code, answer := ts.SubmitUpgrade(t, body)
		require.Equal(t, http.StatusConflict, code)
		require.Equal(t, "not_legacy", answer)
		require.Equal(t, c.String(), ts.CredentialState(t, u.ID).Descriptor)
	})

	// Another device saved a setting after the offer. The ticket still works
	// once the app has read the new version.
	t.Run("a blob changed in between", func(t *testing.T) {
		ts.ClearRateLimits(t)
		u := testhelpers.NewUpgrader(t, ts, "blobbetween")
		offer := u.Offer(t)
		c := ts.NewSplitCredential(t, 1)
		_, err := ts.DB.Exec(`INSERT INTO user_preferences (user_id, encrypted_data) VALUES ($1, 'bmV3ZXI=')`, u.ID)
		require.NoError(t, err)
		w := ts.DoRequest(http.MethodPost, testhelpers.PathUpgrade, testhelpers.UpgradeBody(t, u.Key, offer, c, nil), nil)
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
		require.Equal(t, "legacy", ts.CredentialState(t, u.ID).Protocol)

		offer.Preferences.Version = "1"
		code, answer := ts.SubmitUpgrade(t, testhelpers.UpgradeBody(t, u.Key, offer, c, nil))
		require.Equal(t, http.StatusOK, code, answer)
	})
}

// A signed-in account gets the same ticket, but only for its legacy proof.
func TestSignedInUpgradeTicket(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	u := testhelpers.NewUpgrader(t, ts, "signedin")
	ask := func(password string, extra map[string]any) (int, []byte) {
		s := ts.SignInSettings(t, u.Email)
		body := map[string]any{"legacy_proof": s.LegacyProof(t, u.Email, password), "nonce": base64.StdEncoding.EncodeToString(s.Nonce)}
		maps.Copy(body, extra)
		w := ts.DoRequest(http.MethodPost, testhelpers.PathUpgradeTicket, body, testhelpers.AuthHeaders(u.AccessToken))
		return w.Code, w.Body.Bytes()
	}
	code, body := ask("wrong", nil)
	require.Equal(t, http.StatusForbidden, code, string(body))
	require.Contains(t, string(body), `"invalid_current_password"`)
	require.NotContains(t, string(body), "ticket")

	s := ts.SignInSettings(t, u.Email)
	used := map[string]any{"legacy_proof": s.LegacyProof(t, u.Email, u.Password), "nonce": base64.StdEncoding.EncodeToString(s.Nonce)}
	for _, want := range []int{http.StatusOK, http.StatusForbidden} {
		code, body = ask("", used)
		require.Equal(t, want, code, string(body))
	}

	code, body = ask(u.Password, nil)
	require.Equal(t, http.StatusOK, code, string(body))
	c := ts.NewSplitCredential(t, 1)
	code, answer := ts.SubmitUpgrade(t, testhelpers.UpgradeBody(t, u.Key, testhelpers.ReadUpgradeOffer(t, body), c, nil))
	require.Equal(t, http.StatusOK, code, answer)
	require.Equal(t, c.String(), ts.CredentialState(t, u.ID).Descriptor)

	split := ts.CreateTestUser(t, "signedinsplit")
	ts.SplitAccount(t, split.ID, ts.NewSplitCredential(t, 1))
	u.TestUser = split
	code, body = ask("anything", nil)
	require.Equal(t, http.StatusConflict, code, string(body))
	require.Contains(t, string(body), "not_legacy")

	// Wrong proofs lock the account as wrong passwords do.
	u.TestUser = ts.CreateTestUser(t, "signedinlock")
	for range 5 {
		code, body = ask("wrong", nil)
		require.Equal(t, http.StatusForbidden, code, string(body))
	}
	ts.ClearRateLimits(t)
	code, body = ask(u.Password, nil)
	require.Equal(t, http.StatusLocked, code, string(body))
	require.Contains(t, string(body), `"account_locked"`)

	// The password changes elsewhere after the token was accepted.
	u.TestUser = ts.CreateTestUser(t, "signedinepoch")
	whileUserLocked(t, ts, `UPDATE users SET credential_epoch = gen_random_uuid()::text WHERE id = $1`, u.ID, func() {
		code, body = ask(u.Password, nil)
	})
	require.Equal(t, http.StatusUnauthorized, code, string(body))
}

// whileUserLocked runs send against a locked users row, applies change once
// send waits for that row, and returns when send is done.
func whileUserLocked(t *testing.T, ts *testhelpers.TestServer, change, userID string, send func()) {
	t.Helper()
	tx, err := ts.DB.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, userID)
	require.NoError(t, err)
	var pid int
	require.NoError(t, tx.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid))
	done := make(chan struct{})
	go func() { defer close(done); send() }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := ts.DB.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting)
		return err == nil && waiting
	}, 10*time.Second, 10*time.Millisecond, "the request never waited for the account")
	_, err = tx.Exec(change, userID)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	<-done
}

// The ticket is checked twice. These changes land after the first check, so
// only the one under the row lock can refuse them.
func TestUpgradeChecksTheTicketUnderTheLock(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	for name, change := range map[string]string{
		"mfa":      `UPDATE users SET mfa_enabled_at = NOW() WHERE id = $1`,
		"disabled": `UPDATE users SET disabled = TRUE WHERE id = $1`,
		"epoch":    `UPDATE users SET credential_epoch = gen_random_uuid()::text WHERE id = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			ts.ClearRateLimits(t)
			u := testhelpers.NewUpgrader(t, ts, "locked"+name)
			body := testhelpers.UpgradeBody(t, u.Key, u.Offer(t), ts.NewSplitCredential(t, 1), nil)
			var code int
			var answer string
			whileUserLocked(t, ts, change, u.ID, func() { code, answer = ts.SubmitUpgrade(t, body) })
			require.Equal(t, http.StatusUnauthorized, code, answer)
			require.Equal(t, "upgrade_refused", answer)
			require.Equal(t, "legacy", ts.CredentialState(t, u.ID).Protocol)
		})
	}
}

// A failure of the server is a 500 and leaves the account as it was.
func TestCredentialUpgradeWithoutATable(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	u := testhelpers.NewUpgrader(t, ts, "upgradenotable")
	body := testhelpers.UpgradeBody(t, u.Key, u.Offer(t), ts.NewSplitCredential(t, 1), nil)
	for _, table := range []string{"server_identity", "credential_upgrade_tickets", "account_key_bindings", "user_preferences"} {
		t.Run(table, func(t *testing.T) {
			ts.ClearRateLimits(t)
			restore := testhelpers.HideTable(t, ts.DB, table)
			w := ts.DoRequest(http.MethodPost, testhelpers.PathUpgrade, body, nil)
			require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
			restore()
			require.Equal(t, "legacy", ts.CredentialState(t, u.ID).Protocol)
		})
	}
	code, answer := ts.SubmitUpgrade(t, body)
	require.Equal(t, http.StatusOK, code, answer)

	u = testhelpers.NewUpgrader(t, ts, "ticketnotable")
	ask := func(body map[string]any) int {
		return ts.DoRequest(http.MethodPost, testhelpers.PathUpgradeTicket, body, testhelpers.AuthHeaders(u.AccessToken)).Code
	}
	require.Equal(t, http.StatusBadRequest, ask(map[string]any{"nonce": ""}))
	s := ts.SignInSettings(t, u.Email)
	proof := map[string]any{"legacy_proof": s.LegacyProof(t, u.Email, u.Password), "nonce": base64.StdEncoding.EncodeToString(s.Nonce)}
	testhelpers.HideTable(t, ts.DB, "credential_upgrade_tickets")
	require.Equal(t, http.StatusInternalServerError, ask(proof))
}
