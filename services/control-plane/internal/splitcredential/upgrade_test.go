package splitcredential_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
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

const (
	pathUpgrade       = "/api/v1/auth/credential-upgrade"
	pathUpgradeTicket = "/api/v1/users/me/credential-upgrade/ticket"
)

// upgrader is a legacy account that holds its private key.
type upgrader struct {
	testhelpers.TestUser
	ts  *testhelpers.TestServer
	key *rsa.PrivateKey
}

func newUpgrader(t *testing.T, ts *testhelpers.TestServer, name string) upgrader {
	t.Helper()
	user := ts.CreateTestUser(t, name)
	return upgrader{TestUser: user, ts: ts, key: ts.GiveAccountKey(t, user.ID)}
}

// offer signs in by proof and returns the upgrade offer.
func (u upgrader) offer(t *testing.T) splitcredential.Offer {
	t.Helper()
	w := u.ts.ProofLogin(t, u.Email, u.Password, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return readOffer(t, w.Body.Bytes())
}

func readOffer(t *testing.T, body []byte) splitcredential.Offer {
	t.Helper()
	var answer struct {
		Offer *splitcredential.Offer `json:"credential_upgrade"`
	}
	require.NoError(t, json.Unmarshal(body, &answer))
	require.NotNil(t, answer.Offer, string(body))
	return *answer.Offer
}

// submit sends an upgrade and returns its status and its code or status text.
func submit(t *testing.T, ts *testhelpers.TestServer, body map[string]any) (int, string) {
	t.Helper()
	w := ts.DoRequest(http.MethodPost, pathUpgrade, body, nil)
	var answer struct{ Status, Code string }
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &answer), w.Body.String())
	return w.Code, answer.Status + answer.Code
}

func TestCredentialUpgrade(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	u := newUpgrader(t, ts, "upgrade")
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

	keyGeneration := readState(t, ts, u.ID).AccountKeyGeneration
	offer := u.offer(t)
	require.Equal(t, splitcredential.StoredBlob{Version: "4", EncryptedData: "b2xkcHJlZnM="}, offer.Preferences)
	require.Equal(t, splitcredential.StoredBlob{Version: "0"}, offer.FriendOrganization)
	require.EqualValues(t, 1, offer.NextGeneration)

	credential := ts.NewSplitCredential(t, 1)
	body := testhelpers.UpgradeBody(t, u.key, offer, credential, map[string]string{
		"preferences": b64([]byte("new prefs")), "presence_overrides": b64([]byte("new text")),
	})
	code, answer := submit(t, ts, body)
	require.Equal(t, http.StatusOK, code, answer)
	require.Equal(t, "completed", answer)

	state := readState(t, ts, u.ID)
	require.Equal(t, credential.String(), state.Descriptor)
	require.Equal(t, keyGeneration, state.AccountKeyGeneration, "the key is the same one")
	require.True(t, passwordMatches(t, ts, u.ID, credential.Auth))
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
	code, answer = submit(t, ts, body)
	require.Equal(t, http.StatusOK, code, answer)
	require.Equal(t, "completed", answer)
	code, answer = submit(t, ts, testhelpers.UpgradeBody(t, u.key, offer, ts.NewSplitCredential(t, 1), nil))
	require.Equal(t, http.StatusConflict, code)
	require.Equal(t, "upgrade_conflict", answer)
	require.Equal(t, state, readState(t, ts, u.ID))

	w = ts.ProofLogin(t, u.Email, u.Password, credential.Auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "access_token")
}

// Two devices upgrade at once: one completes, and the other must sign in again.
func TestConcurrentUpgrades(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	u := newUpgrader(t, ts, "twoupgrades")
	offer := u.offer(t)
	credentials := [2]testhelpers.SplitCredential{ts.NewSplitCredential(t, 1), ts.NewSplitCredential(t, 1)}
	var codes [2]int
	var answers [2]string
	bodies := [2]map[string]any{}
	for i, c := range credentials {
		bodies[i] = testhelpers.UpgradeBody(t, u.key, offer, c, nil)
	}
	var wg sync.WaitGroup
	for i := range bodies {
		wg.Go(func() { codes[i], answers[i] = submit(t, ts, bodies[i]) })
	}
	wg.Wait()
	winner := 0
	if codes[1] == http.StatusOK {
		winner = 1
	}
	require.Equal(t, "completed", answers[winner], answers)
	require.Equal(t, http.StatusConflict, codes[1-winner])
	require.Equal(t, "upgrade_conflict", answers[1-winner])
	require.Equal(t, credentials[winner].String(), readState(t, ts, u.ID).Descriptor)
	require.True(t, passwordMatches(t, ts, u.ID, credentials[winner].Auth))
}

// A submission that is refused changes nothing.
func TestCredentialUpgradeRefusals(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	exec := func(query string) func(t *testing.T, u upgrader) {
		return func(t *testing.T, u upgrader) {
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
		before func(t *testing.T, u upgrader) // after the offer
		change func(body map[string]any)      // after the proof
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
		{name: "a password as auth", change: set("auth", rawNewPassword), code: 400, answer: "invalid_credential"},
		{name: "a version above every stored one", change: set("preferences", map[string]any{"expected_version": "2147483648", "encrypted_data": zeros}), code: 400, answer: "invalid_credential"},
		{name: "a version that is not canonical", change: set("preferences", map[string]any{"expected_version": "00", "encrypted_data": ""}), code: 400, answer: "invalid_credential"},
		{name: "expired", before: exec(`UPDATE credential_upgrade_tickets SET expires_at = NOW() - INTERVAL '1 second' WHERE user_id = $1`), code: 401, answer: "upgrade_refused"},
		{name: "a reset in between", before: exec(`UPDATE users SET credential_epoch = gen_random_uuid()::text WHERE id = $1`), code: 401, answer: "upgrade_refused"},
		{name: "MFA turned on in between", before: exec(`UPDATE users SET mfa_enabled_at = NOW() WHERE id = $1`), code: 401, answer: "upgrade_refused"},
		{name: "disabled in between", before: exec(`UPDATE users SET disabled = TRUE WHERE id = $1`), code: 401, answer: "upgrade_refused"},
		{name: "another key in between", before: exec(`UPDATE public_keys SET key_version = key_version + 1 WHERE user_id = $1`), code: 409, answer: "credential_changed"},
		{name: "a wrapped key without a tag", change: set("wrapped_private_key", base64.StdEncoding.EncodeToString(make([]byte, 28))), code: 400, answer: "invalid_credential"},
		{name: "a wrapped key that is too long", change: set("wrapped_private_key", base64.StdEncoding.EncodeToString(make([]byte, auth.MaxWrappedPrivateKeyDecoded+1))), code: 400, answer: "invalid_credential"},
		{name: "a key enrollment in between", before: func(t *testing.T, u upgrader) {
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
			clearRateLimits(t, ts)
			u := newUpgrader(t, ts, "refused"+uuid.NewString()[:8])
			body := testhelpers.UpgradeBody(t, u.key, u.offer(t), ts.NewSplitCredential(t, 1), nil)
			if tc.before != nil {
				tc.before(t, u)
			}
			if tc.change != nil {
				tc.change(body)
			}
			code, answer := submit(t, ts, body)
			require.Equal(t, tc.code, code, answer)
			require.Equal(t, tc.answer, answer)
			var split int
			require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM users WHERE id = $1 AND credential_protocol <> 'legacy'`, u.ID).Scan(&split))
			require.Zero(t, split)
		})
	}

	t.Run("split in between", func(t *testing.T) {
		clearRateLimits(t, ts)
		u := newUpgrader(t, ts, "splitbetween")
		body := testhelpers.UpgradeBody(t, u.key, u.offer(t), ts.NewSplitCredential(t, 1), nil)
		c := ts.NewSplitCredential(t, 1)
		ts.SplitAccount(t, u.ID, c)
		code, answer := submit(t, ts, body)
		require.Equal(t, http.StatusConflict, code)
		require.Equal(t, "not_legacy", answer)
		require.Equal(t, c.String(), readState(t, ts, u.ID).Descriptor)
	})

	// Another device saved a setting after the offer. The ticket still works
	// once the app has read the new version.
	t.Run("a blob changed in between", func(t *testing.T) {
		clearRateLimits(t, ts)
		u := newUpgrader(t, ts, "blobbetween")
		offer := u.offer(t)
		c := ts.NewSplitCredential(t, 1)
		_, err := ts.DB.Exec(`INSERT INTO user_preferences (user_id, encrypted_data) VALUES ($1, 'bmV3ZXI=')`, u.ID)
		require.NoError(t, err)
		w := ts.DoRequest(http.MethodPost, pathUpgrade, testhelpers.UpgradeBody(t, u.key, offer, c, nil), nil)
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
		require.Equal(t, "legacy", readState(t, ts, u.ID).Protocol)

		offer.Preferences.Version = "1"
		code, answer := submit(t, ts, testhelpers.UpgradeBody(t, u.key, offer, c, nil))
		require.Equal(t, http.StatusOK, code, answer)
	})
}

// A signed-in account gets the same ticket, but only for its legacy proof.
func TestSignedInUpgradeTicket(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	u := newUpgrader(t, ts, "signedin")
	ask := func(password string, extra map[string]any) (int, []byte) {
		s := ts.SignInSettings(t, u.Email)
		body := map[string]any{"legacy_proof": s.LegacyProof(t, u.Email, password), "nonce": base64.StdEncoding.EncodeToString(s.Nonce)}
		maps.Copy(body, extra)
		w := ts.DoRequest(http.MethodPost, pathUpgradeTicket, body, testhelpers.AuthHeaders(u.AccessToken))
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
	code, answer := submit(t, ts, testhelpers.UpgradeBody(t, u.key, readOffer(t, body), c, nil))
	require.Equal(t, http.StatusOK, code, answer)
	require.Equal(t, c.String(), readState(t, ts, u.ID).Descriptor)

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
	clearRateLimits(t, ts)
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
			clearRateLimits(t, ts)
			u := newUpgrader(t, ts, "locked"+name)
			body := testhelpers.UpgradeBody(t, u.key, u.offer(t), ts.NewSplitCredential(t, 1), nil)
			var code int
			var answer string
			whileUserLocked(t, ts, change, u.ID, func() { code, answer = submit(t, ts, body) })
			require.Equal(t, http.StatusUnauthorized, code, answer)
			require.Equal(t, "upgrade_refused", answer)
			require.Equal(t, "legacy", readState(t, ts, u.ID).Protocol)
		})
	}
}

// Without its public key an account cannot be asked for a proof of the private one.
func TestUpgradeTicketNeedsAnAccountKey(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	short, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(&short.PublicKey)
	require.NoError(t, err)
	for name, spoil := range map[string]func(userID string) error{
		"nokey": func(userID string) error {
			_, err := ts.DB.Exec(`DELETE FROM public_keys WHERE user_id = $1`, userID)
			return err
		},
		"shortkey": func(userID string) error {
			_, err := ts.DB.Exec(`UPDATE public_keys SET public_key = $2 WHERE user_id = $1`, userID, spki)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			clearRateLimits(t, ts)
			u := newUpgrader(t, ts, name)
			require.NoError(t, spoil(u.ID))
			requireUnusableKey(t, ts, u)
		})
	}
}

func requireUnusableKey(t *testing.T, ts *testhelpers.TestServer, u upgrader) {
	t.Helper()
	w := ts.ProofLogin(t, u.Email, u.Password, "")
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"account_key_unusable"`)
	s := ts.SignInSettings(t, u.Email)
	w = ts.DoRequest(http.MethodPost, pathUpgradeTicket, map[string]any{
		"legacy_proof": s.LegacyProof(t, u.Email, u.Password), "nonce": base64.StdEncoding.EncodeToString(s.Nonce),
	}, testhelpers.AuthHeaders(u.AccessToken))
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"account_key_unusable"`)
}

// An upgrade that meets another writer: exactly one of the two applies, and the
// account holds that one's credential.
func TestUpgradeAgainstOtherWriters(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	_, wrapped, legacySalt := testhelpers.E2EETestKeys()
	for name, prepare := range map[string]func(t *testing.T, u upgrader) (send func() int, password string){
		"password change": func(_ *testing.T, u upgrader) (func() int, string) {
			return func() int {
				return ts.DoRequest(http.MethodPost, "/api/v1/users/me/password", map[string]any{
					"current_password": u.Password, "new_password": rawNewPassword, // pragma: allowlist secret
					"wrapped_private_key": wrapped, "key_derivation_salt": legacySalt, "key_derivation_alg": splitcredential.LegacyAlg,
				}, testhelpers.AuthHeaders(u.AccessToken)).Code
			}, rawNewPassword
		},
		"password recovery": func(t *testing.T, u upgrader) (func() int, string) {
			token, _ := verifyRecovery(t, ts, u.TestUser)
			c := ts.NewSplitCredential(t, 1)
			return func() int {
				return ts.DoRequest(http.MethodPost, "/api/v1/auth/recovery/reset-password", map[string]any{
					"recovery_token": token, "new_password": c.Auth, "wrapped_private_key": wrapped,
					"key_derivation_salt": base64.StdEncoding.EncodeToString(c.Salt[:]), "key_derivation_alg": splitcredential.Protocol,
					"credential_descriptor": c.String(), "account_key_generation": 1,
				}, nil).Code
			}, c.Auth
		},
	} {
		t.Run(name, func(t *testing.T) {
			for range 4 {
				clearRateLimits(t, ts)
				u := newUpgrader(t, ts, "race"+uuid.NewString()[:8])
				c := ts.NewSplitCredential(t, 1)
				body := testhelpers.UpgradeBody(t, u.key, u.offer(t), c, nil)
				send, password := prepare(t, u)
				var other, upgrade int
				var wg sync.WaitGroup
				wg.Go(func() { other = send() })
				wg.Go(func() { upgrade = ts.DoRequest(http.MethodPost, pathUpgrade, body, nil).Code })
				wg.Wait()
				t.Logf("upgrade %d, other %d", upgrade, other)
				require.Less(t, upgrade, http.StatusInternalServerError)
				require.Less(t, other, http.StatusInternalServerError)
				require.NotEqual(t, upgrade == http.StatusOK, other == http.StatusOK)
				if upgrade == http.StatusOK {
					password = c.Auth // pragma: allowlist secret
				}
				require.True(t, passwordMatches(t, ts, u.ID, password))
			}
		})
	}
}

// A refresh in flight must not leave a session behind the upgrade.
func TestUpgradeAgainstARefresh(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	for range 4 {
		clearRateLimits(t, ts)
		u := newUpgrader(t, ts, "refresh"+uuid.NewString()[:8])
		w := ts.DoRequest(http.MethodPost, "/api/v1/auth/login", map[string]any{"email": u.Email, "password": u.Password}, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		headers := http.Header{}
		for _, cookie := range w.Result().Cookies() {
			headers.Add("Cookie", cookie.Name+"="+cookie.Value)
		}
		require.NotEmpty(t, headers)
		body := testhelpers.UpgradeBody(t, u.key, u.offer(t), ts.NewSplitCredential(t, 1), nil)
		var refresh, upgrade int
		var wg sync.WaitGroup
		wg.Go(func() { refresh = ts.DoRequest(http.MethodPost, "/api/v1/auth/refresh", nil, headers).Code })
		wg.Go(func() { upgrade = ts.DoRequest(http.MethodPost, pathUpgrade, body, nil).Code })
		wg.Wait()
		t.Logf("upgrade %d, refresh %d", upgrade, refresh)
		require.Equal(t, http.StatusOK, upgrade)
		var live int
		require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL`, u.ID).Scan(&live))
		require.Zero(t, live)
	}
}

// The recovery email replaces the proof of the private key, so both recovery
// writers move a legacy account to the split credential.
func TestRecoveryMovesALegacyAccount(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	publicKey, wrapped, _ := testhelpers.E2EETestKeys()
	for path, extra := range map[string]map[string]any{
		"reset-password": nil,
		"reset-account":  {"public_key": publicKey, "acknowledge_data_loss": true},
	} {
		t.Run(path, func(t *testing.T) {
			clearRateLimits(t, ts)
			user := ts.CreateTestUser(t, "legacy"+path[6:])
			c := ts.NewSplitCredential(t, 1)
			token, _ := verifyRecovery(t, ts, user)
			body := map[string]any{
				"recovery_token": token, "new_password": c.Auth, "wrapped_private_key": wrapped,
				"key_derivation_salt": base64.StdEncoding.EncodeToString(c.Salt[:]), "key_derivation_alg": splitcredential.Protocol,
				"credential_descriptor": c.String(), "account_key_generation": 1,
			}
			maps.Copy(body, extra)
			w := ts.DoRequest(http.MethodPost, "/api/v1/auth/recovery/"+path, body, nil)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Equal(t, c.String(), readState(t, ts, user.ID).Descriptor)
			require.True(t, passwordMatches(t, ts, user.ID, c.Auth))
		})
	}
}
