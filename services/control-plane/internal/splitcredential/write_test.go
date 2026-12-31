package splitcredential_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

const rawNewPassword = "Another-Passw0rd!" // pragma: allowlist secret

// verifyRecovery passes the email-code step and returns its answer.
func verifyRecovery(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser) (token string, state splitcredential.State) {
	t.Helper()
	const code = "222333"
	hash := sha256.Sum256([]byte(code))
	record, err := json.Marshal(map[string]any{"code_hash": hex.EncodeToString(hash[:]), "user_id": user.ID, "attempts": 0})
	require.NoError(t, err)
	require.NoError(t, ts.Redis.Set(t.Context(), "recovery_code:"+user.Email, record, time.Minute).Err())
	w := ts.DoRequest("POST", "/api/v1/auth/recovery/verify-code", map[string]any{"email": user.Email, "code": code}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var answer struct {
		Token      string                `json:"recovery_token"`
		Credential splitcredential.State `json:"credential"`
	}
	testhelpers.ParseJSON(t, w, &answer)
	return answer.Token, answer.Credential
}

// The four requests that write an existing account's credential share one set
// of rules, whatever proved the account.
func TestCredentialWriters(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	publicKey, wrapped, legacySalt := testhelpers.E2EETestKeys()

	// Each writer turns the current password and the fields of the new
	// credential into its request.
	type request func(t *testing.T, user testhelpers.TestUser, current string, fields map[string]any) (int, string)
	// One token serves all of a user's requests: a refusal must leave it usable.
	recovery := func(path string, extra map[string]any) request {
		tokens := map[string]string{}
		return func(t *testing.T, user testhelpers.TestUser, _ string, fields map[string]any) (int, string) {
			body := maps.Clone(fields)
			maps.Copy(body, extra)
			if tokens[user.ID] == "" {
				tokens[user.ID], _ = verifyRecovery(t, ts, user)
			}
			body["recovery_token"] = tokens[user.ID]
			w := ts.DoRequest("POST", path, body, nil)
			return w.Code, w.Body.String()
		}
	}
	session := func(method, path string, extra map[string]any) request {
		return func(_ *testing.T, user testhelpers.TestUser, current string, fields map[string]any) (int, string) {
			body := maps.Clone(fields)
			maps.Copy(body, extra)
			body["current_password"] = current // pragma: allowlist secret
			w := ts.DoRequest(method, path, body, testhelpers.AuthHeaders(user.AccessToken))
			return w.Code, w.Body.String()
		}
	}
	newKey := map[string]any{"public_key": publicKey, "acknowledge_data_loss": true}
	writers := []struct {
		name string
		send request
		// replacesKey is true for the two writers that install a new public key.
		replacesKey bool
	}{
		{"password change", session("POST", "/api/v1/users/me/password", nil), false},
		{"key replacement", session("PUT", "/api/v1/users/me/keys", newKey), true},
		{"password recovery", recovery("/api/v1/auth/recovery/reset-password", nil), false},
		{"account recovery", recovery("/api/v1/auth/recovery/reset-account", newKey), true},
	}

	splitFields := func(c testhelpers.SplitCredential, keyGeneration int64) map[string]any {
		return map[string]any{
			"new_password": c.Auth, "wrapped_private_key": wrapped,
			"key_derivation_salt": base64.StdEncoding.EncodeToString(c.Salt[:]), "key_derivation_alg": splitcredential.Protocol,
			"credential_descriptor": c.String(), "account_key_generation": keyGeneration,
		}
	}
	addRecoveryKey := func(t *testing.T, userID string) {
		_, err := ts.DB.Exec(`INSERT INTO user_recovery_keys (user_id, recovery_wrapped_private_key, recovery_key_salt)
			VALUES ($1, 'old', 'salt')`, userID)
		require.NoError(t, err)
	}
	recoveryKeys := func(t *testing.T, userID string) (n int) {
		require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM user_recovery_keys WHERE user_id = $1`, userID).Scan(&n))
		return n
	}
	for i, writer := range writers {
		legacy := map[string]any{
			"wrapped_private_key": wrapped, "key_derivation_salt": legacySalt, "key_derivation_alg": splitcredential.LegacyAlg,
		}
		if writer.name != "key replacement" {
			legacy["new_password"] = rawNewPassword // pragma: allowlist secret
		}
		t.Run(writer.name+" of a legacy account", func(t *testing.T) {
			user := ts.CreateTestUser(t, fmt.Sprintf("legacywriter%d", i))
			ts.ClearRateLimits(t)
			addRecoveryKey(t, user.ID)
			other := maps.Clone(legacy)
			other["key_derivation_alg"] = "pbkdf2"
			code, body := writer.send(t, user, user.Password, other)
			require.Equal(t, http.StatusBadRequest, code, body)
			require.Contains(t, body, `"invalid_credential"`)
			require.Equal(t, 1, recoveryKeys(t, user.ID))

			code, body = writer.send(t, user, user.Password, legacy)
			require.Equal(t, http.StatusOK, code, body)
			require.Equal(t, writer.replacesKey, recoveryKeys(t, user.ID) == 0, "a recovery key must not outlive the key it wraps")
		})
		t.Run(writer.name, func(t *testing.T) {
			user := ts.CreateTestUser(t, fmt.Sprintf("writer%d", i))
			ts.ClearRateLimits(t)
			first, next := ts.NewSplitCredential(t, 1), ts.NewSplitCredential(t, 2)

			// Recovery may move a legacy account: TestRecoveryMovesALegacyAccount.
			if !strings.HasSuffix(writer.name, "recovery") {
				code, body := writer.send(t, user, user.Password, splitFields(first, 1))
				require.Equal(t, http.StatusConflict, code, body)
				require.Contains(t, body, `"credential_upgrade_required"`)
				require.True(t, ts.PasswordMatches(t, user.ID, user.Password))
			}

			ts.SplitAccount(t, user.ID, first)
			addRecoveryKey(t, user.ID)
			before := ts.CredentialState(t, user.ID)
			require.Equal(t, first.String(), before.Descriptor)

			with := func(key string, value any) map[string]any {
				fields := splitFields(next, 1)
				fields[key] = value
				return fields
			}
			foreign := next
			foreign.Realm = uuid.NewString()
			for name, refused := range map[string]struct {
				fields map[string]any
				status int
				answer string
			}{
				"a legacy write":           {legacy, http.StatusConflict, `"client_update_required"`},
				"a skipped generation":     {splitFields(ts.NewSplitCredential(t, 3), 1), http.StatusConflict, `"credential_changed"`},
				"the same generation":      {splitFields(ts.NewSplitCredential(t, 1), 1), http.StatusConflict, `"credential_changed"`},
				"another key generation":   {splitFields(next, 2), http.StatusConflict, `"credential_changed"`},
				"no key generation":        {splitFields(next, 0), http.StatusConflict, `"credential_changed"`},
				"another server":           {splitFields(foreign, 1), http.StatusBadRequest, `"invalid_credential"`},
				"another derivation":       {with("key_derivation_alg", splitcredential.LegacyAlg), http.StatusBadRequest, `"invalid_credential"`},
				"another derivation salt":  {with("key_derivation_salt", legacySalt), http.StatusBadRequest, `"invalid_credential"`},
				"a password in the clear":  {with("new_password", rawNewPassword), http.StatusBadRequest, `"invalid_credential"`},
				"a non-canonical encoding": {with("credential_descriptor", " "+next.String()), http.StatusBadRequest, `"invalid_credential"`},
			} {
				ts.ClearRateLimits(t)
				code, body := writer.send(t, user, first.Auth, refused.fields)
				require.Equal(t, refused.status, code, "%s: %s", name, body)
				require.Contains(t, body, refused.answer, name)
				require.Equal(t, before, ts.CredentialState(t, user.ID), name)
				require.True(t, ts.PasswordMatches(t, user.ID, first.Auth), name)
			}

			ts.ClearRateLimits(t)
			code, body := writer.send(t, user, first.Auth, splitFields(next, 1))
			require.Equal(t, http.StatusOK, code, body)
			after := ts.CredentialState(t, user.ID)
			require.Equal(t, next.String(), after.Descriptor)
			require.EqualValues(t, 3, after.NextGeneration)
			require.True(t, ts.PasswordMatches(t, user.ID, next.Auth))
			require.Equal(t, writer.replacesKey, recoveryKeys(t, user.ID) == 0, "a recovery key must not outlive the key it wraps")
			require.Equal(t, writer.replacesKey, after.AccountKeyGeneration != before.AccountKeyGeneration) // pragma: allowlist secret
			var alg string
			var salt []byte
			require.NoError(t, ts.DB.QueryRow(`SELECT key_derivation_alg, key_derivation_salt FROM user_keys WHERE user_id = $1`, user.ID).Scan(&alg, &salt))
			require.Equal(t, splitcredential.Protocol, alg)
			require.Equal(t, next.Salt[:], salt)
		})
	}
}

// A session that keeps its auth text has not changed its password, and a request
// that is refused for certain must not spend a second factor.
func TestRefusedBeforeTheSecondFactor(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "refusedearly")
	first, next := ts.NewSplitCredential(t, 1), ts.NewSplitCredential(t, 2)
	ts.SplitAccount(t, user.ID, first)
	_, err := ts.DB.Exec(`UPDATE users SET mfa_enabled = TRUE WHERE id = $1`, user.ID)
	require.NoError(t, err)
	publicKey, wrapped, _ := testhelpers.E2EETestKeys()
	for path, method := range map[string]string{"/api/v1/users/me/password": "POST", "/api/v1/users/me/keys": "PUT"} {
		send := func(auth string, keyGeneration int64) (int, string) {
			w := ts.DoRequest(method, path, map[string]any{
				"current_password": first.Auth, "new_password": auth, "wrapped_private_key": wrapped, // pragma: allowlist secret
				"key_derivation_salt": base64.StdEncoding.EncodeToString(next.Salt[:]), "key_derivation_alg": splitcredential.Protocol,
				"credential_descriptor": next.String(), "account_key_generation": keyGeneration,
				"public_key": publicKey, "acknowledge_data_loss": true, "mfa_code": "000000",
			}, testhelpers.AuthHeaders(user.AccessToken))
			return w.Code, w.Body.String()
		}
		code, body := send(first.Auth, 1)
		require.Equal(t, http.StatusBadRequest, code, body)
		// The code is wrong, so only a refusal before it can name the generation.
		code, body = send(next.Auth, 2)
		require.Equal(t, http.StatusConflict, code, body)
		require.Contains(t, body, `"credential_changed"`)
		code, body = send(next.Auth, 1)
		require.NotEqual(t, http.StatusOK, code, body)
		require.NotContains(t, body, `"credential_changed"`)
	}
	require.Equal(t, first.String(), ts.CredentialState(t, user.ID).Descriptor)
}

// Both answers that hand out a wrapped key say which credential to build next.
func TestCredentialStateReachesTheClient(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "credstate")
	keys := func(password string) splitcredential.State {
		w := ts.DoRequest("POST", "/api/v1/users/me/keys/reveal", map[string]any{"current_password": password}, testhelpers.AuthHeaders(user.AccessToken))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var answer struct {
			Credential splitcredential.State `json:"credential"`
		}
		testhelpers.ParseJSON(t, w, &answer)
		return answer.Credential
	}
	c := ts.NewSplitCredential(t, 1)
	legacy := splitcredential.State{Protocol: "legacy", NextGeneration: 1, AccountKeyGeneration: 1, Realm: c.Realm}
	require.Equal(t, legacy, keys(user.Password))
	_, state := verifyRecovery(t, ts, user)
	require.Equal(t, legacy, state)

	ts.SplitAccount(t, user.ID, c)
	split := splitcredential.State{Protocol: splitcredential.Protocol, Descriptor: c.String(), NextGeneration: 2, AccountKeyGeneration: 1, Realm: c.Realm}
	require.Equal(t, split, keys(c.Auth))
	_, state = verifyRecovery(t, ts, user)
	require.Equal(t, split, state)
}

// Only an account that proved its private key may leave the legacy credential,
// and a legacy write stores only the one derivation that every client reads.
func TestWriteTxLegacyAccount(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "legacywrite")
	id := uuid.MustParse(user.ID)
	c := ts.NewSplitCredential(t, 1)
	write := func(change splitcredential.Change) error {
		tx, err := ts.DB.Begin()
		require.NoError(t, err)
		if err := splitcredential.WriteTx(t.Context(), tx, id, change); err != nil {
			require.NoError(t, tx.Rollback())
			return err
		}
		return tx.Commit()
	}
	require.ErrorIs(t, write(splitcredential.Change{PasswordHash: "h", KeyDerivationAlg: "pbkdf2"}), splitcredential.ErrInvalid)

	require.NoError(t, write(splitcredential.Change{KeyDerivationAlg: splitcredential.LegacyAlg}))
	require.True(t, ts.PasswordMatches(t, user.ID, user.Password), "an empty hash keeps the password")

	split := splitcredential.Change{
		Descriptor: c.String(), AccountKeyGeneration: 1, PasswordHash: "h",
		KeyDerivationAlg: splitcredential.Protocol, KeyDerivationSalt: c.Salt[:],
	}
	require.ErrorIs(t, write(split), splitcredential.ErrUpgradeRequired)
	split.FromLegacy = true
	require.NoError(t, write(split))
	require.Equal(t, c.String(), ts.CredentialState(t, user.ID).Descriptor)

	_, err := ts.DB.Exec(`DELETE FROM public_keys WHERE user_id = $1`, user.ID)
	require.NoError(t, err)
	c = ts.NewSplitCredential(t, 2)
	split.Descriptor, split.KeyDerivationSalt, split.AccountKeyGeneration = c.String(), c.Salt[:], 0
	require.ErrorIs(t, write(split), splitcredential.ErrStale, "no single public key")
}

// Two devices that read the same state cannot both write. The loser already
// fails the password check under the lock; TestCredentialWriters covers the
// generation check.
func TestConcurrentPasswordChanges(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "twodevices")
	first := ts.NewSplitCredential(t, 1)
	ts.SplitAccount(t, user.ID, first)
	_, wrapped, _ := testhelpers.E2EETestKeys()

	next := []testhelpers.SplitCredential{ts.NewSplitCredential(t, 2), ts.NewSplitCredential(t, 2)}
	codes := make([]int, len(next))
	var wg sync.WaitGroup
	for i, c := range next {
		wg.Go(func() {
			codes[i] = ts.DoRequest("POST", "/api/v1/users/me/password", map[string]any{
				"current_password": first.Auth, "new_password": c.Auth, "wrapped_private_key": wrapped,
				"key_derivation_salt": base64.StdEncoding.EncodeToString(c.Salt[:]), "key_derivation_alg": splitcredential.Protocol,
				"credential_descriptor": c.String(), "account_key_generation": 1,
			}, testhelpers.AuthHeaders(user.AccessToken)).Code
		})
	}
	wg.Wait()
	winner := slices.Index(codes, http.StatusOK)
	require.NotEqual(t, -1, winner, codes)
	require.NotEqual(t, http.StatusOK, codes[1-winner])
	require.Equal(t, next[winner].String(), ts.CredentialState(t, user.ID).Descriptor)
	require.True(t, ts.PasswordMatches(t, user.ID, next[winner].Auth))
}

func TestNewCredential(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	require.Equal(t, splitcredential.Initial{Protocol: "legacy"}, splitcredential.New(""))
	c := ts.NewSplitCredential(t, 1)
	require.Equal(t, splitcredential.Initial{Protocol: splitcredential.Protocol, Generation: 1}, splitcredential.New(c.String()))

	later, salt := ts.NewSplitCredential(t, 2), c.Salt[:]
	for name, tc := range map[string]struct {
		descriptor, alg string
		salt            []byte
		want            error
	}{
		"legacy":              {"", splitcredential.LegacyAlg, nil, nil},
		"legacy, no alg":      {"", "", nil, nil},
		"split":               {c.String(), splitcredential.Protocol, salt, nil},
		"legacy, split alg":   {"", splitcredential.Protocol, nil, splitcredential.ErrInvalid},
		"split, legacy alg":   {c.String(), splitcredential.LegacyAlg, salt, splitcredential.ErrInvalid},
		"split, another salt": {c.String(), splitcredential.Protocol, make([]byte, 16), splitcredential.ErrInvalid},
		"split, generation 2": {later.String(), splitcredential.Protocol, later.Salt[:], splitcredential.ErrInvalid},
		"not a descriptor":    {"[]", splitcredential.Protocol, salt, splitcredential.ErrInvalid},
	} {
		require.ErrorIs(t, splitcredential.CheckNew(t.Context(), ts.DB, tc.descriptor, tc.alg, tc.salt), tc.want, name)
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, splitcredential.CheckNew(gone, ts.DB, c.String(), splitcredential.Protocol, salt), context.Canceled)
}
