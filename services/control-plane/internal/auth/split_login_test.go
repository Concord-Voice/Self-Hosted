package auth_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
)

const pathSettings = "/api/v1/auth/credential-settings"

func clearLoginLimits(t *testing.T, ts *testhelpers.TestServer) {
	t.Helper()
	for _, pattern := range []string{"ratelimit:*", "login_attempts:*", "auth_fail*", "auth_ban*"} {
		keys, err := ts.Redis.Keys(t.Context(), pattern).Result()
		require.NoError(t, err)
		if len(keys) > 0 {
			require.NoError(t, ts.Redis.Del(t.Context(), keys...).Err())
		}
	}
}

func count(t *testing.T, ts *testhelpers.TestServer, query string, args ...any) (n int) {
	t.Helper()
	require.NoError(t, ts.DB.QueryRow(query, args...).Scan(&n))
	return n
}

// requireTicketOnly checks that an answer carries an upgrade ticket and nothing
// that could act as a session, and that none was stored.
func requireTicketOnly(t *testing.T, ts *testhelpers.TestServer, w *httptest.ResponseRecorder, userID string, families int) splitcredential.Offer {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, []string{"credential_upgrade"}, slices.Collect(maps.Keys(body)))
	require.Empty(t, w.Result().Cookies())
	require.Empty(t, w.Header().Get("X-Session-ID"))
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.Zero(t, count(t, ts, `SELECT COUNT(*) FROM refresh_tokens WHERE user_id = $1`, userID))
	require.Equal(t, families, count(t, ts, `SELECT COUNT(*) FROM login_families WHERE user_id = $1`, userID))
	var answer struct {
		Offer splitcredential.Offer `json:"credential_upgrade"`
	}
	testhelpers.ParseJSON(t, w, &answer)
	require.Equal(t, userID, answer.Offer.AccountID)
	return answer.Offer
}

// Nothing in the settings may tell what kind of account an address has, or
// whether it has one.
func TestCredentialSettingsLookAlike(t *testing.T) {
	ts := setupTS(t)
	legacy, split := ts.CreateTestUser(t, "setlegacy"), ts.CreateTestUser(t, "setsplit")
	ssoOnly, disabled := ts.CreateTestUser(t, "setsso"), ts.CreateTestUser(t, "setdisabled")
	other := ts.CreateTestUser(t, "setother")
	credential := ts.NewSplitCredential(t, 1)
	ts.SplitAccount(t, split.ID, credential)
	weak, err := auth.HashPasswordWithParams(testhelpers.TestAuthPlaintext, &auth.Argon2Params{Memory: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	require.NoError(t, err)
	for query, args := range map[string][]any{
		`UPDATE users SET password_login_disabled = TRUE WHERE id = $1`: {ssoOnly.ID}, // pragma: allowlist secret
		`UPDATE users SET disabled = TRUE WHERE id = $1`:                {disabled.ID},
		`UPDATE users SET password_hash = $2 WHERE id = $1`:             {other.ID, weak},
	} {
		_, err := ts.DB.Exec(query, args...)
		require.NoError(t, err)
	}
	pendingDescriptor, expiredDescriptor := ts.NewSplitCredential(t, 1).String(), ts.NewSplitCredential(t, 1).String()
	for email, descriptor := range map[string]string{
		"pend-legacy@test.concord.chat": "", "pend-split@test.concord.chat": pendingDescriptor,
		"pend-expired@test.concord.chat": expiredDescriptor,
	} {
		repo := auth.NewPendingRepo(ts.DB)
		_, wrapped, salt := testhelpers.E2EETestKeys()
		saltBytes, err := base64.StdEncoding.DecodeString(salt)
		require.NoError(t, err)
		alg := splitcredential.LegacyAlg
		if descriptor != "" {
			alg = splitcredential.Protocol
			d, err := splitcredential.ParseDescriptor(descriptor, realmOf(t, ts))
			require.NoError(t, err)
			saltBytes = d.Salt[:]
		}
		_, _, _, err = repo.InsertOrTakeover(t.Context(), auth.InsertParams{
			Email: email, Username: strings.Split(email, "@")[0], PasswordHash: testhelpers.TestAuthHash,
			WrappedPrivateKey: []byte(wrapped), KeyDerivationSalt: saltBytes, KeyDerivationAlg: alg,
			PublicKey: []byte("key"), Descriptor: descriptor,
		}, "")
		require.NoError(t, err)
	}
	_, err = ts.DB.Exec(`UPDATE pending_registrations SET expires_at = NOW() - INTERVAL '1 minute' WHERE email = 'pend-expired@test.concord.chat'`)
	require.NoError(t, err)

	hashSalt, err := base64.RawStdEncoding.DecodeString(strings.Split(testhelpers.TestAuthHash, "$")[4])
	require.NoError(t, err)
	seen := map[string]string{}
	var shape []string
	for _, tc := range []struct {
		name, email string
		descriptor  string // the real one, else a made-up one
		realSalt    bool
	}{
		{name: "legacy", email: legacy.Email, realSalt: true},
		{name: "split", email: split.Email, descriptor: credential.String()},
		{name: "another Argon2id setting", email: other.Email},
		{name: "SSO only", email: ssoOnly.Email, realSalt: true},
		{name: "disabled", email: disabled.Email, realSalt: true},
		{name: "pending legacy", email: "pend-legacy@test.concord.chat"},
		{name: "pending split", email: "pend-split@test.concord.chat", descriptor: pendingDescriptor},
		{name: "pending split, expired", email: "pend-expired@test.concord.chat", descriptor: expiredDescriptor},
		{name: "unknown", email: "nobody@test.concord.chat"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearLoginLimits(t, ts)
			w := ts.DoRequest(http.MethodPost, pathSettings, map[string]any{"email": tc.email}, nil)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
			var body map[string]any
			testhelpers.ParseJSON(t, w, &body)
			got := append(slices.Sorted(maps.Keys(body)), fmt.Sprint(w.Body.Len()), fmt.Sprint(body["legacy_kdf"]))
			if shape == nil {
				shape = got
			}
			require.Equal(t, shape, got)

			first, again := ts.SignInSettings(t, tc.email), ts.SignInSettings(t, tc.email)
			require.Equal(t, first.Descriptor, again.Descriptor)
			require.Equal(t, first.LegacySalt, again.LegacySalt)
			require.NotEqual(t, first.Nonce, again.Nonce)
			require.Len(t, first.Nonce, 32)
			_, err := splitcredential.ParseDescriptor(first.Descriptor, realmOf(t, ts))
			require.NoError(t, err)
			if tc.descriptor != "" {
				require.Equal(t, tc.descriptor, first.Descriptor)
			}
			require.Equal(t, tc.realSalt, string(hashSalt) == string(first.LegacySalt))
			require.Empty(t, seen[first.Descriptor], "two addresses must not share a descriptor")
			seen[first.Descriptor] = tc.name

			// Another spelling finds the same account, so it must also get the
			// same made-up values.
			clearLoginLimits(t, ts)
			other := ts.SignInSettings(t, " "+strings.ToUpper(tc.email))
			require.Equal(t, first.Descriptor, other.Descriptor)
			require.Equal(t, first.LegacySalt, other.LegacySalt)
		})
	}
	w := ts.DoRequest(http.MethodPost, pathSettings, map[string]any{"email": "not an address"}, nil)
	require.Equal(t, http.StatusBadRequest, w.Code)
}

func realmOf(t *testing.T, ts *testhelpers.TestServer) (realm string) {
	t.Helper()
	require.NoError(t, ts.DB.QueryRow(`SELECT credential_realm FROM server_identity`).Scan(&realm))
	return realm
}

func TestProofLogin(t *testing.T) {
	ts := setupTS(t)
	legacy, split := ts.CreateTestUser(t, "prooflegacy"), ts.CreateTestUser(t, "proofsplit")
	credential := ts.NewSplitCredential(t, 1)
	ts.SplitAccount(t, split.ID, credential)

	families := count(t, ts, `SELECT COUNT(*) FROM login_families WHERE user_id = $1`, legacy.ID)
	requireTicketOnly(t, ts, ts.ProofLogin(t, legacy.Email, legacy.Password, ""), legacy.ID, families)
	require.Empty(t, ts.Redis.Keys(t.Context(), "login_attempts:*").Val(), "a right proof clears the counter")
	// The app may send another spelling, if it sends the same one twice.
	requireTicketOnly(t, ts, ts.ProofLogin(t, strings.ToUpper(legacy.Email), legacy.Password, ""), legacy.ID, families)

	w := ts.ProofLogin(t, split.Email, "not the password", credential.Auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var session map[string]any
	testhelpers.ParseJSON(t, w, &session)
	require.NotEmpty(t, session["access_token"])
	require.NotContains(t, session, "credential_upgrade")
	require.Equal(t, 1, count(t, ts, `SELECT COUNT(*) FROM refresh_tokens WHERE user_id = $1`, split.ID))
}

// On a self-hosted server a username signs in too, also to an account that has
// no email address. Both names of one account share its guesses.
func TestProofLoginByUsername(t *testing.T) {
	t.Setenv("INSTANCE_TYPE", config.InstanceTypeSelfHosted)
	ts := setupTS(t)
	legacy, split := ts.CreateTestUser(t, "namelegacy"), ts.CreateTestUser(t, "namesplit")
	credential := ts.NewSplitCredential(t, 1)
	ts.SplitAccount(t, split.ID, credential)
	_, err := ts.DB.Exec(`UPDATE users SET email = NULL WHERE id = $1`, split.ID)
	require.NoError(t, err)

	families := count(t, ts, `SELECT COUNT(*) FROM login_families WHERE user_id = $1`, legacy.ID)
	requireTicketOnly(t, ts, ts.ProofLogin(t, legacy.Username, legacy.Password, ""), legacy.ID, families)
	require.Equal(t, credential.String(), ts.SignInSettings(t, strings.ToUpper(split.Username)).Descriptor)
	require.Equal(t, http.StatusOK, ts.ProofLogin(t, split.Username, "wrong", credential.Auth).Code)
	unknown := ts.SignInSettings(t, "nobodyhere").Descriptor
	require.Equal(t, unknown, ts.SignInSettings(t, "NobodyHere").Descriptor)

	clearLoginLimits(t, ts)
	for _, name := range []string{legacy.Username, legacy.Email} {
		require.Equal(t, http.StatusUnauthorized, ts.ProofLogin(t, name, "wrong", "").Code)
	}
	require.Equal(t, "2", ts.Redis.Get(t.Context(), "login_attempts:"+auth.CanonicalUserLockoutKey(legacy.ID)).Val())

	// The proof covers the text as sent, and the nonce belongs to one name.
	clearLoginLimits(t, ts)
	s := ts.SignInSettings(t, legacy.Username)
	body := testhelpers.ProofLoginBody(legacy.Email, credential.Auth, s.LegacyProof(t, legacy.Email, legacy.Password), s.Nonce)
	require.Equal(t, http.StatusUnauthorized, ts.DoRequest(http.MethodPost, pathAuthLogin, body, nil).Code)

	// The field that newer apps use.
	s = ts.SignInSettings(t, legacy.Username)
	body = testhelpers.ProofLoginBody("", credential.Auth, s.LegacyProof(t, legacy.Username, legacy.Password), s.Nonce)
	delete(body, "email")
	body["identifier"] = legacy.Username
	requireTicketOnly(t, ts, ts.DoRequest(http.MethodPost, pathAuthLogin, body, nil), legacy.ID, families)

	// A blank field does not count, for the lookup or for the proof.
	s = ts.SignInSettings(t, legacy.Username)
	body = testhelpers.ProofLoginBody(legacy.Username, credential.Auth, s.LegacyProof(t, legacy.Username, legacy.Password), s.Nonce)
	body["identifier"] = " "
	requireTicketOnly(t, ts, ts.DoRequest(http.MethodPost, pathAuthLogin, body, nil), legacy.ID, families)
}

// A signed-in legacy account proves its password over the name that it signs in
// with: the username when it has no email address or the server takes none.
func TestLegacyProofNameWithoutEmail(t *testing.T) {
	t.Setenv("INSTANCE_TYPE", config.InstanceTypeSelfHosted)
	ticket := func(t *testing.T, ts *testhelpers.TestServer, user testhelpers.TestUser, name string) int {
		clearLoginLimits(t, ts)
		// The proof of a refused name still gets a nonce that is its own.
		s := ts.SignInSettings(t, user.Username)
		return ts.DoRequest(http.MethodPost, "/api/v1/users/me/credential-upgrade/ticket", map[string]any{
			"legacy_proof": s.LegacyProof(t, name, user.Password), "nonce": base64.StdEncoding.EncodeToString(s.Nonce),
		}, testhelpers.AuthHeaders(user.AccessToken)).Code
	}
	t.Run("no address", func(t *testing.T) {
		ts := setupTS(t)
		user := ts.CreateTestUser(t, "nomail")
		_, err := ts.DB.Exec(`UPDATE users SET email = NULL WHERE id = $1`, user.ID)
		require.NoError(t, err)
		families := count(t, ts, `SELECT COUNT(*) FROM login_families WHERE user_id = $1`, user.ID)
		requireTicketOnly(t, ts, ts.ProofLogin(t, user.Username, user.Password, ""), user.ID, families)
		require.Equal(t, http.StatusOK, ticket(t, ts, user, user.Username))
	})
	t.Run("no address on this server", func(t *testing.T) {
		t.Setenv("EMAIL_POLICY", config.EmailPolicyDisabled)
		ts := setupTS(t)
		user := ts.CreateTestUser(t, "mailoff")
		require.Equal(t, http.StatusForbidden, ticket(t, ts, user, user.Email))
		require.Equal(t, http.StatusOK, ticket(t, ts, user, user.Username))
	})
}

// A passkey stands in for the second factor only. It turns no legacy proof into
// a session, and rescues no wrong value.
func TestProofLoginWithAPasskey(t *testing.T) {
	ts := setupTS(t)
	legacy, split := ts.CreateTestUser(t, "keylegacy"), ts.CreateTestUser(t, "keysplit")
	credential := ts.NewSplitCredential(t, 1)
	ts.SplitAccount(t, split.ID, credential)
	for _, u := range []testhelpers.TestUser{legacy, split} {
		_, err := ts.DB.Exec(`UPDATE users SET mfa_enabled = TRUE, mfa_methods = '{totp}' WHERE id = $1`, u.ID)
		require.NoError(t, err)
	}
	passkey := func(u testhelpers.TestUser) string {
		var epoch string
		require.NoError(t, ts.DB.QueryRow(`SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1`, u.ID).Scan(&epoch))
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"jti": uuid.NewString(), "user_id": u.ID, "purpose": "passkey_login", "cred_epoch": epoch, "exp": time.Now().Add(time.Minute).Unix(),
		}).SignedString([]byte(testhelpers.TestJWTSecret))
		require.NoError(t, err)
		return token
	}
	login := func(u testhelpers.TestUser, authText, token string) *httptest.ResponseRecorder {
		clearLoginLimits(t, ts)
		s := ts.SignInSettings(t, u.Email)
		body := testhelpers.ProofLoginBody(u.Email, authText, s.LegacyProof(t, u.Email, u.Password), s.Nonce)
		body["passkey_token"] = token
		return ts.DoRequest(http.MethodPost, pathAuthLogin, body, nil)
	}

	families := count(t, ts, `SELECT COUNT(*) FROM login_families WHERE user_id = $1`, legacy.ID)
	random, token := ts.NewSplitCredential(t, 1).Auth, passkey(legacy)
	requireTicketOnly(t, ts, login(legacy, random, token), legacy.ID, families)
	again := login(legacy, random, token)
	require.Contains(t, again.Body.String(), "mfa_required", "a passkey token works once")
	require.NotContains(t, again.Body.String(), "credential_upgrade")

	require.Equal(t, http.StatusUnauthorized, login(split, random, passkey(split)).Code)
	w := login(split, credential.Auth, passkey(split))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"access_token"`)
}

// Guesses sent at the same moment get the same answers, and cost the same,
// whether the address has an account or not.
func TestSignInBurstsAreAlike(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "burstknown")
	burst := func(t *testing.T, email string) (answers map[int]int, checks int32) {
		clearLoginLimits(t, ts)
		work := auth.CountArgon2(t)
		codes := make([]int, 8)
		var wg sync.WaitGroup
		for i := range codes {
			wg.Go(func() {
				codes[i] = ts.DoRequest(http.MethodPost, pathAuthLogin, map[string]any{"email": email, "password": "wrong"}, nil).Code
			})
		}
		wg.Wait()
		answers = map[int]int{}
		for _, code := range codes {
			answers[code]++
		}
		return answers, work.Load()
	}
	var known, unknown map[int]int
	var knownChecks, unknownChecks int32
	t.Run("known", func(t *testing.T) { known, knownChecks = burst(t, user.Email) })
	t.Run("unknown", func(t *testing.T) { unknown, unknownChecks = burst(t, "nobody@test.concord.chat") })
	require.Equal(t, known, unknown)
	require.Equal(t, knownChecks, unknownChecks)
	require.EqualValues(t, 5, knownChecks, "the limit holds for a burst")
}

// Every refused sign-in gives the same answer for the same work.
func TestProofLoginRefusalsAreAlike(t *testing.T) {
	ts := setupTS(t)
	legacy, split := ts.CreateTestUser(t, "reflegacy"), ts.CreateTestUser(t, "refsplit")
	weak := ts.CreateTestUser(t, "refweak")
	credential := ts.NewSplitCredential(t, 1)
	ts.SplitAccount(t, split.ID, credential)
	params := &auth.Argon2Params{Memory: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}
	weakHash, err := auth.HashPasswordWithParams(weak.Password, params)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE users SET password_hash = $2 WHERE id = $1`, weak.ID, weakHash)
	require.NoError(t, err)

	proofs := func(email, password, authText string) func(t *testing.T) map[string]any {
		return func(t *testing.T) map[string]any {
			s := ts.SignInSettings(t, email)
			return testhelpers.ProofLoginBody(email, authText, s.LegacyProof(t, email, password), s.Nonce)
		}
	}
	random := ts.NewSplitCredential(t, 1).Auth
	var answer string
	for _, tc := range []struct {
		name string
		body func(t *testing.T) map[string]any
	}{
		{"wrong legacy proof", proofs(legacy.Email, "wrong", random)},
		{"auth for a legacy account", proofs(legacy.Email, "wrong", credential.Auth)},
		{"wrong auth", proofs(split.Email, "wrong", random)},
		{"right password of a split account's past", proofs(split.Email, split.Password, random)},
		{"password as auth", proofs(split.Email, split.Password, split.Password)},
		{"unknown account", proofs("nobody@test.concord.chat", "wrong", random)},
		{"another Argon2id setting", proofs(weak.Email, weak.Password, random)},
		{"password form, unknown account", func(*testing.T) map[string]any {
			return map[string]any{"email": "nobody@test.concord.chat", "password": "wrong"}
		}},
		{"password form, wrong password", func(*testing.T) map[string]any {
			return map[string]any{"email": legacy.Email, "password": "wrong"}
		}},
		{"password form, split account", func(*testing.T) map[string]any {
			return map[string]any{"email": split.Email, "password": split.Password}
		}},
		{"used nonce", func(t *testing.T) map[string]any {
			body := proofs(legacy.Email, legacy.Password, random)(t)
			require.Equal(t, http.StatusOK, ts.DoRequest(http.MethodPost, pathAuthLogin, body, nil).Code)
			return body
		}},
		{"used nonce, split account", func(t *testing.T) map[string]any {
			body := proofs(split.Email, "wrong", credential.Auth)(t)
			require.Equal(t, http.StatusOK, ts.DoRequest(http.MethodPost, pathAuthLogin, body, nil).Code)
			return body
		}},
		{"nonce of another address", func(t *testing.T) map[string]any {
			s := ts.SignInSettings(t, legacy.Email)
			s.Nonce = ts.SignInSettings(t, split.Email).Nonce
			return testhelpers.ProofLoginBody(legacy.Email, random, s.LegacyProof(t, legacy.Email, legacy.Password), s.Nonce)
		}},
		{"a made-up nonce", func(t *testing.T) map[string]any {
			s := ts.SignInSettings(t, legacy.Email)
			s.Nonce[0] ^= 1
			return testhelpers.ProofLoginBody(legacy.Email, random, s.LegacyProof(t, legacy.Email, legacy.Password), s.Nonce)
		}},
		{"an expired nonce", func(t *testing.T) map[string]any {
			body := proofs(legacy.Email, legacy.Password, random)(t)
			keys, err := ts.Redis.Keys(t.Context(), "login_nonce:*").Result()
			require.NoError(t, err)
			require.NotEmpty(t, keys)
			require.LessOrEqual(t, ts.Redis.TTL(t.Context(), keys[0]).Val(), 5*time.Minute)
			require.NoError(t, ts.Redis.Del(t.Context(), keys...).Err())
			return body
		}},
		{"a malformed nonce and proof", func(*testing.T) map[string]any {
			return map[string]any{"email": legacy.Email, "auth": "x", "legacy_proof": "!", "nonce": "!"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearLoginLimits(t, ts)
			body := tc.body(t)
			clearLoginLimits(t, ts)
			work := auth.CountArgon2(t)
			w := ts.DoRequest(http.MethodPost, pathAuthLogin, body, nil)
			require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
			if answer == "" {
				answer = w.Body.String()
			}
			require.Equal(t, answer, w.Body.String())
			require.EqualValues(t, 1, work.Load(), "Argon2id computations")
			keys := ts.Redis.Keys(t.Context(), "login_attempts:*").Val()
			require.Len(t, keys, 1)
			require.Equal(t, "1", ts.Redis.Get(t.Context(), keys[0]).Val())
		})
	}
}

func TestProofLoginRefusesMixedForms(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "mixedforms")
	s := ts.SignInSettings(t, user.Email)
	full := testhelpers.ProofLoginBody(user.Email, ts.NewSplitCredential(t, 1).Auth, s.LegacyProof(t, user.Email, user.Password), s.Nonce)
	bodies := map[string]map[string]any{"nothing": {"email": user.Email}}
	for _, field := range []string{"auth", "legacy_proof", "nonce"} {
		partial, mixed := maps.Clone(full), map[string]any{"email": user.Email, "password": user.Password, field: full[field]}
		delete(partial, field)
		bodies["no "+field], bodies["password with "+field] = partial, mixed
	}
	both := maps.Clone(full)
	both["password"] = user.Password // pragma: allowlist secret
	bodies["both forms"] = both
	for name, body := range bodies {
		clearLoginLimits(t, ts)
		w := ts.DoRequest(http.MethodPost, pathAuthLogin, body, nil)
		require.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", name, w.Body.String())
	}
	require.Equal(t, http.StatusOK, ts.DoRequest(http.MethodPost, pathAuthLogin, full, nil).Code, "a refused form spends nothing")
}

func TestOneNonceServesOneSignIn(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "nonceraces")
	s := ts.SignInSettings(t, user.Email)
	body := testhelpers.ProofLoginBody(user.Email, ts.NewSplitCredential(t, 1).Auth, s.LegacyProof(t, user.Email, user.Password), s.Nonce)
	codes := make([]int, 4) // under the lockout limit, so only the nonce refuses
	var wg sync.WaitGroup
	for i := range codes {
		wg.Go(func() { codes[i] = ts.DoRequest(http.MethodPost, pathAuthLogin, body, nil).Code })
	}
	wg.Wait()
	slices.Sort(codes)
	require.Equal(t, []int{200, 401, 401, 401}, codes)
	require.Equal(t, 1, count(t, ts, `SELECT COUNT(*) FROM credential_upgrade_tickets WHERE user_id = $1`, user.ID))
}

// An account that may not sign in with a password learns so only after a right
// proof, and gets no ticket.
func TestProofLoginSSOOnlyAndDisabled(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "proofsso")
	_, err := ts.DB.Exec(`INSERT INTO user_sso_identities (id, user_id, provider, provider_user_id, provider_email) VALUES ($1, $2, 'google', 'proofsso', $3)`,
		uuid.NewString(), user.ID, user.Email)
	require.NoError(t, err)
	_, err = ts.DB.Exec(`UPDATE users SET password_login_disabled = TRUE WHERE id = $1`, user.ID)
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, ts.ProofLogin(t, user.Email, "wrong", "").Code)
	w := ts.ProofLogin(t, user.Email, user.Password, "")
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "account_uses_sso")

	_, err = ts.DB.Exec(`UPDATE users SET password_login_disabled = FALSE, disabled = TRUE WHERE id = $1`, user.ID)
	require.NoError(t, err)
	w = ts.ProofLogin(t, user.Email, user.Password, "")
	require.Equal(t, http.StatusForbidden, w.Code)
	require.JSONEq(t, `{"error_code":"account_disabled"}`, w.Body.String())
	require.Zero(t, count(t, ts, `SELECT COUNT(*) FROM credential_upgrade_tickets WHERE user_id = $1`, user.ID))
}

// A sign-up made with a descriptor becomes a split account that signs in with
// its auth text, and only that text or its successor may repeat the sign-up.
func TestSplitRegistration(t *testing.T) {
	ts := setupTS(t)
	split := func(c testhelpers.SplitCredential, pendingAuth string) map[string]any {
		body := map[string]any{}
		for k, v := range registerPayload() {
			body[k] = v
		}
		body["password"], body["credential_descriptor"] = c.Auth, c.String()
		body["key_derivation_alg"], body["key_derivation_salt"] = splitcredential.Protocol, base64.StdEncoding.EncodeToString(c.Salt[:])
		if pendingAuth != "" {
			body["pending_auth"] = pendingAuth
		}
		return body
	}
	first, next := ts.NewSplitCredential(t, 1), ts.NewSplitCredential(t, 1)
	register := func(body map[string]any) *httptest.ResponseRecorder {
		clearLoginLimits(t, ts)
		return ts.DoRequest(http.MethodPost, pathRegister, body, nil)
	}
	with := func(key string, value any) map[string]any {
		body := split(first, "")
		body[key] = value
		return body
	}
	foreign := first
	foreign.Realm = uuid.NewString()
	for name, body := range map[string]map[string]any{
		"another server":       split(foreign, ""),
		"a later generation":   split(ts.NewSplitCredential(t, 2), ""),
		"a password":           with("password", testhelpers.TestAuthPlaintext),
		"another derivation":   with("key_derivation_alg", splitcredential.LegacyAlg),
		"another salt":         with("key_derivation_salt", base64.StdEncoding.EncodeToString(make([]byte, 16))),
		"no descriptor at all": with("credential_descriptor", ""),
	} {
		w := register(body)
		require.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", name, w.Body.String())
	}

	w := register(split(first, ""))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	refused := map[string]map[string]any{
		"no proof of the pending sign-up": split(next, ""),
		"a wrong proof":                   split(next, next.Auth),
	}
	legacy := map[string]any{}
	for k, v := range registerPayload() {
		legacy[k] = v
	}
	refused["a legacy sign-up over a split one"] = legacy
	for name, body := range refused {
		w := register(body)
		require.Equal(t, http.StatusConflict, w.Code, "%s: %s", name, w.Body.String())
	}
	w = register(split(next, first.Auth))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var pending struct {
		ID string `json:"pending_id"`
	}
	testhelpers.ParseJSON(t, w, &pending)
	email, _ := legacy["email"].(string)
	require.Equal(t, next.String(), ts.SignInSettings(t, email).Descriptor)

	w = ts.DoRequest(http.MethodPost, "/api/v1/auth/register/confirm",
		map[string]any{"pending_id": pending.ID, "code": testhelpers.FetchVerificationCode(t, ts, pending.ID)}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var protocol, descriptor, alg string
	require.NoError(t, ts.DB.QueryRow(`SELECT u.credential_protocol, u.credential_descriptor, k.key_derivation_alg
		FROM users u JOIN user_keys k ON k.user_id = u.id WHERE u.email = $1`, email).Scan(&protocol, &descriptor, &alg))
	require.Equal(t, []string{splitcredential.Protocol, next.String(), splitcredential.Protocol}, []string{protocol, descriptor, alg})
	clearLoginLimits(t, ts)
	w = ts.ProofLogin(t, email, "wrong", next.Auth)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "access_token")
}

func TestSplitSignUpDoesNotReplaceALegacyOne(t *testing.T) {
	ts := setupTS(t)
	legacy := registerPayload()
	require.Equal(t, http.StatusCreated, ts.DoRequest(http.MethodPost, pathRegister, legacy, nil).Code)
	c := ts.NewSplitCredential(t, 1)
	body := map[string]any{}
	for k, v := range legacy {
		body[k] = v
	}
	body["pending_auth"] = body["password"]
	body["password"], body["credential_descriptor"] = c.Auth, c.String()
	body["key_derivation_alg"], body["key_derivation_salt"] = splitcredential.Protocol, base64.StdEncoding.EncodeToString(c.Salt[:])
	w := ts.DoRequest(http.MethodPost, pathRegister, body, nil)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
}

func TestOldUpgradeTicketsAreDeleted(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "oldtickets")
	insert := `INSERT INTO credential_upgrade_tickets (ticket_digest, user_id, account_key_generation, expires_at)
		VALUES (sha256($1::text::bytea), $2, 1, NOW() - $3::interval)`
	for name, age := range map[string]string{"old": "25 hours", "recent": "23 hours"} {
		_, err := ts.DB.Exec(insert, name, user.ID, age)
		require.NoError(t, err)
	}
	require.NoError(t, auth.NewPendingRepo(ts.DB).DeleteExpiredTickets(t.Context()))
	require.Equal(t, 1, count(t, ts, `SELECT COUNT(*) FROM credential_upgrade_tickets WHERE user_id = $1`, user.ID))
	require.Equal(t, 1, count(t, ts, `SELECT COUNT(*) FROM credential_upgrade_tickets WHERE ticket_digest = sha256('recent'::bytea)`))
}

// The other answers of this route are tested in internal/users.
func TestSignedInUpgradeTicketProof(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	u := testhelpers.NewUpgrader(t, ts, "signedinproof")
	ask := func(password, nonce string) *httptest.ResponseRecorder {
		s := ts.SignInSettings(t, u.Email)
		if nonce == "" {
			nonce = base64.StdEncoding.EncodeToString(s.Nonce)
		}
		return ts.DoRequest(http.MethodPost, testhelpers.PathUpgradeTicket,
			map[string]any{"legacy_proof": s.LegacyProof(t, u.Email, password), "nonce": nonce}, testhelpers.AuthHeaders(u.AccessToken))
	}
	w := ask("wrong", "")
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	w = ask(u.Password, "not a nonce")
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	w = ask(u.Password, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	testhelpers.ReadUpgradeOffer(t, w.Body.Bytes())

	ts.SplitAccount(t, u.ID, ts.NewSplitCredential(t, 1))
	w = ask(u.Password, "")
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
}

// A failure of the server is a 500, never a refusal and never a session.
func TestProofSignInWithoutATable(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	u := testhelpers.NewUpgrader(t, ts, "notable")
	settings := func() int {
		return ts.DoRequest(http.MethodPost, pathSettings, map[string]any{"identifier": u.Email}, nil).Code
	}
	for _, table := range []string{"server_identity", "pending_registrations", "credential_upgrade_tickets"} {
		t.Run(table, func(t *testing.T) {
			clearLoginLimits(t, ts)
			s := ts.SignInSettings(t, u.Email)
			proof := s.LegacyProof(t, u.Email, u.Password)
			ticket := map[string]any{"legacy_proof": proof, "nonce": base64.StdEncoding.EncodeToString(ts.SignInSettings(t, u.Email).Nonce)}
			defer testhelpers.HideTable(t, ts.DB, table)()
			if table == "credential_upgrade_tickets" {
				require.Equal(t, http.StatusOK, settings())
			} else {
				require.Equal(t, http.StatusInternalServerError, settings())
			}
			if table == "pending_registrations" {
				return // The sign-in does not read it.
			}
			authText := strings.Repeat("A", 43)
			w := ts.DoRequest(http.MethodPost, "/api/v1/auth/login", testhelpers.ProofLoginBody(u.Email, authText, proof, s.Nonce), nil)
			require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
			require.Empty(t, w.Result().Cookies())
			if table == "server_identity" {
				w = ts.DoRequest(http.MethodPost, testhelpers.PathUpgradeTicket, ticket, testhelpers.AuthHeaders(u.AccessToken))
				require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
			}
		})
	}
}

func TestProofSignInRefusesUnusableInput(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	w := ts.DoRequest(http.MethodPost, pathSettings, []string{"not an object"}, nil)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	u := ts.CreateTestUser(t, "unusable")
	signIn := func(name string, s testhelpers.SignInSettings) *httptest.ResponseRecorder {
		proof := s.LegacyProof(t, name, u.Password)
		return ts.DoRequest(http.MethodPost, "/api/v1/auth/login", testhelpers.ProofLoginBody(name, strings.Repeat("A", 43), proof, s.Nonce), nil)
	}
	w = signIn(strings.Repeat("a", 250)+"@example.com", ts.SignInSettings(t, u.Email))
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	// An account without a public key cannot upgrade, so its proof gives nothing.
	_, err := ts.DB.Exec(`DELETE FROM public_keys WHERE user_id = $1`, u.ID)
	require.NoError(t, err)
	w = signIn(u.Email, ts.SignInSettings(t, u.Email))
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "credential_upgrade\"")
}
