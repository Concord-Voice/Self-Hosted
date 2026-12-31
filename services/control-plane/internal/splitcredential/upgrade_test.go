package splitcredential_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"maps"
	"net/http"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
)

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
			ts.ClearRateLimits(t)
			u := testhelpers.NewUpgrader(t, ts, name)
			require.NoError(t, spoil(u.ID))
			requireUnusableKey(t, ts, u)
		})
	}
}

func requireUnusableKey(t *testing.T, ts *testhelpers.TestServer, u testhelpers.Upgrader) {
	t.Helper()
	w := ts.ProofLogin(t, u.Email, u.Password, "")
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"account_key_unusable"`)
	s := ts.SignInSettings(t, u.Email)
	w = ts.DoRequest(http.MethodPost, testhelpers.PathUpgradeTicket, map[string]any{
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
	for name, prepare := range map[string]func(t *testing.T, u testhelpers.Upgrader) (send func() int, password string){
		"password change": func(_ *testing.T, u testhelpers.Upgrader) (func() int, string) {
			return func() int {
				return ts.DoRequest(http.MethodPost, "/api/v1/users/me/password", map[string]any{
					"current_password": u.Password, "new_password": rawNewPassword, // pragma: allowlist secret
					"wrapped_private_key": wrapped, "key_derivation_salt": legacySalt, "key_derivation_alg": splitcredential.LegacyAlg,
				}, testhelpers.AuthHeaders(u.AccessToken)).Code
			}, rawNewPassword
		},
		"password recovery": func(t *testing.T, u testhelpers.Upgrader) (func() int, string) {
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
				ts.ClearRateLimits(t)
				u := testhelpers.NewUpgrader(t, ts, "race"+uuid.NewString()[:8])
				c := ts.NewSplitCredential(t, 1)
				body := testhelpers.UpgradeBody(t, u.Key, u.Offer(t), c, nil)
				send, password := prepare(t, u)
				var other, upgrade int
				var wg sync.WaitGroup
				wg.Go(func() { other = send() })
				wg.Go(func() { upgrade = ts.DoRequest(http.MethodPost, testhelpers.PathUpgrade, body, nil).Code })
				wg.Wait()
				t.Logf("upgrade %d, other %d", upgrade, other)
				require.Less(t, upgrade, http.StatusInternalServerError)
				require.Less(t, other, http.StatusInternalServerError)
				require.NotEqual(t, upgrade == http.StatusOK, other == http.StatusOK)
				if upgrade == http.StatusOK {
					password = c.Auth // pragma: allowlist secret
				}
				require.True(t, ts.PasswordMatches(t, u.ID, password))
			}
		})
	}
}

// A refresh in flight must not leave a session behind the upgrade.
func TestUpgradeAgainstARefresh(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	for range 4 {
		ts.ClearRateLimits(t)
		u := testhelpers.NewUpgrader(t, ts, "refresh"+uuid.NewString()[:8])
		w := ts.DoRequest(http.MethodPost, "/api/v1/auth/login", map[string]any{"email": u.Email, "password": u.Password}, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		headers := http.Header{}
		for _, cookie := range w.Result().Cookies() {
			headers.Add("Cookie", cookie.Name+"="+cookie.Value)
		}
		require.NotEmpty(t, headers)
		body := testhelpers.UpgradeBody(t, u.Key, u.Offer(t), ts.NewSplitCredential(t, 1), nil)
		var refresh, upgrade int
		var wg sync.WaitGroup
		wg.Go(func() { refresh = ts.DoRequest(http.MethodPost, "/api/v1/auth/refresh", nil, headers).Code })
		wg.Go(func() { upgrade = ts.DoRequest(http.MethodPost, testhelpers.PathUpgrade, body, nil).Code })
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
			ts.ClearRateLimits(t)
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
			require.Equal(t, c.String(), ts.CredentialState(t, user.ID).Descriptor)
			require.True(t, ts.PasswordMatches(t, user.ID, c.Auth))
		})
	}
}
