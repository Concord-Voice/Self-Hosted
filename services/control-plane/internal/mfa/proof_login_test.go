package mfa_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
)

// A sign-in by legacy proof answers with an upgrade ticket after MFA, and with
// the challenge alone before it, whichever method answers the challenge.
func TestProofLoginMFAGivesOnlyATicket(t *testing.T) {
	ts, user, seed := pairedAccount(t)
	enabledKey := fmt.Sprintf(redisEmailSMSEnabled, user.ID)
	_, err := ts.DB.Exec(`DELETE FROM refresh_tokens WHERE user_id = $1`, user.ID)
	require.NoError(t, err)
	count := func(query string) (n int) {
		require.NoError(t, ts.DB.QueryRow(query, user.ID).Scan(&n))
		return n
	}
	families := func() int { return count(`SELECT COUNT(*) FROM login_families WHERE user_id = $1`) }
	tickets := func() int { return count(`SELECT COUNT(*) FROM credential_upgrade_tickets WHERE user_id = $1`) }
	before := families()

	// challenge signs in by proof; the answer must hold no ticket and no key.
	challenge := func(t *testing.T) deliveryChallenge {
		t.Helper()
		require.NoError(t, redistest.Reset(t.Context(), ts.Redis))
		require.NoError(t, ts.Redis.Set(t.Context(), enabledKey, "1", 0).Err())
		_, err := ts.DB.Exec(`DELETE FROM credential_upgrade_tickets WHERE user_id = $1`, user.ID)
		require.NoError(t, err)
		w := ts.ProofLogin(t, user.Email, testPassword, "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		for _, secret := range []string{"credential_upgrade", "wrapped_private_key", "access_token", "public_key"} { // pragma: allowlist secret
			require.NotContains(t, w.Body.String(), `"`+secret)
		}
		require.Zero(t, tickets())
		var ch deliveryChallenge
		testhelpers.ParseJSON(t, w, &ch)
		require.NotEmpty(t, ch.Token)
		return ch
	}
	verify := func(t *testing.T, ch deliveryChallenge, method, code string, want int) map[string]json.RawMessage {
		t.Helper()
		w := ts.DoRequest(http.MethodPost, urlMFAVerify, map[string]any{"mfa_challenge_token": ch.Token, "method": method, "code": code}, nil)
		require.Equal(t, want, w.Code, w.Body.String())
		var body map[string]json.RawMessage
		testhelpers.ParseJSON(t, w, &body)
		return body
	}
	ticketOnly := func(t *testing.T, body map[string]json.RawMessage) {
		t.Helper()
		require.Len(t, body, 1)
		require.Contains(t, body, "credential_upgrade")
		require.Equal(t, 1, tickets())
		require.Equal(t, before, families())
		require.Zero(t, count(`SELECT COUNT(*) FROM refresh_tokens WHERE user_id = $1`))
	}
	send := func(t *testing.T, ch deliveryChallenge) {
		t.Helper()
		w := ts.DoRequest(http.MethodPost, "/api/v1/auth/mfa/phone/send", map[string]any{"mfa_challenge_token": ch.Token, "route": "text"}, nil)
		require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	}
	nextTOTP := func(t *testing.T) string {
		t.Helper()
		_, err := ts.DB.Exec(`UPDATE user_mfa_totp SET last_used_step = 0 WHERE user_id = $1`, user.ID)
		require.NoError(t, err)
		code, err := totp.GenerateCode(seed, time.Now())
		require.NoError(t, err)
		return code
	}

	t.Run("totp", func(t *testing.T) {
		ch := challenge(t)
		verify(t, ch, "totp", "000000", http.StatusForbidden)
		require.Zero(t, tickets())
		ticketOnly(t, verify(t, ch, "totp", nextTOTP(t), http.StatusOK))
	})
	t.Run("email", func(t *testing.T) {
		ch := challenge(t)
		seedPairedEmailCode(t, ts, ch.Token)
		ticketOnly(t, verify(t, ch, "email", "123456", http.StatusOK))
	})
	t.Run("phone", func(t *testing.T) {
		ch := challenge(t)
		send(t, ch)
		ticketOnly(t, verify(t, ch, "sms", "654321", http.StatusOK))
	})
	t.Run("email and phone", func(t *testing.T) {
		_, err := ts.DB.Exec(`UPDATE users SET email_phone_hardened=TRUE, email_phone_revision=1, recovery_hardened=TRUE WHERE id=$1`, user.ID)
		require.NoError(t, err)
		ch := challenge(t)
		seedPairedEmailCode(t, ts, ch.Token)
		require.JSONEq(t, `"sms"`, string(verify(t, ch, "email_phone", "123456", http.StatusOK)["next_method"]))
		require.Zero(t, tickets(), "one of two factors gives nothing")
		send(t, ch)
		ticketOnly(t, verify(t, ch, "sms", "654321", http.StatusOK))
	})
	t.Run("password reset during the challenge", func(t *testing.T) {
		ch := challenge(t)
		_, err := ts.DB.Exec(`UPDATE users SET credential_epoch = gen_random_uuid()::text WHERE id = $1`, user.ID)
		require.NoError(t, err)
		verify(t, ch, "totp", nextTOTP(t), http.StatusUnauthorized)
		require.Zero(t, tickets())
	})
}

// The signed-in ticket route asks for the second factor after the proof.
func TestSignedInUpgradeTicketNeedsMFA(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "ticketmfa")
	seed, _ := enrollTOTP(t, ts, user)
	ask := func(mfaCode string) (int, string) {
		s := ts.SignInSettings(t, user.Email)
		w := ts.DoRequest(http.MethodPost, "/api/v1/users/me/credential-upgrade/ticket", map[string]any{
			"legacy_proof": s.LegacyProof(t, user.Email, testPassword),
			"nonce":        base64.StdEncoding.EncodeToString(s.Nonce), "mfa_code": mfaCode,
		}, testhelpers.AuthHeaders(user.AccessToken))
		return w.Code, w.Body.String()
	}
	for mfaCode, answer := range map[string]string{"": "mfa_required", "000000": "Invalid MFA code"} {
		status, body := ask(mfaCode)
		require.Equal(t, http.StatusForbidden, status, body)
		require.Contains(t, body, answer)
		require.NotContains(t, body, "credential_upgrade")
	}
	var tickets int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM credential_upgrade_tickets WHERE user_id = $1`, user.ID).Scan(&tickets))
	require.Zero(t, tickets)
	code, err := totp.GenerateCode(seed, time.Now())
	require.NoError(t, err)
	status, body := ask(code)
	require.Equal(t, http.StatusOK, status, body)
	require.Contains(t, body, `"credential_upgrade"`)
}

func TestProofLoginBackupCode(t *testing.T) {
	ts := testhelpers.SetupTestServer(t)
	user := ts.CreateTestUser(t, "proofbackup")
	_, codes := enrollTOTP(t, ts, user)
	w := ts.ProofLogin(t, user.Email, testPassword, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var ch deliveryChallenge
	testhelpers.ParseJSON(t, w, &ch)
	w = ts.DoRequest(http.MethodPost, urlMFAVerify, map[string]any{"mfa_challenge_token": ch.Token, "method": "backup_code", "code": codes[0]}, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"credential_upgrade"`)
	require.NotContains(t, w.Body.String(), `"access_token"`)
}
