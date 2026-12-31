package users_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/stepup"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
)

const (
	knownChallengeCode = "135790"
	maxSweepStatements = 300
)

func setKnownCode(t *testing.T, db *sql.DB, challengeID string) {
	t.Helper()
	sum := sha256.Sum256([]byte(knownChallengeCode))
	_, err := db.Exec(`UPDATE account_change_challenges SET code_hash = $1 WHERE id = $2`, sum[:], challengeID)
	require.NoError(t, err)
}

// sendForgotCode opens a forgot-password challenge and gives it a known code.
func (f *hardenedFixture) sendForgotCode(t *testing.T, user testhelpers.TestUser) string {
	t.Helper()
	w := f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, user)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var sent struct {
		ChallengeID string `json:"challenge_id"`
	}
	testhelpers.ParseJSON(t, w, &sent)
	setKnownCode(t, f.ts.DB, sent.ChallengeID)
	return sent.ChallengeID
}

// openPasswordChallenge sends body from a device that is not trusted yet and
// returns the challenge it is answered with, its code set to a known one.
func (f *hardenedFixture) openPasswordChallenge(t *testing.T, body map[string]interface{}, user testhelpers.TestUser) (id string, resp map[string]interface{}) {
	t.Helper()
	w := f.doJSON(t, http.MethodPost, urlUsersMePassword, body, user)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	testhelpers.ParseJSON(t, w, &resp)
	require.Equal(t, "secondary_mfa_required", resp["code"], w.Body.String())
	id, _ = resp["secondary_challenge_id"].(string)
	require.NotEmpty(t, id)
	setKnownCode(t, f.ts.DB, id)
	return id, resp
}

func standardChangeBody(user testhelpers.TestUser) map[string]interface{} {
	_, wrapped, salt := testhelpers.E2EETestKeys()
	return map[string]interface{}{
		keyCurrentPassword:   user.Password,
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
	}
}

func forgotChangeBody(challengeID string, reset bool) map[string]interface{} {
	pubKey, wrapped, salt := testhelpers.E2EETestKeys()
	body := map[string]interface{}{
		keyNewPassword:       hardenedNewPassword,
		keyWrappedPrivateKey: wrapped,
		keyKeyDerivationSalt: salt,
		"forgot_password":    true,
		"supplemental_mfa": map[string]interface{}{
			"method": "email_code", "challenge_id": challengeID, "code": knownChallengeCode,
		},
	}
	if reset {
		body["e2ee_reset"], body["acknowledge_data_loss"], body["public_key"] = true, true, pubKey
	}
	return body
}

// Fails every database statement the handler sends in turn. Whichever one
// fails, the password change must either be complete or not have happened, and
// the answer must say which.
func TestPasswordChangeHardenedEveryDatabaseFaultFailsClosed(t *testing.T) {
	ts := setupTS(t)
	hook, hooked := stmthook.Open(t)
	f := hardenedFixtureOn(t, ts, hooked)

	riskyUser := func(t *testing.T) testhelpers.TestUser {
		user := securityUser(t, ts, "faults"+uuid.NewString()[:8])
		makeDeviceRisky(t, ts.DB, user.ID)
		seedMaturedBackupEmail(t, ts.DB, user.ID, "faults-"+user.ID+"@example.test")
		return user
	}
	plainUser := func(t *testing.T) testhelpers.TestUser {
		return securityUser(t, ts, "faults"+uuid.NewString()[:8])
	}
	flows := []struct {
		name    string
		newUser func(*testing.T) testhelpers.TestUser
		body    func(*testing.T, testhelpers.TestUser) map[string]interface{}
		want    int
	}{
		{"challenge a new device", riskyUser, func(_ *testing.T, u testhelpers.TestUser) map[string]interface{} {
			return standardChangeBody(u)
		}, http.StatusForbidden},
		{"answer the challenge", riskyUser, func(t *testing.T, u testhelpers.TestUser) map[string]interface{} {
			body := standardChangeBody(u)
			id, _ := f.openPasswordChallenge(t, body, u)
			body["secondary_challenge_id"] = id
			body["secondary_mfa"] = map[string]interface{}{"method": "backup_email", "code": knownChallengeCode}
			return body
		}, http.StatusOK},
		{"forgotten password", plainUser, func(t *testing.T, u testhelpers.TestUser) map[string]interface{} {
			return forgotChangeBody(f.sendForgotCode(t, u), false)
		}, http.StatusOK},
		{"forgotten password with new keys", plainUser, func(t *testing.T, u testhelpers.TestUser) map[string]interface{} {
			return forgotChangeBody(f.sendForgotCode(t, u), true)
		}, http.StatusOK},
	}
	for _, flow := range flows {
		// attempt sends one request with arm applied, and checks the invariant.
		// It keeps the user until a change really happened.
		var user testhelpers.TestUser
		attempt := func(t *testing.T, arm func()) *httptest.ResponseRecorder {
			require.NoError(t, redistest.Reset(t.Context(), ts.Redis))
			if user.ID == "" {
				user = flow.newUser(t)
			}
			body := flow.body(t, user)
			before := readCredentialEpoch(t, ts.DB, user.ID)
			arm()
			w := f.doJSON(t, http.MethodPost, urlUsersMePassword, body, user)
			changed := readCredentialEpoch(t, ts.DB, user.ID) != before
			// Replacing the keys clears presence after the commit. When that fails,
			// the change stands and the caller is told 503, as with a key reset.
			clearFailed := flow.want == http.StatusOK && body["e2ee_reset"] == true && w.Code == http.StatusServiceUnavailable
			if !clearFailed {
				assert.Equal(t, w.Code == http.StatusOK, changed, "%d %s", w.Code, w.Body.String())
			}
			assert.Equal(t, changed, ts.PasswordMatches(t, user.ID, hardenedNewPassword))
			if changed {
				user = testhelpers.TestUser{}
			}
			return w
		}
		t.Run(flow.name, func(t *testing.T) {
			for n := 1; n <= maxSweepStatements; n++ {
				w := attempt(t, func() { hook.ArmNth(n) })
				if hook.NthPending() {
					require.Equal(t, flow.want, w.Code, w.Body.String())
					require.Greater(t, n, 5)
					return
				}
				if flow.want != http.StatusOK {
					assert.NotEqual(t, http.StatusOK, w.Code, "an owed second factor was skipped")
				}
				if t.Failed() {
					t.Fatalf("statement %d", n)
				}
			}
			t.Fatal("the request never ran without a fault")
		})
		t.Run(flow.name+", refused commit", func(t *testing.T) {
			w := attempt(t, func() { hook.ArmCommit(false, stmthook.ErrInjected) })
			assert.GreaterOrEqual(t, w.Code, http.StatusInternalServerError, w.Body.String())
			hook.ArmCommit(false, nil)
		})
	}

	t.Run("send the forgotten-password code", func(t *testing.T) {
		user := plainUser(t)
		for n := 1; n <= maxSweepStatements; n++ {
			require.NoError(t, redistest.Reset(t.Context(), ts.Redis))
			_, err := ts.DB.Exec(`DELETE FROM account_change_challenges WHERE user_id = $1`, user.ID)
			require.NoError(t, err)
			hook.ArmNth(n)
			w := f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, user)
			fired := !hook.NthPending()
			var stored int
			require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM account_change_challenges WHERE user_id = $1`, user.ID).Scan(&stored))
			require.Equal(t, w.Code == http.StatusOK, stored == 1, "statement %d: %d %s", n, w.Code, w.Body.String())
			if !fired {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				return
			}
		}
		t.Fatal("the request never ran without a fault")
	})
}

func TestPasswordChangeHardenedPhoneSecondFactor(t *testing.T) {
	f := newHardenedFixture(t)
	f.secMFA.offerFn = func(context.Context, string) (*auth.PhoneMFAOffer, error) {
		return &auth.PhoneMFAOffer{MaskedDestination: "+*******0123", Routes: []string{"text"}}, nil
	}
	user := securityUser(t, f.ts, "phonesecond")
	makeDeviceRisky(t, f.ts.DB, user.ID)
	seedMaturedBackupEmail(t, f.ts.DB, user.ID, "phonesecond@example.test")
	epoch := readCredentialEpoch(t, f.ts.DB, user.ID)
	yes := func(context.Context, string, string, string, string) (bool, error) { return true, nil }

	for name, tc := range map[string]struct {
		check   func(context.Context, string, string, string, string) (bool, error)
		consume func(context.Context, *sql.Tx, string, string, string) (bool, error)
		atLeast int
	}{
		"refused code":      {nil, nil, http.StatusForbidden},
		"provider down":     {func(context.Context, string, string, string, string) (bool, error) { return false, errors.New("down") }, nil, http.StatusInternalServerError},
		"approval is spent": {yes, nil, http.StatusForbidden},
		"approval unread":   {yes, func(context.Context, *sql.Tx, string, string, string) (bool, error) { return false, errors.New("down") }, http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			body := standardChangeBody(user)
			id, _ := f.openPasswordChallenge(t, body, user)
			_, err := f.ts.DB.Exec(`UPDATE account_change_challenges SET allowed_secondary_methods = '{phone}' WHERE id = $1`, id)
			require.NoError(t, err)
			f.secMFA.phoneFn, f.secMFA.consumeFn = tc.check, tc.consume
			body["secondary_challenge_id"] = id
			body["secondary_mfa"] = map[string]interface{}{"method": "phone", "code": "123456"}
			w := f.doJSON(t, http.MethodPost, urlUsersMePassword, body, user)
			assert.GreaterOrEqual(t, w.Code, tc.atLeast, w.Body.String())
			assert.Equal(t, epoch, readCredentialEpoch(t, f.ts.DB, user.ID))
		})
	}

	body := standardChangeBody(user)
	id, _ := f.openPasswordChallenge(t, body, user)
	_, err := f.ts.DB.Exec(`UPDATE account_change_challenges SET allowed_secondary_methods = '{phone}' WHERE id = $1`, id)
	require.NoError(t, err)
	f.secMFA.phoneFn = yes
	f.secMFA.consumeFn = func(_ context.Context, _ *sql.Tx, userID, challengeID, _ string) (bool, error) {
		return userID == user.ID && challengeID == id, nil
	}
	body["secondary_challenge_id"] = id
	body["secondary_mfa"] = map[string]interface{}{"method": "phone", "code": "123456"}
	w := f.doJSON(t, http.MethodPost, urlUsersMePassword, body, user)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestPasswordChangeHardenedRefusesMalformedRequests(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "malformedpw")
	epoch := readCredentialEpoch(t, f.ts.DB, user.ID)
	post := func(edit func(map[string]interface{})) *httptest.ResponseRecorder {
		body := forgotChangeBody(uuid.NewString(), true)
		edit(body)
		return f.doJSON(t, http.MethodPost, urlUsersMePassword, body, user)
	}
	for i, edit := range []func(map[string]interface{}){
		func(b map[string]interface{}) { delete(b, "acknowledge_data_loss") },
		func(b map[string]interface{}) { delete(b, "forgot_password") },
		func(b map[string]interface{}) { delete(b, "supplemental_mfa") },
		func(b map[string]interface{}) { delete(b, "public_key") },
		func(b map[string]interface{}) { b[keyNewPassword] = "short" },
		func(b map[string]interface{}) { b[keyWrappedPrivateKey] = "!!!" },
		func(b map[string]interface{}) {
			b["supplemental_mfa"] = map[string]interface{}{"method": "carrier_pigeon", "code": "1"}
		},
		func(b map[string]interface{}) {
			b["supplemental_mfa"] = map[string]interface{}{"method": "phone", "code": "1", "challenge_id": "nope"}
		},
	} {
		w := post(edit)
		assert.GreaterOrEqual(t, w.Code, 400, "case %d: %s", i, w.Body.String())
		assert.Less(t, w.Code, 500, "case %d: %s", i, w.Body.String())
	}
	assert.Equal(t, epoch, readCredentialEpoch(t, f.ts.DB, user.ID))

	f.secMFA.noEmail = true
	w := f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, user)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	f.secMFA.noEmail = false
	f.mailer.sendErr = errors.New("smtp down")
	w = f.doJSON(t, http.MethodPost, urlUsersMePasswordForgotSendCode, nil, user)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
}

// An email code proves the mailbox, so an account with its own factor must
// still show that factor, and a new device owes one the change has not used.
func TestPasswordChangeHardenedForgotNeedsTheAccountsFactor(t *testing.T) {
	f := newHardenedFixture(t)
	user := securityUser(t, f.ts, "forgotfactor")
	_, err := f.ts.DB.Exec(`UPDATE users SET mfa_enabled = true, mfa_methods = '{totp}' WHERE id = $1`, user.ID)
	require.NoError(t, err)
	epoch := readCredentialEpoch(t, f.ts.DB, user.ID)
	var verifyErr error
	f.secMFA.verifyFn = func(_ context.Context, _ *sql.Tx, _ string, _ stepup.Purpose, code string) (bool, string, error) {
		return code == "111111", "totp", verifyErr
	}
	body := forgotChangeBody(f.sendForgotCode(t, user), false)

	for name, code := range map[string]string{"missing": "", "wrong": "222222"} {
		body["mfa_code"] = code
		w := f.doJSON(t, http.MethodPost, urlUsersMePassword, body, user)
		assert.Equal(t, http.StatusForbidden, w.Code, fmt.Sprint(name, w.Body.String()))
	}
	body["mfa_code"] = "111111"
	verifyErr = errors.New("unreadable")
	w := f.doJSON(t, http.MethodPost, urlUsersMePassword, body, user)
	assert.GreaterOrEqual(t, w.Code, 500, w.Body.String())
	assert.Equal(t, epoch, readCredentialEpoch(t, f.ts.DB, user.ID))

	verifyErr = nil
	w = f.doJSON(t, http.MethodPost, urlUsersMePassword, body, user)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
}
