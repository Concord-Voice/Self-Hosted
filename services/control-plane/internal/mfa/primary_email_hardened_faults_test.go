package mfa_test

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/redistest"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

const (
	urlEmailChangeBegin = "/api/v1/users/me/email/begin"
	urlSecondaryMFASend = "/api/v1/users/me/account-change/secondary-mfa/send"
	secondaryTestCode   = "654987"
	maxSweepStatements  = 300
)

func postJSON(t *testing.T, ts *testhelpers.TestServer, path, token string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	return doAuthedJSONReq(t, ts, http.MethodPost, path, token, string(raw))
}

// openEmailChangeChallenge begins an email change on a device that is not
// trusted yet and returns the challenge it is answered with.
func openEmailChangeChallenge(t *testing.T, ts *testhelpers.TestServer, token string, body map[string]any) (id string, resp map[string]any) {
	t.Helper()
	w := postJSON(t, ts, urlEmailChangeBegin, token, body)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	testhelpers.ParseJSON(t, w, &resp)
	require.Equal(t, "secondary_mfa_required", resp["code"], w.Body.String())
	id, _ = resp["secondary_challenge_id"].(string)
	require.NotEmpty(t, id)
	return id, resp
}

func setChallengeCode(t *testing.T, ts *testhelpers.TestServer, challengeID, code string) {
	t.Helper()
	sum := sha256.Sum256([]byte(code))
	_, err := ts.DB.Exec(`UPDATE account_change_challenges SET code_hash = $1 WHERE id = $2`, sum[:], challengeID)
	require.NoError(t, err)
}

func pendingEmailChanges(t *testing.T, ts *testhelpers.TestServer, userID string) int {
	t.Helper()
	var n int
	require.NoError(t, ts.DB.QueryRow(`SELECT COUNT(*) FROM user_email_reservations
		WHERE user_id = $1 AND reason = 'pending_change'`, userID).Scan(&n))
	return n
}

// Fails every database statement of an email change in turn. Whichever one
// fails, the change must either be complete or not have happened, and a device
// that owes a second factor must never get past it.
func TestPrimaryEmailHardened_EveryDatabaseFaultFailsClosed(t *testing.T) {
	testdb.SetupTestDB(t)
	hook, hooked := stmthook.Open(t)
	t.Setenv("TEST_ACCOUNT_RECOVERY_WINDOW", "true")
	ts := testhelpers.SetupTestServerWithRouterDB(t, hooked)
	user := ts.CreateTestUser(t, "emailfaults")
	makeUserRisky(t, ts, user.ID)
	backupID := seedMatureBackupEmail(t, ts, user.ID, "faults-"+uuid.NewString()[:8]+"@example.test")

	body := func() map[string]any {
		return map[string]any{
			"new_email": "faults-new-" + uuid.NewString()[:8] + "@example.test",
			"password":  testhelpers.TestAuthPlaintext,
		}
	}
	reset := func(t *testing.T) {
		require.NoError(t, redistest.Reset(t.Context(), ts.Redis))
		for _, q := range []string{
			`DELETE FROM user_email_reservations WHERE user_id = $1`,
			`DELETE FROM account_change_challenges WHERE user_id = $1`,
		} {
			_, err := ts.DB.Exec(q, user.ID)
			require.NoError(t, err)
		}
	}
	// sweep runs request once per statement it sends, and check after each.
	sweep := func(t *testing.T, request func(t *testing.T) func() *httptest.ResponseRecorder, want int, check func(t *testing.T, w *httptest.ResponseRecorder)) {
		for n := 1; n <= maxSweepStatements; n++ {
			reset(t)
			send := request(t)
			hook.ArmNth(n)
			w := send()
			fired := !hook.NthPending()
			check(t, w)
			if !fired {
				require.Equal(t, want, w.Code, w.Body.String())
				require.Greater(t, n, 5, "the sweep must reach the handler's own statements")
				return
			}
			if t.Failed() {
				t.Fatalf("statement %d", n)
			}
		}
		t.Fatal("the request never ran without a fault")
	}
	openCode := func(t *testing.T, b map[string]any) {
		id, _ := openEmailChangeChallenge(t, ts, user.AccessToken, b)
		setChallengeCode(t, ts, id, secondaryTestCode)
		b["secondary_challenge_id"] = id
		b["secondary_mfa"] = map[string]any{"method": "backup_email", "code": secondaryTestCode}
	}

	t.Run("begin without the second factor", func(t *testing.T) {
		sweep(t, func(*testing.T) func() *httptest.ResponseRecorder {
			return func() *httptest.ResponseRecorder {
				return postJSON(t, ts, urlEmailChangeBegin, user.AccessToken, body())
			}
		}, http.StatusForbidden, func(t *testing.T, w *httptest.ResponseRecorder) {
			assert.GreaterOrEqual(t, w.Code, 400, w.Body.String())
			assert.Zero(t, pendingEmailChanges(t, ts, user.ID))
		})
	})
	t.Run("begin with the second factor", func(t *testing.T) {
		sweep(t, func(t *testing.T) func() *httptest.ResponseRecorder {
			b := body()
			openCode(t, b)
			return func() *httptest.ResponseRecorder {
				return postJSON(t, ts, urlEmailChangeBegin, user.AccessToken, b)
			}
		}, http.StatusOK, func(t *testing.T, w *httptest.ResponseRecorder) {
			assert.Equal(t, w.Code == http.StatusOK, pendingEmailChanges(t, ts, user.ID) == 1, "%d %s", w.Code, w.Body.String())
		})
	})
	t.Run("send the second factor's code", func(t *testing.T) {
		var id string
		sweep(t, func(t *testing.T) func() *httptest.ResponseRecorder {
			id, _ = openEmailChangeChallenge(t, ts, user.AccessToken, body())
			return func() *httptest.ResponseRecorder {
				return postJSON(t, ts, urlSecondaryMFASend, user.AccessToken,
					map[string]any{"challenge_id": id, "method": "backup_email", "backup_email_id": backupID})
			}
		}, http.StatusOK, func(t *testing.T, w *httptest.ResponseRecorder) {
			var stored bool
			require.NoError(t, ts.DB.QueryRow(`SELECT code_hash IS NOT NULL FROM account_change_challenges WHERE id = $1`, id).Scan(&stored))
			assert.Equal(t, w.Code == http.StatusOK, stored, "%d %s", w.Code, w.Body.String())
		})
	})
}

func TestPrimaryEmailHardened_BeginRefusesMalformedSecondFactor(t *testing.T) {
	ts := setupRecoveryTS(t)
	user := ts.CreateTestUser(t, "emailbadsecond")
	makeUserRisky(t, ts, user.ID)
	backupID := seedMatureBackupEmail(t, ts, user.ID, "badsecond-"+uuid.NewString()[:8]+"@example.test")
	begin := func(extra map[string]any) *httptest.ResponseRecorder {
		b := map[string]any{"new_email": "badsecond-new@example.test", "password": testhelpers.TestAuthPlaintext}
		for k, v := range extra {
			b[k] = v
		}
		return postJSON(t, ts, urlEmailChangeBegin, user.AccessToken, b)
	}
	id, _ := openEmailChangeChallenge(t, ts, user.AccessToken,
		map[string]any{"new_email": "badsecond-new@example.test", "password": testhelpers.TestAuthPlaintext})

	for _, method := range []string{"phone", "backup_email", "totp", "carrier_pigeon"} {
		w := begin(map[string]any{"secondary_challenge_id": id, "secondary_mfa": map[string]any{"method": method, "code": "111111"}})
		assert.GreaterOrEqual(t, w.Code, 400, "%s: %s", method, w.Body.String())
	}
	require.NoError(t, redistest.Reset(t.Context(), ts.Redis)) // the route's own rate limit
	w := begin(map[string]any{"secondary_challenge_id": "not-a-uuid", "secondary_mfa": map[string]any{"method": "phone", "code": "111111"}})
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	w = begin(map[string]any{"sso_reauth_token": "unused"})
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "sso_reauth_not_allowed")
	assert.Zero(t, pendingEmailChanges(t, ts, user.ID))

	send := func(b map[string]any) int { return postJSON(t, ts, urlSecondaryMFASend, user.AccessToken, b).Code }
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost, urlSecondaryMFASend, user.AccessToken, `{`).Code)
	assert.Equal(t, http.StatusBadRequest, send(map[string]any{"challenge_id": "nope", "method": "backup_email"}))
	assert.Equal(t, http.StatusBadRequest, send(map[string]any{"challenge_id": id, "method": "backup_email", "backup_email_id": "nope"}))
	other := ts.CreateTestUser(t, "emailbadsecond2")
	assert.Equal(t, http.StatusNotFound, postJSON(t, ts, urlSecondaryMFASend, other.AccessToken,
		map[string]any{"challenge_id": id, "method": "backup_email", "backup_email_id": backupID}).Code,
		"another account's challenge must look like one that does not exist")
}

func TestPrimaryEmailHardened_PhoneIsAcceptedAsTheSecondFactor(t *testing.T) {
	t.Setenv("TEST_ACCOUNT_RECOVERY_WINDOW", "true")
	ts, provider, user, secret, _ := phoneRecoveryFixture(t, nil)
	makeUserRisky(t, ts, user.ID)
	_, err := ts.DB.Exec(`UPDATE users SET recovery_hardened = FALSE WHERE id = $1`, user.ID)
	require.NoError(t, err)
	body := func() map[string]any {
		_, err := ts.DB.Exec(`UPDATE user_mfa_totp SET last_used_step = 0 WHERE user_id = $1`, user.ID)
		require.NoError(t, err)
		code, err := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		require.NoError(t, err)
		return map[string]any{
			"new_email": "phone-new@example.test", "password": testhelpers.TestAuthPlaintext, "mfa_code": code,
		}
	}
	// A number added a moment ago cannot vouch for the change.
	w := postJSON(t, ts, urlEmailChangeBegin, user.AccessToken, body())
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "secondary_mfa_not_ready")
	_, err = ts.DB.Exec(`UPDATE user_mfa_phone_factors SET enabled_at = NOW() - INTERVAL '73 hours' WHERE user_id = $1`, user.ID)
	require.NoError(t, err)

	id, resp := openEmailChangeChallenge(t, ts, user.AccessToken, body())
	require.Contains(t, resp["secondary_methods"], "phone")
	offer, ok := resp["phone_mfa"].(map[string]any)
	require.True(t, ok, "%v", resp)
	assert.Equal(t, []any{"text"}, offer["routes"])

	send := func(route string) *httptest.ResponseRecorder {
		return postJSON(t, ts, urlSecondaryMFASend, user.AccessToken, map[string]any{"challenge_id": id, "method": "phone", "route": route})
	}
	assert.Equal(t, http.StatusBadRequest, send("carrier").Code)
	w = send("")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, http.StatusTooManyRequests, send("text").Code)
	require.NotNil(t, provider)

	b := body()
	b["secondary_challenge_id"] = id
	b["secondary_mfa"] = map[string]any{"method": "phone", "code": phoneRecoveryTestCode}
	w = postJSON(t, ts, urlEmailChangeBegin, user.AccessToken, b)
	// The fixture's mail server takes only the enrollment message, so the new
	// address's code fails after the factor was accepted and the change stored.
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "Failed to send verification code")
	assert.Equal(t, 1, pendingEmailChanges(t, ts, user.ID))

	// The approval is spent with the challenge.
	var state string
	require.NoError(t, ts.DB.QueryRow(`SELECT state FROM phone_mfa_operations
		WHERE user_id = $1 AND purpose = 'secondary_mfa' ORDER BY created_at DESC LIMIT 1`, user.ID).Scan(&state))
	assert.Equal(t, "consumed", state)
}

func TestRekey_CountsLiveRecoverySnapshotsOnAnOldKey(t *testing.T) {
	ts := setupRecoveryTS(t)
	userID := seedSealedRow(t, ts, v1OnlyRing(t), "rekeysnapshot", "rekey snapshot seed")
	insert := func(age time.Duration) {
		_, err := ts.DB.Exec(`INSERT INTO account_recovery_snapshots
			(user_id, trigger_kind, old_username, new_username, old_primary_email, new_primary_email,
			 old_primary_email_norm, new_primary_email_norm, old_password_hash,
			 totp_secret_enc, totp_secret_nonce, totp_key_version, created_at, expires_at)
			SELECT $1, $2, 'a', 'a', 'a@example.test', 'a@example.test', 'a@example.test', 'a@example.test', 'h',
			 totp_secret_enc, totp_secret_nonce, key_version,
			 NOW() - $3 * INTERVAL '1 second', NOW() - $3 * INTERVAL '1 second' + INTERVAL '24 hours'
			FROM user_mfa_totp WHERE user_id = $1`,
			userID, string(accountrecovery.TriggerPasswordChange), age.Seconds())
		require.NoError(t, err)
	}
	insert(time.Hour)
	insert(25 * time.Hour)

	for _, dryRun := range []bool{true, false} {
		res, err := mfa.Rekey(t.Context(), ts.DB, rotatedRing(t), 100, dryRun)
		require.NoError(t, err)
		assert.Equal(t, 1, res.SnapshotPending, "only the live snapshot still needs the old key (dry run %v)", dryRun)
	}
}

func TestRekey_CountsRetainedInRecoverySnapshotsOnOldKey(t *testing.T) {
	ts := setupRecoveryTS(t)
	ring := rotatedRing(t)
	v1Ring := v1OnlyRing(t)

	insertSnapshot := func(userID string, createdAgo, expiresIn time.Duration, consumed bool) string {
		t.Helper()
		var consumedAt any
		if consumed {
			consumedAt = time.Now().UTC()
		}
		var id string
		err := ts.DB.QueryRow(`INSERT INTO account_recovery_snapshots
			(user_id, trigger_kind, old_username, new_username, old_primary_email, new_primary_email,
			 old_primary_email_norm, new_primary_email_norm, old_password_hash,
			 totp_secret_enc, totp_secret_nonce, totp_key_version,
			 phone_factor_id, phone_factor_revision, phone_ciphertext, phone_nonce,
			 phone_encryption_key_version, phone_destination_digest, phone_selected_route,
			 created_at, expires_at, consumed_at)
			SELECT $1, $2, 'a', 'a', 'a@example.test', 'a@example.test', 'a@example.test', 'a@example.test', 'h',
			 totp_secret_enc, totp_secret_nonce, key_version,
			 gen_random_uuid(), gen_random_uuid(), E'\\x010203', E'\\x040506',
			 1, repeat('a', 64), 'text',
			 NOW() - $3 * INTERVAL '1 second',
			 NOW() - $3 * INTERVAL '1 second' + $4 * INTERVAL '1 second',
			 $5
			FROM user_mfa_totp WHERE user_id = $1
			RETURNING id`,
			userID,
			string(accountrecovery.TriggerPasswordChange),
			createdAgo.Seconds(),
			expiresIn.Seconds(),
			consumedAt,
		).Scan(&id)
		require.NoError(t, err)
		return id
	}

	// 1. Unconsumed unexpired snapshot (counted).
	liveUser := seedSealedRow(t, ts, v1Ring, "rekeylive", "rekey live")
	insertSnapshot(liveUser, time.Hour, 24*time.Hour, false)

	// 2. Unconsumed expired snapshot of in_recovery account with expires_at > recovery_started_at (counted).
	inRecUser := seedSealedRow(t, ts, v1Ring, "rekeyinrec", "rekey inrec")
	insertSnapshot(inRecUser, 26*time.Hour, 24*time.Hour, false)
	// 5. Pre-containment expired snapshot of same in_recovery account (NOT counted).
	insertSnapshot(inRecUser, 32*time.Hour, 24*time.Hour, false)
	// 4. Consumed snapshot during in_recovery (NOT counted).
	insertSnapshot(inRecUser, 25*time.Hour, 24*time.Hour, true)
	_, err := ts.DB.Exec(`INSERT INTO account_recovery_states (user_id, state, recovery_started_at)
		VALUES ($1, 'in_recovery', NOW() - INTERVAL '4 hours')`, inRecUser)
	require.NoError(t, err)

	// 3. Unconsumed expired snapshot matching containment_snapshot_id even with expires_at <= recovery_started_at (counted).
	fallbackUser := seedSealedRow(t, ts, v1Ring, "rekeyfallback", "rekey fallback")
	fallbackSnapID := insertSnapshot(fallbackUser, 30*time.Hour, 24*time.Hour, false)
	_, err = ts.DB.Exec(`INSERT INTO account_recovery_states (user_id, state, recovery_started_at, containment_snapshot_id)
		VALUES ($1, 'in_recovery', NOW() - INTERVAL '2 hours', $2)`, fallbackUser, fallbackSnapID)
	require.NoError(t, err)

	// 6. Expired snapshots outside in_recovery (NOT counted) + consumed unexpired (NOT counted).
	eligibleUser := seedSealedRow(t, ts, v1Ring, "rekeyelig", "rekey eligible")
	insertSnapshot(eligibleUser, 26*time.Hour, 24*time.Hour, false)
	insertSnapshot(eligibleUser, time.Hour, 24*time.Hour, true)
	_, err = ts.DB.Exec(`INSERT INTO account_recovery_states (user_id, state, eligible_opened_at, eligible_expires_at)
		VALUES ($1, 'recovery_eligible', NOW() - INTERVAL '26 hours', NOW() - INTERVAL '2 hours')`, eligibleUser)
	require.NoError(t, err)

	for _, dryRun := range []bool{true, false} {
		totpRes, err := mfa.Rekey(t.Context(), ts.DB, ring, 100, dryRun)
		require.NoError(t, err)
		assert.Equal(t, 3, totpRes.SnapshotPending, "TOTP expected live + in_recovery + containment_snapshot_id (dry run %v)", dryRun)

		phoneRes, err := mfa.RekeyPhoneFactors(t.Context(), ts.DB, ring, 100, dryRun)
		require.NoError(t, err)
		assert.Equal(t, 3, phoneRes.SnapshotPending, "phone expected live + in_recovery + containment_snapshot_id (dry run %v)", dryRun)
	}
}
