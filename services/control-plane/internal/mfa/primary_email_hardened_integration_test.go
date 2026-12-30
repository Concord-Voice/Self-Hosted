package mfa_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers"
	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedMatureBackupEmail(t *testing.T, ts *testhelpers.TestServer, userID, email string) string {
	t.Helper()
	var backupID string
	err := ts.DB.QueryRow(`
		INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at, matures_at)
		VALUES ($1, $2, $2, $2, NOW() - INTERVAL '48 hours', NOW() - INTERVAL '1 hour')
		RETURNING id::text
	`, userID, email).Scan(&backupID)
	require.NoError(t, err)
	return backupID
}

func makeUserRisky(t *testing.T, ts *testhelpers.TestServer, userID string) {
	t.Helper()
	// Age user past the 24h new-account grace window while keeping the
	// login_families row young (<24h) so AssessDeviceRisk returns Risky: true.
	_, err := ts.DB.Exec(`UPDATE users SET created_at = NOW() - INTERVAL '48 hours' WHERE id = $1`, userID)
	require.NoError(t, err)
	_, err = dbtest.ExecReplica(ts.DB, `UPDATE login_families SET created_at = NOW() WHERE user_id = $1`, userID)
	require.NoError(t, err)
}

func makeLoginFamilyEstablished(t *testing.T, ts *testhelpers.TestServer, userID string) {
	t.Helper()
	_, err := dbtest.ExecReplica(ts.DB, `UPDATE login_families SET created_at = NOW() - INTERVAL '48 hours' WHERE user_id = $1`, userID)
	require.NoError(t, err)
}

func getUserLoginFamilyID(t *testing.T, ts *testhelpers.TestServer, userID string) string {
	t.Helper()
	var fid string
	err := ts.DB.QueryRow(`
		SELECT family_id::text FROM login_families WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1
	`, userID).Scan(&fid)
	require.NoError(t, err)
	return fid
}

func setRecoveryState(t *testing.T, ts *testhelpers.TestServer, userID, state string) {
	t.Helper()
	switch state {
	case "post_recovery":
		_, err := ts.DB.Exec(`
			INSERT INTO account_recovery_states (user_id, state, recovery_started_at, recovery_completed_at, post_recovery_until)
			VALUES ($1, 'post_recovery', NOW() - INTERVAL '2 hours', NOW() - INTERVAL '1 hour', NOW() + INTERVAL '23 hours')
			ON CONFLICT (user_id) DO UPDATE SET
				state = 'post_recovery',
				recovery_started_at = EXCLUDED.recovery_started_at,
				recovery_completed_at = EXCLUDED.recovery_completed_at,
				post_recovery_until = EXCLUDED.post_recovery_until
		`, userID)
		require.NoError(t, err)
	case "in_recovery":
		_, err := ts.DB.Exec(`
			INSERT INTO account_recovery_states (user_id, state, recovery_started_at)
			VALUES ($1, 'in_recovery', NOW() - INTERVAL '10 minutes')
			ON CONFLICT (user_id) DO UPDATE SET
				state = 'in_recovery',
				recovery_started_at = EXCLUDED.recovery_started_at
		`, userID)
		require.NoError(t, err)
	default:
		t.Fatalf("unsupported recovery state %q", state)
	}
}

func TestPrimaryEmailHardened_MatureDeviceOpensRecoveryWindowAndRotatesSession(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "emailmature")
	makeLoginFamilyEstablished(t, ts, user.ID)
	ctx := context.Background()

	newPrimary := "mature-" + uuid.NewString()[:8] + "@example.test"
	beginW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken,
		fmt.Sprintf(`{"new_email":%q,"password":%q}`, newPrimary, testhelpers.TestAuthPlaintext))
	require.Equal(t, http.StatusOK, beginW.Code, beginW.Body.String())

	var beginBody struct {
		ChangeID string `json:"change_id"`
	}
	require.NoError(t, json.Unmarshal(beginW.Body.Bytes(), &beginBody))
	require.NotEmpty(t, beginBody.ChangeID)

	require.NoError(t, ts.Redis.Set(ctx, "primary_email_change:"+beginBody.ChangeID,
		fmt.Sprintf("%s:%s:%s", user.ID, newPrimary, sha256HexTest("135791")), 10*time.Minute).Err())

	confirmW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/confirm", user.AccessToken,
		fmt.Sprintf(`{"change_id":%q,"code":"135791"}`, beginBody.ChangeID))
	require.Equal(t, http.StatusOK, confirmW.Code, confirmW.Body.String())

	var confirmBody struct {
		Message      string `json:"message"`
		Email        string `json:"email"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		SessionID    string `json:"session_id"`
	}
	require.NoError(t, json.Unmarshal(confirmW.Body.Bytes(), &confirmBody))
	assert.Equal(t, newPrimary, confirmBody.Email)
	assert.NotEmpty(t, confirmBody.AccessToken, "continuation access token should be issued")
	assert.NotEmpty(t, confirmBody.RefreshToken, "continuation refresh token should be issued")
	assert.NotEmpty(t, confirmBody.SessionID, "continuation session ID should be issued")

	// Verify 24h recovery_eligible state and active snapshot exist.
	var state, triggerKind string
	var snapshotID string
	var expiresAt time.Time
	err := ts.DB.QueryRow(`
		SELECT state, last_trigger_kind, active_snapshot_id::text, eligible_expires_at
		FROM account_recovery_states WHERE user_id = $1
	`, user.ID).Scan(&state, &triggerKind, &snapshotID, &expiresAt)
	require.NoError(t, err)
	assert.Equal(t, "recovery_eligible", state)
	assert.Equal(t, "email_change", triggerKind)
	assert.NotEmpty(t, snapshotID)
	assert.True(t, expiresAt.After(time.Now().Add(23*time.Hour)))

	// Verify snapshot captured old and new primary email.
	var oldNorm, newNorm string
	err = ts.DB.QueryRow(`
		SELECT old_primary_email_norm, new_primary_email_norm
		FROM account_recovery_snapshots WHERE id = $1
	`, snapshotID).Scan(&oldNorm, &newNorm)
	require.NoError(t, err)
	assert.Equal(t, user.Email, oldNorm)
	assert.Equal(t, newPrimary, newNorm)

	// Verify displaced_primary reservation exists.
	var resCount int
	require.NoError(t, ts.DB.QueryRow(`
		SELECT COUNT(*) FROM user_email_reservations
		WHERE user_id = $1 AND normalized_email = $2 AND reason = 'displaced_primary'
	`, user.ID, user.Email).Scan(&resCount))
	assert.Equal(t, 1, resCount)
}

func TestPrimaryEmailHardened_RiskyDeviceSecondaryMFABackupEmailFlow(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "emailrisky")
	makeUserRisky(t, ts, user.ID)

	matureEmail := "mature-bk-" + uuid.NewString()[:8] + "@example.test"
	matureID := seedMatureBackupEmail(t, ts, user.ID, matureEmail)

	immatureEmail := "immature-bk-" + uuid.NewString()[:8] + "@example.test"
	var immatureID string
	err := ts.DB.QueryRow(`
		INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at)
		VALUES ($1, $2, $2, $2, NOW())
		RETURNING id::text
	`, user.ID, immatureEmail).Scan(&immatureID)
	require.NoError(t, err)

	newPrimary := "risky-new-" + uuid.NewString()[:8] + "@example.test"
	w := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken,
		fmt.Sprintf(`{"new_email":%q,"password":%q}`, newPrimary, testhelpers.TestAuthPlaintext))
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	var chalResp struct {
		Code                 string `json:"code"`
		SecondaryChallengeID string `json:"secondary_challenge_id"`
		SecondaryMethods     []string `json:"secondary_methods"`
		WebAuthnPurpose      string `json:"webauthn_purpose"`
		BackupEmails         []struct {
			ID          string `json:"id"`
			MaskedEmail string `json:"masked_email"`
		} `json:"backup_emails"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &chalResp))
	assert.Equal(t, "secondary_mfa_required", chalResp.Code)
	require.NotEmpty(t, chalResp.SecondaryChallengeID)
	assert.Contains(t, chalResp.SecondaryMethods, "backup_email")
	assert.Equal(t, "account.primary_email_change_secondary", chalResp.WebAuthnPurpose)
	require.Len(t, chalResp.BackupEmails, 1, "only mature verified backup emails may be offered")
	assert.Equal(t, matureID, chalResp.BackupEmails[0].ID)

	// Send endpoint validation errors.
	assert.Equal(t, http.StatusBadRequest, doAuthedJSONReq(t, ts, http.MethodPost,
		"/api/v1/users/me/account-change/secondary-mfa/send", user.AccessToken,
		fmt.Sprintf(`{"challenge_id":%q,"method":"totp"}`, chalResp.SecondaryChallengeID)).Code)
	assert.Equal(t, http.StatusNotFound, doAuthedJSONReq(t, ts, http.MethodPost,
		"/api/v1/users/me/account-change/secondary-mfa/send", user.AccessToken,
		fmt.Sprintf(`{"challenge_id":%q,"method":"backup_email"}`, uuid.NewString())).Code)
	assert.Equal(t, http.StatusNotFound, doAuthedJSONReq(t, ts, http.MethodPost,
		"/api/v1/users/me/account-change/secondary-mfa/send", user.AccessToken,
		fmt.Sprintf(`{"challenge_id":%q,"method":"backup_email","backup_email_id":%q}`, chalResp.SecondaryChallengeID, immatureID)).Code)
	assert.Equal(t, http.StatusForbidden, doAuthedJSONReq(t, ts, http.MethodPost,
		"/api/v1/users/me/account-change/secondary-mfa/send", user.AccessToken,
		fmt.Sprintf(`{"challenge_id":%q,"method":"phone"}`, chalResp.SecondaryChallengeID)).Code)

	// Happy path send to mature verified backup email.
	sendW := doAuthedJSONReq(t, ts, http.MethodPost,
		"/api/v1/users/me/account-change/secondary-mfa/send", user.AccessToken,
		fmt.Sprintf(`{"challenge_id":%q,"method":"backup_email","backup_email_id":%q}`, chalResp.SecondaryChallengeID, matureID))
	require.Equal(t, http.StatusOK, sendW.Code, sendW.Body.String())

	// Immediate resend hits cooldown (429).
	cooldownW := doAuthedJSONReq(t, ts, http.MethodPost,
		"/api/v1/users/me/account-change/secondary-mfa/send", user.AccessToken,
		fmt.Sprintf(`{"challenge_id":%q,"method":"backup_email","backup_email_id":%q}`, chalResp.SecondaryChallengeID, matureID))
	assert.Equal(t, http.StatusTooManyRequests, cooldownW.Code, cooldownW.Body.String())

	// Overwrite challenge code_hash deterministically for verification assertions.
	sum := sha256.Sum256([]byte("654987"))
	_, err = ts.DB.Exec(`UPDATE account_change_challenges SET code_hash = $1 WHERE id = $2`, sum[:], chalResp.SecondaryChallengeID)
	require.NoError(t, err)

	// Wrong secondary code is rejected (403 secondary_mfa_invalid).
	wrongW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken,
		fmt.Sprintf(`{"new_email":%q,"password":%q,"secondary_challenge_id":%q,"secondary_mfa":{"method":"backup_email","code":"000000"}}`,
			newPrimary, testhelpers.TestAuthPlaintext, chalResp.SecondaryChallengeID))
	require.Equal(t, http.StatusForbidden, wrongW.Code, wrongW.Body.String())
	assert.Contains(t, wrongW.Body.String(), "secondary_mfa_invalid")

	// Valid secondary backup-email code succeeds (200).
	okW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken,
		fmt.Sprintf(`{"new_email":%q,"password":%q,"secondary_challenge_id":%q,"secondary_mfa":{"method":"backup_email","code":"654987"}}`,
			newPrimary, testhelpers.TestAuthPlaintext, chalResp.SecondaryChallengeID))
	require.Equal(t, http.StatusOK, okW.Code, okW.Body.String())
	assert.Contains(t, okW.Body.String(), "change_id")

	// Reusing the consumed challenge is rejected (403 secondary_mfa_invalid).
	reusedW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken,
		fmt.Sprintf(`{"new_email":%q,"password":%q,"secondary_challenge_id":%q,"secondary_mfa":{"method":"backup_email","code":"654987"}}`,
			newPrimary, testhelpers.TestAuthPlaintext, chalResp.SecondaryChallengeID))
	assert.Equal(t, http.StatusForbidden, reusedW.Code, reusedW.Body.String())
	assert.Contains(t, reusedW.Body.String(), "secondary_mfa_invalid")
}

func TestPrimaryEmailHardened_RiskyDeviceExhaustionFailsOpen(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "emailexhaust")
	makeUserRisky(t, ts, user.ID)

	// No secondary factors enrolled -> unused set is empty -> fail open with 200.
	newPrimary := "exhaust-" + uuid.NewString()[:8] + "@example.test"
	w := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken,
		fmt.Sprintf(`{"new_email":%q,"password":%q}`, newPrimary, testhelpers.TestAuthPlaintext))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "change_id")
}

func TestPrimaryEmailHardened_PostRecoveryCooldownBlocksMutationsExceptSelfRemove(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "emailcool")
	makeLoginFamilyEstablished(t, ts, user.ID)
	ctx := context.Background()

	bkEmail := "cool-bk-" + uuid.NewString()[:8] + "@example.test"
	bkID := seedMatureBackupEmail(t, ts, user.ID, bkEmail)
	changeID := uuid.NewString()
	newPrimary := "cool-new-" + uuid.NewString()[:8] + "@example.test"
	require.NoError(t, ts.Redis.Set(ctx, "primary_email_change:"+changeID,
		fmt.Sprintf("%s:%s:%s", user.ID, newPrimary, sha256HexTest("222333")), 10*time.Minute).Err())
	require.NoError(t, ts.Redis.Set(ctx, "backup_email_verify:"+bkID,
		fmt.Sprintf("%s:%s:%s", user.ID, bkEmail, sha256HexTest("444555")), 10*time.Minute).Err())

	setRecoveryState(t, ts, user.ID, "post_recovery")

	checks := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"email begin", http.MethodPost, "/api/v1/users/me/email/begin",
			fmt.Sprintf(`{"new_email":%q,"password":%q}`, newPrimary, testhelpers.TestAuthPlaintext)},
		{"email confirm", http.MethodPost, "/api/v1/users/me/email/confirm",
			fmt.Sprintf(`{"change_id":%q,"code":"222333"}`, changeID)},
		{"add backup email", http.MethodPost, "/api/v1/mfa/backup-emails",
			fmt.Sprintf(`{"email":"add-%s@example.test","password":%q}`, uuid.NewString()[:6], testhelpers.TestAuthPlaintext)},
		{"verify backup email", http.MethodPost, "/api/v1/mfa/backup-emails/" + bkID + "/verify",
			`{"code":"444555"}`},
		{"delete backup email", http.MethodDelete, "/api/v1/mfa/backup-emails/" + bkID,
			fmt.Sprintf(`{"password":%q}`, testhelpers.TestAuthPlaintext)},
		{"set email MFA target", http.MethodPut, "/api/v1/mfa/email-target",
			fmt.Sprintf(`{"target_id":%q,"password":%q}`, bkID, testhelpers.TestAuthPlaintext)},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			w := doAuthedJSONReq(t, ts, tc.method, tc.path, user.AccessToken, tc.body)
			require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "post_recovery_cooldown")
			assert.Contains(t, w.Body.String(), "cooldown_until")
		})
	}

	// Sessionless T2b self-remove MUST still succeed during post_recovery cooldown.
	require.NoError(t, ts.Redis.Set(ctx, "backup_email_self_remove:"+bkEmail, sha256HexTest("999111"), 10*time.Minute).Err())
	removeW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/auth/backup-email/remove/confirm", "",
		fmt.Sprintf(`{"email":%q,"code":"999111"}`, bkEmail))
	assert.Equal(t, http.StatusOK, removeW.Code, removeW.Body.String())
}

func TestPrimaryEmailHardened_InRecoveryBlocksMutations(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "emailinrec")
	makeLoginFamilyEstablished(t, ts, user.ID)
	bkEmail := "inrec-bk-" + uuid.NewString()[:8] + "@example.test"
	bkID := seedMatureBackupEmail(t, ts, user.ID, bkEmail)

	setRecoveryState(t, ts, user.ID, "in_recovery")

	checks := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"email begin", http.MethodPost, "/api/v1/users/me/email/begin",
			fmt.Sprintf(`{"new_email":"inrec-%s@example.test","password":%q}`, uuid.NewString()[:6], testhelpers.TestAuthPlaintext)},
		{"add backup email", http.MethodPost, "/api/v1/mfa/backup-emails",
			fmt.Sprintf(`{"email":"inrec-add-%s@example.test","password":%q}`, uuid.NewString()[:6], testhelpers.TestAuthPlaintext)},
		{"delete backup email", http.MethodDelete, "/api/v1/mfa/backup-emails/" + bkID,
			fmt.Sprintf(`{"password":%q}`, testhelpers.TestAuthPlaintext)},
		{"set email MFA target", http.MethodPut, "/api/v1/mfa/email-target",
			fmt.Sprintf(`{"target_id":%q,"password":%q}`, bkID, testhelpers.TestAuthPlaintext)},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			w := doAuthedJSONReq(t, ts, tc.method, tc.path, user.AccessToken, tc.body)
			require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "account_recovery_in_progress")
		})
	}
}

func TestPrimaryEmailHardened_SSOReauthProofRequiredAndSingleUse(t *testing.T) {
	ts := setupTS(t)
	user := ts.CreateTestUser(t, "emailsso")
	makeLoginFamilyEstablished(t, ts, user.ID)
	familyID := getUserLoginFamilyID(t, ts, user.ID)
	ctx := context.Background()

	var credEpoch string
	require.NoError(t, ts.DB.QueryRow(`SELECT COALESCE(credential_epoch, '') FROM users WHERE id = $1`, user.ID).Scan(&credEpoch))

	_, err := ts.DB.Exec(`UPDATE users SET password_login_disabled = TRUE WHERE id = $1`, user.ID)
	require.NoError(t, err)

	newPrimary := "sso-new-" + uuid.NewString()[:8] + "@example.test"

	// Missing password and missing sso_reauth_token -> 403 sso_reauth_required.
	missW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken,
		fmt.Sprintf(`{"new_email":%q}`, newPrimary))
	require.Equal(t, http.StatusForbidden, missW.Code, missW.Body.String())
	assert.Contains(t, missW.Body.String(), "sso_reauth_required")

	// Invalid sso_reauth_token -> 403 sso_reauth_invalid.
	badW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken,
		fmt.Sprintf(`{"new_email":%q,"sso_reauth_token":"not-a-valid-token"}`, newPrimary))
	require.Equal(t, http.StatusForbidden, badW.Code, badW.Body.String())
	assert.Contains(t, badW.Body.String(), "sso_reauth_invalid")

	// Valid minted proof is accepted and consumed.
	tok, err := accountrecovery.MintSSOReauthProof(ctx, ts.DB, accountrecovery.MintSSOReauthInput{
		UserID:          user.ID,
		Provider:        "google",
		Purpose:         accountrecovery.SSOReauthPurposeEmailChange,
		CredentialEpoch: credEpoch,
		LoginFamilyID:   familyID,
	})
	require.NoError(t, err)

	okW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken,
		fmt.Sprintf(`{"new_email":%q,"sso_reauth_token":%q}`, newPrimary, tok))
	require.Equal(t, http.StatusOK, okW.Code, okW.Body.String())
	assert.Contains(t, okW.Body.String(), "change_id")

	// Replay of the same single-use proof is rejected.
	replayW := doAuthedJSONReq(t, ts, http.MethodPost, "/api/v1/users/me/email/begin", user.AccessToken,
		fmt.Sprintf(`{"new_email":%q,"sso_reauth_token":%q}`, newPrimary, tok))
	assert.Equal(t, http.StatusForbidden, replayW.Code, replayW.Body.String())
	assert.Contains(t, replayW.Body.String(), "sso_reauth_invalid")
}
