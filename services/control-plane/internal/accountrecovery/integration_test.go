package accountrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

func insertTestUser(t *testing.T, db *sql.DB) (userID, emailAddr string) {
	t.Helper()
	userID = uuid.NewString()
	emailAddr = "ar-" + userID + "@example.com"
	_, err := db.ExecContext(context.Background(), `
		INSERT INTO users (id, email, username, password_hash)
		VALUES ($1, $2, $3, '$argon2id$v=19$m=65536,t=3,p=4$test$test')`,
		userID, emailAddr, "u"+userID[:8],
	)
	if err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	return userID, emailAddr
}

func mustBeginTx(ctx context.Context, t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	return tx
}

func mustCommit(t *testing.T, tx *sql.Tx) {
	t.Helper()
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit tx: %v", err)
	}
}

func TestIntegrationStateAndWindowLifecycle(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	userID, emailAddr := insertTestUser(t, db)

	// No state row yet: EnforceChangeAllowedTx allows both read and mutate paths.
	for _, canMutate := range []bool{false, true} {
		tx := mustBeginTx(ctx, t, db)
		if err := EnforceChangeAllowedTx(ctx, tx, userID, canMutate); err != nil {
			_ = tx.Rollback()
			t.Fatalf("EnforceChangeAllowedTx(none, canMutate=%v): %v", canMutate, err)
		}
		mustCommit(t, tx)
	}

	// Open initial recovery window.
	tx := mustBeginTx(ctx, t, db)
	res1, err := OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:      userID,
		TriggerKind: TriggerEmailChange,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("OpenRecoveryWindowTx(initial): %v", err)
	}
	mustCommit(t, tx)
	if res1.SnapshotID == "" || len(res1.NoticeRecipients) != 1 || res1.NoticeRecipients[0] != emailAddr {
		t.Fatalf("unexpected initial OpenWindowResult: %+v", res1)
	}

	// Extend eligible_expires_at beyond 24h to verify GREATEST preserves the later deadline.
	farFuture := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	if _, err := db.ExecContext(ctx, `
		UPDATE account_recovery_states
		SET eligible_expires_at = $2
		WHERE user_id = $1`, userID, farFuture); err != nil {
		t.Fatalf("push eligible_expires_at forward: %v", err)
	}

	// Opening a second window extends via GREATEST and switches snapshot/trigger.
	tx = mustBeginTx(ctx, t, db)
	res2, err := OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:              userID,
		TriggerKind:         TriggerPasswordChange,
		NewPrimaryEmail:     "new-" + emailAddr,
		NewPrimaryEmailNorm: "NEW-" + emailAddr,
		NewPasswordHash:     "$argon2id$v=19$m=65536,t=3,p=4$test$" + userID[:8],
		NewUsername:         "u2" + userID[:6],
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("OpenRecoveryWindowTx(extend): %v", err)
	}
	mustCommit(t, tx)
	if res2.SnapshotID == res1.SnapshotID {
		t.Fatal("expected second OpenRecoveryWindowTx to append a new snapshot")
	}
	if res2.EligibleExpiresAt.Before(farFuture.Add(-time.Second)) {
		t.Fatalf("expected GREATEST to preserve %v, got %v", farFuture, res2.EligibleExpiresAt)
	}

	// recovery_eligible allows further changes.
	tx = mustBeginTx(ctx, t, db)
	if err := EnforceChangeAllowedTx(ctx, tx, userID, true); err != nil {
		_ = tx.Rollback()
		t.Fatalf("EnforceChangeAllowedTx(recovery_eligible): %v", err)
	}
	mustCommit(t, tx)

	// in_recovery blocks changes.
	if _, err := db.ExecContext(ctx, `
		UPDATE account_recovery_states
		SET state = 'in_recovery', recovery_started_at = clock_timestamp()
		WHERE user_id = $1`, userID); err != nil {
		t.Fatalf("set in_recovery: %v", err)
	}
	tx = mustBeginTx(ctx, t, db)
	if err := EnforceChangeAllowedTx(ctx, tx, userID, false); !errors.Is(err, ErrRecoveryInProgress) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrRecoveryInProgress, got %v", err)
	}
	_ = tx.Rollback()

	// Active post_recovery returns *PostRecoveryCooldownError.
	cooldownUntil := time.Now().UTC().Add(72 * time.Hour)
	if _, err := db.ExecContext(ctx, `
		UPDATE account_recovery_states
		SET state = 'post_recovery', post_recovery_until = $2
		WHERE user_id = $1`, userID, cooldownUntil); err != nil {
		t.Fatalf("set active post_recovery: %v", err)
	}
	tx = mustBeginTx(ctx, t, db)
	err = EnforceChangeAllowedTx(ctx, tx, userID, true)
	_ = tx.Rollback()
	var cooldownErr *PostRecoveryCooldownError
	if !errors.As(err, &cooldownErr) {
		t.Fatalf("expected *PostRecoveryCooldownError, got %v", err)
	}

	// Expired post_recovery: canMutate=false allows without mutating state.
	if _, err := db.ExecContext(ctx, `
		UPDATE account_recovery_states
		SET state = 'post_recovery', post_recovery_until = clock_timestamp() - interval '1 minute'
		WHERE user_id = $1`, userID); err != nil {
		t.Fatalf("set expired post_recovery: %v", err)
	}
	tx = mustBeginTx(ctx, t, db)
	if err := EnforceChangeAllowedTx(ctx, tx, userID, false); err != nil {
		_ = tx.Rollback()
		t.Fatalf("EnforceChangeAllowedTx(expired post_recovery, canMutate=false): %v", err)
	}
	mustCommit(t, tx)

	var stateAfterRead string
	if err := db.QueryRowContext(ctx, `SELECT state FROM account_recovery_states WHERE user_id = $1`, userID).Scan(&stateAfterRead); err != nil {
		t.Fatalf("query state after read: %v", err)
	}
	if stateAfterRead != string(StatePostRecovery) {
		t.Fatalf("expected state to remain post_recovery on read-only check, got %q", stateAfterRead)
	}

	// Expired post_recovery: canMutate=true clears state back to 'none'.
	tx = mustBeginTx(ctx, t, db)
	if err := EnforceChangeAllowedTx(ctx, tx, userID, true); err != nil {
		_ = tx.Rollback()
		t.Fatalf("EnforceChangeAllowedTx(expired post_recovery, canMutate=true): %v", err)
	}
	mustCommit(t, tx)

	var stateAfterMutate string
	if err := db.QueryRowContext(ctx, `SELECT state FROM account_recovery_states WHERE user_id = $1`, userID).Scan(&stateAfterMutate); err != nil {
		t.Fatalf("query state after mutate: %v", err)
	}
	if stateAfterMutate != string(StateNone) {
		t.Fatalf("expected state to reset to none, got %q", stateAfterMutate)
	}
}

func TestIntegrationCaptureSnapshotAllFactors(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	// Empty-factor user.
	emptyUserID, _ := insertTestUser(t, db)
	tx := mustBeginTx(ctx, t, db)
	emptySnap, err := CaptureSnapshotTx(ctx, tx, CaptureInput{
		UserID:      emptyUserID,
		TriggerKind: TriggerEmailChange,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CaptureSnapshotTx(empty): %v", err)
	}
	mustCommit(t, tx)
	if emptySnap.HasTOTP || emptySnap.HasPhone || len(emptySnap.BackupEmails) != 0 || len(emptySnap.WebAuthnCreds) != 0 || len(emptySnap.SSOIdentities) != 0 {
		t.Fatalf("expected empty factors, got %+v", emptySnap)
	}

	// Full-factor user.
	userID, primaryEmail := insertTestUser(t, db)
	if _, err := db.ExecContext(ctx, `
		UPDATE users SET mfa_enabled = TRUE, mfa_methods = $2 WHERE id = $1`,
		userID, pq.Array([]string{"totp", "webauthn", "phone"}),
	); err != nil {
		t.Fatalf("update user mfa_methods: %v", err)
	}

	verifiedBackup := "backup-" + userID[:8] + "@example.com"
	unverifiedBackup := "unverified-" + userID[:8] + "@example.com"
	if _, err := db.ExecContext(ctx, `
		INSERT INTO user_backup_emails (user_id, email, normalized_email, mailbox_key, verified_at)
		VALUES
			($1, $2, $3, $3, clock_timestamp() - interval '1 hour'),
			($1, $4, $5, $5, NULL)`,
		userID, verifiedBackup, strings.ToLower(verifiedBackup),
		unverifiedBackup, strings.ToLower(unverifiedBackup),
	); err != nil {
		t.Fatalf("insert backup emails: %v", err)
	}

	totpEnc := []byte("0123456789abcdef")
	totpNonce := []byte("0123456789ab")
	if _, err := db.ExecContext(ctx, `
		INSERT INTO user_mfa_totp (
			user_id, totp_secret_enc, totp_secret_nonce, key_version,
			last_used_step, enabled, confirmed, backup_codes_hash, backup_codes_used
		) VALUES ($1, $2, $3, 1, 42, TRUE, TRUE, $4, $5)`,
		userID, totpEnc, totpNonce,
		pq.Array([]string{"hash1", "hash2"}), pq.Array([]bool{true, false}),
	); err != nil {
		t.Fatalf("insert totp: %v", err)
	}

	credID := []byte("cred-id-" + userID[:8])
	pubKey := []byte("pub-key-" + userID[:8])
	if _, err := db.ExecContext(ctx, `
		INSERT INTO user_mfa_webauthn (
			user_id, credential_id, public_key, aaguid, sign_count,
			credential_name, credential_type, transports
		) VALUES ($1, $2, $3, $4, 7, 'YubiKey', 'hardware', $5)`,
		userID, credID, pubKey, make([]byte, 16), pq.Array([]string{"usb", "nfc"}),
	); err != nil {
		t.Fatalf("insert webauthn: %v", err)
	}

	if _, err := db.ExecContext(ctx, `
		INSERT INTO user_mfa_phone_factors (
			user_id, phone_ciphertext, phone_nonce, encryption_key_version,
			destination_digest, enabled, consent_version, consented_at,
			selected_route, enabled_at
		) VALUES ($1, $2, $3, 1, 'digest-1', TRUE, 'v1', clock_timestamp(), 'text', clock_timestamp())`,
		userID, []byte("cipher-phone"), []byte("nonce-phone!"),
	); err != nil {
		t.Fatalf("insert phone factor: %v", err)
	}

	if _, err := db.ExecContext(ctx, `
		INSERT INTO user_sso_identities (user_id, provider, provider_user_id, provider_email, is_relay_email)
		VALUES ($1, 'google', $2, $3, FALSE)`,
		userID, "sub-"+userID, "sso-"+userID[:8]+"@example.com",
	); err != nil {
		t.Fatalf("insert sso identity: %v", err)
	}

	tx = mustBeginTx(ctx, t, db)
	res, err := OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:      userID,
		TriggerKind: TriggerPasswordChange,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("OpenRecoveryWindowTx(full factors): %v", err)
	}
	mustCommit(t, tx)
	if res.SnapshotID == "" {
		t.Fatal("expected non-empty snapshot ID")
	}
	if len(res.NoticeRecipients) != 2 || res.NoticeRecipients[0] != primaryEmail || res.NoticeRecipients[1] != verifiedBackup {
		t.Fatalf("unexpected NoticeRecipients: %+v", res.NoticeRecipients)
	}

	tx = mustBeginTx(ctx, t, db)
	snap, err := CaptureSnapshotTx(ctx, tx, CaptureInput{
		UserID:      userID,
		TriggerKind: TriggerPasswordChange,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CaptureSnapshotTx(full): %v", err)
	}
	mustCommit(t, tx)

	if !snap.HasTOTP || !snap.TOTPKeyVersion.Valid || snap.TOTPKeyVersion.Int32 != 1 || !snap.TOTPLastStep.Valid || snap.TOTPLastStep.Int64 != 42 {
		t.Fatalf("unexpected TOTP snapshot: HasTOTP=%v ver=%+v step=%+v", snap.HasTOTP, snap.TOTPKeyVersion, snap.TOTPLastStep)
	}
	if len(snap.BackupEmails) != 1 || snap.BackupEmails[0].Email != verifiedBackup {
		t.Fatalf("expected only verified backup email, got %+v", snap.BackupEmails)
	}
	if len(snap.WebAuthnCreds) != 1 || snap.WebAuthnCreds[0].SignCount != 7 {
		t.Fatalf("unexpected webauthn snapshot: %+v", snap.WebAuthnCreds)
	}
	if !snap.HasPhone || !snap.PhoneSelectedRoute.Valid || snap.PhoneSelectedRoute.String != "text" {
		t.Fatalf("unexpected phone snapshot: HasPhone=%v route=%+v", snap.HasPhone, snap.PhoneSelectedRoute)
	}
	if len(snap.SSOIdentities) != 1 || snap.SSOIdentities[0].Provider != "google" {
		t.Fatalf("unexpected sso snapshot: %+v", snap.SSOIdentities)
	}
}

func TestIntegrationAssessDeviceRisk(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	userID, _ := insertTestUser(t, db)
	// Age the account beyond the 24h new-account grace period for baseline checks.
	if _, err := db.ExecContext(ctx, `
		UPDATE users SET created_at = NOW() - INTERVAL '48 hours' WHERE id = $1`, userID); err != nil {
		t.Fatalf("age user: %v", err)
	}

	// Unseen device on aged account with no family -> risky.
	res, err := AssessDeviceRisk(ctx, db, DeviceSignal{UserID: userID})
	if err != nil || !res.Risky || res.Reason != RiskReasonUnseenDevice {
		t.Fatalf("expected unseen_device, got res=%+v err=%v", res, err)
	}

	// Recent (<24h) login family -> still risky.
	recentFamily := uuid.NewString()
	if _, err := db.ExecContext(ctx, `
		INSERT INTO login_families (family_id, user_id, credential_epoch, created_at)
		VALUES ($1, $2, '', NOW() - INTERVAL '1 hour')`, recentFamily, userID); err != nil {
		t.Fatalf("insert recent login family: %v", err)
	}
	res, err = AssessDeviceRisk(ctx, db, DeviceSignal{UserID: userID, LoginFamilyID: recentFamily})
	if err != nil || !res.Risky || res.Reason != RiskReasonUnseenDevice {
		t.Fatalf("expected recent family to remain unseen_device, got res=%+v err=%v", res, err)
	}

	// Mature (>=24h) login family -> not risky.
	matureFamily := uuid.NewString()
	if _, err := db.ExecContext(ctx, `
		INSERT INTO login_families (family_id, user_id, credential_epoch, created_at)
		VALUES ($1, $2, '', NOW() - INTERVAL '25 hours')`, matureFamily, userID); err != nil {
		t.Fatalf("insert mature login family: %v", err)
	}
	res, err = AssessDeviceRisk(ctx, db, DeviceSignal{UserID: userID, LoginFamilyID: matureFamily})
	if err != nil || res.Risky || res.Reason != RiskReasonEstablishedLoginFamily {
		t.Fatalf("expected established_login_family, got res=%+v err=%v", res, err)
	}

	// Trusted recovery device bypasses risk.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO trusted_recovery_devices (user_id, device_name, machine_id)
		VALUES ($1, 'Laptop', 'machine-trusted')`, userID); err != nil {
		t.Fatalf("insert trusted device: %v", err)
	}
	res, err = AssessDeviceRisk(ctx, db, DeviceSignal{UserID: userID, MachineID: "machine-trusted"})
	if err != nil || res.Risky || res.Reason != RiskReasonTrustedRecoveryDevice {
		t.Fatalf("expected trusted_recovery_device, got res=%+v err=%v", res, err)
	}

	// Active refresh token machine mismatch -> risky even for trusted machine.
	tokenID := uuid.NewString()
	if _, err := db.ExecContext(ctx, `
		INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, machine_id, ip_address, user_agent, created_at)
		VALUES ($1, $2, $3, NOW() + INTERVAL '7 days', 'machine-orig', '192.0.2.10', 'Concord/1.0', NOW() - INTERVAL '30 hours')`,
		tokenID, userID, "hash-"+tokenID,
	); err != nil {
		t.Fatalf("insert refresh token: %v", err)
	}
	res, err = AssessDeviceRisk(ctx, db, DeviceSignal{
		UserID:         userID,
		RefreshTokenID: tokenID,
		MachineID:      "machine-other",
	})
	if err != nil || !res.Risky || res.Reason != RiskReasonSessionMachineMismatch {
		t.Fatalf("expected session_machine_mismatch, got res=%+v err=%v", res, err)
	}

	// Known device history (>=24h) -> not risky.
	res, err = AssessDeviceRisk(ctx, db, DeviceSignal{
		UserID:         userID,
		RefreshTokenID: tokenID,
		MachineID:      "machine-orig",
	})
	if err != nil || res.Risky || res.Reason != RiskReasonKnownDeviceHistory {
		t.Fatalf("expected known_device_history, got res=%+v err=%v", res, err)
	}

	// IP mismatch when neither session nor request carries machine_id.
	ipTokenID := uuid.NewString()
	if _, err := db.ExecContext(ctx, `
		INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, machine_id, ip_address, user_agent, created_at)
		VALUES ($1, $2, $3, NOW() + INTERVAL '7 days', '', '198.51.100.1', 'Web/1.0', NOW() - INTERVAL '30 hours')`,
		ipTokenID, userID, "hash-"+ipTokenID,
	); err != nil {
		t.Fatalf("insert ip refresh token: %v", err)
	}
	res, err = AssessDeviceRisk(ctx, db, DeviceSignal{
		UserID:         userID,
		RefreshTokenID: ipTokenID,
		IPAddress:      "198.51.100.99",
	})
	if err != nil || !res.Risky || res.Reason != RiskReasonSessionIPMismatch {
		t.Fatalf("expected session_ip_mismatch, got res=%+v err=%v", res, err)
	}

	// Known device history via IP + UA when machine_id is blank.
	res, err = AssessDeviceRisk(ctx, db, DeviceSignal{
		UserID:         userID,
		RefreshTokenID: ipTokenID,
		IPAddress:      "198.51.100.1",
		UserAgent:      "Web/1.0",
	})
	if err != nil || res.Risky || res.Reason != RiskReasonKnownDeviceHistory {
		t.Fatalf("expected known_device_history via ip+ua, got res=%+v err=%v", res, err)
	}

	// Young account grace period (<24h) with no other machine_id.
	youngUserID, _ := insertTestUser(t, db)
	res, err = AssessDeviceRisk(ctx, db, DeviceSignal{UserID: youngUserID, MachineID: "first-device"})
	if err != nil || res.Risky || res.Reason != RiskReasonNewAccountGrace {
		t.Fatalf("expected new_account_grace, got res=%+v err=%v", res, err)
	}
}

func TestIntegrationChallenges(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	userID, _ := insertTestUser(t, db)
	familyID := uuid.NewString()
	codeHash := sha256.Sum256([]byte("123456"))
	wrongHash := sha256.Sum256([]byte("000000"))

	// Create challenge + LoadChallengeForUpdateTx + LoadChallengeAnyActionForUpdateTx + action mismatch.
	tx := mustBeginTx(ctx, t, db)
	ch, err := CreateChallengeTx(ctx, tx, CreateChallengeInput{
		UserID:                  userID,
		ActionKind:              ActionEmailChangeSecondary,
		LoginFamilyID:           familyID,
		TargetEmailNorm:         "Target@Example.com",
		PrimaryMethod:           "totp",
		AllowedSecondaryMethods: []string{"backup_email", "phone"},
		PrimaryVerified:         true,
		TTL:                     5 * time.Minute,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CreateChallengeTx: %v", err)
	}
	mustCommit(t, tx)

	tx = mustBeginTx(ctx, t, db)
	if _, err := LoadChallengeForUpdateTx(ctx, tx, ch.ID, userID, ActionPasswordChangeSecondary); !errors.Is(err, ErrChallengeNotFound) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeNotFound on action mismatch, got %v", err)
	}
	loaded, err := LoadChallengeAnyActionForUpdateTx(ctx, tx, ch.ID, userID)
	if err != nil || loaded.ID != ch.ID || loaded.ActionKind != ActionEmailChangeSecondary {
		_ = tx.Rollback()
		t.Fatalf("LoadChallengeAnyActionForUpdateTx = (%+v, %v)", loaded, err)
	}
	mustCommit(t, tx)

	// RecordChallengeCodeTx + cooldown enforcement + send limit enforcement.
	tx = mustBeginTx(ctx, t, db)
	if err := RecordChallengeCodeTx(ctx, tx, ch.ID, userID, codeHash[:], "backup_email", uuid.NewString()); err != nil {
		_ = tx.Rollback()
		t.Fatalf("RecordChallengeCodeTx #1: %v", err)
	}
	if err := RecordChallengeCodeTx(ctx, tx, ch.ID, userID, codeHash[:], "backup_email", ""); !errors.Is(err, ErrChallengeSendCooldown) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeSendCooldown, got %v", err)
	}
	mustCommit(t, tx)

	// Move updated_at past cooldown and hit MaxChallengeSends via RecordChallengePhoneSendTx.
	for send := 2; send <= MaxChallengeSends; send++ {
		if _, err := db.ExecContext(ctx, `
			UPDATE account_change_challenges
			SET updated_at = clock_timestamp() - interval '31 seconds'
			WHERE id = $1`, ch.ID); err != nil {
			t.Fatalf("backdate updated_at: %v", err)
		}
		tx = mustBeginTx(ctx, t, db)
		if err := RecordChallengePhoneSendTx(ctx, tx, ch.ID, userID, uuid.NewString()); err != nil {
			_ = tx.Rollback()
			t.Fatalf("RecordChallengePhoneSendTx #%d: %v", send, err)
		}
		mustCommit(t, tx)
	}

	if _, err := db.ExecContext(ctx, `
		UPDATE account_change_challenges
		SET updated_at = clock_timestamp() - interval '31 seconds'
		WHERE id = $1`, ch.ID); err != nil {
		t.Fatalf("backdate updated_at for limit: %v", err)
	}
	tx = mustBeginTx(ctx, t, db)
	if err := RecordChallengePhoneSendTx(ctx, tx, ch.ID, userID, ""); !errors.Is(err, ErrChallengeSendLimit) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeSendLimit, got %v", err)
	}
	_ = tx.Rollback()

	// VerifyAndConsumeChallengeTx happy path + already consumed.
	tx = mustBeginTx(ctx, t, db)
	if err := VerifyAndConsumeChallengeTx(ctx, tx, ch.ID, userID, ActionEmailChangeSecondary, wrongHash[:]); !errors.Is(err, ErrChallengeInvalidCode) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeInvalidCode, got %v", err)
	}
	if err := VerifyAndConsumeChallengeTx(ctx, tx, ch.ID, userID, ActionEmailChangeSecondary, codeHash[:]); err != nil {
		_ = tx.Rollback()
		t.Fatalf("VerifyAndConsumeChallengeTx: %v", err)
	}
	if err := VerifyAndConsumeChallengeTx(ctx, tx, ch.ID, userID, ActionEmailChangeSecondary, codeHash[:]); !errors.Is(err, ErrChallengeConsumed) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeConsumed, got %v", err)
	}
	if err := RecordChallengeCodeTx(ctx, tx, ch.ID, userID, codeHash[:], "backup_email", ""); !errors.Is(err, ErrChallengeConsumed) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeConsumed on send, got %v", err)
	}
	mustCommit(t, tx)

	// Wrong-attempt lockout after MaxChallengeFailedAttempts.
	tx = mustBeginTx(ctx, t, db)
	lockCh, err := CreateChallengeTx(ctx, tx, CreateChallengeInput{
		UserID:        userID,
		ActionKind:    ActionPasswordForgotEmail,
		LoginFamilyID: familyID,
		CodeHash:      codeHash[:],
		TTL:           5 * time.Minute,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CreateChallengeTx(lockout): %v", err)
	}
	for i := 1; i < MaxChallengeFailedAttempts; i++ {
		if err := VerifyAndConsumeChallengeTx(ctx, tx, lockCh.ID, userID, ActionPasswordForgotEmail, wrongHash[:]); !errors.Is(err, ErrChallengeInvalidCode) {
			_ = tx.Rollback()
			t.Fatalf("attempt %d: expected ErrChallengeInvalidCode, got %v", i, err)
		}
	}
	if err := VerifyAndConsumeChallengeTx(ctx, tx, lockCh.ID, userID, ActionPasswordForgotEmail, wrongHash[:]); !errors.Is(err, ErrChallengeExhausted) {
		_ = tx.Rollback()
		t.Fatalf("final attempt: expected ErrChallengeExhausted, got %v", err)
	}
	if err := ConsumeChallengeTx(ctx, tx, lockCh.ID, userID, ActionPasswordForgotEmail); !errors.Is(err, ErrChallengeExhausted) {
		_ = tx.Rollback()
		t.Fatalf("ConsumeChallengeTx(exhausted): expected ErrChallengeExhausted, got %v", err)
	}
	mustCommit(t, tx)

	// ConsumeChallengeTx happy path + already consumed.
	tx = mustBeginTx(ctx, t, db)
	oobCh, err := CreateChallengeTx(ctx, tx, CreateChallengeInput{
		UserID:        userID,
		ActionKind:    ActionPasswordChangeSecondary,
		LoginFamilyID: familyID,
		TTL:           5 * time.Minute,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CreateChallengeTx(oob): %v", err)
	}
	if err := ConsumeChallengeTx(ctx, tx, oobCh.ID, userID, ActionPasswordChangeSecondary); err != nil {
		_ = tx.Rollback()
		t.Fatalf("ConsumeChallengeTx: %v", err)
	}
	if err := ConsumeChallengeTx(ctx, tx, oobCh.ID, userID, ActionPasswordChangeSecondary); !errors.Is(err, ErrChallengeConsumed) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeConsumed, got %v", err)
	}
	mustCommit(t, tx)

	// Expiry enforcement.
	tx = mustBeginTx(ctx, t, db)
	expCh, err := CreateChallengeTx(ctx, tx, CreateChallengeInput{
		UserID:        userID,
		ActionKind:    ActionPasswordForgotSecondary,
		LoginFamilyID: familyID,
		CodeHash:      codeHash[:],
		TTL:           5 * time.Minute,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CreateChallengeTx(expired): %v", err)
	}
	mustCommit(t, tx)

	if _, err := db.ExecContext(ctx, `
		UPDATE account_change_challenges
		SET created_at = clock_timestamp() - interval '10 minutes',
		    expires_at = clock_timestamp() - interval '1 minute'
		WHERE id = $1`, expCh.ID); err != nil {
		t.Fatalf("expire challenge: %v", err)
	}
	tx = mustBeginTx(ctx, t, db)
	if err := VerifyAndConsumeChallengeTx(ctx, tx, expCh.ID, userID, ActionPasswordForgotSecondary, codeHash[:]); !errors.Is(err, ErrChallengeExpired) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeExpired on verify, got %v", err)
	}
	if err := RecordChallengePhoneSendTx(ctx, tx, expCh.ID, userID, ""); !errors.Is(err, ErrChallengeExpired) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeExpired on phone send, got %v", err)
	}
	if err := ConsumeChallengeTx(ctx, tx, expCh.ID, userID, ActionPasswordForgotSecondary); !errors.Is(err, ErrChallengeExpired) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeExpired on consume, got %v", err)
	}
	_ = tx.Rollback()
}

func TestIntegrationSSOReauthProofs(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	userID, _ := insertTestUser(t, db)
	familyID := uuid.NewString()
	epoch := "0123456789abcdef0123456789abcdef"

	token, err := MintSSOReauthProof(ctx, db, MintSSOReauthInput{
		UserID:          userID,
		Provider:        "google",
		Purpose:         SSOReauthPurposeEmailChange,
		CredentialEpoch: epoch,
		LoginFamilyID:   familyID,
	})
	if err != nil {
		t.Fatalf("MintSSOReauthProof: %v", err)
	}

	// Wrong purpose / wrong epoch / wrong family do not consume the proof.
	tx := mustBeginTx(ctx, t, db)
	if _, ok, err := SpendSSOReauthProofTx(ctx, tx, SpendSSOReauthInput{
		Token:           token,
		UserID:          userID,
		Purpose:         SSOReauthPurposePasswordChange,
		CredentialEpoch: epoch,
		LoginFamilyID:   familyID,
	}); err != nil || ok {
		_ = tx.Rollback()
		t.Fatalf("wrong purpose should fail closed: ok=%v err=%v", ok, err)
	}
	if _, ok, err := SpendSSOReauthProofTx(ctx, tx, SpendSSOReauthInput{
		Token:           token,
		UserID:          userID,
		Purpose:         SSOReauthPurposeEmailChange,
		CredentialEpoch: "",
		LoginFamilyID:   familyID,
	}); err != nil || ok {
		_ = tx.Rollback()
		t.Fatalf("wrong epoch should fail closed: ok=%v err=%v", ok, err)
	}
	if _, ok, err := SpendSSOReauthProofTx(ctx, tx, SpendSSOReauthInput{
		Token:           token,
		UserID:          userID,
		Purpose:         SSOReauthPurposeEmailChange,
		CredentialEpoch: epoch,
		LoginFamilyID:   uuid.NewString(),
	}); err != nil || ok {
		_ = tx.Rollback()
		t.Fatalf("wrong family should fail closed: ok=%v err=%v", ok, err)
	}

	// Matching spend succeeds once; replay returns ok=false.
	provider, ok, err := SpendSSOReauthProofTx(ctx, tx, SpendSSOReauthInput{
		Token:           token,
		UserID:          userID,
		Purpose:         SSOReauthPurposeEmailChange,
		CredentialEpoch: epoch,
		LoginFamilyID:   familyID,
	})
	if err != nil || !ok || provider != "google" {
		_ = tx.Rollback()
		t.Fatalf("SpendSSOReauthProofTx = (%q, %v, %v)", provider, ok, err)
	}
	if _, ok, err := SpendSSOReauthProofTx(ctx, tx, SpendSSOReauthInput{
		Token:           token,
		UserID:          userID,
		Purpose:         SSOReauthPurposeEmailChange,
		CredentialEpoch: epoch,
		LoginFamilyID:   familyID,
	}); err != nil || ok {
		_ = tx.Rollback()
		t.Fatalf("replay should fail closed: ok=%v err=%v", ok, err)
	}
	mustCommit(t, tx)

	// Expired proof cannot be spent.
	expToken, err := MintSSOReauthProof(ctx, db, MintSSOReauthInput{
		UserID:          userID,
		Provider:        "apple",
		Purpose:         SSOReauthPurposePasswordChange,
		CredentialEpoch: "",
		LoginFamilyID:   familyID,
	})
	if err != nil {
		t.Fatalf("MintSSOReauthProof(expired): %v", err)
	}
	expSum := sha256.Sum256([]byte(expToken))
	if _, err := db.ExecContext(ctx, `
		UPDATE sso_reauth_proofs
		SET created_at = clock_timestamp() - interval '10 minutes',
		    expires_at = clock_timestamp() - interval '1 minute'
		WHERE token_hash = $1`, expSum[:]); err != nil {
		t.Fatalf("expire sso proof: %v", err)
	}
	tx = mustBeginTx(ctx, t, db)
	if _, ok, err := SpendSSOReauthProofTx(ctx, tx, SpendSSOReauthInput{
		Token:           expToken,
		UserID:          userID,
		Purpose:         SSOReauthPurposePasswordChange,
		CredentialEpoch: "",
		LoginFamilyID:   familyID,
	}); err != nil || ok {
		_ = tx.Rollback()
		t.Fatalf("expired proof should fail closed: ok=%v err=%v", ok, err)
	}
	_ = tx.Rollback()
}

func TestIntegrationSweepExpired(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	eligibleUser, _ := insertTestUser(t, db)
	postUser, _ := insertTestUser(t, db)
	inRecoveryUser, _ := insertTestUser(t, db)
	familyID := uuid.NewString()

	// Expired recovery_eligible + expired snapshot.
	tx := mustBeginTx(ctx, t, db)
	res, err := OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:      eligibleUser,
		TriggerKind: TriggerEmailChange,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("OpenRecoveryWindowTx(eligibleUser): %v", err)
	}
	mustCommit(t, tx)

	if _, err := db.ExecContext(ctx, `
		UPDATE account_recovery_snapshots
		SET created_at = NOW() - INTERVAL '25 hours',
		    expires_at = NOW() - INTERVAL '1 minute'
		WHERE id = $1`, res.SnapshotID); err != nil {
		t.Fatalf("expire snapshot: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		UPDATE account_recovery_states
		SET eligible_opened_at = NOW() - INTERVAL '25 hours',
		    eligible_expires_at = NOW() - INTERVAL '1 minute'
		WHERE user_id = $1`, eligibleUser); err != nil {
		t.Fatalf("expire recovery_eligible state: %v", err)
	}

	// Expired post_recovery state.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO account_recovery_states (user_id, state, post_recovery_until)
		VALUES ($1, 'post_recovery', NOW() - INTERVAL '1 minute')`, postUser); err != nil {
		t.Fatalf("insert expired post_recovery: %v", err)
	}

	// in_recovery must NOT be touched by SweepExpired.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO account_recovery_states (user_id, state, recovery_started_at)
		VALUES ($1, 'in_recovery', NOW() - INTERVAL '48 hours')`, inRecoveryUser); err != nil {
		t.Fatalf("insert in_recovery: %v", err)
	}

	// Expired challenge.
	tx = mustBeginTx(ctx, t, db)
	ch, err := CreateChallengeTx(ctx, tx, CreateChallengeInput{
		UserID:        eligibleUser,
		ActionKind:    ActionEmailChangeSecondary,
		LoginFamilyID: familyID,
		TTL:           5 * time.Minute,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CreateChallengeTx(sweep): %v", err)
	}
	mustCommit(t, tx)
	if _, err := db.ExecContext(ctx, `
		UPDATE account_change_challenges
		SET created_at = NOW() - INTERVAL '10 minutes',
		    expires_at = NOW() - INTERVAL '1 minute'
		WHERE id = $1`, ch.ID); err != nil {
		t.Fatalf("expire challenge for sweep: %v", err)
	}

	// Expired SSO reauth proof.
	token, err := MintSSOReauthProof(ctx, db, MintSSOReauthInput{
		UserID:          eligibleUser,
		Provider:        "google",
		Purpose:         SSOReauthPurposeEmailChange,
		CredentialEpoch: "",
		LoginFamilyID:   familyID,
	})
	if err != nil {
		t.Fatalf("MintSSOReauthProof(sweep): %v", err)
	}
	tokenSum := sha256.Sum256([]byte(token))
	if _, err := db.ExecContext(ctx, `
		UPDATE sso_reauth_proofs
		SET created_at = NOW() - INTERVAL '10 minutes',
		    expires_at = NOW() - INTERVAL '1 minute'
		WHERE token_hash = $1`, tokenSum[:]); err != nil {
		t.Fatalf("expire sso proof for sweep: %v", err)
	}

	if err := SweepExpired(ctx, db); err != nil {
		t.Fatalf("SweepExpired: %v", err)
	}

	var count int
	for _, tc := range []struct {
		name  string
		query string
		arg   any
	}{
		{"snapshot", `SELECT COUNT(*) FROM account_recovery_snapshots WHERE id = $1`, res.SnapshotID},
		{"challenge", `SELECT COUNT(*) FROM account_change_challenges WHERE id = $1`, ch.ID},
		{"sso_proof", `SELECT COUNT(*) FROM sso_reauth_proofs WHERE token_hash = $1`, tokenSum[:]},
	} {
		if err := db.QueryRowContext(ctx, tc.query, tc.arg).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", tc.name, err)
		}
		if count != 0 {
			t.Fatalf("expected expired %s to be deleted, got count=%d", tc.name, count)
		}
	}

	for _, tc := range []struct {
		userID string
		want   State
	}{
		{eligibleUser, StateNone},
		{postUser, StateNone},
		{inRecoveryUser, StateInRecovery},
	} {
		var got string
		if err := db.QueryRowContext(ctx, `SELECT state FROM account_recovery_states WHERE user_id = $1`, tc.userID).Scan(&got); err != nil {
			t.Fatalf("query state for %s: %v", tc.userID, err)
		}
		if got != string(tc.want) {
			t.Fatalf("user %s state = %q, want %q", tc.userID, got, tc.want)
		}
	}
}
