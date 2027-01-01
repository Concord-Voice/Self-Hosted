package accountrecovery

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func TestComputeRequiredChannels(t *testing.T) {
	tests := []struct {
		name    string
		snap    SnapshotData
		want    []CrucibleChannel
		wantErr error
	}{
		{
			name:    "no channels fails closed",
			snap:    SnapshotData{},
			wantErr: ErrNoRecoveryChannel,
		},
		{
			name: "single primary email fail-open",
			snap: SnapshotData{OldPrimaryEmail: "user@example.com"},
			want: []CrucibleChannel{CrucibleChannelPrimaryEmail},
		},
		{
			name: "multiple backup emails collapse to one channel",
			snap: SnapshotData{
				OldPrimaryEmail: "user@example.com",
				BackupEmails: []BackupEmailSnap{
					{ID: "b1", Email: "b1@example.com"},
					{ID: "b2", Email: "b2@example.com"},
				},
			},
			want: []CrucibleChannel{CrucibleChannelPrimaryEmail, CrucibleChannelBackupEmail},
		},
		{
			name: "all three channels present",
			snap: SnapshotData{
				OldPrimaryEmail: "user@example.com",
				BackupEmails:    []BackupEmailSnap{{ID: "b1", Email: "b1@example.com"}},
				HasPhone:        true,
			},
			want: []CrucibleChannel{CrucibleChannelPrimaryEmail, CrucibleChannelBackupEmail, CrucibleChannelPhone},
		},
		{
			name: "nullable email with phone only",
			snap: SnapshotData{HasPhone: true},
			want: []CrucibleChannel{CrucibleChannelPhone},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ComputeRequiredChannels(tc.snap)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestComputeRequiredNonChannelMFACount(t *testing.T) {
	tests := []struct {
		name string
		snap SnapshotData
		want int
	}{
		{name: "none", snap: SnapshotData{}, want: 0},
		{name: "totp only", snap: SnapshotData{HasTOTP: true}, want: 1},
		{name: "totp and backup codes do not double count", snap: SnapshotData{HasTOTP: true, BackupCodesHash: []string{"h1"}, MFAMethods: []string{"totp", "backup_code"}}, want: 1},
		{name: "webauthn only", snap: SnapshotData{WebAuthnCreds: []WebAuthnCredSnap{{ID: "w1"}}}, want: 1},
		{name: "totp and webauthn", snap: SnapshotData{HasTOTP: true, WebAuthnCreds: []WebAuthnCredSnap{{ID: "w1"}}}, want: 2},
		{name: "email and phone ignored", snap: SnapshotData{MFAMethods: []string{"email", "phone", "backup_email"}}, want: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ComputeRequiredNonChannelMFACount(tc.snap); got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func TestCheckDeviceMatchesContainment(t *testing.T) {
	a := sha256.Sum256([]byte("device-a"))
	b := sha256.Sum256([]byte("device-b"))
	if !CheckDeviceMatchesContainment(a[:], a[:]) {
		t.Fatal("expected identical hashes to match")
	}
	if CheckDeviceMatchesContainment(a[:], b[:]) {
		t.Fatal("expected different hashes not to match")
	}
	if CheckDeviceMatchesContainment([]byte("short"), []byte("short")) {
		t.Fatal("expected short hashes to fail")
	}
}

func TestValidCrucibleChannel(t *testing.T) {
	valid := []CrucibleChannel{
		CrucibleChannelPrimaryEmail,
		CrucibleChannelBackupEmail,
		CrucibleChannelPhone,
		CrucibleChannelTOTP,
		CrucibleChannelWebAuthn,
		CrucibleChannelBackupCode,
		CrucibleChannelOldPassword,
	}
	for _, c := range valid {
		if !ValidCrucibleChannel(c) {
			t.Fatalf("expected %q to be valid", c)
		}
	}
	if ValidCrucibleChannel("sms") {
		t.Fatal("expected unknown channel to be invalid")
	}
}

func TestIntegrationCrucibleChallengeAndCompletion(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	userID, _ := insertTestUser(t, db)
	deviceHash := sha256.Sum256([]byte("crucible-device"))

	tx := mustBeginTx(ctx, t, db)
	openRes, err := OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:      userID,
		TriggerKind: TriggerEmailChange,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("OpenRecoveryWindowTx: %v", err)
	}
	enterRes, err := EnterInRecoveryTx(ctx, tx, EnterInRecoveryInput{
		UserID:               userID,
		SnapshotID:           openRes.SnapshotID,
		DeviceCredentialHash: deviceHash[:],
		RequiredChannels:     []CrucibleChannel{CrucibleChannelPrimaryEmail},
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("EnterInRecoveryTx: %v", err)
	}
	mustCommit(t, tx)

	// Create challenge and verify wrong code then right code.
	tx = mustBeginTx(ctx, t, db)
	ch, code, err := CreateCrucibleChannelChallengeTx(ctx, tx, CreateCrucibleChallengeInput{
		UserID:            userID,
		PortalSessionID:   enterRes.PortalSession.ID,
		SnapshotID:        openRes.SnapshotID,
		Channel:           CrucibleChannelPrimaryEmail,
		DestinationDigest: "sha256:dest",
		TTL:               10 * time.Minute,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CreateCrucibleChannelChallengeTx: %v", err)
	}
	if ch.SendCount != 1 || len(code) != 6 {
		_ = tx.Rollback()
		t.Fatalf("unexpected challenge: sendCount=%d codeLen=%d", ch.SendCount, len(code))
	}

	// Resend within cooldown must fail.
	if _, _, err := CreateCrucibleChannelChallengeTx(ctx, tx, CreateCrucibleChallengeInput{
		UserID:          userID,
		PortalSessionID: enterRes.PortalSession.ID,
		SnapshotID:      openRes.SnapshotID,
		Channel:         CrucibleChannelPrimaryEmail,
	}); !errors.Is(err, ErrChallengeSendCooldown) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrChallengeSendCooldown, got %v", err)
	}

	if err := VerifyCrucibleChannelCodeTx(ctx, tx, enterRes.PortalSession.ID, CrucibleChannelPrimaryEmail, "000000"); !errors.Is(err, ErrChallengeInvalidCode) {
		_ = tx.Rollback()
		t.Fatalf("wrong code: got %v, want %v", err, ErrChallengeInvalidCode)
	}
	if err := VerifyCrucibleChannelCodeTx(ctx, tx, enterRes.PortalSession.ID, CrucibleChannelPrimaryEmail, code); err != nil {
		_ = tx.Rollback()
		t.Fatalf("right code: %v", err)
	}

	// Recording primary_email alone does not pass without old_password.
	passed, err := RecordCrucibleFactorVerifiedTx(ctx, tx, userID, enterRes.PortalSession.ID, CrucibleChannelPrimaryEmail, []CrucibleChannel{CrucibleChannelPrimaryEmail}, 0)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("RecordCrucibleFactorVerifiedTx(primary_email): %v", err)
	}
	if passed {
		_ = tx.Rollback()
		t.Fatal("expected passed=false before old_password verified")
	}

	// Recording old_password completes the crucible.
	passed, err = RecordCrucibleFactorVerifiedTx(ctx, tx, userID, enterRes.PortalSession.ID, CrucibleChannelOldPassword, []CrucibleChannel{CrucibleChannelPrimaryEmail}, 0)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("RecordCrucibleFactorVerifiedTx(old_password): %v", err)
	}
	if !passed {
		_ = tx.Rollback()
		t.Fatal("expected passed=true after required channel + old_password")
	}
	mustCommit(t, tx)
}
