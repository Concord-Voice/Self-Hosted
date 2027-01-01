package accountrecovery

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func TestValidRemediationAction(t *testing.T) {
	valid := []RemediationAction{
		RemediationRestorePrimaryEmail,
		RemediationRestoreBackupEmail,
		RemediationRestorePhone,
		RemediationChangePassword,
		RemediationRewrapE2EEKey,
		RemediationResetE2EEKey,
		RemediationAddMFAFactor,
		RemediationUpdateMFAFactor,
		RemediationRemoveMFAFactor,
		RemediationRevokeSessions,
		RemediationRevokeSSOIdentities,
		RemediationEnterPostRecovery,
	}
	for _, a := range valid {
		if !ValidRemediationAction(a) {
			t.Fatalf("expected %q to be valid", a)
		}
	}
	if ValidRemediationAction("delete_everything") {
		t.Fatal("expected unknown remediation action to be invalid")
	}
}

func TestRemediationDiffSummaryJSON(t *testing.T) {
	orig := RemediationDiffSummary{
		SnapshotID:           "snap-1",
		OriginalPrimaryEmail: "orig@example.com",
		ChangedPrimaryEmails: []string{"evil@example.com"},
		OriginalBackupEmails: []string{"backup@example.com"},
		HasOriginalPhone:     true,
		PostChangeMFAMethods: []string{"totp"},
		HasOldWrappedKey:     false,
		Anomalies:            []SessionAnomaly{},
	}
	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded RemediationDiffSummary
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.SnapshotID != orig.SnapshotID || decoded.OriginalPrimaryEmail != orig.OriginalPrimaryEmail {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}
}

func TestIntegrationRemediationAndAffirmation(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	userID, emailAddr := insertTestUser(t, db)
	deviceHash := sha256.Sum256([]byte("remediation-device"))

	tx := mustBeginTx(ctx, t, db)
	openRes, err := OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:              userID,
		TriggerKind:         TriggerEmailChange,
		NewPrimaryEmail:     "changed-" + emailAddr,
		NewPrimaryEmailNorm: "changed-" + emailAddr,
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

	summary, err := BuildRemediationDiffSummary(ctx, db, userID, openRes.SnapshotID)
	if err != nil {
		t.Fatalf("BuildRemediationDiffSummary: %v", err)
	}
	if summary.OriginalPrimaryEmail != emailAddr {
		t.Fatalf("OriginalPrimaryEmail = %q, want %q", summary.OriginalPrimaryEmail, emailAddr)
	}
	if len(summary.ChangedPrimaryEmails) != 1 || summary.ChangedPrimaryEmails[0] != "changed-"+emailAddr {
		t.Fatalf("unexpected ChangedPrimaryEmails: %v", summary.ChangedPrimaryEmails)
	}

	now := time.Now().UTC()
	tx = mustBeginTx(ctx, t, db)
	// Missing affirmations must fail closed.
	if _, err := CompleteRecoveryAffirmationTx(ctx, tx, CompleteAffirmationInput{
		UserID:                 userID,
		SnapshotID:             openRes.SnapshotID,
		PortalSessionID:        enterRes.PortalSession.ID,
		CrucibleVerifiedAt:     &now,
		PasswordRemediatedAt:   &now,
		AffirmReviewedItems:    false,
		AffirmSessionsReviewed: true,
	}); !errors.Is(err, ErrAffirmationRequired) {
		_ = tx.Rollback()
		t.Fatalf("expected ErrAffirmationRequired, got %v", err)
	}

	until, err := CompleteRecoveryAffirmationTx(ctx, tx, CompleteAffirmationInput{
		UserID:                 userID,
		SnapshotID:             openRes.SnapshotID,
		PortalSessionID:        enterRes.PortalSession.ID,
		CrucibleVerifiedAt:     &now,
		PasswordRemediatedAt:   &now,
		AffirmReviewedItems:    true,
		AffirmSessionsReviewed: true,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CompleteRecoveryAffirmationTx: %v", err)
	}
	mustCommit(t, tx)

	if until.Before(time.Now().UTC().Add(71 * time.Hour)) {
		t.Fatalf("expected post_recovery_until ~72h ahead, got %v", until)
	}

	var state string
	if err := db.QueryRowContext(ctx, `SELECT state FROM account_recovery_states WHERE user_id = $1`, userID).Scan(&state); err != nil {
		t.Fatalf("query state: %v", err)
	}
	if State(state) != StatePostRecovery {
		t.Fatalf("state = %q, want %q", state, StatePostRecovery)
	}
}
