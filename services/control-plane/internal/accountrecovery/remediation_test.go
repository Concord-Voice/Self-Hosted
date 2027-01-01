package accountrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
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

func TestRemediationHelpersUnit(t *testing.T) {
	chain := []summaryChainRow{
		{id: "s1", oldPrimaryEmail: "orig@example.com", newPrimaryEmail: "step1@example.com"},
		{id: "s2", oldPrimaryEmail: "step1@example.com", newPrimaryEmail: "STEP1@example.com"},
		{id: "s3", oldPrimaryEmail: "step1@example.com", newPrimaryEmail: "orig@example.com"},
		{id: "s4", oldPrimaryEmail: "orig@example.com", newPrimaryEmail: ""},
		{id: "s5", oldPrimaryEmail: "orig@example.com", newPrimaryEmail: "step2@example.com"},
	}
	if got := pickBaselineSummary(chain, "s2").id; got != "s2" {
		t.Fatalf("pickBaselineSummary(s2) = %q, want s2", got)
	}
	if got := pickBaselineSummary(chain, "missing").id; got != "s1" {
		t.Fatalf("pickBaselineSummary(missing) = %q, want s1", got)
	}
	if got := pickBaselineSummary(chain, "  ").id; got != "s1" {
		t.Fatalf("pickBaselineSummary(blank) = %q, want s1", got)
	}

	changed := collectChangedEmails(chain, "orig@example.com")
	wantChanged := []string{"step1@example.com", "step2@example.com"}
	if !reflect.DeepEqual(changed, wantChanged) {
		t.Fatalf("collectChangedEmails = %v, want %v", changed, wantChanged)
	}

	if got := decodeBackupEmailStrings(nil); len(got) != 0 {
		t.Fatalf("decodeBackupEmailStrings(nil) = %v, want empty", got)
	}
	if got := decodeBackupEmailStrings([]byte("{bad json")); len(got) != 0 {
		t.Fatalf("decodeBackupEmailStrings(bad) = %v, want empty", got)
	}
	backupRaw, err := json.Marshal([]BackupEmailSnap{{Email: "b1@example.com"}, {Email: "  "}, {Email: "b2@example.com"}})
	if err != nil {
		t.Fatalf("marshal backup emails: %v", err)
	}
	wantBackups := []string{"b1@example.com", "b2@example.com"}
	if got := decodeBackupEmailStrings(backupRaw); !reflect.DeepEqual(got, wantBackups) {
		t.Fatalf("decodeBackupEmailStrings = %v, want %v", got, wantBackups)
	}
}

func TestRecordRemediationActionTxUnit(t *testing.T) {
	ctx := context.Background()
	if err := RecordRemediationActionTx(ctx, nil, "u1", "s1", "ps1", RemediationChangePassword); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil tx: got %v, want ErrInvalidInput", err)
	}

	db := newFakeDB(t, &fakeDBState{
		execFn: func(string, []driver.NamedValue) (driver.Result, error) {
			return nil, errors.New("insert fail")
		},
	})
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := RecordRemediationActionTx(ctx, tx, "u1", "s1", "ps1", RemediationChangePassword); err == nil {
		t.Fatal("expected error from exec")
	}
}

func TestBuildRemediationDiffSummaryUnit(t *testing.T) {
	ctx := context.Background()

	if _, err := BuildRemediationDiffSummary(ctx, nil, "u1", "s1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil db: got %v, want ErrInvalidInput", err)
	}

	t.Run("query error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return nil, errors.New("chain fail")
			},
		})
		if _, err := BuildRemediationDiffSummary(ctx, db, "u1", "s1"); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("empty chain returns ErrSnapshotNotFound", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{}, nil
			},
		})
		if _, err := BuildRemediationDiffSummary(ctx, db, "u1", "s1"); !errors.Is(err, ErrSnapshotNotFound) {
			t.Fatalf("got %v, want ErrSnapshotNotFound", err)
		}
	})

	backupJSON, err := json.Marshal([]BackupEmailSnap{{ID: "b1", Email: "backup@example.com"}})
	if err != nil {
		t.Fatalf("marshal backup emails: %v", err)
	}
	chainRows := func() driver.Rows {
		return &fakeRows{
			cols: []string{
				"id", "old_primary_email", "new_primary_email", "backup_emails_snapshot",
				"mfa_methods_snapshot", "has_phone", "has_old_key",
				"old_key_derivation_salt", "old_key_derivation_alg", "old_public_key",
			},
			data: [][]driver.Value{{
				"snap-1", "orig@example.com", "evil@example.com", backupJSON,
				"{totp}", true, true,
				[]byte("salt123"), "argon2id", []byte("pub456"),
			}},
		}
	}

	t.Run("full summary with old wrapped key and anomalies", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return chainRows(), nil
				case strings.Contains(q, "FROM users"):
					return &fakeRows{
						cols: []string{"mfa_methods"},
						data: [][]driver.Value{{"{totp,webauthn}"}},
					}, nil
				case strings.Contains(q, "FROM account_recovery_session_anomalies"):
					return &fakeRows{
						cols: []string{
							"id", "snapshot_id", "user_id", "session_id", "family_id",
							"device_name", "user_agent", "ip_prefix", "device_fingerprint_hmac",
							"session_created_at", "last_used_at", "revoked_at",
							"used_new_credentials", "is_suspicious",
						},
						data: [][]driver.Value{{
							"a1", "snap-1", "u1", "sess-1", "fam-1",
							"Laptop", "UA/1", "192.0.2.0/24", []byte{1, 2, 3},
							testNow, testNow, testNow, true, true,
						}},
					}, nil
				}
				return &fakeRows{}, nil
			},
		})
		summary, err := BuildRemediationDiffSummary(ctx, db, "u1", "snap-1")
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if summary.SnapshotID != "snap-1" || !summary.HasOldWrappedKey || summary.OldKeyAlg != "argon2id" {
			t.Fatalf("unexpected summary: %+v", summary)
		}
		if !reflect.DeepEqual(summary.PostChangeMFAMethods, []string{"webauthn"}) {
			t.Fatalf("PostChangeMFAMethods = %v, want [webauthn]", summary.PostChangeMFAMethods)
		}
		if len(summary.Anomalies) != 1 || summary.Anomalies[0].IPPrefix != "192.0.2.0/24" {
			t.Fatalf("unexpected anomalies: %+v", summary.Anomalies)
		}
	})

	t.Run("mfa query error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "FROM account_recovery_snapshots") {
					return chainRows(), nil
				}
				return nil, errors.New("users fail")
			},
		})
		if _, err := BuildRemediationDiffSummary(ctx, db, "u1", "snap-1"); err == nil {
			t.Fatal("expected error from mfa query")
		}
	})

	t.Run("anomalies query error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				switch {
				case strings.Contains(q, "FROM account_recovery_snapshots"):
					return chainRows(), nil
				case strings.Contains(q, "FROM users"):
					return &fakeRows{
						cols: []string{"mfa_methods"},
						data: [][]driver.Value{{"{totp}"}},
					}, nil
				default:
					return nil, errors.New("anomalies fail")
				}
			},
		})
		if _, err := BuildRemediationDiffSummary(ctx, db, "u1", "snap-1"); err == nil {
			t.Fatal("expected error from anomalies query")
		}
	})
}

func TestCompleteRecoveryAffirmationTxUnit(t *testing.T) {
	ctx := context.Background()
	now := testNow

	if _, err := CompleteRecoveryAffirmationTx(ctx, nil, CompleteAffirmationInput{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil tx: got %v, want ErrInvalidInput", err)
	}

	validIn := CompleteAffirmationInput{
		UserID: "u1", SnapshotID: "snap-1", PortalSessionID: "ps1",
		CrucibleVerifiedAt: &now, PasswordRemediatedAt: &now,
		AffirmReviewedItems: true, AffirmSessionsReviewed: true,
	}

	t.Run("not in_recovery returns ErrAffirmationRequired", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{}, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := CompleteRecoveryAffirmationTx(ctx, tx, validIn); !errors.Is(err, ErrAffirmationRequired) {
			t.Fatalf("got %v, want ErrAffirmationRequired", err)
		}
	})

	t.Run("state update error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return nil, errors.New("update fail")
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := CompleteRecoveryAffirmationTx(ctx, tx, validIn); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("consume snapshots error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{
					cols: []string{"post_recovery_until"},
					data: [][]driver.Value{{now.Add(72 * time.Hour)}},
				}, nil
			},
			execFn: func(q string, _ []driver.NamedValue) (driver.Result, error) {
				if strings.Contains(q, "UPDATE account_recovery_snapshots") {
					return nil, errors.New("consume fail")
				}
				return fakeResult{affected: 1}, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := CompleteRecoveryAffirmationTx(ctx, tx, validIn); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("revoke portal sessions error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{
					cols: []string{"post_recovery_until"},
					data: [][]driver.Value{{now.Add(72 * time.Hour)}},
				}, nil
			},
			execFn: func(q string, _ []driver.NamedValue) (driver.Result, error) {
				if strings.Contains(q, "recovery_portal_sessions") {
					return nil, errors.New("revoke fail")
				}
				return fakeResult{affected: 1}, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := CompleteRecoveryAffirmationTx(ctx, tx, validIn); err == nil {
			t.Fatal("expected error")
		}
	})
}
