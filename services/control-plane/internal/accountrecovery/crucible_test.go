package accountrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"errors"
	"reflect"
	"strings"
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

func fakeCrucibleChallengeRows(id string, ch CrucibleChannel, sendCount, failed int, expired, cooldown bool) driver.Rows {
	return &fakeRows{
		cols: []string{
			"id", "user_id", "portal_session_id", "snapshot_id", "channel", "destination_digest",
			"send_count", "failed_attempts", "verified_at", "consumed_at",
			"expires_at", "created_at", "updated_at", "expired", "cooldown_active",
		},
		data: [][]driver.Value{{
			id, "u1", "ps1", "snap1", string(ch), "sha256:dest",
			int64(sendCount), int64(failed), nil, nil,
			testNow.Add(10 * time.Minute), testNow, testNow, expired, cooldown,
		}},
	}
}

func fakeCrucibleChallengeReturningRows(id string, ch CrucibleChannel, sendCount int) driver.Rows {
	return &fakeRows{
		cols: []string{
			"id", "user_id", "portal_session_id", "snapshot_id", "channel", "destination_digest",
			"send_count", "failed_attempts", "verified_at", "consumed_at",
			"expires_at", "created_at", "updated_at",
		},
		data: [][]driver.Value{{
			id, "u1", "ps1", "snap1", string(ch), "sha256:dest",
			int64(sendCount), int64(0), nil, nil,
			testNow.Add(10 * time.Minute), testNow, testNow,
		}},
	}
}

func TestCreateCrucibleChannelChallengeTxUnit(t *testing.T) {
	ctx := context.Background()

	if _, _, err := CreateCrucibleChannelChallengeTx(ctx, nil, CreateCrucibleChallengeInput{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil tx: got %v, want ErrInvalidInput", err)
	}

	t.Run("send limit reached", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "cooldown_active") {
					return fakeCrucibleChallengeRows("c1", CrucibleChannelPrimaryEmail, MaxChallengeSends, 0, false, false), nil
				}
				return &fakeRows{}, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, _, err := CreateCrucibleChannelChallengeTx(ctx, tx, CreateCrucibleChallengeInput{
			UserID: "u1", PortalSessionID: "ps1", SnapshotID: "snap1", Channel: CrucibleChannelPrimaryEmail,
		}); !errors.Is(err, ErrChallengeSendLimit) {
			t.Fatalf("got %v, want ErrChallengeSendLimit", err)
		}
	})

	t.Run("cooldown active", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "cooldown_active") {
					return fakeCrucibleChallengeRows("c1", CrucibleChannelPrimaryEmail, 1, 0, false, true), nil
				}
				return &fakeRows{}, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, _, err := CreateCrucibleChannelChallengeTx(ctx, tx, CreateCrucibleChallengeInput{
			UserID: "u1", PortalSessionID: "ps1", SnapshotID: "snap1", Channel: CrucibleChannelPrimaryEmail,
		}); !errors.Is(err, ErrChallengeSendCooldown) {
			t.Fatalf("got %v, want ErrChallengeSendCooldown", err)
		}
	})

	t.Run("resend updates existing challenge", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "cooldown_active") {
					return fakeCrucibleChallengeRows("c1", CrucibleChannelPrimaryEmail, 1, 0, false, false), nil
				}
				if strings.Contains(q, "UPDATE account_recovery_crucible_challenges") {
					return fakeCrucibleChallengeReturningRows("c1", CrucibleChannelPrimaryEmail, 2), nil
				}
				return &fakeRows{}, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		ch, code, err := CreateCrucibleChannelChallengeTx(ctx, tx, CreateCrucibleChallengeInput{
			UserID: "u1", PortalSessionID: "ps1", SnapshotID: "snap1",
			Channel: CrucibleChannelPrimaryEmail, DestinationDigest: "sha256:dest",
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if ch.SendCount != 2 || len(code) != 6 {
			t.Fatalf("unexpected resend result: sendCount=%d codeLen=%d", ch.SendCount, len(code))
		}
	})

	t.Run("lock query error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return nil, errors.New("boom")
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, _, err := CreateCrucibleChannelChallengeTx(ctx, tx, CreateCrucibleChallengeInput{
			UserID: "u1", PortalSessionID: "ps1", SnapshotID: "snap1", Channel: CrucibleChannelPrimaryEmail,
		}); err == nil {
			t.Fatal("expected error from lock query")
		}
	})

	t.Run("update error on resend", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "cooldown_active") {
					return fakeCrucibleChallengeRows("c1", CrucibleChannelPrimaryEmail, 1, 0, false, false), nil
				}
				return nil, errors.New("update boom")
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, _, err := CreateCrucibleChannelChallengeTx(ctx, tx, CreateCrucibleChallengeInput{
			UserID: "u1", PortalSessionID: "ps1", SnapshotID: "snap1", Channel: CrucibleChannelPrimaryEmail,
		}); err == nil {
			t.Fatal("expected error from update query")
		}
	})

	t.Run("insert error when no existing challenge", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "cooldown_active") {
					return &fakeRows{}, nil
				}
				return nil, errors.New("insert boom")
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, _, err := CreateCrucibleChannelChallengeTx(ctx, tx, CreateCrucibleChallengeInput{
			UserID: "u1", PortalSessionID: "ps1", SnapshotID: "snap1", Channel: CrucibleChannelPrimaryEmail,
		}); err == nil {
			t.Fatal("expected error from insert query")
		}
	})

	t.Run("expired exhausted row cannot be reset", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "cooldown_active") {
					return fakeCrucibleChallengeRows("c-expired", CrucibleChannelPrimaryEmail, 1, MaxChallengeFailedAttempts, true, false), nil
				}
				t.Fatalf("unexpected query: %s", q)
				return nil, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, _, err := CreateCrucibleChannelChallengeTx(ctx, tx, CreateCrucibleChallengeInput{
			UserID: "u1", PortalSessionID: "ps1", SnapshotID: "snap1", Channel: CrucibleChannelPrimaryEmail,
		}); !errors.Is(err, ErrChallengeExhausted) {
			t.Fatalf("got %v, want ErrChallengeExhausted", err)
		}
	})

	t.Run("cumulative sends across expired rows cannot be reset", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "cooldown_active") {
					return &fakeRows{
						cols: []string{
							"id", "user_id", "portal_session_id", "snapshot_id", "channel", "destination_digest",
							"send_count", "failed_attempts", "verified_at", "consumed_at",
							"expires_at", "created_at", "updated_at", "expired", "cooldown_active",
						},
						data: [][]driver.Value{
							{"c2", "u1", "ps1", "snap1", string(CrucibleChannelPrimaryEmail), "sha256:dest", int64(2), int64(1), nil, nil, testNow.Add(-time.Minute), testNow, testNow, true, false},
							{"c1", "u1", "ps1", "snap1", string(CrucibleChannelPrimaryEmail), "sha256:dest", int64(MaxChallengeSends - 2), int64(1), nil, testNow, testNow.Add(-time.Hour), testNow, testNow, true, false},
						},
					}, nil
				}
				t.Fatalf("unexpected query: %s", q)
				return nil, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, _, err := CreateCrucibleChannelChallengeTx(ctx, tx, CreateCrucibleChallengeInput{
			UserID: "u1", PortalSessionID: "ps1", SnapshotID: "snap1", Channel: CrucibleChannelPrimaryEmail,
		}); !errors.Is(err, ErrChallengeSendLimit) {
			t.Fatalf("got %v, want ErrChallengeSendLimit", err)
		}
	})
}

func TestVerifyCrucibleChannelCodeTxUnit(t *testing.T) {
	ctx := context.Background()
	goodCode := "123456"
	goodHash := sha256.Sum256([]byte(goodCode))

	if err := VerifyCrucibleChannelCodeTx(ctx, nil, "ps1", CrucibleChannelPrimaryEmail, goodCode); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil tx: got %v, want ErrInvalidInput", err)
	}

	tests := []struct {
		name      string
		queryRows driver.Rows
		queryErr  error
		execErr   error
		code      string
		wantErr   error
	}{
		{
			name:      "not found",
			queryRows: &fakeRows{},
			code:      goodCode,
			wantErr:   ErrChallengeNotFound,
		},
		{
			name:     "query error",
			queryErr: errors.New("db down"),
			code:     goodCode,
		},
		{
			name: "expired",
			queryRows: &fakeRows{
				cols: []string{"id", "code_hash", "failed_attempts", "consumed_at", "expired"},
				data: [][]driver.Value{{"c1", goodHash[:], int64(0), nil, true}},
			},
			code:    goodCode,
			wantErr: ErrChallengeExpired,
		},
		{
			name: "short hash",
			queryRows: &fakeRows{
				cols: []string{"id", "code_hash", "failed_attempts", "consumed_at", "expired"},
				data: [][]driver.Value{{"c1", []byte("short"), int64(0), nil, false}},
			},
			code:    goodCode,
			wantErr: ErrChallengeInvalidCode,
		},
		{
			name: "wrong code increments",
			queryRows: &fakeRows{
				cols: []string{"id", "code_hash", "failed_attempts", "consumed_at", "expired"},
				data: [][]driver.Value{{"c1", goodHash[:], int64(0), nil, false}},
			},
			code:    "000000",
			wantErr: ErrChallengeInvalidCode,
		},
		{
			name: "wrong code exhausts",
			queryRows: &fakeRows{
				cols: []string{"id", "code_hash", "failed_attempts", "consumed_at", "expired"},
				data: [][]driver.Value{{"c1", goodHash[:], int64(MaxChallengeFailedAttempts - 1), nil, false}},
			},
			code:    "000000",
			wantErr: ErrChallengeExhausted,
		},
		{
			name: "wrong code exec error",
			queryRows: &fakeRows{
				cols: []string{"id", "code_hash", "failed_attempts", "consumed_at", "expired"},
				data: [][]driver.Value{{"c1", goodHash[:], int64(0), nil, false}},
			},
			execErr: errors.New("inc fail"),
			code:    "000000",
		},
		{
			name: "right code consumes",
			queryRows: &fakeRows{
				cols: []string{"id", "code_hash", "failed_attempts", "consumed_at", "expired"},
				data: [][]driver.Value{{"c1", goodHash[:], int64(0), nil, false}},
			},
			code: goodCode,
		},
		{
			name: "right code consume error",
			queryRows: &fakeRows{
				cols: []string{"id", "code_hash", "failed_attempts", "consumed_at", "expired"},
				data: [][]driver.Value{{"c1", goodHash[:], int64(0), nil, false}},
			},
			execErr: errors.New("consume fail"),
			code:    goodCode,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := newFakeDB(t, &fakeDBState{
				queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
					if tc.queryErr != nil {
						return nil, tc.queryErr
					}
					return tc.queryRows, nil
				},
				execFn: func(string, []driver.NamedValue) (driver.Result, error) {
					if tc.execErr != nil {
						return nil, tc.execErr
					}
					return fakeResult{affected: 1}, nil
				},
			})
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()

			err = VerifyCrucibleChannelCodeTx(ctx, tx, "ps1", CrucibleChannelPrimaryEmail, tc.code)
			if tc.queryErr != nil || tc.execErr != nil {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestRecordCrucibleFactorVerifiedTxUnit(t *testing.T) {
	ctx := context.Background()

	if _, err := RecordCrucibleFactorVerifiedTx(ctx, nil, "u1", "ps1", CrucibleChannelPrimaryEmail, nil, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil tx: got %v, want ErrInvalidInput", err)
	}

	t.Run("not passed updates verified array", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{
					cols: []string{"verified"},
					data: [][]driver.Value{{"{primary_email}"}},
				}, nil
			},
			execFn: func(string, []driver.NamedValue) (driver.Result, error) {
				return fakeResult{affected: 1}, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		passed, err := RecordCrucibleFactorVerifiedTx(ctx, tx, "u1", "ps1", CrucibleChannelOldPassword, []CrucibleChannel{CrucibleChannelPrimaryEmail}, 1)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if passed {
			t.Fatal("expected passed=false when required MFA family not yet verified")
		}
	})

	t.Run("passed with MFA family completes", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{
					cols: []string{"verified"},
					data: [][]driver.Value{{"{primary_email,old_password}"}},
				}, nil
			},
			execFn: func(string, []driver.NamedValue) (driver.Result, error) {
				return fakeResult{affected: 1}, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		passed, err := RecordCrucibleFactorVerifiedTx(ctx, tx, "u1", "ps1", CrucibleChannelTOTP, []CrucibleChannel{CrucibleChannelPrimaryEmail}, 1)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !passed {
			t.Fatal("expected passed=true when all channels, old_password, and MFA satisfied")
		}
	})

	t.Run("lock state error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return nil, errors.New("lock fail")
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := RecordCrucibleFactorVerifiedTx(ctx, tx, "u1", "ps1", CrucibleChannelPrimaryEmail, nil, 0); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("update error on not-passed", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{
					cols: []string{"verified"},
					data: [][]driver.Value{{"{}"}},
				}, nil
			},
			execFn: func(string, []driver.NamedValue) (driver.Result, error) {
				return nil, errors.New("update fail")
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := RecordCrucibleFactorVerifiedTx(ctx, tx, "u1", "ps1", CrucibleChannelPrimaryEmail, []CrucibleChannel{CrucibleChannelPrimaryEmail}, 0); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("mark passed exec error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{
					cols: []string{"verified"},
					data: [][]driver.Value{{"{primary_email}"}},
				}, nil
			},
			execFn: func(string, []driver.NamedValue) (driver.Result, error) {
				return nil, errors.New("mark fail")
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := RecordCrucibleFactorVerifiedTx(ctx, tx, "u1", "ps1", CrucibleChannelOldPassword, []CrucibleChannel{CrucibleChannelPrimaryEmail}, 0); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("mark portal session error", func(t *testing.T) {
		calls := 0
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{
					cols: []string{"verified"},
					data: [][]driver.Value{{"{primary_email}"}},
				}, nil
			},
			execFn: func(string, []driver.NamedValue) (driver.Result, error) {
				calls++
				if calls == 2 {
					return fakeResult{affected: 0}, nil
				}
				return fakeResult{affected: 1}, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := RecordCrucibleFactorVerifiedTx(ctx, tx, "u1", "ps1", CrucibleChannelOldPassword, []CrucibleChannel{CrucibleChannelPrimaryEmail}, 0); err == nil {
			t.Fatal("expected error when portal session update affects 0 rows")
		}
	})
}

func TestIsCrucibleCompleteBranches(t *testing.T) {
	if isCrucibleComplete([]string{"old_password"}, []CrucibleChannel{CrucibleChannelPrimaryEmail}, 0) {
		t.Fatal("expected false when required channel missing")
	}
	if isCrucibleComplete([]string{"primary_email", "old_password", "totp", "backup_code"}, []CrucibleChannel{CrucibleChannelPrimaryEmail}, 2) {
		t.Fatal("expected false when backup_code collides with totp family")
	}
	if !isCrucibleComplete([]string{"primary_email", "old_password", "totp", "webauthn"}, []CrucibleChannel{CrucibleChannelPrimaryEmail}, 2) {
		t.Fatal("expected true when totp + webauthn satisfy requiredMFACount=2")
	}
}
