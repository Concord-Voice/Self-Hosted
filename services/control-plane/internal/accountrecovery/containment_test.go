package accountrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func TestConstantWorkFailureAlwaysInvokesDummy(t *testing.T) {
	called := false
	err := ConstantWorkFailure(func() { called = true })
	if !called {
		t.Fatal("expected dummyVerifyFn to be called")
	}
	if !errors.Is(err, ErrContainmentFailed) {
		t.Fatalf("got err=%v, want %v", err, ErrContainmentFailed)
	}

	if err := ConstantWorkFailure(nil); !errors.Is(err, ErrContainmentFailed) {
		t.Fatalf("nil dummyVerifyFn: got err=%v, want %v", err, ErrContainmentFailed)
	}
}

func TestContainmentInputValidation(t *testing.T) {
	ctx := context.Background()
	if _, err := IsInRecovery(ctx, nil, "u1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("IsInRecovery(nil db): got %v, want %v", err, ErrInvalidInput)
	}
	if _, err := IsInRecovery(ctx, &sql.DB{}, " "); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("IsInRecovery(blank user): got %v, want %v", err, ErrInvalidInput)
	}
	if _, err := IsInRecoveryTx(ctx, nil, "u1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("IsInRecoveryTx(nil tx): got %v, want %v", err, ErrInvalidInput)
	}
	if _, err := LoadEarliestActiveSnapshotTx(ctx, nil, "u1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("LoadEarliestActiveSnapshotTx(nil tx): got %v, want %v", err, ErrInvalidInput)
	}
	if _, _, _, err := LoadActiveSnapshotByOldEmailTx(ctx, nil, "a@example.com"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("LoadActiveSnapshotByOldEmailTx(nil tx): got %v, want %v", err, ErrInvalidInput)
	}
	if _, err := EnterInRecoveryTx(ctx, nil, EnterInRecoveryInput{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("EnterInRecoveryTx(nil tx): got %v, want %v", err, ErrInvalidInput)
	}
}

func TestIntegrationContainmentLifecycle(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	userID, emailAddr := insertTestUser(t, db)

	inRec, err := IsInRecovery(ctx, db, userID)
	if err != nil {
		t.Fatalf("IsInRecovery(none): %v", err)
	}
	if inRec {
		t.Fatal("expected IsInRecovery=false before recovery window")
	}

	// Open two snapshots in the active chain to verify earliest-snapshot anchoring.
	tx := mustBeginTx(ctx, t, db)
	res1, err := OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:              userID,
		TriggerKind:         TriggerEmailChange,
		NewPrimaryEmail:     "step1-" + emailAddr,
		NewPrimaryEmailNorm: "step1-" + emailAddr,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("OpenRecoveryWindowTx(1): %v", err)
	}
	mustCommit(t, tx)

	tx = mustBeginTx(ctx, t, db)
	_, err = OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:              userID,
		TriggerKind:         TriggerPasswordChange,
		NewPrimaryEmail:     "step2-" + emailAddr,
		NewPrimaryEmailNorm: "step2-" + emailAddr,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("OpenRecoveryWindowTx(2): %v", err)
	}
	mustCommit(t, tx)

	tx = mustBeginTx(ctx, t, db)
	earliest, err := LoadEarliestActiveSnapshotTx(ctx, tx, userID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("LoadEarliestActiveSnapshotTx: %v", err)
	}
	if earliest.ID != res1.SnapshotID {
		_ = tx.Rollback()
		t.Fatalf("LoadEarliestActiveSnapshotTx got %s, want %s", earliest.ID, res1.SnapshotID)
	}

	foundUID, byEmail, found, err := LoadActiveSnapshotByOldEmailTx(ctx, tx, "  "+emailAddr+" ")
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("LoadActiveSnapshotByOldEmailTx: %v", err)
	}
	if !found || foundUID != userID || byEmail.ID != res1.SnapshotID {
		_ = tx.Rollback()
		t.Fatalf("unexpected LoadActiveSnapshotByOldEmailTx result: found=%v uid=%s snap=%s", found, foundUID, byEmail.ID)
	}
	mustCommit(t, tx)

	// Enter in_recovery.
	deviceHash := sha256.Sum256([]byte("test-device"))
	identHMAC := sha256.Sum256([]byte("test-ident"))

	tx = mustBeginTx(ctx, t, db)
	enterRes, err := EnterInRecoveryTx(ctx, tx, EnterInRecoveryInput{
		UserID:               userID,
		SnapshotID:           res1.SnapshotID,
		DeviceCredentialHash: deviceHash[:],
		Reason:               "user_reported_compromise",
		RequiredChannels:     []CrucibleChannel{CrucibleChannelPrimaryEmail},
		IdentifierHMAC:       identHMAC[:],
		OriginIP:             "127.0.0.1",
		UserAgent:            "unit-test",
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("EnterInRecoveryTx: %v", err)
	}
	mustCommit(t, tx)

	if enterRes.PortalToken == "" || enterRes.PortalSession.ID == "" {
		t.Fatalf("expected non-empty portal session and token, got %+v", enterRes)
	}

	inRec, err = IsInRecovery(ctx, db, userID)
	if err != nil {
		t.Fatalf("IsInRecovery(in_recovery): %v", err)
	}
	if !inRec {
		t.Fatal("expected IsInRecovery=true after EnterInRecoveryTx")
	}

	tx = mustBeginTx(ctx, t, db)
	inRecTx, err := IsInRecoveryTx(ctx, tx, userID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("IsInRecoveryTx: %v", err)
	}
	mustCommit(t, tx)
	if !inRecTx {
		t.Fatal("expected IsInRecoveryTx=true after EnterInRecoveryTx")
	}
}

func TestContainmentUnitBranches(t *testing.T) {
	ctx := context.Background()

	t.Run("IsInRecovery true and error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{cols: []string{"exists"}, data: [][]driver.Value{{true}}}, nil
			},
		})
		got, err := IsInRecovery(ctx, db, "u1")
		if err != nil || !got {
			t.Fatalf("IsInRecovery = (%v, %v), want (true, nil)", got, err)
		}

		errDB := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return nil, errors.New("db err")
			},
		})
		if _, err := IsInRecovery(ctx, errDB, "u1"); err == nil {
			t.Fatal("expected error")
		}

		tx, err := errDB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := IsInRecoveryTx(ctx, tx, "u1"); err == nil {
			t.Fatal("expected tx error")
		}
	})

	t.Run("decodeSnapshotJSON errors", func(t *testing.T) {
		var data SnapshotData
		if err := decodeSnapshotJSON([]byte("{bad"), nil, nil, &data); err == nil {
			t.Fatal("expected backup emails unmarshal error")
		}
		if err := decodeSnapshotJSON(nil, []byte("{bad"), nil, &data); err == nil {
			t.Fatal("expected webauthn unmarshal error")
		}
		if err := decodeSnapshotJSON(nil, nil, []byte("{bad"), &data); err == nil {
			t.Fatal("expected sso unmarshal error")
		}
	})

	t.Run("LoadEarliestActiveSnapshotTx not found and error", func(t *testing.T) {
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
		if _, err := LoadEarliestActiveSnapshotTx(ctx, tx, "u1"); !errors.Is(err, ErrSnapshotNotFound) {
			t.Fatalf("got %v, want ErrSnapshotNotFound", err)
		}

		errDB := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return nil, errors.New("query err")
			},
		})
		tx2, err := errDB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx2.Rollback() }()
		if _, err := LoadEarliestActiveSnapshotTx(ctx, tx2, "u1"); err == nil {
			t.Fatal("expected error")
		}
		if _, _, _, err := LoadActiveSnapshotByOldEmailTx(ctx, tx2, "a@example.com"); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("EnterInRecoveryTx error and truncation branches", func(t *testing.T) {
		devHash := sha256.Sum256([]byte("dev"))
		baseIn := EnterInRecoveryInput{
			UserID:               "u1",
			SnapshotID:           "snap-1",
			DeviceCredentialHash: devHash[:],
			Reason:               strings.Repeat("r", 80),
			RequiredChannels:     []CrucibleChannel{CrucibleChannelPrimaryEmail},
			IdentifierHMAC:       devHash[:],
			CredentialEpoch:      "0123456789abcdef0123456789abcdef",
			PreChangeEpoch:       "0123456789abcdef0123456789abcdef",
		}

		// Bad device hash length.
		badDB := newFakeDB(t, &fakeDBState{})
		txBad, err := badDB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		badIn := baseIn
		badIn.DeviceCredentialHash = []byte("short")
		if _, err := EnterInRecoveryTx(ctx, txBad, badIn); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("short hash: got %v, want ErrInvalidInput", err)
		}
		_ = txBad.Rollback()

		cases := []struct {
			name    string
			queryFn func(q string, _ []driver.NamedValue) (driver.Rows, error)
			execFn  func(q string, _ []driver.NamedValue) (driver.Result, error)
			wantErr error
		}{
			{
				name: "user not found",
				queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
					return &fakeRows{}, nil
				},
				wantErr: ErrContainmentFailed,
			},
			{
				name: "user lock error",
				queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
					return nil, errors.New("lock user fail")
				},
			},
			{
				name: "state not found",
				queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
					if strings.Contains(q, "FROM users") {
						return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"u1"}}}, nil
					}
					return &fakeRows{}, nil
				},
				wantErr: ErrContainmentFailed,
			},
			{
				name: "lock recovery states error",
				queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
					switch {
					case strings.Contains(q, "FROM users"):
						return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"u1"}}}, nil
					case strings.Contains(q, "FROM account_recovery_states"):
						return &fakeRows{cols: []string{"state"}, data: [][]driver.Value{{"recovery_eligible"}}}, nil
					default:
						return &fakeRows{}, nil
					}
				},
				execFn: func(q string, _ []driver.NamedValue) (driver.Result, error) {
					if strings.Contains(q, "LOCK TABLE account_recovery_states IN ROW EXCLUSIVE MODE") {
						return nil, errors.New("lock recovery states fail")
					}
					return fakeResult{affected: 1}, nil
				},
			},
			{
				name: "consume expired prior snapshots error",
				queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
					switch {
					case strings.Contains(q, "FROM users"):
						return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"u1"}}}, nil
					case strings.Contains(q, "FROM account_recovery_states"):
						return &fakeRows{cols: []string{"state"}, data: [][]driver.Value{{"recovery_eligible"}}}, nil
					default:
						return &fakeRows{}, nil
					}
				},
				execFn: func(q string, _ []driver.NamedValue) (driver.Result, error) {
					if strings.Contains(q, "UPDATE account_recovery_snapshots") {
						return nil, errors.New("consume prior fail")
					}
					return fakeResult{affected: 1}, nil
				},
			},
			{
				name: "snapshot not found",
				queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
					if strings.Contains(q, "FROM users") {
						return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"u1"}}}, nil
					}
					if strings.Contains(q, "FROM account_recovery_states") {
						return &fakeRows{cols: []string{"state"}, data: [][]driver.Value{{"recovery_eligible"}}}, nil
					}
					return &fakeRows{}, nil
				},
				wantErr: ErrSnapshotNotFound,
			},
			{
				name: "update state error",
				queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
					switch {
					case strings.Contains(q, "FROM users"):
						return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"u1"}}}, nil
					case strings.Contains(q, "FROM account_recovery_states"):
						return &fakeRows{cols: []string{"state"}, data: [][]driver.Value{{"recovery_eligible"}}}, nil
					case strings.Contains(q, "FROM account_recovery_snapshots"):
						return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"snap-1"}}}, nil
					default:
						return &fakeRows{}, nil
					}
				},
				execFn: func(q string, _ []driver.NamedValue) (driver.Result, error) {
					if strings.Contains(q, "UPDATE account_recovery_states") {
						return nil, errors.New("update state fail")
					}
					return fakeResult{affected: 1}, nil
				},
			},
			{
				name: "revoke refresh tokens error",
				queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
					switch {
					case strings.Contains(q, "FROM users"):
						return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"u1"}}}, nil
					case strings.Contains(q, "FROM account_recovery_states"):
						return &fakeRows{cols: []string{"state"}, data: [][]driver.Value{{"recovery_eligible"}}}, nil
					case strings.Contains(q, "FROM account_recovery_snapshots"):
						return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"snap-1"}}}, nil
					default:
						return &fakeRows{}, nil
					}
				},
				execFn: func(q string, _ []driver.NamedValue) (driver.Result, error) {
					if strings.Contains(q, "UPDATE refresh_tokens") {
						return nil, errors.New("revoke fail")
					}
					return fakeResult{affected: 1}, nil
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				db := newFakeDB(t, &fakeDBState{queryFn: tc.queryFn, execFn: tc.execFn})
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback() }()

				_, err = EnterInRecoveryTx(ctx, tx, baseIn)
				if tc.wantErr != nil {
					if !errors.Is(err, tc.wantErr) {
						t.Fatalf("got %v, want %v", err, tc.wantErr)
					}
					return
				}
				if err == nil {
					t.Fatal("expected error, got nil")
				}
			})
		}

		t.Run("locks states in ROW EXCLUSIVE before consuming prior snapshots", func(t *testing.T) {
			var execs []string
			db := newFakeDB(t, &fakeDBState{
				queryFn: func(q string, _ []driver.NamedValue) (driver.Rows, error) {
					switch {
					case strings.Contains(q, "FROM users"):
						return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"u1"}}}, nil
					case strings.Contains(q, "FROM account_recovery_states"):
						return &fakeRows{cols: []string{"state"}, data: [][]driver.Value{{"recovery_eligible"}}}, nil
					case strings.Contains(q, "FROM account_recovery_snapshots"):
						return &fakeRows{}, nil
					default:
						return &fakeRows{}, nil
					}
				},
				execFn: func(q string, _ []driver.NamedValue) (driver.Result, error) {
					execs = append(execs, q)
					return fakeResult{affected: 1}, nil
				},
			})
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()

			if _, err := EnterInRecoveryTx(ctx, tx, baseIn); !errors.Is(err, ErrSnapshotNotFound) {
				t.Fatalf("got %v, want ErrSnapshotNotFound", err)
			}
			if len(execs) < 2 {
				t.Fatalf("expected at least 2 exec calls, got %d: %v", len(execs), execs)
			}
			if !strings.Contains(execs[0], "LOCK TABLE account_recovery_states IN ROW EXCLUSIVE MODE") {
				t.Fatalf("exec[0] = %q, want LOCK TABLE account_recovery_states IN ROW EXCLUSIVE MODE", execs[0])
			}
			if !strings.Contains(execs[1], "UPDATE account_recovery_snapshots") {
				t.Fatalf("exec[1] = %q, want UPDATE account_recovery_snapshots", execs[1])
			}
		})
	})
}
