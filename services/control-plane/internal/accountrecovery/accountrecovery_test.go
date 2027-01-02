package accountrecovery

import (
	"bytes"
	"context"
	"database/sql/driver"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

func TestComputeUnusedSecondaryMethods(t *testing.T) {
	all := EnrolledFactors{
		TOTPConfirmed: true,
		WebAuthn:      true,
		BackupEmail:   true,
		Phone:         true,
	}

	tests := []struct {
		name     string
		enrolled EnrolledFactors
		consumed []string
		want     []string
	}{
		{
			name:     "all enrolled none consumed keeps deterministic order",
			enrolled: all,
			consumed: nil,
			want:     []string{"totp", "webauthn", "backup_email", "phone"},
		},
		{
			name:     "backup_code maps to totp family",
			enrolled: all,
			consumed: []string{"backup_code"},
			want:     []string{"webauthn", "backup_email", "phone"},
		},
		{
			name:     "totp consumed excludes totp",
			enrolled: all,
			consumed: []string{" TOTP "},
			want:     []string{"webauthn", "backup_email", "phone"},
		},
		{
			name:     "multiple consumed including duplicates and blanks",
			enrolled: all,
			consumed: []string{"", "webauthn", "backup_code", "totp"},
			want:     []string{"backup_email", "phone"},
		},
		{
			name:     "all enrolled exhausted returns empty slice",
			enrolled: all,
			consumed: []string{"totp", "webauthn", "backup_email", "phone"},
			want:     []string{},
		},
		{
			name:     "only totp enrolled and consumed via backup_code exhausts",
			enrolled: EnrolledFactors{TOTPConfirmed: true},
			consumed: []string{"backup_code"},
			want:     []string{},
		},
		{
			name:     "none enrolled returns empty slice",
			enrolled: EnrolledFactors{},
			consumed: []string{"totp"},
			want:     []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ComputeUnusedSecondaryMethods(tc.enrolled, tc.consumed)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ComputeUnusedSecondaryMethods() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDeduplicateRecipients(t *testing.T) {
	tests := []struct {
		name string
		raw  []string
		want []string
	}{
		{
			name: "nil input",
			raw:  nil,
			want: nil,
		},
		{
			name: "only blanks",
			raw:  []string{"", "   "},
			want: nil,
		},
		{
			name: "case-insensitive dedup preserves first casing and order",
			raw:  []string{"  Alice@Example.com ", "bob@example.com", "alice@example.com", "", "BOB@EXAMPLE.COM"},
			want: []string{"Alice@Example.com", "bob@example.com"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := DeduplicateRecipients(tc.raw)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("DeduplicateRecipients() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestValidEnums(t *testing.T) {
	for _, k := range []TriggerKind{
		TriggerEmailChange,
		TriggerPasswordChange,
		TriggerForgotPasswordChange,
		TriggerForgotPasswordReset,
	} {
		if !ValidTriggerKind(k) {
			t.Fatalf("expected ValidTriggerKind(%q) = true", k)
		}
	}
	if ValidTriggerKind("unknown") {
		t.Fatal("expected ValidTriggerKind(\"unknown\") = false")
	}

	for _, a := range []ActionKind{
		ActionEmailChangeSecondary,
		ActionPasswordChangeSecondary,
		ActionPasswordForgotEmail,
		ActionPasswordForgotSecondary,
	} {
		if !ValidActionKind(a) {
			t.Fatalf("expected ValidActionKind(%q) = true", a)
		}
	}
	if ValidActionKind("unknown") {
		t.Fatal("expected ValidActionKind(\"unknown\") = false")
	}
}

func TestPostRecoveryCooldownError(t *testing.T) {
	until := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	err := &PostRecoveryCooldownError{Until: until}
	if !strings.Contains(err.Error(), "2026-12-31T12:00:00Z") {
		t.Fatalf("unexpected error string: %q", err.Error())
	}
}

func TestInputValidationWithoutDB(t *testing.T) {
	ctx := context.Background()

	if err := EnforceChangeAllowedTx(ctx, nil, "u1", true); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if _, err := OpenRecoveryWindowTx(ctx, nil, OpenWindowInput{UserID: "u1", TriggerKind: TriggerEmailChange}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if _, err := CaptureSnapshotTx(ctx, nil, CaptureInput{UserID: "u1", TriggerKind: TriggerEmailChange}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if res, err := AssessDeviceRisk(ctx, nil, DeviceSignal{UserID: "u1"}); !errors.Is(err, ErrInvalidInput) || !res.Risky {
		t.Fatalf("expected fail-closed ErrInvalidInput, got res=%+v err=%v", res, err)
	}
	if _, err := CreateChallengeTx(ctx, nil, CreateChallengeInput{UserID: "u1", ActionKind: ActionEmailChangeSecondary, LoginFamilyID: "f1"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if _, err := LoadChallengeForUpdateTx(ctx, nil, "c1", "u1", ActionEmailChangeSecondary); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if _, err := LoadChallengeAnyActionForUpdateTx(ctx, nil, "c1", "u1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if err := RecordChallengePhoneSendTx(ctx, nil, "c1", "u1", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if err := RecordChallengeCodeTx(ctx, nil, "c1", "u1", make([]byte, 32), "primary_email", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if err := VerifyAndConsumeChallengeTx(ctx, nil, "c1", "u1", ActionEmailChangeSecondary, make([]byte, 16)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if _, err := MintSSOReauthProof(ctx, nil, MintSSOReauthInput{UserID: "u1", Provider: "google", Purpose: SSOReauthPurposeEmailChange, LoginFamilyID: "f1"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if _, _, err := SpendSSOReauthProofTx(ctx, nil, SpendSSOReauthInput{Token: "tok", UserID: "u1", Purpose: SSOReauthPurposeEmailChange, LoginFamilyID: "f1"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if err := SweepExpired(ctx, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
}

func TestOpenRecoveryWindowTx_LocksStatesBeforeInsertSnapshot(t *testing.T) {
	ctx := context.Background()
	captureQuery := func(q string, _ []driver.NamedValue) (driver.Rows, error) {
		switch {
		case strings.Contains(q, "FROM users"):
			return &fakeRows{
				cols: []string{"username", "email", "password_hash", "credential_descriptor", "mfa_methods"},
				data: [][]driver.Value{{"alice", "alice@example.test", "hash", []byte("desc"), "{}"}},
			}, nil
		case strings.Contains(q, "INSERT INTO account_recovery_snapshots"):
			return &fakeRows{cols: []string{"id"}, data: [][]driver.Value{{"snap-1"}}}, nil
		case strings.Contains(q, "INSERT INTO account_recovery_states"):
			return &fakeRows{cols: []string{"eligible_expires_at"}, data: [][]driver.Value{{time.Now().UTC().Add(24 * time.Hour)}}}, nil
		default:
			return &fakeRows{}, nil
		}
	}

	t.Run("lock error aborts before snapshot insert", func(t *testing.T) {
		var sawInsert bool
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, args []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "INSERT INTO account_recovery_snapshots") {
					sawInsert = true
				}
				return captureQuery(q, args)
			},
			execFn: func(q string, _ []driver.NamedValue) (driver.Result, error) {
				if strings.Contains(q, "LOCK TABLE account_recovery_states IN ROW EXCLUSIVE MODE") {
					return nil, errors.New("lock failed")
				}
				return fakeResult{affected: 1}, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		_, err = OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
			UserID:      "u1",
			TriggerKind: TriggerEmailChange,
		})
		if err == nil || !strings.Contains(err.Error(), "lock recovery states for window") {
			t.Fatalf("got %v, want wrapped lock recovery states error", err)
		}
		if sawInsert {
			t.Fatal("snapshot insert must not run when states lock fails")
		}
	})

	t.Run("locks states before inserting snapshot", func(t *testing.T) {
		var order []string
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(q string, args []driver.NamedValue) (driver.Rows, error) {
				if strings.Contains(q, "INSERT INTO account_recovery_snapshots") {
					order = append(order, "insert_snapshot")
				}
				if strings.Contains(q, "INSERT INTO account_recovery_states") {
					order = append(order, "upsert_state")
				}
				return captureQuery(q, args)
			},
			execFn: func(q string, _ []driver.NamedValue) (driver.Result, error) {
				if strings.Contains(q, "LOCK TABLE account_recovery_states IN ROW EXCLUSIVE MODE") {
					order = append(order, "lock_states")
				}
				return fakeResult{affected: 1}, nil
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		_, err = OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
			UserID:      "u1",
			TriggerKind: TriggerEmailChange,
		})
		if err != nil {
			t.Fatalf("OpenRecoveryWindowTx: %v", err)
		}
		if len(order) < 3 || order[0] != "lock_states" || order[1] != "insert_snapshot" || order[2] != "upsert_state" {
			t.Fatalf("unexpected lock/write order: %v", order)
		}
	})
}

func TestIsValidCredentialEpoch(t *testing.T) {
	if !isValidCredentialEpoch("") {
		t.Fatal("empty epoch should be valid")
	}
	if !isValidCredentialEpoch("0123456789abcdef0123456789abcdef") {
		t.Fatal("32 lowercase hex epoch should be valid")
	}
	if isValidCredentialEpoch("0123456789ABCDEF0123456789ABCDEF") {
		t.Fatal("uppercase hex epoch should be invalid")
	}
	if isValidCredentialEpoch("0123") {
		t.Fatal("short epoch should be invalid")
	}
}

type fakeMailer struct {
	mu    sync.Mutex
	calls []mailerCall
	err   error
	block chan struct{}
}

type mailerCall struct {
	to         string
	changeKind string
	portalURL  string
}

func (f *fakeMailer) SendAccountChangeRecoveryNotice(to, changeKind, portalURL string) error {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, mailerCall{to: to, changeKind: changeKind, portalURL: portalURL})
	return f.err
}

func (f *fakeMailer) snapshot() []mailerCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]mailerCall(nil), f.calls...)
}

func TestServiceAndNotifyRecoveryWindowOpened(t *testing.T) {
	var buf bytes.Buffer
	log := logger.NewWithWriter(&buf)
	fm := &fakeMailer{}

	// A nil receiver must not panic.
	var nilSvc *Service
	nilSvc.NotifyRecoveryWindowOpened(context.Background(), NoticeInput{Recipients: []string{"a@example.com"}})

	const portalURL = "https://recovery.example.test"
	svc := NewService(fm, " "+portalURL+" ", log)

	// Nil mailer and empty recipients are silent no-ops.
	NewService(nil, "", log).NotifyRecoveryWindowOpened(context.Background(), NoticeInput{
		Recipients: []string{"alice@example.com"},
		ChangeKind: "email",
	})
	svc.NotifyRecoveryWindowOpened(context.Background(), NoticeInput{
		Recipients: []string{"", "   "},
		ChangeKind: "email",
	})
	if n := len(fm.snapshot()); n != 0 {
		t.Fatalf("expected 0 sends for empty recipients, got %d", n)
	}

	// The notice goes out in the background and outlives a canceled request.
	fm.block = make(chan struct{})
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	svc.NotifyRecoveryWindowOpened(canceledCtx, NoticeInput{
		Recipients: []string{"alice@example.com", "ALICE@EXAMPLE.COM", "backup@example.com"},
		ChangeKind: "email",
	})
	close(fm.block)
	deadline := time.Now().Add(5 * time.Second)
	for len(fm.snapshot()) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	want := []mailerCall{
		{to: "alice@example.com", changeKind: "email", portalURL: portalURL},
		{to: "backup@example.com", changeKind: "email", portalURL: portalURL},
	}
	if got := fm.snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("sent %+v, want %+v", got, want)
	}

	// A failed or timed-out send logs a fixed failure_class, never an address.
	fm.err = errors.New("smtp error for alice@example.com")
	svc.sendRecoveryNotices(context.Background(), []string{"alice@example.com"}, "password")
	svc.sendRecoveryNotices(canceledCtx, []string{"alice@example.com"}, "password")
	if n := len(fm.snapshot()); n != 3 {
		t.Fatalf("a spent deadline must send nothing more, got %d sends", n)
	}
	logged := buf.String()
	for _, class := range []string{"recovery_notice_send_failed", "recovery_notice_timeout"} {
		if !strings.Contains(logged, class) {
			t.Fatalf("expected failure_class %s in log, got %q", class, logged)
		}
	}
	if strings.Contains(logged, "alice@example.com") {
		t.Fatalf("PII leaked into log output: %q", logged)
	}
}

func TestSecondaryFactorsOffer(t *testing.T) {
	for _, tc := range []struct {
		name        string
		factors     SecondaryFactors
		consumed    []string
		wantMethods []string
		wantWaiting bool
	}{
		{"mature factor is offered", SecondaryFactors{Enrolled: EnrolledFactors{WebAuthn: true}, Maturing: []string{"totp"}}, nil, []string{"webauthn"}, false},
		{"only a maturing factor makes the user wait", SecondaryFactors{Maturing: []string{"totp"}}, []string{"webauthn"}, []string{}, true},
		{"the consumed factor itself is no reason to wait", SecondaryFactors{Maturing: []string{"totp"}}, []string{"backup_code"}, []string{}, false},
		{"no factor at all", SecondaryFactors{}, nil, []string{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			methods, waiting := tc.factors.Offer(tc.consumed)
			if !reflect.DeepEqual(methods, tc.wantMethods) || waiting != tc.wantWaiting {
				t.Fatalf("Offer() = (%v, %v), want (%v, %v)", methods, waiting, tc.wantMethods, tc.wantWaiting)
			}
		})
	}
}

func TestFactorHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"alice@example.com":    "a***@example.com",
		"a@example.com":        "***@example.com",
		"  bob@concord.test  ": "b***@concord.test",
		"not-an-email":         "***",
		"":                     "***",
	} {
		if got := MaskEmailAddress(in); got != want {
			t.Fatalf("MaskEmailAddress(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"TOTP": "totp", "backup_code": "totp", " webauthn ": "webauthn", "phone": "phone"} {
		if got := CanonicalFactorFamily(in); got != want {
			t.Fatalf("CanonicalFactorFamily(%q) = %q, want %q", in, got, want)
		}
	}
	code, err := GenerateSixDigitCode()
	if err != nil || len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		t.Fatalf("GenerateSixDigitCode() = (%q, %v)", code, err)
	}
	for err, want := range map[error]bool{
		ErrChallengeExhausted: true, ErrChallengeInvalidCode: true, ErrInvalidInput: true, errors.New("db down"): false,
	} {
		if got := IsChallengeRefusal(err); got != want {
			t.Fatalf("IsChallengeRefusal(%v) = %v, want %v", err, got, want)
		}
	}
}
