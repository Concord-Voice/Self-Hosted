package accountrecovery

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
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
	calls []mailerCall
	err   error
}

type mailerCall struct {
	to         string
	changeKind string
	portalURL  string
}

func (f *fakeMailer) SendAccountChangeRecoveryNotice(to, changeKind, portalURL string) error {
	f.calls = append(f.calls, mailerCall{to: to, changeKind: changeKind, portalURL: portalURL})
	return f.err
}

func TestServiceAndNotifyRecoveryWindowOpened(t *testing.T) {
	var buf bytes.Buffer
	log := logger.NewWithWriter(&buf)
	fm := &fakeMailer{}

	// Nil receiver getters must not panic.
	var nilSvc *Service
	if nilSvc.PortalURL() != "" || nilSvc.DB() != nil || nilSvc.Events() != nil || nilSvc.Logger() != nil {
		t.Fatal("expected nil Service getters to return zero values")
	}
	nilSvc.NotifyRecoveryWindowOpened(context.Background(), NoticeInput{Recipients: []string{"a@example.com"}})

	svc := NewService(nil, nil, fm, " https://concordvoice.chat/recovery ", nil, log)
	if got := svc.PortalURL(); got != "https://concordvoice.chat/recovery" {
		t.Fatalf("PortalURL() = %q", got)
	}
	if svc.DB() != nil || svc.Events() != nil || svc.Logger() != log {
		t.Fatal("unexpected Service getter values")
	}

	// Nil mailer and empty recipients are silent no-ops.
	NewService(nil, nil, nil, "", nil, log).NotifyRecoveryWindowOpened(context.Background(), NoticeInput{
		Recipients: []string{"alice@example.com"},
		ChangeKind: "email",
	})
	svc.NotifyRecoveryWindowOpened(context.Background(), NoticeInput{
		Recipients: []string{"", "   "},
		ChangeKind: "email",
	})
	if len(fm.calls) != 0 {
		t.Fatalf("expected 0 sends for empty recipients, got %d", len(fm.calls))
	}

	// Canceled caller context must not prevent delivery (detached context).
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	svc.NotifyRecoveryWindowOpened(canceledCtx, NoticeInput{
		Recipients: []string{"alice@example.com", "ALICE@EXAMPLE.COM", "backup@example.com"},
		ChangeKind: string(TriggerEmailChange),
	})

	if len(fm.calls) != 2 {
		t.Fatalf("expected 2 deduplicated sends, got %d", len(fm.calls))
	}
	if fm.calls[0].to != "alice@example.com" || fm.calls[0].changeKind != "email" || fm.calls[1].to != "backup@example.com" {
		t.Fatalf("unexpected recipients/changeKind: %+v", fm.calls)
	}

	// Custom changeKind passes through trimmed.
	svc.NotifyRecoveryWindowOpened(context.Background(), NoticeInput{
		Recipients: []string{"alice@example.com"},
		ChangeKind: " custom ",
	})
	if fm.calls[2].changeKind != "custom" {
		t.Fatalf("expected trimmed custom changeKind, got %q", fm.calls[2].changeKind)
	}

	// Send failure must log fixed failure_class only, never recipient PII.
	fm.err = errors.New("smtp error for alice@example.com")
	svc.NotifyRecoveryWindowOpened(context.Background(), NoticeInput{
		Recipients: []string{"alice@example.com"},
		ChangeKind: string(TriggerPasswordChange),
	})

	logged := buf.String()
	if !strings.Contains(logged, "recovery_notice_send_failed") {
		t.Fatalf("expected fixed failure_class in log, got %q", logged)
	}
	if strings.Contains(logged, "alice@example.com") {
		t.Fatalf("PII leaked into log output: %q", logged)
	}
}
