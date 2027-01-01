//nolint:revive // "api" is the established package name shared with router.go; renaming is out of scope.
package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/oauth"
)

func TestDeriveRecoveryHMACKey(t *testing.T) {
	secrets := []string{
		"",
		"short",
		"exactly-32-bytes-long-secret-key",
		"a-much-longer-jwt-secret-key-that-exceeds-thirty-two-bytes-in-length",
	}

	seen := make(map[string]string, len(secrets))
	for _, secret := range secrets {
		key := deriveRecoveryHMACKey(secret)
		if len(key) != sha256.Size {
			t.Fatalf("secret %q: expected 32-byte key, got %d", secret, len(key))
		}
		if bytes.Equal(key, []byte(secret)) {
			t.Fatalf("secret %q: derived key must differ from raw secret", secret)
		}
		again := deriveRecoveryHMACKey(secret)
		if !bytes.Equal(key, again) {
			t.Fatalf("secret %q: deriveRecoveryHMACKey must be deterministic", secret)
		}
		if prev, dup := seen[string(key)]; dup {
			t.Fatalf("secrets %q and %q produced identical derived key", prev, secret)
		}
		seen[string(key)] = secret

		// Verify HKDF-SHA256 extract/expand domain separation.
		ex := hmac.New(sha256.New, []byte("concordvoice:recovery:v1"))
		ex.Write([]byte(secret))
		prk := ex.Sum(nil)

		ep := hmac.New(sha256.New, prk)
		ep.Write([]byte("concordvoice:account-recovery:hmac-key:v1\x01"))
		want := ep.Sum(nil)
		if !bytes.Equal(key, want) {
			t.Fatalf("secret %q: derived key does not match expected HKDF-SHA256 output", secret)
		}
	}
}

func TestRunDummyArgon2Work(t *testing.T) {
	runDummyArgon2Work()
}

func TestVerifyRecoveryOldPassword(t *testing.T) {
	const pw = "CorrectHorseBatteryStaple!1"
	hash, err := auth.HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	snap := accountrecovery.SnapshotData{OldPasswordHash: hash}
	if !verifyRecoveryOldPassword(context.Background(), snap, pw) {
		t.Fatal("expected valid password to verify")
	}
	if verifyRecoveryOldPassword(context.Background(), snap, "WrongPassword!123") {
		t.Fatal("expected wrong password to fail")
	}
	if verifyRecoveryOldPassword(context.Background(), accountrecovery.SnapshotData{}, pw) {
		t.Fatal("expected empty hash to fail closed")
	}
	if verifyRecoveryOldPassword(context.Background(), snap, "") {
		t.Fatal("expected empty password to fail closed")
	}
}

func TestVerifyRecoverySSOReauth(t *testing.T) {
	snap := accountrecovery.SnapshotData{
		SSOIdentities: []accountrecovery.SSOIdentitySnap{
			{ID: "id-1", Provider: "google", ProviderUserID: "sub-123"},
		},
	}
	in := accountrecovery.VerifySSOReauthInput{
		Provider:      "google",
		IDToken:       "token",
		Nonce:         "nonce",
		ExpectedNonce: "nonce",
	}

	t.Run("nil registry fails closed", func(t *testing.T) {
		for _, instanceType := range []string{"self-hosted", "hosted"} {
			ok, err := verifyRecoverySSOReauth(context.Background(), instanceType, nil, snap, in)
			if err != nil {
				t.Fatalf("instanceType %q: expected nil error, got %v", instanceType, err)
			}
			if ok {
				t.Fatalf("instanceType %q: expected fail-closed false", instanceType)
			}
		}
	})

	t.Run("unregistered provider fails closed", func(t *testing.T) {
		reg := oauth.NewRegistry()
		ok, err := verifyRecoverySSOReauth(context.Background(), "hosted", reg, snap, in)
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if ok {
			t.Fatal("expected fail-closed false")
		}
	})
}

func TestRecoveryPortalWiring_DescriptorLookup(t *testing.T) {
	t.Run("returns real descriptor from snapshot", func(t *testing.T) {
		snap := &accountrecovery.SnapshotRow{
			Data: accountrecovery.SnapshotData{
				OldDescriptor: sql.NullString{String: "desc-v1-abc", Valid: true},
			},
		}
		got, err := recoveryDescriptorLookup(context.Background(), nil, "old@example.com", snap)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "desc-v1-abc" {
			t.Fatalf("got %q, want %q", got, "desc-v1-abc")
		}
	})

	t.Run("empty snapshot descriptor fails closed without authHandler", func(t *testing.T) {
		if _, err := recoveryDescriptorLookup(context.Background(), nil, "old@example.com", nil); err == nil {
			t.Fatal("expected error when authHandler is nil and snapshot is nil")
		}
		emptySnap := &accountrecovery.SnapshotRow{}
		if _, err := recoveryDescriptorLookup(context.Background(), nil, "old@example.com", emptySnap); err == nil {
			t.Fatal("expected error when authHandler is nil and snapshot descriptor is empty")
		}
	})
}

func TestRecoveryPortalWiring_SendChannelCode_FailsClosed(t *testing.T) {
	snap := accountrecovery.SnapshotData{
		OldPrimaryEmail: "old@example.com",
	}
	if err := sendRecoveryChannelCode(context.Background(), nil, accountrecovery.CrucibleChannelPrimaryEmail, snap, "123456"); err == nil {
		t.Fatal("expected error when emailSvc is nil for primary_email")
	}
	if err := sendRecoveryChannelCode(context.Background(), nil, accountrecovery.CrucibleChannelBackupEmail, snap, "123456"); err == nil {
		t.Fatal("expected error when backup emails are empty")
	}
	if err := sendRecoveryChannelCode(context.Background(), nil, accountrecovery.CrucibleChannelPhone, snap, "123456"); err == nil {
		t.Fatal("expected error for phone raw OTP send")
	}
	if err := sendRecoveryChannelCode(context.Background(), nil, accountrecovery.CrucibleChannel("unknown"), snap, "123456"); err == nil {
		t.Fatal("expected error for unknown channel")
	}
}

func TestRecoveryPortalWiring_VerifyPreChangeMFA_FailsClosed(t *testing.T) {
	snap := accountrecovery.SnapshotRow{}
	for _, method := range []string{"webauthn", "unknown", "totp", "backup_code"} {
		ok, err := verifyRecoveryPreChangeMFATx(context.Background(), nil, nil, snap, method, "123456")
		if err != nil {
			t.Fatalf("method %q: expected nil error, got %v", method, err)
		}
		if ok {
			t.Fatalf("method %q: expected fail-closed false", method)
		}
	}
}
