//nolint:revive // "api" is the established package name shared with router.go; renaming is out of scope.
package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/accountrecovery"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/auth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/credepoch"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/email"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/mfa"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/oauth"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/websocket"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
)

type wiringFakeDriver struct{}

func (wiringFakeDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("use sql.OpenDB")
}

type wiringFakeConnector struct {
	execFn  func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error)
	queryFn func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error)
}

func (c *wiringFakeConnector) Connect(context.Context) (driver.Conn, error) {
	return &wiringFakeConn{execFn: c.execFn, queryFn: c.queryFn}, nil
}

func (c *wiringFakeConnector) Driver() driver.Driver { return wiringFakeDriver{} }

type wiringFakeConn struct {
	execFn  func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error)
	queryFn func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error)
}

func (c *wiringFakeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported")
}
func (c *wiringFakeConn) Close() error              { return nil }
func (c *wiringFakeConn) Begin() (driver.Tx, error) { return wiringFakeTx{}, nil }
func (c *wiringFakeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return wiringFakeTx{}, nil
}

func (c *wiringFakeConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if c.execFn != nil {
		return c.execFn(ctx, query, args)
	}
	return wiringFakeResult(1), nil
}

func (c *wiringFakeConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.queryFn != nil {
		return c.queryFn(ctx, query, args)
	}
	return &wiringFakeRows{}, nil
}

type wiringFakeTx struct{}

func (wiringFakeTx) Commit() error   { return nil }
func (wiringFakeTx) Rollback() error { return nil }

type wiringFakeResult int64

func (r wiringFakeResult) LastInsertId() (int64, error) { return 0, nil }
func (r wiringFakeResult) RowsAffected() (int64, error) { return int64(r), nil }

type wiringFakeRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *wiringFakeRows) Columns() []string { return r.cols }
func (r *wiringFakeRows) Close() error      { return nil }
func (r *wiringFakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func openWiringFakeTx(
	t *testing.T,
	execFn func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error),
	queryFn func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error),
) *sql.Tx {
	t.Helper()
	db := sql.OpenDB(&wiringFakeConnector{execFn: execFn, queryFn: queryFn})
	t.Cleanup(func() { _ = db.Close() })
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

type recordingSecurityEmitter struct {
	events []securityevent.Event
}

func (e *recordingSecurityEmitter) Emit(_ context.Context, ev securityevent.Event) {
	e.events = append(e.events, ev)
}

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
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	seedState := func(state string, rec recoverySSOStateRecord) string {
		t.Helper()
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		sum := sha256.Sum256([]byte(state))
		key := recoverySSOStatePrefix + hex.EncodeToString(sum[:])
		if err := mr.Set(key, string(b)); err != nil {
			t.Fatalf("mr.Set: %v", err)
		}
		return key
	}

	snap := accountrecovery.SnapshotData{
		SSOIdentities: []accountrecovery.SSOIdentitySnap{
			{ID: "id-1", Provider: "google", ProviderUserID: "sub-123"},
		},
	}
	in := accountrecovery.VerifySSOReauthInput{
		Provider:     "google",
		State:        "state-token-1",
		IDToken:      "token",
		Nonce:        "nonce",
		CodeVerifier: "verifier",
	}

	t.Run("nil registry fails closed", func(t *testing.T) {
		for _, instanceType := range []string{"self-hosted", "hosted"} {
			ok, err := verifyRecoverySSOReauth(ctx, rdb, instanceType, nil, snap, in)
			if err != nil {
				t.Fatalf("instanceType %q: expected nil error, got %v", instanceType, err)
			}
			if ok {
				t.Fatalf("instanceType %q: expected fail-closed false", instanceType)
			}
		}
	})

	t.Run("nil redis fails closed", func(t *testing.T) {
		reg := oauth.NewRegistry()
		reg.Register(stubWiringOAuthProvider{name: "google"})
		ok, err := verifyRecoverySSOReauth(ctx, nil, "hosted", reg, snap, in)
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if ok {
			t.Fatal("expected fail-closed false")
		}
	})

	t.Run("empty state fails closed", func(t *testing.T) {
		reg := oauth.NewRegistry()
		reg.Register(stubWiringOAuthProvider{name: "google"})
		emptyState := in
		emptyState.State = "   "
		ok, err := verifyRecoverySSOReauth(ctx, rdb, "hosted", reg, snap, emptyState)
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if ok {
			t.Fatal("expected fail-closed false")
		}
	})

	t.Run("unregistered provider fails closed", func(t *testing.T) {
		reg := oauth.NewRegistry()
		ok, err := verifyRecoverySSOReauth(ctx, rdb, "hosted", reg, snap, in)
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if ok {
			t.Fatal("expected fail-closed false")
		}
	})

	t.Run("missing state fails closed", func(t *testing.T) {
		reg := oauth.NewRegistry()
		reg.Register(stubWiringOAuthProvider{name: "google"})
		missingIn := in
		missingIn.State = "missing-state-token"
		ok, err := verifyRecoverySSOReauth(ctx, rdb, "hosted", reg, snap, missingIn)
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if ok {
			t.Fatal("expected fail-closed false")
		}
	})

	t.Run("malformed state json fails closed and consumes key", func(t *testing.T) {
		reg := oauth.NewRegistry()
		reg.Register(stubWiringOAuthProvider{name: "google"})
		sum := sha256.Sum256([]byte("malformed-state"))
		key := recoverySSOStatePrefix + hex.EncodeToString(sum[:])
		if err := mr.Set(key, "{not-json"); err != nil {
			t.Fatalf("mr.Set: %v", err)
		}
		badIn := in
		badIn.State = "malformed-state"
		ok, err := verifyRecoverySSOReauth(ctx, rdb, "hosted", reg, snap, badIn)
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if ok {
			t.Fatal("expected fail-closed false")
		}
		if mr.Exists(key) {
			t.Fatalf("expected malformed state key %q to be consumed", key)
		}
	})

	t.Run("mismatched provider fails closed and consumes key", func(t *testing.T) {
		reg := oauth.NewRegistry()
		reg.Register(stubWiringOAuthProvider{name: "google"})
		mismatchIn := in
		mismatchIn.State = "mismatch-state"
		key := seedState(mismatchIn.State, recoverySSOStateRecord{
			Provider:      "apple",
			ExpectedNonce: "nonce",
			CodeChallenge: "challenge",
		})
		ok, err := verifyRecoverySSOReauth(ctx, rdb, "hosted", reg, snap, mismatchIn)
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if ok {
			t.Fatal("expected fail-closed false")
		}
		if mr.Exists(key) {
			t.Fatalf("expected mismatched state key %q to be consumed", key)
		}
	})

	t.Run("valid state is consumed once and replay is rejected", func(t *testing.T) {
		reg := oauth.NewRegistry()
		reg.Register(stubWiringOAuthProvider{name: "google"})
		validIn := in
		validIn.State = "valid-one-shot-state"
		key := seedState(validIn.State, recoverySSOStateRecord{
			Provider:      "google",
			ExpectedNonce: "nonce",
			CodeChallenge: "challenge",
		})
		if !mr.Exists(key) {
			t.Fatalf("expected state key %q to exist before verification", key)
		}
		ok, err := verifyRecoverySSOReauth(ctx, rdb, "self-hosted", reg, snap, validIn)
		if err != nil {
			t.Fatalf("first call: expected nil error, got %v", err)
		}
		if ok {
			t.Fatal("first call: expected fail-closed false for stub provider")
		}
		if mr.Exists(key) {
			t.Fatalf("expected state key %q to be deleted after first call", key)
		}
		ok, err = verifyRecoverySSOReauth(ctx, rdb, "self-hosted", reg, snap, validIn)
		if err != nil {
			t.Fatalf("replay call: expected nil error, got %v", err)
		}
		if ok {
			t.Fatal("replay call: expected fail-closed false")
		}
	})
}

type stubWiringOAuthProvider struct{ name string }

func (p stubWiringOAuthProvider) Name() string                           { return p.name }
func (p stubWiringOAuthProvider) AuthorizationURL(_, _, _ string) string { return "" }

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

func TestRecoveryPortalWiring_SendChannelCode(t *testing.T) {
	devEmail := email.NewService(&config.Config{Environment: "test"}, logger.New("test"))
	snap := accountrecovery.SnapshotData{
		OldPrimaryEmail: "old@example.com",
		BackupEmails: []accountrecovery.BackupEmailSnap{
			{ID: "b-1", Email: "backup@example.com"},
		},
	}

	t.Run("nil emailSvc fails closed", func(t *testing.T) {
		if err := sendRecoveryChannelCode(context.Background(), nil, accountrecovery.CrucibleChannelPrimaryEmail, snap, "123456"); err == nil {
			t.Fatal("expected error when emailSvc is nil for primary_email")
		}
	})
	t.Run("primary email succeeds in dev mode", func(t *testing.T) {
		if err := sendRecoveryChannelCode(context.Background(), devEmail, accountrecovery.CrucibleChannelPrimaryEmail, snap, "123456"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("backup email succeeds in dev mode", func(t *testing.T) {
		if err := sendRecoveryChannelCode(context.Background(), devEmail, accountrecovery.CrucibleChannelBackupEmail, snap, "123456"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("missing primary email address fails closed", func(t *testing.T) {
		if err := sendRecoveryChannelCode(context.Background(), devEmail, accountrecovery.CrucibleChannelPrimaryEmail, accountrecovery.SnapshotData{}, "123456"); err == nil {
			t.Fatal("expected error for empty primary email")
		}
	})
	t.Run("empty backup emails fails closed", func(t *testing.T) {
		if err := sendRecoveryChannelCode(context.Background(), devEmail, accountrecovery.CrucibleChannelBackupEmail, accountrecovery.SnapshotData{}, "123456"); err == nil {
			t.Fatal("expected error when backup emails are empty")
		}
	})
	t.Run("phone fails closed", func(t *testing.T) {
		if err := sendRecoveryChannelCode(context.Background(), devEmail, accountrecovery.CrucibleChannelPhone, snap, "123456"); err == nil {
			t.Fatal("expected error for phone raw OTP send")
		}
	})
	t.Run("unknown channel fails closed", func(t *testing.T) {
		if err := sendRecoveryChannelCode(context.Background(), devEmail, accountrecovery.CrucibleChannel("unknown"), snap, "123456"); err == nil {
			t.Fatal("expected error for unknown channel")
		}
	})
}

func TestRecoveryPortalWiring_VerifyPreChangeMFA(t *testing.T) {
	ctx := context.Background()

	t.Run("fails closed with missing snapshot material", func(t *testing.T) {
		snap := accountrecovery.SnapshotRow{}
		for _, method := range []string{"webauthn", "unknown", "totp", "backup_code"} {
			ok, err := verifyRecoveryPreChangeMFATx(ctx, nil, nil, snap, method, "123456")
			if err != nil {
				t.Fatalf("method %q: expected nil error, got %v", method, err)
			}
			if ok {
				t.Fatalf("method %q: expected fail-closed false", method)
			}
		}
	})

	kr, err := mfa.ParseKeyring(strings.Repeat("ab", 32), 1, "")
	if err != nil {
		t.Fatalf("ParseKeyring: %v", err)
	}
	totpKey, err := mfa.GenerateSecret("user@example.com")
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	ct, nonce, ver, err := kr.Seal([]byte(totpKey.Secret()))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if ver != 1 {
		t.Fatalf("expected keyring version 1, got %d", ver)
	}
	validCode, err := totp.GenerateCode(totpKey.Secret(), time.Now())
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	totpSnap := accountrecovery.SnapshotRow{
		ID: "snap-totp-1",
		Data: accountrecovery.SnapshotData{
			HasTOTP:         true,
			TOTPSecretEnc:   ct,
			TOTPSecretNonce: nonce,
			TOTPKeyVersion:  sql.NullInt32{Int32: 1, Valid: true},
		},
	}

	t.Run("totp decrypt failure returns error", func(t *testing.T) {
		badSnap := totpSnap
		badSnap.Data.TOTPKeyVersion = sql.NullInt32{Int32: 99, Valid: true}
		ok, err := verifyRecoveryPreChangeMFATx(ctx, nil, kr, badSnap, "totp", validCode)
		if err == nil || ok {
			t.Fatalf("expected decrypt error and false, got ok=%v err=%v", ok, err)
		}
	})

	t.Run("totp invalid code returns false", func(t *testing.T) {
		ok, err := verifyRecoveryPreChangeMFATx(ctx, nil, kr, totpSnap, "totp", "000000")
		if err != nil || ok {
			t.Fatalf("expected (false, nil), got ok=%v err=%v", ok, err)
		}
	})

	t.Run("totp valid code records step", func(t *testing.T) {
		tx := openWiringFakeTx(t, func(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
			if !strings.Contains(q, "totp_last_used_step") {
				t.Fatalf("unexpected query: %s", q)
			}
			return wiringFakeResult(1), nil
		}, nil)
		ok, err := verifyRecoveryPreChangeMFATx(ctx, tx, kr, totpSnap, "totp", validCode)
		if err != nil || !ok {
			t.Fatalf("expected (true, nil), got ok=%v err=%v", ok, err)
		}
	})

	t.Run("totp replay returns false", func(t *testing.T) {
		tx := openWiringFakeTx(t, func(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
			return wiringFakeResult(0), nil
		}, nil)
		ok, err := verifyRecoveryPreChangeMFATx(ctx, tx, kr, totpSnap, "totp", validCode)
		if err != nil || ok {
			t.Fatalf("expected (false, nil), got ok=%v err=%v", ok, err)
		}
	})

	t.Run("totp update db error", func(t *testing.T) {
		tx := openWiringFakeTx(t, func(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
			return nil, errors.New("boom")
		}, nil)
		ok, err := verifyRecoveryPreChangeMFATx(ctx, tx, kr, totpSnap, "totp", validCode)
		if err == nil || ok {
			t.Fatalf("expected error and false, got ok=%v err=%v", ok, err)
		}
	})

	codes, hashes, err := mfa.GenerateBackupCodes(ctx)
	if err != nil {
		t.Fatalf("GenerateBackupCodes: %v", err)
	}
	backupSnap := accountrecovery.SnapshotRow{
		ID: "snap-bc-1",
		Data: accountrecovery.SnapshotData{
			BackupCodesHash: hashes,
			BackupCodesUsed: make([]bool, len(hashes)),
		},
	}

	t.Run("backup code invalid returns false", func(t *testing.T) {
		ok, err := verifyRecoveryPreChangeMFATx(ctx, nil, kr, backupSnap, "backup_code", "XXXX-XXXX")
		if err != nil || ok {
			t.Fatalf("expected (false, nil), got ok=%v err=%v", ok, err)
		}
	})

	t.Run("backup code valid consumes code", func(t *testing.T) {
		tx := openWiringFakeTx(t, func(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
			if !strings.Contains(q, "backup_codes_used") {
				t.Fatalf("unexpected query: %s", q)
			}
			return wiringFakeResult(1), nil
		}, nil)
		ok, err := verifyRecoveryPreChangeMFATx(ctx, tx, kr, backupSnap, "backup_code", codes[0])
		if err != nil || !ok {
			t.Fatalf("expected (true, nil), got ok=%v err=%v", ok, err)
		}
	})

	t.Run("backup code update db error", func(t *testing.T) {
		tx := openWiringFakeTx(t, func(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
			return nil, errors.New("boom")
		}, nil)
		ok, err := verifyRecoveryPreChangeMFATx(ctx, tx, kr, backupSnap, "backup_code", codes[0])
		if err == nil || ok {
			t.Fatalf("expected error and false, got ok=%v err=%v", ok, err)
		}
	})
}

func TestRecoveryPortalWiring_RemediateEmailTx(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	snap := accountrecovery.SnapshotData{
		OldPrimaryEmail: "old@example.com",
		BackupEmails: []accountrecovery.BackupEmailSnap{
			{ID: "be-1", Email: "Backup1@Example.com", NormalizedEmail: "", VerifiedAt: now},
			{ID: "be-2", Email: "backup2@example.com", NormalizedEmail: "backup2@example.com", VerifiedAt: now},
		},
	}

	t.Run("restore primary and backup", func(t *testing.T) {
		var execCount int
		tx := openWiringFakeTx(t, func(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
			execCount++
			if execCount == 1 {
				if !strings.Contains(q, "UPDATE users") || args[0].Value != "old@example.com" {
					t.Fatalf("unexpected primary restore query=%q args=%v", q, args)
				}
			} else if !strings.Contains(q, "INSERT INTO user_backup_emails") {
				t.Fatalf("unexpected backup restore query=%q", q)
			}
			return wiringFakeResult(1), nil
		}, nil)
		if err := remediateRecoveryEmailTx(ctx, tx, "user-1", snap, true, true); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if execCount != 3 {
			t.Fatalf("expected 3 exec calls, got %d", execCount)
		}
	})

	t.Run("empty primary email writes NULL", func(t *testing.T) {
		tx := openWiringFakeTx(t, func(_ context.Context, _ string, args []driver.NamedValue) (driver.Result, error) {
			if args[0].Value != nil {
				t.Fatalf("expected nil SQL arg for empty email, got %v", args[0].Value)
			}
			return wiringFakeResult(1), nil
		}, nil)
		if err := remediateRecoveryEmailTx(ctx, tx, "user-1", accountrecovery.SnapshotData{}, true, false); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("primary restore db error", func(t *testing.T) {
		tx := openWiringFakeTx(t, func(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
			return nil, errors.New("db down")
		}, nil)
		if err := remediateRecoveryEmailTx(ctx, tx, "user-1", snap, true, false); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("backup restore db error", func(t *testing.T) {
		tx := openWiringFakeTx(t, func(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
			return nil, errors.New("db down")
		}, nil)
		if err := remediateRecoveryEmailTx(ctx, tx, "user-1", snap, false, true); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestRecoveryPortalWiring_RemediatePhoneTx(t *testing.T) {
	ctx := context.Background()
	fullSnap := accountrecovery.SnapshotData{
		HasPhone:                  true,
		PhoneFactorID:             sql.NullString{String: "pf-1", Valid: true},
		PhoneFactorRevision:       sql.NullString{String: "rev-1", Valid: true},
		PhoneEncryptionKeyVersion: sql.NullInt32{Int32: 1, Valid: true},
		PhoneDestinationDigest:    sql.NullString{String: "digest", Valid: true},
		PhoneSelectedRoute:        sql.NullString{String: "sms", Valid: true},
		PhoneCiphertext:           []byte("ct"),
		PhoneNonce:                []byte("nonce"),
	}

	t.Run("restore false is no-op", func(t *testing.T) {
		if err := remediateRecoveryPhoneTx(ctx, nil, "user-1", fullSnap, false); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("missing snapshot fields is no-op", func(t *testing.T) {
		if err := remediateRecoveryPhoneTx(ctx, nil, "user-1", accountrecovery.SnapshotData{HasPhone: true}, true); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("valid restore execs upsert", func(t *testing.T) {
		var called bool
		tx := openWiringFakeTx(t, func(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
			called = true
			if !strings.Contains(q, "user_mfa_phone_factors") {
				t.Fatalf("unexpected query: %s", q)
			}
			return wiringFakeResult(1), nil
		}, nil)
		if err := remediateRecoveryPhoneTx(ctx, tx, "user-1", fullSnap, true); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !called {
			t.Fatal("expected upsert query")
		}
	})

	t.Run("db error propagated", func(t *testing.T) {
		tx := openWiringFakeTx(t, func(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
			return nil, errors.New("boom")
		}, nil)
		if err := remediateRecoveryPhoneTx(ctx, tx, "user-1", fullSnap, true); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestRecoveryPortalWiring_RemediatePasswordTx(t *testing.T) {
	ctx := context.Background()

	t.Run("update users password hash error", func(t *testing.T) {
		tx := openWiringFakeTx(t, func(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
			return nil, errors.New("boom")
		}, nil)
		_, err := remediateRecoveryPasswordTx(ctx, tx, nil, accountrecovery.RemediatePasswordInput{
			UserID:      uuid.NewString(),
			NewPassword: "StrongPassword!1234",
		})
		if err == nil || !strings.Contains(err.Error(), "recovery update password hash") {
			t.Fatalf("expected update password hash error, got %v", err)
		}
	})

	t.Run("rewrap user_keys path error and success up to fence check", func(t *testing.T) {
		txErr := openWiringFakeTx(t, func(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
			if strings.Contains(q, "UPDATE user_keys") {
				return nil, errors.New("rewrap failed")
			}
			return wiringFakeResult(1), nil
		}, nil)
		_, err := remediateRecoveryPasswordTx(ctx, txErr, nil, accountrecovery.RemediatePasswordInput{
			UserID:            uuid.NewString(),
			NewPassword:       "StrongPassword!1234",
			WrappedPrivateKey: []byte("wrapped"),
			KeyDerivationSalt: []byte("salt"),
			KeyDerivationAlg:  "argon2id",
		})
		if err == nil || !strings.Contains(err.Error(), "recovery rewrap user_keys") {
			t.Fatalf("expected rewrap error, got %v", err)
		}

		var sawRewrap bool
		txOK := openWiringFakeTx(t, func(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
			if strings.Contains(q, "UPDATE user_keys") {
				sawRewrap = true
			}
			return wiringFakeResult(1), nil
		}, nil)
		_, err = remediateRecoveryPasswordTx(ctx, txOK, nil, accountrecovery.RemediatePasswordInput{
			UserID:            uuid.NewString(),
			NewPassword:       "StrongPassword!1234",
			WrappedPrivateKey: []byte("wrapped"),
			KeyDerivationSalt: []byte("salt"),
			KeyDerivationAlg:  "argon2id",
		})
		if !sawRewrap {
			t.Fatal("expected UPDATE user_keys to execute")
		}
		if err == nil || !strings.Contains(err.Error(), "recovery credential fence unavailable") {
			t.Fatalf("expected fence unavailable error after rewrap, got %v", err)
		}
	})

	t.Run("reset e2ee path calls ResetKeyMaterialForRecoveryTx", func(t *testing.T) {
		tx := openWiringFakeTx(t, func(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
			return wiringFakeResult(1), nil
		}, func(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
			if strings.Contains(q, "authority") {
				return &wiringFakeRows{cols: []string{"exists"}, data: [][]driver.Value{{false}}}, nil
			}
			return &wiringFakeRows{}, nil
		})
		_, err := remediateRecoveryPasswordTx(ctx, tx, nil, accountrecovery.RemediatePasswordInput{
			UserID:            uuid.NewString(),
			NewPassword:       "StrongPassword!1234",
			ResetE2EE:         true,
			WrappedPrivateKey: []byte("wrapped"),
			KeyDerivationSalt: []byte("salt"),
			KeyDerivationAlg:  "argon2id",
			PublicKey:         []byte("pub"),
		})
		if err == nil || !strings.Contains(err.Error(), "recovery credential fence unavailable") {
			t.Fatalf("expected error from reset or fence check, got %v", err)
		}
	})
}

func TestRecoveryPortalWiring_PostCommitHelpers(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	log := logger.New("test")
	hub := websocket.NewHub(nil, rdb)

	userID := uuid.NewString()
	markerKey := middleware.InRecoveryRedisKey(userID)
	postCommitRecoveryEvict(ctx, rdb, nil, log, userID)
	if !mr.Exists(markerKey) {
		t.Fatalf("expected Redis marker %q to exist after postCommitRecoveryEvict", markerKey)
	}
	postCommitRecoveryEvict(ctx, rdb, hub, log, "not-a-uuid")
	postCommitRecoveryEvict(ctx, rdb, hub, log, userID)
	if !mr.Exists(markerKey) {
		t.Fatalf("expected Redis marker %q to exist after postCommitRecoveryEvict with hub", markerKey)
	}
	postCommitRecoveryClearMarker(ctx, rdb, log, userID)
	if mr.Exists(markerKey) {
		t.Fatalf("expected Redis marker %q to be deleted after postCommitRecoveryClearMarker", markerKey)
	}

	closedRDB := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	_ = closedRDB.Close()
	postCommitRecoveryEvict(ctx, closedRDB, nil, log, userID)
	postCommitRecoveryClearMarker(ctx, closedRDB, log, userID)
}

func TestRecoveryPortalWiring_BuildHandler(t *testing.T) {
	oauthHandler := oauth.NewHandler(oauth.HandlerDeps{Registry: oauth.NewRegistry()})
	emitter := &recordingSecurityEmitter{}
	db := sql.OpenDB(&wiringFakeConnector{
		queryFn: func(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
			return &wiringFakeRows{}, nil
		},
	})
	t.Cleanup(func() { _ = db.Close() })

	h := buildRecoveryPortalHandler(recoveryPortalWiring{
		db:             db,
		cfg:            &config.Config{InstanceType: "hosted", JWTSecret: "secret", Environment: "production"},
		oauthHandler:   oauthHandler,
		securityEvents: emitter,
		log:            logger.New("test"),
	})
	if h == nil {
		t.Fatal("expected non-nil portal handler")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/recovery/portal/containment/confirm", strings.NewReader(`{"email":"old@example.com","old_password":"wrong"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ContainmentConfirm(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, rec.Code)
	}
	if len(emitter.events) == 0 {
		t.Fatal("expected EmitEvent callback to fire on ContainmentConfirm")
	}

	hNil := buildRecoveryPortalHandler(recoveryPortalWiring{
		db:  db,
		cfg: &config.Config{InstanceType: "self-hosted", JWTSecret: "secret", Environment: "development"},
		log: logger.New("test"),
	})
	if hNil == nil {
		t.Fatal("expected non-nil portal handler with nil optional deps")
	}
	recNil := httptest.NewRecorder()
	reqNil := httptest.NewRequest(http.MethodPost, "/api/v1/auth/recovery/portal/containment/confirm", strings.NewReader(`{"email":"old@example.com","old_password":"wrong"}`))
	reqNil.Header.Set("Content-Type", "application/json")
	hNil.ContainmentConfirm(recNil, reqNil)
	if recNil.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, recNil.Code)
	}
}

func TestRecoveryPortalWiring_RotateEpochAndRevokeTx(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	fence := credepoch.New(nil, rdb, logger.New("test"))

	t.Run("nil credFence fails closed", func(t *testing.T) {
		if _, err := rotateRecoveryEpochAndRevokeTx(ctx, nil, nil, uuid.NewString()); err == nil {
			t.Fatal("expected error for nil credFence")
		}
	})

	t.Run("invalid user id fails closed", func(t *testing.T) {
		if _, err := rotateRecoveryEpochAndRevokeTx(ctx, nil, fence, "not-a-uuid"); err == nil {
			t.Fatal("expected error for invalid user id")
		}
	})

	t.Run("acquire writer barrier error", func(t *testing.T) {
		tx := openWiringFakeTx(t, nil, func(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
			return nil, errors.New("isolation unavailable")
		})
		if _, err := rotateRecoveryEpochAndRevokeTx(ctx, tx, fence, uuid.NewString()); err == nil {
			t.Fatal("expected error when writer barrier fails")
		}
	})

	t.Run("happy path rotates epoch and revokes refresh tokens", func(t *testing.T) {
		userID := uuid.NewString()
		genID := uuid.NewString()
		oldEpoch, err := credepoch.NewEpoch()
		if err != nil {
			t.Fatalf("NewEpoch: %v", err)
		}
		var marker string
		var revokedTokens bool
		execFn := func(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
			if strings.Contains(q, "UPDATE refresh_tokens SET revoked_at") {
				revokedTokens = true
			}
			return wiringFakeResult(1), nil
		}
		queryFn := func(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
			switch {
			case strings.Contains(q, "SHOW transaction_isolation"):
				return &wiringFakeRows{cols: []string{"transaction_isolation"}, data: [][]driver.Value{{"read committed"}}}, nil
			case strings.Contains(q, "set_config("):
				if len(args) >= 2 {
					if s, ok := args[1].Value.(string); ok {
						marker = s
					}
				}
				return &wiringFakeRows{cols: []string{"claimed"}, data: [][]driver.Value{{marker}}}, nil
			case strings.Contains(q, "login_family_rollout"):
				return &wiringFakeRows{cols: []string{"id"}, data: [][]driver.Value{{true}}}, nil
			case strings.Contains(q, "current_setting("):
				return &wiringFakeRows{cols: []string{"marker"}, data: [][]driver.Value{{marker}}}, nil
			case strings.Contains(q, "credential_epoch_voice_ejections"):
				return &wiringFakeRows{cols: []string{"generation"}, data: [][]driver.Value{{genID}}}, nil
			case strings.Contains(q, "UPDATE users SET credential_epoch"):
				return &wiringFakeRows{cols: []string{"id"}, data: [][]driver.Value{{userID}}}, nil
			case strings.Contains(q, "FROM users WHERE id"):
				return &wiringFakeRows{cols: []string{"credential_epoch"}, data: [][]driver.Value{{oldEpoch}}}, nil
			case strings.Contains(q, "FROM login_families"):
				return &wiringFakeRows{cols: []string{"family_id"}}, nil
			default:
				return &wiringFakeRows{}, nil
			}
		}
		tx := openWiringFakeTx(t, execFn, queryFn)
		newEpoch, err := rotateRecoveryEpochAndRevokeTx(ctx, tx, fence, userID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if newEpoch == "" || newEpoch == oldEpoch {
			t.Fatalf("expected fresh epoch, got %q", newEpoch)
		}
		if !revokedTokens {
			t.Fatal("expected refresh tokens revocation UPDATE")
		}
	})

	t.Run("refresh token revoke db error rolls back op", func(t *testing.T) {
		userID := uuid.NewString()
		genID := uuid.NewString()
		oldEpoch, err := credepoch.NewEpoch()
		if err != nil {
			t.Fatalf("NewEpoch: %v", err)
		}
		var marker string
		execFn := func(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
			if strings.Contains(q, "UPDATE refresh_tokens SET revoked_at") {
				return nil, errors.New("revoke failed")
			}
			return wiringFakeResult(1), nil
		}
		queryFn := func(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
			switch {
			case strings.Contains(q, "SHOW transaction_isolation"):
				return &wiringFakeRows{cols: []string{"transaction_isolation"}, data: [][]driver.Value{{"read committed"}}}, nil
			case strings.Contains(q, "set_config("):
				if len(args) >= 2 {
					if s, ok := args[1].Value.(string); ok {
						marker = s
					}
				}
				return &wiringFakeRows{cols: []string{"claimed"}, data: [][]driver.Value{{marker}}}, nil
			case strings.Contains(q, "login_family_rollout"):
				return &wiringFakeRows{cols: []string{"id"}, data: [][]driver.Value{{true}}}, nil
			case strings.Contains(q, "current_setting("):
				return &wiringFakeRows{cols: []string{"marker"}, data: [][]driver.Value{{marker}}}, nil
			case strings.Contains(q, "credential_epoch_voice_ejections"):
				return &wiringFakeRows{cols: []string{"generation"}, data: [][]driver.Value{{genID}}}, nil
			case strings.Contains(q, "UPDATE users SET credential_epoch"):
				return &wiringFakeRows{cols: []string{"id"}, data: [][]driver.Value{{userID}}}, nil
			case strings.Contains(q, "FROM users WHERE id"):
				return &wiringFakeRows{cols: []string{"credential_epoch"}, data: [][]driver.Value{{oldEpoch}}}, nil
			case strings.Contains(q, "FROM login_families"):
				return &wiringFakeRows{cols: []string{"family_id"}}, nil
			default:
				return &wiringFakeRows{}, nil
			}
		}
		tx := openWiringFakeTx(t, execFn, queryFn)
		if _, err := rotateRecoveryEpochAndRevokeTx(ctx, tx, fence, userID); err == nil {
			t.Fatal("expected error when refresh token revoke fails")
		}
	})

	t.Run("rotate tx db error rolls back op", func(t *testing.T) {
		userID := uuid.NewString()
		oldEpoch, err := credepoch.NewEpoch()
		if err != nil {
			t.Fatalf("NewEpoch: %v", err)
		}
		var marker string
		queryFn := func(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
			switch {
			case strings.Contains(q, "SHOW transaction_isolation"):
				return &wiringFakeRows{cols: []string{"transaction_isolation"}, data: [][]driver.Value{{"read committed"}}}, nil
			case strings.Contains(q, "set_config("):
				if len(args) >= 2 {
					if s, ok := args[1].Value.(string); ok {
						marker = s
					}
				}
				return &wiringFakeRows{cols: []string{"claimed"}, data: [][]driver.Value{{marker}}}, nil
			case strings.Contains(q, "login_family_rollout"):
				return &wiringFakeRows{cols: []string{"id"}, data: [][]driver.Value{{true}}}, nil
			case strings.Contains(q, "current_setting("):
				return &wiringFakeRows{cols: []string{"marker"}, data: [][]driver.Value{{marker}}}, nil
			case strings.Contains(q, "credential_epoch_voice_ejections"):
				return nil, errors.New("ejection insert failed")
			case strings.Contains(q, "FROM users WHERE id"):
				return &wiringFakeRows{cols: []string{"credential_epoch"}, data: [][]driver.Value{{oldEpoch}}}, nil
			case strings.Contains(q, "FROM login_families"):
				return &wiringFakeRows{cols: []string{"family_id"}}, nil
			default:
				return &wiringFakeRows{}, nil
			}
		}
		tx := openWiringFakeTx(t, nil, queryFn)
		if _, err := rotateRecoveryEpochAndRevokeTx(ctx, tx, fence, userID); err == nil {
			t.Fatal("expected error when RotateTx fails")
		}
	})
}
