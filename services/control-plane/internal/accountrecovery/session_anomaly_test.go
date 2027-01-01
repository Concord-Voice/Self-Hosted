package accountrecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
)

func TestSessionAnomalyHelpersAndValidation(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"not-an-ip", ""},
		{"192.0.2.42", "192.0.2.0/24"},
		{"192.0.2.0/24", "192.0.2.0/24"},
		{"::ffff:198.51.100.7", "198.51.100.0/24"},
		{"2001:db8:abcd:1234::1", "2001:db8:abcd::/48"},
		{"2001:db8:abcd::/48", "2001:db8:abcd::/48"},
	}
	for _, tc := range tests {
		if got := MaskIPPrefix(tc.in); got != tc.want {
			t.Fatalf("MaskIPPrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	hmacKey := []byte("anomaly-hmac-key-0123456789abcde")
	if got := computeDeviceFingerprintHMAC(hmacKey, "snap-1", "   "); got != nil {
		t.Fatalf("blank machineID should return nil hmac, got %x", got)
	}
	fp1 := computeDeviceFingerprintHMAC(hmacKey, "snap-1", "machine-a")
	fp2 := computeDeviceFingerprintHMAC(hmacKey, "snap-2", "machine-a")
	if len(fp1) != sha256ByteLen || bytes.Equal(fp1, fp2) {
		t.Fatalf("expected distinct 32-byte per-snapshot salted HMACs")
	}

	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	usedNew, susp := isAnomalySuspicious("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", now.Add(-5*time.Hour), now)
	if !usedNew || !susp {
		t.Fatalf("epoch mismatch should flag usedNew+suspicious, got %v/%v", usedNew, susp)
	}
	usedNew, susp = isAnomalySuspicious("", "", now.Add(-10*time.Minute), now)
	if usedNew || !susp {
		t.Fatalf("recent session should flag suspicious only, got %v/%v", usedNew, susp)
	}
	usedNew, susp = isAnomalySuspicious("", "", now.Add(-10*time.Hour), now)
	if usedNew || susp {
		t.Fatalf("old session should not be flagged, got %v/%v", usedNew, susp)
	}

	ctx := context.Background()
	if _, err := CaptureSessionAnomaliesTx(ctx, nil, "u1", "s1", "", now, hmacKey); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CaptureSessionAnomaliesTx(nil) = %v, want ErrInvalidInput", err)
	}
	if _, err := ListSessionAnomalies(ctx, nil, "s1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ListSessionAnomalies(nil) = %v, want ErrInvalidInput", err)
	}
}

func TestSessionAnomalyJSONSerialization(t *testing.T) {
	created := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	lastUsed := time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC)
	revoked := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	a := SessionAnomaly{
		ID:                    "anom-1",
		SnapshotID:            "snap-1",
		UserID:                "user-1",
		SessionID:             "sess-1",
		FamilyID:              "fam-1",
		DeviceName:            "Laptop",
		UserAgent:             "UA/1",
		IPPrefix:              "192.0.2.0/24",
		DeviceFingerprintHMAC: []byte("secret-hmac-bytes"),
		SessionCreatedAt:      created,
		LastUsedAt:            lastUsed,
		UsedNewCredentials:    true,
		IsSuspicious:          true,
	}

	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}

	if _, exists := got["DeviceFingerprintHMAC"]; exists {
		t.Fatal("DeviceFingerprintHMAC must not be serialized")
	}
	if _, exists := got["device_fingerprint_hmac"]; exists {
		t.Fatal("device_fingerprint_hmac must not be serialized")
	}
	if _, exists := got["revoked_at"]; exists {
		t.Fatal("revoked_at should be omitted when nil")
	}

	wantKeys := []string{
		"id", "snapshot_id", "user_id", "session_id", "family_id",
		"device_name", "user_agent", "ip_prefix", "session_created_at",
		"last_used_at", "used_new_credentials", "is_suspicious",
	}
	for _, k := range wantKeys {
		if _, exists := got[k]; !exists {
			t.Fatalf("missing expected snake_case key %q in %v", k, got)
		}
	}

	a.RevokedAt = &revoked
	raw, err = json.Marshal(a)
	if err != nil {
		t.Fatalf("json.Marshal with revoked_at: %v", err)
	}
	got = nil
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("json.Unmarshal with revoked_at: %v", err)
	}
	if _, exists := got["revoked_at"]; !exists {
		t.Fatal("expected revoked_at when non-nil")
	}
}

func TestIntegrationSessionAnomalies(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	userID, _ := insertTestUser(t, db)
	preEpoch := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	postEpoch := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	hmacKey := []byte("integration-anomaly-hmac-key-123")

	// Insert two refresh sessions: one older normal, one newer on rotated epoch.
	oldFam := uuid.NewString()
	newFam := uuid.NewString()
	oldSID := uuid.NewString()
	newSID := uuid.NewString()

	if _, err := db.ExecContext(ctx, `
		INSERT INTO login_families (family_id, user_id, credential_epoch)
		VALUES ($1, $3, $4), ($2, $3, $5)`,
		oldFam, newFam, userID, preEpoch, postEpoch,
	); err != nil {
		t.Fatalf("insert families: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO refresh_tokens (id, user_id, token_hash, device_name, ip_address, user_agent, machine_id, expires_at, created_at, last_used_at)
		VALUES
			($1::uuid, $3, 'h-' || $1::text, 'Laptop', '192.0.2.55', 'UA/1', 'mach-old', NOW() + interval '7 days', NOW() - interval '10 hours', NOW() - interval '5 hours'),
			($2::uuid, $3, 'h-' || $2::text, 'Unknown', '2001:db8:abcd:1234::9', 'UA/2', 'mach-new', NOW() + interval '7 days', NOW() - interval '10 minutes', NOW() - interval '5 minutes')`,
		oldSID, newSID, userID,
	); err != nil {
		t.Fatalf("insert refresh_tokens: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO login_family_sids (sid, family_id, user_id, access_expires_at)
		VALUES
			($1, $3, $5, NOW() + interval '15 minutes'),
			($2, $4, $5, NOW() + interval '15 minutes')`,
		oldSID, newSID, oldFam, newFam, userID,
	); err != nil {
		t.Fatalf("insert login_family_sids: %v", err)
	}

	tx := mustBeginTx(ctx, t, db)
	win, err := OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:         userID,
		TriggerKind:    TriggerPasswordChange,
		PreChangeEpoch: preEpoch,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("OpenRecoveryWindowTx: %v", err)
	}

	// OpenRecoveryWindowTx already captured the 2 sessions; a second call for the same snapshot skips duplicates.
	count, err := CaptureSessionAnomaliesTx(ctx, tx, userID, win.SnapshotID, preEpoch, time.Now().UTC(), hmacKey)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CaptureSessionAnomaliesTx: %v", err)
	}
	mustCommit(t, tx)
	if count != 0 {
		t.Fatalf("CaptureSessionAnomaliesTx duplicate pass captured %d, want 0", count)
	}

	items, err := ListSessionAnomalies(ctx, db, win.SnapshotID)
	if err != nil {
		t.Fatalf("ListSessionAnomalies: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("ListSessionAnomalies returned %d, want 2", len(items))
	}
	if items[0].IPPrefix != "2001:db8:abcd::/48" || !items[0].UsedNewCredentials || !items[0].IsSuspicious {
		t.Fatalf("unexpected newest anomaly: %+v", items[0])
	}
	if items[1].IPPrefix != "192.0.2.0/24" || items[1].UsedNewCredentials || items[1].IsSuspicious {
		t.Fatalf("unexpected older anomaly: %+v", items[1])
	}
	if len(items[0].DeviceFingerprintHMAC) != sha256ByteLen || len(items[1].DeviceFingerprintHMAC) != sha256ByteLen {
		t.Fatalf("expected 32-byte salted device fingerprint HMACs")
	}
}
