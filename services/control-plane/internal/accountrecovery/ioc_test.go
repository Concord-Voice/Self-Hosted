package accountrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func TestIOCHelpersAndValidation(t *testing.T) {
	for _, k := range []IOCKind{
		IOCKindEmailChange, IOCKindBackupEmail, IOCKindPhone,
		IOCKindMFAFactor, IOCKindSession, IOCKindSSOIdentity,
	} {
		if !ValidIOCKind(k) {
			t.Fatalf("ValidIOCKind(%q) = false, want true", k)
		}
	}
	if ValidIOCKind("unknown") {
		t.Fatal("ValidIOCKind(unknown) = true, want false")
	}

	ts := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	sanitized, err := SanitizeIOCMetadata(map[string]any{
		"ip_prefix":   " 192.0.2.0/24 ",
		"factor_type": "totp",
		"timestamp":   ts,
		"session_id":  "sess-1",
		"email":       "secret@example.com", // unknown key must be dropped
		"password":    "hunter2",            // unknown key must be dropped
		"nil_ignored": nil,
	})
	if err != nil {
		t.Fatalf("SanitizeIOCMetadata(): %v", err)
	}
	if len(sanitized) != 4 {
		t.Fatalf("expected 4 allowlisted keys, got %+v", sanitized)
	}
	raw, err := json.Marshal(sanitized)
	if err != nil {
		t.Fatalf("marshal sanitized metadata: %v", err)
	}
	var decoded map[string]string
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal sanitized metadata: %v", err)
	}
	if decoded["ip_prefix"] != "192.0.2.0/24" || decoded["timestamp"] != "2026-12-31T10:00:00Z" {
		t.Fatalf("unexpected decoded metadata: %+v", decoded)
	}

	if _, err := SanitizeIOCMetadata(map[string]any{"ip_prefix": 12345}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("non-string metadata should return ErrInvalidInput, got %v", err)
	}
	if _, err := SanitizeIOCMetadata(map[string]any{"session_id": strings.Repeat("x", maxIOCMetadataStringLen+1)}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized metadata should return ErrInvalidInput, got %v", err)
	}

	// Unmasked IPv4/IPv6 ip_prefix values must be masked via MaskIPPrefix.
	maskedV4, err := SanitizeIOCMetadata(map[string]any{"ip_prefix": "192.0.2.42"})
	if err != nil {
		t.Fatalf("SanitizeIOCMetadata(IPv4): %v", err)
	}
	if got, ok := maskedV4["ip_prefix"].(string); !ok || got != "192.0.2.0/24" {
		t.Fatalf("IPv4 ip_prefix = %+v, want 192.0.2.0/24", maskedV4["ip_prefix"])
	}
	maskedV6, err := SanitizeIOCMetadata(map[string]any{"ip_prefix": "2001:db8:abcd:1234::1"})
	if err != nil {
		t.Fatalf("SanitizeIOCMetadata(IPv6): %v", err)
	}
	if got, ok := maskedV6["ip_prefix"].(string); !ok || got != "2001:db8:abcd::/48" {
		t.Fatalf("IPv6 ip_prefix = %+v, want 2001:db8:abcd::/48", maskedV6["ip_prefix"])
	}
	if _, err := SanitizeIOCMetadata(map[string]any{"ip_prefix": "not-an-ip"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid ip_prefix should return ErrInvalidInput, got %v", err)
	}
	emptyIP, err := SanitizeIOCMetadata(map[string]any{"ip_prefix": "   "})
	if err != nil {
		t.Fatalf("SanitizeIOCMetadata(empty ip_prefix): %v", err)
	}
	if _, exists := emptyIP["ip_prefix"]; exists {
		t.Fatalf("blank ip_prefix should be omitted, got %+v", emptyIP)
	}

	ctx := context.Background()
	if _, err := RecordIOCTx(ctx, nil, RecordIOCInput{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("RecordIOCTx(nil) = %v, want ErrInvalidInput", err)
	}
	if _, err := PruneExpiredIOCs(ctx, nil, 10); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("PruneExpiredIOCs(nil) = %v, want ErrInvalidInput", err)
	}
}

func TestIntegrationIOCLifecycle(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	userID, _ := insertTestUser(t, db)
	digest := sha256.Sum256([]byte("suspicious-value"))

	tx := mustBeginTx(ctx, t, db)
	win, err := OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:      userID,
		TriggerKind: TriggerEmailChange,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("OpenRecoveryWindowTx: %v", err)
	}

	rec, err := RecordIOCTx(ctx, tx, RecordIOCInput{
		UserID:      userID,
		SnapshotID:  win.SnapshotID,
		Kind:        IOCKindSession,
		ValueDigest: digest[:],
		Metadata: map[string]any{
			"ip_prefix": "198.51.100.0/24",
			"email":     "drop-me@example.com",
		},
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("RecordIOCTx: %v", err)
	}
	mustCommit(t, tx)

	if rec.ID == "" || rec.EvidenceRef == "" || rec.ExpiresAt.Before(rec.ReportedAt.Add(89*24*time.Hour)) {
		t.Fatalf("unexpected IOC record: %+v", rec)
	}
	if _, leaked := rec.Metadata["email"]; leaked {
		t.Fatalf("unknown metadata key leaked: %+v", rec.Metadata)
	}
}

func TestIOCUnitBranches(t *testing.T) {
	ctx := context.Background()
	digest := sha256.Sum256([]byte("ioc-val"))

	if _, err := PruneExpiredIOCs(ctx, newFakeDB(t, &fakeDBState{}), 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("limit=0: got %v, want ErrInvalidInput", err)
	}

	t.Run("PruneExpiredIOCs success and error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			execFn: func(string, []driver.NamedValue) (driver.Result, error) {
				return fakeResult{affected: 5}, nil
			},
		})
		n, err := PruneExpiredIOCs(ctx, db, 100)
		if err != nil || n != 5 {
			t.Fatalf("PruneExpiredIOCs = (%d, %v), want (5, nil)", n, err)
		}

		errDB := newFakeDB(t, &fakeDBState{
			execFn: func(string, []driver.NamedValue) (driver.Result, error) {
				return nil, errors.New("delete fail")
			},
		})
		if _, err := PruneExpiredIOCs(ctx, errDB, 10); err == nil {
			t.Fatal("expected error from PruneExpiredIOCs")
		}
	})

	t.Run("RecordIOCTx invalid metadata and query error", func(t *testing.T) {
		db := newFakeDB(t, &fakeDBState{
			queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
				return nil, errors.New("insert fail")
			},
		})
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()

		if _, err := RecordIOCTx(ctx, tx, RecordIOCInput{
			UserID:      "u1",
			Kind:        IOCKindSession,
			ValueDigest: digest[:],
			Metadata:    map[string]any{"ip_prefix": 42},
		}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("invalid metadata: got %v, want ErrInvalidInput", err)
		}

		if _, err := RecordIOCTx(ctx, tx, RecordIOCInput{
			UserID:      "u1",
			Kind:        IOCKindSession,
			ValueDigest: digest[:],
		}); err == nil {
			t.Fatal("expected error from query failure")
		}
	})
}
