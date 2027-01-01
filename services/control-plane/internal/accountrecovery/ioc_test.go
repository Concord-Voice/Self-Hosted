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

	if rec.ID == "" || rec.EvidenceRef == "" || rec.ExpiresAt.Sub(rec.ReportedAt).Round(time.Minute) != 45*24*time.Hour {
		t.Fatalf("unexpected IOC record: %+v", rec)
	}
	if _, leaked := rec.Metadata["email"]; leaked {
		t.Fatalf("unknown metadata key leaked: %+v", rec.Metadata)
	}

	if _, err := db.ExecContext(ctx, `DELETE FROM account_recovery_iocs WHERE user_id = $1`, userID); err == nil {
		t.Fatal("the runtime role must not delete reports itself")
	}
	// The sweep ends only the report past its deadline.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO account_recovery_iocs (user_id, kind, value_digest, reported_at, expires_at)
		VALUES ($1, 'session', $2, now() - interval '2 hours', now() - interval '1 hour')`, userID, digest[:]); err != nil {
		t.Fatalf("insert expired IOC: %v", err)
	}
	if n, late, err := OverdueIOCs(ctx, db); err != nil || n != 1 || late < time.Hour {
		t.Fatalf("OverdueIOCs = %d, %v, %v, want one report an hour late", n, late, err)
	}
	if n, err := SweepExpiredIOCs(ctx, db); err != nil || n != 1 {
		t.Fatalf("SweepExpiredIOCs = %d, %v, want 1", n, err)
	}
	if n, _, err := OverdueIOCs(ctx, db); err != nil || n != 0 {
		t.Fatalf("OverdueIOCs after the sweep = %d, %v, want 0", n, err)
	}
	var left string
	if err := db.QueryRowContext(ctx, `SELECT string_agg(id::text, ',') FROM account_recovery_iocs WHERE user_id = $1`, userID).Scan(&left); err != nil || left != rec.ID {
		t.Fatalf("reports after sweep = %q (%v), want only %q", left, err, rec.ID)
	}
}

// The batch limit must hold while the statistics still describe a small table.
func TestIntegrationSweepExpiredIOCsWithOldStatistics(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()
	userID, _ := insertTestUser(t, db)
	insert := func(rows int) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `
			INSERT INTO account_recovery_iocs (user_id, kind, value_digest, reported_at, expires_at)
			SELECT $1, 'session', decode(repeat('ab', 32), 'hex'), now() - interval '2 hours', now() - interval '1 hour'
			FROM generate_series(1, $2)`, userID, rows); err != nil {
			t.Fatalf("insert expired IOCs: %v", err)
		}
	}
	sweep := func(want int64) {
		t.Helper()
		if n, err := SweepExpiredIOCs(ctx, db); err != nil || n != want {
			t.Fatalf("SweepExpiredIOCs = %d, %v, want %d", n, err, want)
		}
	}
	// A cleared backlog leaves many pages and, for the planner, one row.
	insert(12000)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO account_recovery_iocs (user_id, kind, value_digest, expires_at)
		VALUES ($1, 'session', decode(repeat('cd', 32), 'hex'), now() + interval '45 days')`, userID); err != nil {
		t.Fatalf("insert live IOC: %v", err)
	}
	sweep(12000)
	if _, err := dbtest.AdminDB(t).ExecContext(ctx, `VACUUM (ANALYZE) account_recovery_iocs`); err != nil {
		t.Fatalf("analyze: %v", err)
	}
	insert(6000)
	sweep(6000)

	// A deadline too old for a time.Duration still counts as late.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO account_recovery_iocs (user_id, kind, value_digest, reported_at, expires_at)
		VALUES ($1, 'session', decode(repeat('ab', 32), 'hex'), '0001-01-01', '0001-01-02')`, userID); err != nil {
		t.Fatalf("insert ancient IOC: %v", err)
	}
	if n, late, err := OverdueIOCs(ctx, db); err != nil || n != 1 || late < time.Hour {
		t.Fatalf("OverdueIOCs = %d, %v, %v, want one very late report", n, late, err)
	}
	sweep(1)
}

func TestSweepExpiredIOCsRepeatsFullBatches(t *testing.T) {
	batches := []int64{iocBatch, 1}
	calls := 0
	db := newFakeDB(t, &fakeDBState{queryFn: func(string, []driver.NamedValue) (driver.Rows, error) {
		if calls == len(batches) {
			return nil, errors.New("query fail")
		}
		calls++
		return &fakeRows{cols: []string{"n"}, data: [][]driver.Value{{batches[calls-1]}}}, nil
	}})
	if n, err := SweepExpiredIOCs(context.Background(), db); err != nil || n != iocBatch+1 {
		t.Fatalf("SweepExpiredIOCs = %d, %v after %d calls", n, err, calls)
	}
	if _, err := SweepExpiredIOCs(context.Background(), db); err == nil {
		t.Fatal("SweepExpiredIOCs hides a failed query")
	}
	if _, _, err := OverdueIOCs(context.Background(), db); err == nil {
		t.Fatal("OverdueIOCs hides a failed query")
	}
}

func TestIOCUnitBranches(t *testing.T) {
	ctx := context.Background()
	digest := sha256.Sum256([]byte("ioc-val"))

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
