package accountrecovery

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func TestPortalSessionHelpersAndValidation(t *testing.T) {
	for _, p := range []PortalPurpose{PortalPurposeContainment, PortalPurposeCrucible, PortalPurposeRemediation} {
		if !ValidPortalPurpose(p) {
			t.Fatalf("ValidPortalPurpose(%q) = false, want true", p)
		}
	}
	if ValidPortalPurpose("unknown") {
		t.Fatal("ValidPortalPurpose(unknown) = true, want false")
	}

	raw1, hash1, err := GenerateOpaqueToken()
	if err != nil {
		t.Fatalf("GenerateOpaqueToken(): %v", err)
	}
	if len(raw1) < 40 || len(hash1) != sha256ByteLen {
		t.Fatalf("unexpected token/hash lengths: raw=%d hash=%d", len(raw1), len(hash1))
	}
	if got := HashOpaqueToken("  " + raw1 + "  "); !bytes.Equal(got, hash1) {
		t.Fatalf("HashOpaqueToken mismatch: got %x want %x", got, hash1)
	}
	raw2, _, err := GenerateOpaqueToken()
	if err != nil || raw2 == raw1 {
		t.Fatalf("expected distinct random tokens, err=%v", err)
	}

	if got := nullableOriginIP(""); got != nil {
		t.Fatalf("nullableOriginIP(empty) = %v, want nil", got)
	}
	if got := nullableOriginIP("not-an-ip"); got != nil {
		t.Fatalf("nullableOriginIP(invalid) = %v, want nil", got)
	}
	if got := nullableOriginIP("::ffff:192.0.2.1"); got != "192.0.2.1" {
		t.Fatalf("nullableOriginIP(mapped v4) = %v, want 192.0.2.1", got)
	}

	if got := truncatePortalUserAgent("   "); got != nil {
		t.Fatalf("truncatePortalUserAgent(blank) = %v, want nil", got)
	}
	longUA := strings.Repeat("a", maxPortalUserAgentBytes+50)
	if got, ok := truncatePortalUserAgent(longUA).(string); !ok || len(got) != maxPortalUserAgentBytes {
		t.Fatalf("truncatePortalUserAgent(long) len=%d ok=%v, want %d", len(got), ok, maxPortalUserAgentBytes)
	}

	ctx := context.Background()
	if _, _, err := CreatePortalSessionTx(ctx, nil, CreatePortalSessionInput{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreatePortalSessionTx(nil) = %v, want ErrInvalidInput", err)
	}
	if _, err := LoadPortalSessionByToken(ctx, nil, "tok"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("LoadPortalSessionByToken(nil) = %v, want ErrInvalidInput", err)
	}
	if _, err := LoadPortalSessionForUpdateTx(ctx, nil, "tok"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("LoadPortalSessionForUpdateTx(nil) = %v, want ErrInvalidInput", err)
	}
	if _, err := TouchPortalSessionTx(ctx, nil, "s1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("TouchPortalSessionTx(nil) = %v, want ErrInvalidInput", err)
	}
	if err := MarkPortalSessionCrucibleVerifiedTx(ctx, nil, "s1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("MarkPortalSessionCrucibleVerifiedTx(nil) = %v, want ErrInvalidInput", err)
	}
	if err := MarkPortalSessionPasswordRemediatedTx(ctx, nil, "s1", "BAD"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("MarkPortalSessionPasswordRemediatedTx(nil) = %v, want ErrInvalidInput", err)
	}
	if err := RevokePortalSessionTx(ctx, nil, "s1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("RevokePortalSessionTx(nil) = %v, want ErrInvalidInput", err)
	}
	if _, err := RevokeAllPortalSessionsTx(ctx, nil, "u1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("RevokeAllPortalSessionsTx(nil) = %v, want ErrInvalidInput", err)
	}
}

func TestIntegrationPortalSessionLifecycle(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	userID, _ := insertTestUser(t, db)
	tx := mustBeginTx(ctx, t, db)
	win, err := OpenRecoveryWindowTx(ctx, tx, OpenWindowInput{
		UserID:      userID,
		TriggerKind: TriggerEmailChange,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("OpenRecoveryWindowTx: %v", err)
	}
	devHash := HashDeviceCredential("device-cred-1")
	epoch := "0123456789abcdef0123456789abcdef"

	sess, rawToken, err := CreatePortalSessionTx(ctx, tx, CreatePortalSessionInput{
		UserID:               userID,
		SnapshotID:           win.SnapshotID,
		DeviceCredentialHash: devHash,
		CredentialEpoch:      epoch,
		Purpose:              PortalPurposeContainment,
		OriginIP:             "192.0.2.10",
		UserAgent:            "ConcordTest/1.0",
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CreatePortalSessionTx: %v", err)
	}
	mustCommit(t, tx)

	if sess.Purpose != PortalPurposeContainment || sess.OriginIP != "192.0.2.10" || !bytes.Equal(sess.DeviceCredentialHash, devHash) {
		t.Fatalf("unexpected created session: %+v", sess)
	}

	// Empty token fails closed.
	if _, err := LoadPortalSessionByToken(ctx, db, "   "); !errors.Is(err, ErrPortalSessionInvalid) {
		t.Fatalf("LoadPortalSessionByToken(blank) = %v, want ErrPortalSessionInvalid", err)
	}

	loaded, err := LoadPortalSessionByToken(ctx, db, rawToken)
	if err != nil || loaded.ID != sess.ID {
		t.Fatalf("LoadPortalSessionByToken = (%+v, %v)", loaded, err)
	}

	// Touch slides expiry capped at created_at + PortalSessionMaxTTL.
	tx = mustBeginTx(ctx, t, db)
	forUpdate, err := LoadPortalSessionForUpdateTx(ctx, tx, rawToken)
	if err != nil || forUpdate.ID != sess.ID {
		_ = tx.Rollback()
		t.Fatalf("LoadPortalSessionForUpdateTx = (%+v, %v)", forUpdate, err)
	}
	newExp, err := TouchPortalSessionTx(ctx, tx, sess.ID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("TouchPortalSessionTx: %v", err)
	}
	maxExp := sess.CreatedAt.Add(PortalSessionMaxTTL + time.Second)
	if newExp.After(maxExp) {
		_ = tx.Rollback()
		t.Fatalf("TouchPortalSessionTx exceeded max TTL: got %v max %v", newExp, maxExp)
	}

	// Promote to remediation and mark password remediated.
	if err := MarkPortalSessionCrucibleVerifiedTx(ctx, tx, sess.ID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("MarkPortalSessionCrucibleVerifiedTx: %v", err)
	}
	newEpoch := "fedcba9876543210fedcba9876543210"
	if err := MarkPortalSessionPasswordRemediatedTx(ctx, tx, sess.ID, newEpoch); err != nil {
		_ = tx.Rollback()
		t.Fatalf("MarkPortalSessionPasswordRemediatedTx: %v", err)
	}
	mustCommit(t, tx)

	reloaded, err := LoadPortalSessionByToken(ctx, db, rawToken)
	if err != nil {
		t.Fatalf("LoadPortalSessionByToken after marks: %v", err)
	}
	if reloaded.Purpose != PortalPurposeRemediation || reloaded.CrucibleVerifiedAt == nil || reloaded.PasswordRemediatedAt == nil || reloaded.CredentialEpoch != newEpoch {
		t.Fatalf("unexpected reloaded session: %+v", reloaded)
	}

	// Second session + RevokeAllPortalSessionsTx revokes both.
	tx = mustBeginTx(ctx, t, db)
	sess2, _, err := CreatePortalSessionTx(ctx, tx, CreatePortalSessionInput{
		UserID:               userID,
		SnapshotID:           win.SnapshotID,
		DeviceCredentialHash: devHash,
		CredentialEpoch:      newEpoch,
		Purpose:              PortalPurposeCrucible,
	})
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("CreatePortalSessionTx(#2): %v", err)
	}
	if err := RevokePortalSessionTx(ctx, tx, sess2.ID); err != nil {
		_ = tx.Rollback()
		t.Fatalf("RevokePortalSessionTx: %v", err)
	}
	n, err := RevokeAllPortalSessionsTx(ctx, tx, userID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("RevokeAllPortalSessionsTx: %v", err)
	}
	mustCommit(t, tx)
	if n != 1 {
		t.Fatalf("RevokeAllPortalSessionsTx affected %d, want 1", n)
	}

	if _, err := LoadPortalSessionByToken(ctx, db, rawToken); !errors.Is(err, ErrPortalSessionInvalid) {
		t.Fatalf("revoked session should return ErrPortalSessionInvalid, got %v", err)
	}
}
