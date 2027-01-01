package accountrecovery

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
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
