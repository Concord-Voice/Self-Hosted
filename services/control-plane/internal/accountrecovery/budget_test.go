package accountrecovery

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
)

func TestBudgetHelpersAndValidation(t *testing.T) {
	if !ValidBudgetScope(BudgetScopeContainment) || !ValidBudgetScope(BudgetScopeCrucible) {
		t.Fatal("expected containment and crucible scopes to be valid")
	}
	if ValidBudgetScope("other") {
		t.Fatal("expected other scope to be invalid")
	}

	cCfg := DefaultBudgetConfig(BudgetScopeContainment)
	if cCfg.MaxAttempts != 5 || cCfg.Window != 15*time.Minute || cCfg.BaseLock != 30*time.Minute || cCfg.MaxLock != 24*time.Hour {
		t.Fatalf("unexpected containment default config: %+v", cCfg)
	}
	crCfg := DefaultBudgetConfig(BudgetScopeCrucible)
	if crCfg.MaxAttempts != 5 || crCfg.Window != 1*time.Hour || crCfg.BaseLock != 1*time.Hour || crCfg.MaxLock != 1*time.Hour {
		t.Fatalf("unexpected crucible default config: %+v", crCfg)
	}

	key := []byte("0123456789abcdef0123456789abcdef")
	h1 := ComputeIdentifierHMAC(key, " Alice@Example.com ")
	h2 := ComputeIdentifierHMAC(key, "alice@example.com")
	if len(h1) != sha256ByteLen || !bytes.Equal(h1, h2) {
		t.Fatalf("expected deterministic 32-byte normalized HMAC")
	}

	d1 := HashDeviceCredential(" dev-1 ")
	d2 := HashDeviceCredential("dev-1")
	if len(d1) != sha256ByteLen || !bytes.Equal(d1, d2) {
		t.Fatalf("expected deterministic 32-byte device hash")
	}

	ctx := context.Background()
	if _, err := ReserveBudgetAttemptTx(ctx, nil, h1, d1, BudgetScopeContainment, cCfg); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ReserveBudgetAttemptTx(nil) = %v, want ErrInvalidInput", err)
	}
	if err := ResetBudgetTx(ctx, nil, h1, d1, BudgetScopeContainment); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ResetBudgetTx(nil) = %v, want ErrInvalidInput", err)
	}
	if _, err := PruneExpiredBudgets(ctx, nil, 10); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("PruneExpiredBudgets(nil) = %v, want ErrInvalidInput", err)
	}
}

func TestIntegrationBudgetLifecycle(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()
	ctx := context.Background()

	hmacKey := []byte("budget-test-hmac-key-0123456789a")
	idHMAC := ComputeIdentifierHMAC(hmacKey, "victim@example.com")
	victimDev := HashDeviceCredential("victim-device")
	attackerDev := HashDeviceCredential("attacker-device")
	cfg := BudgetConfig{
		MaxAttempts: 3,
		Window:      10 * time.Minute,
		BaseLock:    1 * time.Minute,
		MaxLock:     10 * time.Minute,
	}

	// Attacker exhausts their own budget (attempts 1..3 allowed, 3 sets lock, 4 rejected).
	for i := 1; i <= 3; i++ {
		tx := mustBeginTx(ctx, t, db)
		res, err := ReserveBudgetAttemptTx(ctx, tx, idHMAC, attackerDev, BudgetScopeContainment, cfg)
		if err != nil {
			_ = tx.Rollback()
			t.Fatalf("attempt %d: %v", i, err)
		}
		mustCommit(t, tx)
		if !res.Allowed || res.Attempts != i {
			t.Fatalf("attempt %d: got %+v, want Allowed=true Attempts=%d", i, res, i)
		}
		if i == 3 && res.LockedUntil == nil {
			t.Fatalf("attempt %d should set LockedUntil", i)
		}
	}

	// 4th attempt while locked is rejected without incrementing.
	tx := mustBeginTx(ctx, t, db)
	lockedRes, err := ReserveBudgetAttemptTx(ctx, tx, idHMAC, attackerDev, BudgetScopeContainment, cfg)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("locked attempt: %v", err)
	}
	mustCommit(t, tx)
	if lockedRes.Allowed || lockedRes.Attempts != 3 || lockedRes.LockedUntil == nil {
		t.Fatalf("expected locked rejection with Attempts=3, got %+v", lockedRes)
	}

	// Victim's device budget is completely isolated from attacker griefing.
	tx = mustBeginTx(ctx, t, db)
	victimRes, err := ReserveBudgetAttemptTx(ctx, tx, idHMAC, victimDev, BudgetScopeContainment, cfg)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("victim attempt: %v", err)
	}
	mustCommit(t, tx)
	if !victimRes.Allowed || victimRes.Attempts != 1 {
		t.Fatalf("victim budget should be untouched, got %+v", victimRes)
	}

	// Reset clears victim row.
	tx = mustBeginTx(ctx, t, db)
	if err := ResetBudgetTx(ctx, tx, idHMAC, victimDev, BudgetScopeContainment); err != nil {
		_ = tx.Rollback()
		t.Fatalf("ResetBudgetTx: %v", err)
	}
	mustCommit(t, tx)

	// Expire attacker row and verify PruneExpiredBudgets removes it.
	if _, err := db.ExecContext(ctx, `
		UPDATE account_recovery_attempt_budgets
		SET window_started_at = clock_timestamp() - interval '2 hours',
		    window_expires_at = clock_timestamp() - interval '1 minute',
		    locked_until = clock_timestamp() - interval '1 minute'
		WHERE identifier_hmac = $1 AND device_credential = $2`,
		idHMAC, attackerDev,
	); err != nil {
		t.Fatalf("expire budget: %v", err)
	}
	pruned, err := PruneExpiredBudgets(ctx, db, 10)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpiredBudgets = (%d, %v), want (1, nil)", pruned, err)
	}
}
