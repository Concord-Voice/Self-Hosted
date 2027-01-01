package accountrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// BudgetScope identifies which recovery gate owns an attempt-budget row.
type BudgetScope string

const (
	// BudgetScopeContainment caps Step 1 containment attempts per (identifier, device).
	BudgetScopeContainment BudgetScope = "containment"
	// BudgetScopeCrucible caps Step 4a crucible attempts per (identifier, device).
	BudgetScopeCrucible BudgetScope = "crucible"
)

// ValidBudgetScope reports whether s is one of the closed BudgetScope values.
func ValidBudgetScope(s BudgetScope) bool {
	return s == BudgetScopeContainment || s == BudgetScopeCrucible
}

// BudgetConfig defines the attempt limit, sliding window, and lock backoff parameters.
type BudgetConfig struct {
	MaxAttempts int
	Window      time.Duration
	BaseLock    time.Duration
	MaxLock     time.Duration
}

// DefaultBudgetConfig returns the default anti-griefing budget policy for scope.
func DefaultBudgetConfig(scope BudgetScope) BudgetConfig {
	switch scope {
	case BudgetScopeCrucible:
		return BudgetConfig{
			MaxAttempts: 5,
			Window:      1 * time.Hour,
			BaseLock:    1 * time.Hour,
			MaxLock:     1 * time.Hour,
		}
	default:
		return BudgetConfig{
			MaxAttempts: 5,
			Window:      15 * time.Minute,
			BaseLock:    30 * time.Minute,
			MaxLock:     24 * time.Hour,
		}
	}
}

func validBudgetConfig(cfg BudgetConfig) bool {
	return cfg.MaxAttempts > 0 &&
		cfg.Window >= time.Second &&
		cfg.BaseLock >= time.Second &&
		cfg.MaxLock >= cfg.BaseLock
}

// ComputeIdentifierHMAC returns the 32-byte HMAC-SHA256 digest of a normalized email identifier.
func ComputeIdentifierHMAC(key []byte, normalizedEmail string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(strings.ToLower(strings.TrimSpace(normalizedEmail))))
	return mac.Sum(nil)
}

// HashDeviceCredential returns the 32-byte SHA-256 digest of a raw device credential token.
func HashDeviceCredential(raw string) []byte {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return sum[:]
}

// BudgetCheckResult reports whether an attempt was reserved and any active lock deadline.
type BudgetCheckResult struct {
	Allowed     bool
	Attempts    int
	LockedUntil *time.Time
}

// ReserveBudgetAttemptTx atomically checks and reserves one attempt against the
// durable account_recovery_attempt_budgets table. When locked_until is in the
// future, no increment occurs and Allowed is false. When an attempt reaches a
// multiple of MaxAttempts, locked_until is set with exponential backoff capped
// at cfg.MaxLock while still allowing that final attempt to proceed (so callers
// that succeed may clear the budget via ResetBudgetTx).
func ReserveBudgetAttemptTx(
	ctx context.Context,
	tx *sql.Tx,
	key, deviceHash []byte,
	scope BudgetScope,
	cfg BudgetConfig,
) (BudgetCheckResult, error) {
	if tx == nil ||
		len(key) != sha256ByteLen ||
		len(deviceHash) != sha256ByteLen ||
		!ValidBudgetScope(scope) ||
		!validBudgetConfig(cfg) {
		return BudgetCheckResult{}, ErrInvalidInput
	}

	windowSec := int64(cfg.Window / time.Second)
	baseLockSec := int64(cfg.BaseLock / time.Second)
	maxLockSec := int64(cfg.MaxLock / time.Second)

	var (
		attempts    int
		lockedUntil sql.NullTime
		allowed     bool
	)
	err := tx.QueryRowContext(ctx, `
		WITH ts AS (SELECT clock_timestamp() AS now)
		INSERT INTO account_recovery_attempt_budgets (
			identifier_hmac, device_credential, scope,
			attempts, max_attempts, locked_until,
			window_started_at, window_expires_at, updated_at
		)
		SELECT
			$1, $2, $3,
			1, $4,
			CASE WHEN $4 = 1 THEN ts.now + $6 * interval '1 second' ELSE NULL END,
			ts.now, ts.now + $5 * interval '1 second', ts.now
		FROM ts
		ON CONFLICT (identifier_hmac, device_credential, scope) DO UPDATE SET
			attempts = CASE
				WHEN account_recovery_attempt_budgets.locked_until IS NOT NULL
				     AND account_recovery_attempt_budgets.locked_until > EXCLUDED.updated_at
					THEN account_recovery_attempt_budgets.attempts
				WHEN account_recovery_attempt_budgets.window_expires_at <= EXCLUDED.updated_at
				     AND account_recovery_attempt_budgets.locked_until IS NULL
					THEN 1
				ELSE account_recovery_attempt_budgets.attempts + 1
			END,
			max_attempts = CASE
				WHEN account_recovery_attempt_budgets.locked_until IS NOT NULL
				     AND account_recovery_attempt_budgets.locked_until > EXCLUDED.updated_at
					THEN account_recovery_attempt_budgets.max_attempts
				ELSE EXCLUDED.max_attempts
			END,
			window_started_at = CASE
				WHEN account_recovery_attempt_budgets.locked_until IS NOT NULL
				     AND account_recovery_attempt_budgets.locked_until > EXCLUDED.updated_at
					THEN account_recovery_attempt_budgets.window_started_at
				WHEN account_recovery_attempt_budgets.window_expires_at <= EXCLUDED.updated_at
					THEN EXCLUDED.updated_at
				ELSE account_recovery_attempt_budgets.window_started_at
			END,
			window_expires_at = CASE
				WHEN account_recovery_attempt_budgets.locked_until IS NOT NULL
				     AND account_recovery_attempt_budgets.locked_until > EXCLUDED.updated_at
					THEN account_recovery_attempt_budgets.window_expires_at
				WHEN account_recovery_attempt_budgets.window_expires_at <= EXCLUDED.updated_at
					THEN EXCLUDED.window_expires_at
				ELSE account_recovery_attempt_budgets.window_expires_at
			END,
			locked_until = CASE
				WHEN account_recovery_attempt_budgets.locked_until IS NOT NULL
				     AND account_recovery_attempt_budgets.locked_until > EXCLUDED.updated_at
					THEN account_recovery_attempt_budgets.locked_until
				WHEN (
					CASE
						WHEN account_recovery_attempt_budgets.window_expires_at <= EXCLUDED.updated_at
						     AND account_recovery_attempt_budgets.locked_until IS NULL
							THEN 1
						ELSE account_recovery_attempt_budgets.attempts + 1
					END
				) >= EXCLUDED.max_attempts
				AND (
					CASE
						WHEN account_recovery_attempt_budgets.window_expires_at <= EXCLUDED.updated_at
						     AND account_recovery_attempt_budgets.locked_until IS NULL
							THEN 1
						ELSE account_recovery_attempt_budgets.attempts + 1
					END
				) % EXCLUDED.max_attempts = 0
					THEN EXCLUDED.updated_at + LEAST(
						$6::double precision * power(
							2::double precision,
							GREATEST(0, (
								(
									CASE
										WHEN account_recovery_attempt_budgets.window_expires_at <= EXCLUDED.updated_at
										     AND account_recovery_attempt_budgets.locked_until IS NULL
											THEN 1
										ELSE account_recovery_attempt_budgets.attempts + 1
									END
								) / EXCLUDED.max_attempts
							) - 1)
						),
						$7::double precision
					) * interval '1 second'
				ELSE NULL
			END,
			updated_at = CASE
				WHEN account_recovery_attempt_budgets.locked_until IS NOT NULL
				     AND account_recovery_attempt_budgets.locked_until > EXCLUDED.updated_at
					THEN account_recovery_attempt_budgets.updated_at
				ELSE EXCLUDED.updated_at
			END
		RETURNING attempts, locked_until, (updated_at = (SELECT now FROM ts))`,
		key, deviceHash, string(scope),
		cfg.MaxAttempts, windowSec, baseLockSec, maxLockSec,
	).Scan(&attempts, &lockedUntil, &allowed)
	if err != nil {
		return BudgetCheckResult{}, fmt.Errorf("accountrecovery: reserve budget attempt: %w", err)
	}

	res := BudgetCheckResult{
		Allowed:  allowed,
		Attempts: attempts,
	}
	if lockedUntil.Valid {
		t := lockedUntil.Time.UTC()
		res.LockedUntil = &t
	}
	return res, nil
}

// ResetBudgetTx removes the attempt budget row for (identifierHMAC, deviceHash, scope).
func ResetBudgetTx(ctx context.Context, tx *sql.Tx, identifierHMAC, deviceHash []byte, scope BudgetScope) error {
	if tx == nil ||
		len(identifierHMAC) != sha256ByteLen ||
		len(deviceHash) != sha256ByteLen ||
		!ValidBudgetScope(scope) {
		return ErrInvalidInput
	}

	_, err := tx.ExecContext(ctx, `
		DELETE FROM account_recovery_attempt_budgets
		WHERE identifier_hmac = $1
		  AND device_credential = $2
		  AND scope = $3`,
		identifierHMAC, deviceHash, string(scope),
	)
	if err != nil {
		return fmt.Errorf("accountrecovery: reset budget: %w", err)
	}
	return nil
}

// PruneExpiredBudgets deletes up to limit expired, unlocked attempt-budget rows.
func PruneExpiredBudgets(ctx context.Context, db *sql.DB, limit int) (int64, error) {
	if db == nil || limit <= 0 {
		return 0, ErrInvalidInput
	}

	res, err := db.ExecContext(ctx, `
		DELETE FROM account_recovery_attempt_budgets
		WHERE (identifier_hmac, device_credential, scope) IN (
			SELECT identifier_hmac, device_credential, scope
			FROM account_recovery_attempt_budgets
			WHERE window_expires_at <= clock_timestamp()
			  AND (locked_until IS NULL OR locked_until <= clock_timestamp())
			ORDER BY window_expires_at
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)`,
		limit,
	)
	if err != nil {
		return 0, fmt.Errorf("accountrecovery: prune expired budgets: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("accountrecovery: prune expired budgets rows: %w", err)
	}
	return affected, nil
}
