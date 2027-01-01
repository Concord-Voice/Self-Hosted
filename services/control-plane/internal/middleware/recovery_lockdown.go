package middleware

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

const (
	// InRecoveryRedisKeyPrefix is the Redis key prefix for the fast-path
	// in_recovery containment marker. Postgres remains authoritative.
	InRecoveryRedisKeyPrefix = "acct_in_recovery:"

	// ErrCodeAccountInRecovery is returned in 403 bodies when a request is
	// blocked by the always-on in_recovery containment lockdown.
	ErrCodeAccountInRecovery = "account_in_recovery"

	inRecoveryState       = "in_recovery"
	inRecoveryMarkerValue = "1"
	inRecoveryMarkerTTL   = 5 * time.Minute
	inRecoveryErrMsg      = "Account is currently in recovery"
	inRecoveryTimeout     = 2 * time.Second
)

// InRecoveryRedisKey returns the Redis marker key for userID.
func InRecoveryRedisKey(userID string) string {
	return InRecoveryRedisKeyPrefix + userID
}

// SetInRecoveryMarker updates the best-effort Redis fast-path marker for an
// account's in_recovery state. Callers invoke this after committing the
// Postgres state transition; Postgres remains the source of truth.
func SetInRecoveryMarker(ctx context.Context, rdb *redis.Client, userID string, inRecovery bool) error {
	if rdb == nil {
		return nil
	}
	writeCtx, cancel := context.WithTimeout(ctx, inRecoveryTimeout)
	defer cancel()

	key := InRecoveryRedisKey(userID)
	if inRecovery {
		if err := rdb.Set(writeCtx, key, inRecoveryMarkerValue, inRecoveryMarkerTTL).Err(); err != nil {
			return fmt.Errorf("set in-recovery marker: %w", err)
		}
		return nil
	}
	if err := rdb.Del(writeCtx, key).Err(); err != nil {
		return fmt.Errorf("clear in-recovery marker: %w", err)
	}
	return nil
}

// CheckInRecovery reports whether userID is currently in the in_recovery
// containment state. It fails closed (returns a non-nil error) if db is nil
// or if the authoritative Postgres query fails. Redis is a fast-path positive
// cache only: misses and Redis errors fall through to Postgres.
func CheckInRecovery(ctx context.Context, db *sql.DB, rdb *redis.Client, userID string) (bool, error) {
	if db == nil {
		return false, errors.New("in-recovery check: db unavailable")
	}

	if checkInRecoveryRedis(ctx, rdb, userID) {
		return true, nil
	}

	checkCtx, cancel := context.WithTimeout(ctx, inRecoveryTimeout)
	defer cancel()

	var state string
	err := db.QueryRowContext(
		checkCtx,
		`SELECT state FROM account_recovery_states WHERE user_id = $1`,
		userID,
	).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check in-recovery state: %w", err)
	}
	if state == inRecoveryState {
		backfillInRecoveryMarker(ctx, rdb, userID)
		return true, nil
	}
	return false, nil
}

// RequireInRecoveryLockdown blocks all normal authenticated requests while an
// account's recovery state is in_recovery. This middleware is always active
// regardless of ACCOUNT_RECOVERY_WINDOW so accounts cannot be un-contained on
// flag rollback. Must be applied after AuthRequired.
func RequireInRecoveryLockdown(db *sql.DB, rdb *redis.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		userID, ok := authenticatedUserID(c)
		if !ok {
			abortUnauthorized(c)
			return
		}

		inRecovery, err := CheckInRecovery(c.Request.Context(), db, rdb, userID)
		if err != nil {
			abortAuthDependency(c)
			return
		}
		if inRecovery {
			MarkNightwatchVerdict(c, NightwatchVerdict{
				EventType: securityevent.EventAuthentication,
				Outcome:   securityevent.OutcomeDenied,
				Severity:  securityevent.SeverityHigh,
				Reason:    securityevent.ReasonAccountInRecoveryDenied,
			})
			c.Header("Cache-Control", "no-store")
			c.JSON(http.StatusForbidden, gin.H{
				"error":      inRecoveryErrMsg,
				"error_code": ErrCodeAccountInRecovery,
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

func checkInRecoveryRedis(ctx context.Context, rdb *redis.Client, userID string) bool {
	if rdb == nil {
		return false
	}
	checkCtx, cancel := context.WithTimeout(ctx, inRecoveryTimeout)
	defer cancel()

	val, err := rdb.Get(checkCtx, InRecoveryRedisKey(userID)).Result()
	return err == nil && val == inRecoveryMarkerValue
}

func backfillInRecoveryMarker(ctx context.Context, rdb *redis.Client, userID string) {
	if rdb == nil {
		return
	}
	backfillCtx, cancel := context.WithTimeout(ctx, inRecoveryTimeout)
	defer cancel()

	_ = rdb.Set(backfillCtx, InRecoveryRedisKey(userID), inRecoveryMarkerValue, inRecoveryMarkerTTL).Err()
}

func authenticatedUserID(c *gin.Context) (string, bool) {
	raw, exists := c.Get("user_id")
	if !exists {
		return "", false
	}
	userID, ok := raw.(string)
	if !ok || userID == "" {
		return "", false
	}
	parsed, err := uuid.Parse(userID)
	if err != nil {
		return "", false
	}
	return parsed.String(), true
}
