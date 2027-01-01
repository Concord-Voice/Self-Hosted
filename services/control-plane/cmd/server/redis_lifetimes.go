package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/presence"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
)

// lostRedisExpiry is the time left for a key whose writer failed to set its own
// limit. Every family it applies to normally lives for a day or less, except
// the hourly attestation counters (a week).
const lostRedisExpiry = 24 * time.Hour

const lastSeenPrefix = "last_seen:"

// expiringRedisKeys lists the families that must always have an expiry. A key
// outside the list is never touched: some have none on purpose, and an operator
// may share the Redis instance with another program.
var expiringRedisKeys = map[string]time.Duration{
	lastSeenPrefix:          presence.LastSeenTTL,
	"attach_budget:":        lostRedisExpiry,
	"attach_sess:":          lostRedisExpiry,
	"attestation:issued:":   lostRedisExpiry,
	"attestation:rejected:": lostRedisExpiry,
	"auth_failures:":        lostRedisExpiry,
	"otp_attempts:":         lostRedisExpiry,
	"ratelimit:":            lostRedisExpiry,
}

// accountRedisKeys are deleted once their account no longer exists. An erasure
// cannot do this alone: a closing connection writes last_seen after it.
var accountRedisKeys = []string{lastSeenPrefix, "mfa_emailsms_enabled:"}

// lostExpiryWait separates a key that lost its limit from one whose writer is
// between the write and the limit. NX would keep the sweep's longer limit.
const lostExpiryWait = time.Second

// limitRedisKeys gives a limit to keys that lost theirs and removes keys of
// erased accounts (#886).
func limitRedisKeys(ctx context.Context, db *sql.DB, rdb *redis.Client, log *logger.Logger) {
	// Nothing ever read this list. The daily orphan sweep finds the same objects.
	err := rdb.Del(ctx, "attach_orphaned_objects").Err()
	var limited, removed int64
	var unlimited []string
	var cursor uint64
	for {
		keys, next, scanErr := rdb.Scan(ctx, cursor, "", 1000).Result()
		if scanErr != nil {
			err = errors.Join(err, scanErr)
			break
		}
		// A page that fails does not stop the others.
		found, findErr := unlimitedRedisKeys(ctx, rdb, keys)
		n, delErr := deleteErasedAccountKeys(ctx, db, rdb, keys)
		unlimited, removed = append(unlimited, found...), removed+n
		err = errors.Join(err, findErr, delErr)
		if cursor = next; cursor == 0 || ctx.Err() != nil {
			break
		}
	}
	if len(unlimited) > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(lostExpiryWait):
		}
		var expireErr error
		limited, expireErr = expireRedisKeys(ctx, rdb, unlimited)
		err = errors.Join(err, expireErr)
	}
	if err != nil {
		log.Error("Cleanup: data is past its limit or unchecked", "task", "redis keys", "error", err)
	}
	if limited+removed > 0 {
		log.Info("Cleanup: limited redis keys", "limited", limited, "removed", removed)
	}
}

// unlimitedRedisKeys returns the keys of the listed families without an expiry.
func unlimitedRedisKeys(ctx context.Context, rdb *redis.Client, keys []string) (found []string, err error) {
	ttls := map[string]*redis.DurationCmd{}
	if _, err = rdb.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for _, key := range keys {
			for prefix := range expiringRedisKeys {
				if strings.HasPrefix(key, prefix) {
					ttls[key] = pipe.PTTL(ctx, key)
				}
			}
		}
		return nil
	}); err != nil {
		err = fmt.Errorf("read redis limits: %w", err)
	}
	for key, ttl := range ttls {
		if ttl.Err() == nil && ttl.Val() == -1 {
			found = append(found, key)
		}
	}
	return found, err
}

// redisKeyLimit is the time a key of a listed family has left. last_seen holds
// its own start, so its limit can lie in the past, which deletes the key.
func redisKeyLimit(key, value string) time.Duration {
	for prefix, ttl := range expiringRedisKeys {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		if at, err := strconv.ParseInt(value, 10, 64); err == nil && prefix == lastSeenPrefix {
			return min(ttl, time.Until(time.Unix(at, 0).Add(ttl)))
		}
		return ttl
	}
	return lostRedisExpiry
}

func expireRedisKeys(ctx context.Context, rdb *redis.Client, keys []string) (limited int64, err error) {
	values, err := rdb.MGet(ctx, keys...).Result()
	if err != nil {
		return 0, fmt.Errorf("read redis values: %w", err)
	}
	cmds, err := rdb.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for i, key := range keys {
			value, _ := values[i].(string)
			pipe.ExpireNX(ctx, key, redisKeyLimit(key, value)) // NX: a running limit stays as it is
		}
		return nil
	})
	for _, cmd := range cmds {
		if set, ok := cmd.(*redis.BoolCmd); ok && set.Val() {
			limited++
		}
	}
	if err != nil {
		return limited, fmt.Errorf("limit redis keys: %w", err)
	}
	return limited, nil
}

func deleteErasedAccountKeys(ctx context.Context, db *sql.DB, rdb *redis.Client, keys []string) (int64, error) {
	byAccount := map[string][]string{}
	for _, key := range keys {
		for _, prefix := range accountRedisKeys {
			if rest, ok := strings.CutPrefix(key, prefix); ok {
				account, _, _ := strings.Cut(rest, ":")
				if id, err := uuid.Parse(account); err == nil {
					byAccount[id.String()] = append(byAccount[id.String()], key)
				}
			}
		}
	}
	if len(byAccount) == 0 {
		return 0, nil
	}
	accounts := make([]string, 0, len(byAccount))
	for account := range byAccount {
		accounts = append(accounts, account)
	}
	rows, err := db.QueryContext(ctx, `
		SELECT a::text FROM unnest($1::uuid[]) AS a
		WHERE NOT EXISTS (SELECT 1 FROM users WHERE id = a)`, pq.Array(accounts))
	if err != nil {
		return 0, fmt.Errorf("find erased accounts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var gone []string
	for rows.Next() {
		var account string
		if err := rows.Scan(&account); err != nil {
			return 0, fmt.Errorf("read erased accounts: %w", err)
		}
		gone = append(gone, byAccount[account]...)
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("read erased accounts: %w", err)
	}
	if len(gone) == 0 {
		return 0, nil
	}
	n, err := rdb.Del(ctx, gone...).Result()
	if err != nil {
		return n, fmt.Errorf("delete keys of erased accounts: %w", err)
	}
	return n, nil
}
