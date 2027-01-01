package middleware

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/securityevent"
)

const testRecoveryUserID = "11111111-1111-4111-8111-111111111111"

// stubStateConnector is a minimal database/sql/driver stub for unit-testing
// CheckInRecovery without requiring a live PostgreSQL instance.
type stubStateConnector struct {
	state string
	err   error
	calls int
}

func (c *stubStateConnector) Connect(_ context.Context) (driver.Conn, error) {
	return &stubStateConn{connector: c}, nil
}

func (c *stubStateConnector) Driver() driver.Driver { return stubStateDriver{} }

type stubStateDriver struct{}

func (stubStateDriver) Open(_ string) (driver.Conn, error) {
	return nil, errors.New("unsupported")
}

type stubStateConn struct {
	connector *stubStateConnector
}

func (c *stubStateConn) Prepare(_ string) (driver.Stmt, error) {
	return nil, errors.New("unsupported")
}

func (c *stubStateConn) Close() error              { return nil }
func (c *stubStateConn) Begin() (driver.Tx, error) { return nil, errors.New("unsupported") }

func (c *stubStateConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	c.connector.calls++
	if c.connector.err != nil {
		return nil, c.connector.err
	}
	return &stubStateRows{state: c.connector.state}, nil
}

type stubStateRows struct {
	state string
	done  bool
}

func (r *stubStateRows) Columns() []string { return []string{"state"} }
func (r *stubStateRows) Close() error      { return nil }

func (r *stubStateRows) Next(dest []driver.Value) error {
	if r.done || r.state == "" {
		return io.EOF
	}
	r.done = true
	dest[0] = r.state
	return nil
}

func newStubRecoveryDB(t *testing.T, state string, queryErr error) (*sql.DB, *stubStateConnector) {
	t.Helper()
	conn := &stubStateConnector{state: state, err: queryErr}
	db := sql.OpenDB(conn)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	return db, conn
}

func newRecoveryRedis(t *testing.T) *redis.Client {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { assert.NoError(t, rdb.Close()) })
	return rdb
}

func newDeadRecoveryRedis(t *testing.T) *redis.Client {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{
		Addr:        "127.0.0.1:1",
		DialTimeout: 100 * time.Millisecond,
		MaxRetries:  -1,
	})
	t.Cleanup(func() { assert.NoError(t, rdb.Close()) })
	return rdb
}

func serveLockdownRequest(db *sql.DB, rdb *redis.Client, setContext func(*gin.Context)) (*httptest.ResponseRecorder, *gin.Context) {
	gin.SetMode(gin.TestMode)
	var capturedCtx *gin.Context
	router := gin.New()
	router.GET("/protected", func(c *gin.Context) {
		if setContext != nil {
			setContext(c)
		}
		capturedCtx = c
		c.Next()
	}, RequireInRecoveryLockdown(db, rdb), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	router.ServeHTTP(w, req)
	return w, capturedCtx
}

func decodeJSONBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	err := json.Unmarshal(w.Body.Bytes(), &body)
	require.NoError(t, err)
	return body
}

func TestInRecoveryRedisKey(t *testing.T) {
	assert.Equal(t, "acct_in_recovery:"+testRecoveryUserID, InRecoveryRedisKey(testRecoveryUserID))
}

func TestSetInRecoveryMarker(t *testing.T) {
	t.Run("nil redis is a no-op", func(t *testing.T) {
		err := SetInRecoveryMarker(context.Background(), nil, testRecoveryUserID, true)
		assert.NoError(t, err)
	})

	t.Run("sets marker with bounded TTL and clears it", func(t *testing.T) {
		rdb := newRecoveryRedis(t)

		err := SetInRecoveryMarker(context.Background(), rdb, testRecoveryUserID, true)
		require.NoError(t, err)

		val, err := rdb.Get(context.Background(), InRecoveryRedisKey(testRecoveryUserID)).Result()
		require.NoError(t, err)
		assert.Equal(t, "1", val)

		ttl, err := rdb.TTL(context.Background(), InRecoveryRedisKey(testRecoveryUserID)).Result()
		require.NoError(t, err)
		assert.Greater(t, ttl, time.Duration(0))
		assert.LessOrEqual(t, ttl, 5*time.Minute)

		err = SetInRecoveryMarker(context.Background(), rdb, testRecoveryUserID, false)
		require.NoError(t, err)

		exists, err := rdb.Exists(context.Background(), InRecoveryRedisKey(testRecoveryUserID)).Result()
		require.NoError(t, err)
		assert.Equal(t, int64(0), exists)
	})

	t.Run("returns error when redis write fails", func(t *testing.T) {
		rdb := newDeadRecoveryRedis(t)

		err := SetInRecoveryMarker(context.Background(), rdb, testRecoveryUserID, true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "set in-recovery marker")

		err = SetInRecoveryMarker(context.Background(), rdb, testRecoveryUserID, false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "clear in-recovery marker")
	})
}

func TestCheckInRecovery(t *testing.T) {
	t.Run("nil db fails closed", func(t *testing.T) {
		inRecovery, err := CheckInRecovery(context.Background(), nil, nil, testRecoveryUserID)
		assert.False(t, inRecovery)
		require.Error(t, err)
	})

	t.Run("no row returns false", func(t *testing.T) {
		db, conn := newStubRecoveryDB(t, "", nil)
		rdb := newRecoveryRedis(t)

		inRecovery, err := CheckInRecovery(context.Background(), db, rdb, testRecoveryUserID)
		require.NoError(t, err)
		assert.False(t, inRecovery)
		assert.Equal(t, 1, conn.calls)
	})

	for _, state := range []string{"none", "recovery_eligible", "post_recovery"} {
		t.Run("non-recovery state allows: "+state, func(t *testing.T) {
			db, conn := newStubRecoveryDB(t, state, nil)
			rdb := newRecoveryRedis(t)

			inRecovery, err := CheckInRecovery(context.Background(), db, rdb, testRecoveryUserID)
			require.NoError(t, err)
			assert.False(t, inRecovery)
			assert.Equal(t, 1, conn.calls)
		})
	}

	t.Run("in_recovery state returns true and backfills redis", func(t *testing.T) {
		db, conn := newStubRecoveryDB(t, "in_recovery", nil)
		rdb := newRecoveryRedis(t)

		inRecovery, err := CheckInRecovery(context.Background(), db, rdb, testRecoveryUserID)
		require.NoError(t, err)
		assert.True(t, inRecovery)
		assert.Equal(t, 1, conn.calls)

		val, getErr := rdb.Get(context.Background(), InRecoveryRedisKey(testRecoveryUserID)).Result()
		require.NoError(t, getErr)
		assert.Equal(t, "1", val)

		ttl, ttlErr := rdb.TTL(context.Background(), InRecoveryRedisKey(testRecoveryUserID)).Result()
		require.NoError(t, ttlErr)
		assert.Greater(t, ttl, time.Duration(0))
		assert.LessOrEqual(t, ttl, 5*time.Minute)
	})

	t.Run("redis hit short-circuits db query", func(t *testing.T) {
		db, conn := newStubRecoveryDB(t, "none", nil)
		rdb := newRecoveryRedis(t)
		require.NoError(t, rdb.Set(context.Background(), InRecoveryRedisKey(testRecoveryUserID), "1", 0).Err())

		inRecovery, err := CheckInRecovery(context.Background(), db, rdb, testRecoveryUserID)
		require.NoError(t, err)
		assert.True(t, inRecovery)
		assert.Equal(t, 0, conn.calls)
	})

	t.Run("redis error falls through to db", func(t *testing.T) {
		db, conn := newStubRecoveryDB(t, "in_recovery", nil)
		rdb := newDeadRecoveryRedis(t)

		inRecovery, err := CheckInRecovery(context.Background(), db, rdb, testRecoveryUserID)
		require.NoError(t, err)
		assert.True(t, inRecovery)
		assert.Equal(t, 1, conn.calls)
	})

	t.Run("redis non-1 value falls through to db", func(t *testing.T) {
		db, conn := newStubRecoveryDB(t, "recovery_eligible", nil)
		rdb := newRecoveryRedis(t)
		require.NoError(t, rdb.Set(context.Background(), InRecoveryRedisKey(testRecoveryUserID), "0", 0).Err())

		inRecovery, err := CheckInRecovery(context.Background(), db, rdb, testRecoveryUserID)
		require.NoError(t, err)
		assert.False(t, inRecovery)
		assert.Equal(t, 1, conn.calls)
	})

	t.Run("db error fails closed", func(t *testing.T) {
		db, conn := newStubRecoveryDB(t, "", errors.New("connection lost"))
		rdb := newRecoveryRedis(t)

		inRecovery, err := CheckInRecovery(context.Background(), db, rdb, testRecoveryUserID)
		assert.False(t, inRecovery)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "check in-recovery state")
		assert.Equal(t, 1, conn.calls)
	})
}

func TestRequireInRecoveryLockdown(t *testing.T) {
	t.Run("missing user_id returns 401", func(t *testing.T) {
		db, _ := newStubRecoveryDB(t, "none", nil)
		w, _ := serveLockdownRequest(db, nil, nil)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
		body := decodeJSONBody(t, w)
		assert.Equal(t, authError, body["error"])
	})

	t.Run("invalid user_id types return 401", func(t *testing.T) {
		db, _ := newStubRecoveryDB(t, "none", nil)
		for _, tc := range []struct {
			name string
			val  any
		}{
			{name: "empty string", val: ""},
			{name: "non-string", val: 42},
			{name: "not a uuid", val: "not-a-uuid"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				w, _ := serveLockdownRequest(db, nil, func(c *gin.Context) {
					c.Set("user_id", tc.val)
				})
				assert.Equal(t, http.StatusUnauthorized, w.Code)
			})
		}
	})

	t.Run("nil db returns 503", func(t *testing.T) {
		w, _ := serveLockdownRequest(nil, nil, func(c *gin.Context) {
			c.Set("user_id", testRecoveryUserID)
		})

		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		body := decodeJSONBody(t, w)
		assert.Equal(t, "Authentication temporarily unavailable", body["error"])
	})

	t.Run("db error returns 503", func(t *testing.T) {
		db, _ := newStubRecoveryDB(t, "", errors.New("db down"))
		w, _ := serveLockdownRequest(db, nil, func(c *gin.Context) {
			c.Set("user_id", testRecoveryUserID)
		})

		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		body := decodeJSONBody(t, w)
		assert.Equal(t, "Authentication temporarily unavailable", body["error"])
	})

	t.Run("in_recovery returns 403 with no-store and high verdict", func(t *testing.T) {
		db, _ := newStubRecoveryDB(t, "in_recovery", nil)
		rdb := newRecoveryRedis(t)

		w, c := serveLockdownRequest(db, rdb, func(c *gin.Context) {
			c.Set("user_id", testRecoveryUserID)
		})

		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		body := decodeJSONBody(t, w)
		assert.Equal(t, "Account is currently in recovery", body["error"])
		assert.Equal(t, ErrCodeAccountInRecovery, body["error_code"])

		verdict, ok := NightwatchVerdictFromContext(c)
		require.True(t, ok)
		assert.Equal(t, securityevent.EventAuthentication, verdict.EventType)
		assert.Equal(t, securityevent.OutcomeDenied, verdict.Outcome)
		assert.Equal(t, securityevent.SeverityHigh, verdict.Severity)
		assert.Equal(t, securityevent.ReasonAccountInRecoveryDenied, verdict.Reason)
	})

	t.Run("normal account proceeds", func(t *testing.T) {
		db, _ := newStubRecoveryDB(t, "post_recovery", nil)
		rdb := newRecoveryRedis(t)

		w, _ := serveLockdownRequest(db, rdb, func(c *gin.Context) {
			c.Set("user_id", testRecoveryUserID)
		})

		assert.Equal(t, http.StatusOK, w.Code)
		body := decodeJSONBody(t, w)
		assert.Equal(t, true, body["ok"])
	})
}
