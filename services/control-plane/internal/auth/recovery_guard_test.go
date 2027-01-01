package auth

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
)

type recoveryGuardStubState struct {
	state    string
	queryErr error
}

var (
	recoveryGuardStubMu     sync.Mutex
	activeRecoveryGuardStub *recoveryGuardStubState
)

type recoveryGuardStubDriver struct{}
type recoveryGuardStubConn struct{}
type recoveryGuardStubTx struct{}
type recoveryGuardStubRows struct {
	val  string
	done bool
}

func init() {
	sql.Register("auth_recovery_guard_stub", recoveryGuardStubDriver{})
}

func newRecoveryGuardStubDB(t *testing.T, state string, queryErr error) *sql.DB {
	t.Helper()
	recoveryGuardStubMu.Lock()
	prev := activeRecoveryGuardStub
	activeRecoveryGuardStub = &recoveryGuardStubState{state: state, queryErr: queryErr}
	recoveryGuardStubMu.Unlock()
	t.Cleanup(func() {
		recoveryGuardStubMu.Lock()
		activeRecoveryGuardStub = prev
		recoveryGuardStubMu.Unlock()
	})
	db, err := sql.Open("auth_recovery_guard_stub", "mem")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func (recoveryGuardStubDriver) Open(string) (driver.Conn, error) { return recoveryGuardStubConn{}, nil }
func (recoveryGuardStubConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not implemented")
}
func (recoveryGuardStubConn) Close() error              { return nil }
func (recoveryGuardStubConn) Begin() (driver.Tx, error) { return recoveryGuardStubTx{}, nil }
func (recoveryGuardStubTx) Commit() error               { return nil }
func (recoveryGuardStubTx) Rollback() error             { return nil }

func (recoveryGuardStubConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	recoveryGuardStubMu.Lock()
	st := activeRecoveryGuardStub
	recoveryGuardStubMu.Unlock()
	if st == nil || !strings.Contains(query, "account_recovery_states") {
		return nil, errors.New("unexpected query")
	}
	if st.queryErr != nil {
		return nil, st.queryErr
	}
	return &recoveryGuardStubRows{val: st.state}, nil
}

func (r *recoveryGuardStubRows) Columns() []string { return []string{"state"} }
func (r *recoveryGuardStubRows) Close() error      { return nil }
func (r *recoveryGuardStubRows) Next(dest []driver.Value) error {
	if r.done || r.val == "" {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

func TestRejectInRecovery_Behavior(t *testing.T) {
	gin.SetMode(gin.TestMode)
	userID := uuid.New().String()

	t.Run("in_recovery returns 403 account_in_recovery", func(t *testing.T) {
		mr := miniredis.RunT(t)
		rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = rdb.Close() })
		db := newRecoveryGuardStubDB(t, "in_recovery", nil)

		h := &Handler{db: db, redis: rdb}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)

		blocked := h.rejectInRecovery(c, userID)
		assert.True(t, blocked)
		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))

		var body map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		errMsg, ok := body["error"].(string)
		require.True(t, ok)
		assert.Equal(t, "Account is currently in recovery", errMsg)
		errCode, ok := body["error_code"].(string)
		require.True(t, ok)
		assert.Equal(t, middleware.ErrCodeAccountInRecovery, errCode)
	})

	t.Run("db error fails closed with 503", func(t *testing.T) {
		mr := miniredis.RunT(t)
		rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = rdb.Close() })
		db := newRecoveryGuardStubDB(t, "", errors.New("db down"))

		h := &Handler{db: db, redis: rdb}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)

		blocked := h.rejectInRecovery(c, userID)
		assert.True(t, blocked)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	})

	t.Run("normal account allowed", func(t *testing.T) {
		mr := miniredis.RunT(t)
		rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = rdb.Close() })
		db := newRecoveryGuardStubDB(t, "", nil)

		h := &Handler{db: db, redis: rdb}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)

		blocked := h.rejectInRecovery(c, userID)
		assert.False(t, blocked)
	})
}

func TestRejectInRecoveryTx_Behavior(t *testing.T) {
	gin.SetMode(gin.TestMode)
	userID := uuid.New().String()

	for _, tc := range []struct {
		name        string
		state       string
		queryErr    error
		wantBlocked bool
		wantStatus  int
	}{
		{name: "in_recovery blocks with 403", state: "in_recovery", wantBlocked: true, wantStatus: http.StatusForbidden},
		{name: "db error fails closed with 503", queryErr: errors.New("boom"), wantBlocked: true, wantStatus: http.StatusServiceUnavailable},
		{name: "normal state allowed", state: "normal", wantBlocked: false},
		{name: "no row allowed", state: "", wantBlocked: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newRecoveryGuardStubDB(t, tc.state, tc.queryErr)
			tx, err := db.BeginTx(context.Background(), nil)
			require.NoError(t, err)
			t.Cleanup(func() { _ = tx.Rollback() })

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", nil)

			blocked := rejectInRecoveryTx(c, tx, userID)
			assert.Equal(t, tc.wantBlocked, blocked)
			if tc.wantBlocked {
				assert.Equal(t, tc.wantStatus, w.Code)
			}
		})
	}
}

type ticketAuthStubConnector struct {
	userID   string
	familyID string
	expiry   time.Time
}

func (c *ticketAuthStubConnector) Connect(_ context.Context) (driver.Conn, error) {
	return &ticketAuthStubConn{cfg: c}, nil
}

func (c *ticketAuthStubConnector) Driver() driver.Driver { return recoveryGuardStubDriver{} }

type ticketAuthStubConn struct {
	cfg *ticketAuthStubConnector
}

func (c *ticketAuthStubConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not implemented")
}
func (c *ticketAuthStubConn) Close() error              { return nil }
func (c *ticketAuthStubConn) Begin() (driver.Tx, error) { return recoveryGuardStubTx{}, nil }
func (c *ticketAuthStubConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return recoveryGuardStubTx{}, nil
}

func (c *ticketAuthStubConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.Contains(query, "token_theft_pending_revocations"):
		return &stubRows{cols: []string{"exists"}, rows: [][]driver.Value{{false}}}, nil
	case strings.Contains(query, "FROM login_family_sids"):
		return &stubRows{cols: []string{"family_id", "access_expires_at"}, rows: [][]driver.Value{{c.cfg.familyID, c.cfg.expiry}}}, nil
	case strings.Contains(query, "FROM login_families"):
		return &stubRows{
			cols: []string{"user_id", "family_id", "credential_epoch", "terminal_at", "auth_operation_id", "epoch_generation"},
			rows: [][]driver.Value{{c.cfg.userID, c.cfg.familyID, "", nil, nil, nil}},
		}, nil
	case strings.Contains(query, "clock_timestamp"):
		return &stubRows{cols: []string{"now"}, rows: [][]driver.Value{{time.Now()}}}, nil
	case strings.Contains(query, "credential_epoch"):
		return &stubRows{cols: []string{"credential_epoch"}, rows: [][]driver.Value{{""}}}, nil
	default:
		return nil, errors.New("unexpected query: " + query)
	}
}

type stubRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *stubRows) Columns() []string { return r.cols }
func (r *stubRows) Close() error      { return nil }
func (r *stubRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func TestWSTicketIssue_BlocksInRecoveryAndDBError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const secret = "ws-ticket-recovery-test-secret" // #nosec G101 -- test-only signing key.

	userID := uuid.New()
	sid := uuid.New()
	familyID := uuid.New()

	prepared, err := PrepareAccessToken(AccessTokenInput{
		UserID:        userID,
		SID:           sid,
		EmailVerified: true,
	}, time.Now())
	require.NoError(t, err)
	accessToken, err := prepared.Sign(secret)
	require.NoError(t, err)

	authDB := sql.OpenDB(&ticketAuthStubConnector{
		userID:   userID.String(),
		familyID: familyID.String(),
		expiry:   prepared.ExpiresAt(),
	})
	t.Cleanup(func() { _ = authDB.Close() })

	serveIssue := func(t *testing.T, recoveryDB *sql.DB) *httptest.ResponseRecorder {
		t.Helper()
		subMR := miniredis.RunT(t)
		subRDB := redis.NewClient(&redis.Options{Addr: subMR.Addr()})
		t.Cleanup(func() { _ = subRDB.Close() })
		h := NewWSTicketHandler(subRDB, secret)
		h.SetRecoveryDB(recoveryDB)
		router := gin.New()
		router.POST("/api/v1/ws/ticket", middleware.AuthRequired(secret, subRDB, authDB, nil), h.IssueTicket)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ws/ticket", nil)
		req.Header.Set("Authorization", "Bearer "+accessToken)
		router.ServeHTTP(w, req)
		return w
	}

	t.Run("in_recovery returns 403 account_in_recovery", func(t *testing.T) {
		dbInRec := newRecoveryGuardStubDB(t, "in_recovery", nil)
		w := serveIssue(t, dbInRec)

		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		var body map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		errCode, ok := body["error_code"].(string)
		require.True(t, ok)
		assert.Equal(t, middleware.ErrCodeAccountInRecovery, errCode)
		errMsg, ok := body["error"].(string)
		require.True(t, ok)
		assert.Equal(t, "Account is currently in recovery", errMsg)
	})

	t.Run("db error fails closed with 503", func(t *testing.T) {
		dbErr := newRecoveryGuardStubDB(t, "", errors.New("db down"))
		w := serveIssue(t, dbErr)

		assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
		var body map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		errMsg, ok := body["error"].(string)
		require.True(t, ok)
		assert.Equal(t, errMsgAuthUnavailable, errMsg)
	})
}
