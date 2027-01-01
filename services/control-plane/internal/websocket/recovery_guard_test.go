package websocket

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/loginfamily"
)

type wsRecoveryStubState struct {
	state    string
	queryErr error
}

var (
	wsRecoveryStubMu     sync.Mutex
	activeWSRecoveryStub *wsRecoveryStubState
)

type wsRecoveryStubDriver struct{}
type wsRecoveryStubConn struct{}
type wsRecoveryStubRows struct {
	val  string
	done bool
}

func init() {
	sql.Register("ws_recovery_guard_stub", wsRecoveryStubDriver{})
}

func newWSRecoveryStubDB(t *testing.T, state string, queryErr error) *sql.DB {
	t.Helper()
	wsRecoveryStubMu.Lock()
	prev := activeWSRecoveryStub
	activeWSRecoveryStub = &wsRecoveryStubState{state: state, queryErr: queryErr}
	wsRecoveryStubMu.Unlock()
	t.Cleanup(func() {
		wsRecoveryStubMu.Lock()
		activeWSRecoveryStub = prev
		wsRecoveryStubMu.Unlock()
	})
	db, err := sql.Open("ws_recovery_guard_stub", "mem")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func (wsRecoveryStubDriver) Open(string) (driver.Conn, error)  { return wsRecoveryStubConn{}, nil }
func (wsRecoveryStubConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (wsRecoveryStubConn) Close() error                        { return nil }
func (wsRecoveryStubConn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }

func (wsRecoveryStubConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	wsRecoveryStubMu.Lock()
	st := activeWSRecoveryStub
	wsRecoveryStubMu.Unlock()
	if st == nil || !strings.Contains(query, "account_recovery_states") {
		return nil, errors.New("unexpected query")
	}
	if st.queryErr != nil {
		return nil, st.queryErr
	}
	return &wsRecoveryStubRows{val: st.state}, nil
}

func (r *wsRecoveryStubRows) Columns() []string { return []string{"state"} }
func (r *wsRecoveryStubRows) Close() error      { return nil }
func (r *wsRecoveryStubRows) Next(dest []driver.Value) error {
	if r.done || r.val == "" {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

func TestHandlerCheckInRecovery_FailClosed(t *testing.T) {
	userID := uuid.New().String()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	t.Run("nil db fails closed as unavailable", func(t *testing.T) {
		h := &Handler{db: nil, redis: rdb}
		err := h.checkInRecovery(context.Background(), userID)
		require.Error(t, err)
		assert.ErrorIs(t, err, loginfamily.ErrUnavailable)
		status, _ := webSocketAuthFailure(err)
		assert.Equal(t, http.StatusServiceUnavailable, status)
	})

	t.Run("db error fails closed as unavailable", func(t *testing.T) {
		db := newWSRecoveryStubDB(t, "", errors.New("pg down"))
		h := &Handler{db: db, redis: rdb}
		err := h.checkInRecovery(context.Background(), userID)
		require.Error(t, err)
		assert.ErrorIs(t, err, loginfamily.ErrUnavailable)
		status, _ := webSocketAuthFailure(err)
		assert.Equal(t, http.StatusServiceUnavailable, status)
	})

	t.Run("in_recovery returns 403 error", func(t *testing.T) {
		db := newWSRecoveryStubDB(t, "in_recovery", nil)
		h := &Handler{db: db, redis: rdb}
		err := h.checkInRecovery(context.Background(), userID)
		require.Error(t, err)
		assert.ErrorIs(t, err, errAccountInRecovery)
		status, msg := webSocketAuthFailure(err)
		assert.Equal(t, http.StatusForbidden, status)
		assert.Equal(t, "Account is currently in recovery", msg)
	})

	t.Run("normal account allowed", func(t *testing.T) {
		freshUserID := uuid.New().String()
		db := newWSRecoveryStubDB(t, "", nil)
		h := &Handler{db: db, redis: rdb}
		err := h.checkInRecovery(context.Background(), freshUserID)
		assert.NoError(t, err)
	})
}
