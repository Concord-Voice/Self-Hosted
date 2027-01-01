package websocket

import (
	"context"
	"database/sql"
	"database/sql/driver"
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
	"github.com/gorilla/websocket"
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
	if st == nil {
		return nil, errors.New("unexpected query")
	}
	if strings.Contains(query, "token_theft_generation") {
		return &wsRecoveryStubValueRows{col: "generation", val: int64(0)}, nil
	}
	if strings.Contains(query, "token_theft_pending_revocations") {
		return &wsRecoveryStubValueRows{col: "exists", val: false}, nil
	}
	if !strings.Contains(query, "account_recovery_states") {
		return nil, errors.New("unexpected query")
	}
	if st.queryErr != nil {
		return nil, st.queryErr
	}
	return &wsRecoveryStubRows{val: st.state}, nil
}

type wsRecoveryStubValueRows struct {
	col  string
	val  any
	done bool
}

func (r *wsRecoveryStubValueRows) Columns() []string { return []string{r.col} }
func (r *wsRecoveryStubValueRows) Close() error      { return nil }
func (r *wsRecoveryStubValueRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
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

func dialTestWSPair(t *testing.T) (*websocket.Conn, *websocket.Conn) {
	t.Helper()
	serverConnCh := make(chan *websocket.Conn, 1)
	upgrader := websocket.Upgrader{
		CheckOrigin: func(*http.Request) bool { return true },
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		serverConnCh <- conn
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	peerConn, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
	require.NoError(t, err)
	if resp != nil && resp.Body != nil {
		t.Cleanup(func() { _ = resp.Body.Close() })
	}
	t.Cleanup(func() { _ = peerConn.Close() })

	var serverConn *websocket.Conn
	select {
	case serverConn = <-serverConnCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server websocket upgrade")
	}
	t.Cleanup(func() { _ = serverConn.Close() })
	return serverConn, peerConn
}

func TestHandlerCheckInRecovery_CloseCodeDistinction(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	t.Run("in_recovery closes as revoked without try-again-later", func(t *testing.T) {
		userID := uuid.New()
		db := newWSRecoveryStubDB(t, "in_recovery", nil)
		hub := &Hub{
			unregister: make(chan *Client, 1),
			done:       make(chan struct{}),
		}
		serverConn, peerConn := dialTestWSPair(t)
		client := &Client{
			ID:     uuid.New(),
			UserID: userID,
			Hub:    hub,
			Conn:   serverConn,
		}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/ws", nil)
		c.Set(wsTheftGenerationContextKey, int64(0))

		h := &Handler{hub: hub, db: db, redis: rdb}
		admitted := h.admitRegisteredClient(c, userID, client)
		assert.False(t, admitted)

		require.NoError(t, peerConn.SetReadDeadline(time.Now().Add(2*time.Second)))
		_, _, err := peerConn.ReadMessage()
		require.Error(t, err)
		assert.False(t, websocket.IsCloseError(err, websocket.CloseTryAgainLater), "in_recovery must not send 1013: %v", err)
	})

	t.Run("db unavailable closes with try-again-later", func(t *testing.T) {
		userID := uuid.New()
		db := newWSRecoveryStubDB(t, "", errors.New("pg down"))
		hub := &Hub{
			unregister: make(chan *Client, 1),
			done:       make(chan struct{}),
		}
		serverConn, peerConn := dialTestWSPair(t)
		client := &Client{
			ID:     uuid.New(),
			UserID: userID,
			Hub:    hub,
			Conn:   serverConn,
		}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/ws", nil)
		c.Set(wsTheftGenerationContextKey, int64(0))

		h := &Handler{hub: hub, db: db, redis: rdb}
		admitted := h.admitRegisteredClient(c, userID, client)
		assert.False(t, admitted)

		require.NoError(t, peerConn.SetReadDeadline(time.Now().Add(2*time.Second)))
		_, _, err := peerConn.ReadMessage()
		require.Error(t, err)
		assert.True(t, websocket.IsCloseError(err, websocket.CloseTryAgainLater), "db unavailable must send 1013: %v", err)
		var closeErr *websocket.CloseError
		require.ErrorAs(t, err, &closeErr)
		assert.Equal(t, "Authentication temporarily unavailable", closeErr.Text)
	})
}
