package keyrotation

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type scriptedExecOrQuery struct {
	execErrs  map[string]error
	queryErr  error
	queryRows [][]driver.Value
	execCalls []string
}

var (
	krDriverMu   sync.Mutex
	krDriverSeq  int
	krDriverInst = map[string]*scriptedExecOrQuery{}
)

type krConnector struct{ name string }

func (c krConnector) Connect(context.Context) (driver.Conn, error) { return krConn{name: c.name}, nil }
func (c krConnector) Driver() driver.Driver                        { return krDriver{} }

type krDriver struct{}

func (krDriver) Open(string) (driver.Conn, error) { return nil, errors.New("unsupported") }

type krConn struct{ name string }

func (c krConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c krConn) Close() error                        { return nil }
func (c krConn) Begin() (driver.Tx, error)           { return krTx{}, nil }

func (c krConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	krDriverMu.Lock()
	st := krDriverInst[c.name]
	krDriverMu.Unlock()
	st.execCalls = append(st.execCalls, query)
	if err := st.execErrs[query]; err != nil {
		return nil, err
	}
	return driver.RowsAffected(0), nil
}

func (c krConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	krDriverMu.Lock()
	st := krDriverInst[c.name]
	krDriverMu.Unlock()
	if st.queryErr != nil {
		return nil, st.queryErr
	}
	return &krRows{rows: st.queryRows}, nil
}

type krTx struct{}

func (krTx) Commit() error   { return nil }
func (krTx) Rollback() error { return nil }

type krRows struct {
	rows [][]driver.Value
	idx  int
}

func (r *krRows) Columns() []string { return []string{"user_id"} }
func (r *krRows) Close() error      { return nil }

func (r *krRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func beginScriptedTx(t *testing.T, st *scriptedExecOrQuery) *sql.Tx {
	t.Helper()
	krDriverMu.Lock()
	krDriverSeq++
	name := fmt.Sprintf("kr-scripted-%d", krDriverSeq)
	krDriverInst[name] = st
	krDriverMu.Unlock()

	db := sql.OpenDB(krConnector{name: name})
	t.Cleanup(func() {
		_ = db.Close()
		krDriverMu.Lock()
		delete(krDriverInst, name)
		krDriverMu.Unlock()
	})
	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

func TestSnapshotChannelViewersBestEffort(t *testing.T) {
	t.Run("empty server or channels returns nil", func(t *testing.T) {
		assert.Nil(t, snapshotChannelViewersBestEffort(context.Background(), nil, "", []string{"ch-1"}))
		assert.Nil(t, snapshotChannelViewersBestEffort(context.Background(), nil, "srv-1", nil))
	})

	t.Run("savepoint failure returns nil", func(t *testing.T) {
		st := &scriptedExecOrQuery{
			execErrs: map[string]error{"SAVEPOINT channel_viewer_snapshot": errors.New("sp fail")},
		}
		tx := beginScriptedTx(t, st)
		assert.Nil(t, snapshotChannelViewersBestEffort(context.Background(), tx, "srv-1", []string{"ch-1"}))
	})

	t.Run("query failure rolls back and releases savepoint", func(t *testing.T) {
		st := &scriptedExecOrQuery{
			queryErr: errors.New("query fail"),
			execErrs: map[string]error{
				"ROLLBACK TO SAVEPOINT channel_viewer_snapshot": errors.New("rb fail"),
				"RELEASE SAVEPOINT channel_viewer_snapshot":     errors.New("rel fail"),
			},
		}
		tx := beginScriptedTx(t, st)
		assert.Nil(t, snapshotChannelViewersBestEffort(context.Background(), tx, "srv-1", []string{"ch-1"}))
		assert.Equal(t, []string{
			"SAVEPOINT channel_viewer_snapshot",
			"ROLLBACK TO SAVEPOINT channel_viewer_snapshot",
			"RELEASE SAVEPOINT channel_viewer_snapshot",
		}, st.execCalls)
	})

	t.Run("happy path captures viewers and releases savepoint", func(t *testing.T) {
		st := &scriptedExecOrQuery{
			queryRows: [][]driver.Value{{"u-1"}, {"u-2"}},
			execErrs: map[string]error{
				"RELEASE SAVEPOINT channel_viewer_snapshot": errors.New("rel warn"),
			},
		}
		tx := beginScriptedTx(t, st)
		got := snapshotChannelViewersBestEffort(context.Background(), tx, "srv-1", []string{"ch-1"})
		assert.Equal(t, map[string][]string{"ch-1": {"u-1", "u-2"}}, got)
		assert.Equal(t, []string{
			"SAVEPOINT channel_viewer_snapshot",
			"RELEASE SAVEPOINT channel_viewer_snapshot",
		}, st.execCalls)
	})
}
