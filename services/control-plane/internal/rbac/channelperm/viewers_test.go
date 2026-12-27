package channelperm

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

type scriptedQueryResult struct {
	cols     []string
	rows     [][]driver.Value
	queryErr error
	nextErr  error
	closeErr error
}

type scriptedQueryCall struct {
	query string
	args  []driver.Value
}

type scriptedViewerDriver struct {
	mu      sync.Mutex
	results []scriptedQueryResult
	calls   []scriptedQueryCall
}

var (
	scriptedDriverMu   sync.Mutex
	scriptedDriverSeq  int
	scriptedDriverInst = map[string]*scriptedViewerDriver{}
)

type viewerTestConnector struct {
	name string
}

func (c viewerTestConnector) Connect(context.Context) (driver.Conn, error) {
	return viewerTestConn(c), nil
}

func (c viewerTestConnector) Driver() driver.Driver { return viewerTestDriver{} }

type viewerTestDriver struct{}

func (viewerTestDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("unsupported")
}

type viewerTestConn struct{ name string }

func (c viewerTestConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c viewerTestConn) Close() error                        { return nil }
func (c viewerTestConn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }

func (c viewerTestConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	scriptedDriverMu.Lock()
	drv := scriptedDriverInst[c.name]
	scriptedDriverMu.Unlock()

	vals := make([]driver.Value, len(args))
	for i, a := range args {
		vals[i] = a.Value
	}

	drv.mu.Lock()
	defer drv.mu.Unlock()
	drv.calls = append(drv.calls, scriptedQueryCall{query: query, args: vals})
	if len(drv.results) == 0 {
		return nil, errors.New("unexpected query")
	}
	res := drv.results[0]
	drv.results = drv.results[1:]
	if res.queryErr != nil {
		return nil, res.queryErr
	}
	return &scriptedRows{res: res}, nil
}

type scriptedRows struct {
	res scriptedQueryResult
	idx int
}

func (r *scriptedRows) Columns() []string { return r.res.cols }
func (r *scriptedRows) Close() error      { return r.res.closeErr }

func (r *scriptedRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.res.rows) {
		if r.res.nextErr != nil {
			return r.res.nextErr
		}
		return io.EOF
	}
	copy(dest, r.res.rows[r.idx])
	r.idx++
	return nil
}

func openScriptedQueryDB(t *testing.T, results ...scriptedQueryResult) (*sql.DB, *scriptedViewerDriver) {
	t.Helper()
	drv := &scriptedViewerDriver{results: results}
	scriptedDriverMu.Lock()
	scriptedDriverSeq++
	name := fmt.Sprintf("channelperm-scripted-%d", scriptedDriverSeq)
	scriptedDriverInst[name] = drv
	scriptedDriverMu.Unlock()

	db := sql.OpenDB(viewerTestConnector{name: name})
	t.Cleanup(func() {
		_ = db.Close()
		scriptedDriverMu.Lock()
		delete(scriptedDriverInst, name)
		scriptedDriverMu.Unlock()
	})
	return db, drv
}

func TestFilterUsers_EmptyCandidatesSkipsQuery(t *testing.T) {
	db, drv := openScriptedQueryDB(t)
	got, err := FilterUsers(context.Background(), db, "srv-1", "ch-1", nil, 0)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Empty(t, drv.calls)
}

func TestFilterUsers_AndAllViewers_ArgsAndResults(t *testing.T) {
	db, drv := openScriptedQueryDB(
		t,
		scriptedQueryResult{
			cols: []string{"user_id"},
			rows: [][]driver.Value{{"u-1"}, {"u-2"}},
		},
		scriptedQueryResult{
			cols: []string{"user_id"},
			rows: [][]driver.Value{},
		},
	)

	got, err := FilterUsers(context.Background(), db, "srv-1", "ch-1", []string{"u-1", "u-2"}, ReadMessageHistory)
	require.NoError(t, err)
	assert.Equal(t, []string{"u-1", "u-2"}, got)
	require.Len(t, drv.calls, 1)
	assert.Equal(t, false, drv.calls[0].args[2])
	assert.Equal(t, ViewTextChannels|ReadMessageHistory, drv.calls[0].args[5])
	assert.Equal(t, ViewVoiceChannels|ReadMessageHistory, drv.calls[0].args[6])

	all, err := AllViewers(context.Background(), db, "srv-1", "ch-1")
	require.NoError(t, err)
	assert.Empty(t, all)
	require.Len(t, drv.calls, 2)
	assert.Equal(t, true, drv.calls[1].args[2])
	assert.Equal(t, ViewTextChannels, drv.calls[1].args[5])
	assert.Equal(t, ViewVoiceChannels, drv.calls[1].args[6])
}

func TestQueryUserIDList_ErrorPaths(t *testing.T) {
	t.Run("query error", func(t *testing.T) {
		db, _ := openScriptedQueryDB(t, scriptedQueryResult{queryErr: errors.New("boom")})
		_, err := AllViewers(context.Background(), db, "srv-1", "ch-1")
		require.ErrorContains(t, err, "query all channel viewers")
	})
	t.Run("scan error", func(t *testing.T) {
		db, _ := openScriptedQueryDB(t, scriptedQueryResult{
			cols: []string{"user_id"},
			rows: [][]driver.Value{{nil}},
		})
		_, err := AllViewers(context.Background(), db, "srv-1", "ch-1")
		require.ErrorContains(t, err, "scan channel viewer row")
	})
	t.Run("iterate error", func(t *testing.T) {
		db, _ := openScriptedQueryDB(t, scriptedQueryResult{
			cols:    []string{"user_id"},
			nextErr: errors.New("stream broken"),
		})
		_, err := AllViewers(context.Background(), db, "srv-1", "ch-1")
		require.ErrorContains(t, err, "iterate channel viewer rows")
	})
	t.Run("close error", func(t *testing.T) {
		db, _ := openScriptedQueryDB(t, scriptedQueryResult{
			cols:     []string{"user_id"},
			rows:     [][]driver.Value{{"u-1"}},
			closeErr: errors.New("close failed"),
		})
		got, err := AllViewers(context.Background(), db, "srv-1", "ch-1")
		require.ErrorContains(t, err, "close failed")
		assert.Nil(t, got)
	})
}

func TestVisibleChannels_EmptyAndChunked(t *testing.T) {
	t.Run("empty inputs skip query", func(t *testing.T) {
		db, drv := openScriptedQueryDB(t)
		got, err := VisibleChannels(context.Background(), db, "srv-1", nil, []string{"ch-1"})
		require.NoError(t, err)
		assert.Empty(t, got)
		got, err = VisibleChannels(context.Background(), db, "srv-1", []string{"u-1"}, nil)
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Empty(t, drv.calls)
	})

	t.Run("chunks over 500 users", func(t *testing.T) {
		users := make([]string, visibleChannelsUserChunkSize+1)
		for i := range users {
			users[i] = fmt.Sprintf("u-%d", i)
		}
		db, drv := openScriptedQueryDB(
			t,
			scriptedQueryResult{
				cols: []string{"user_id", "channel_id"},
				rows: [][]driver.Value{{"u-0", "ch-1"}, {"u-0", "ch-2"}},
			},
			scriptedQueryResult{
				cols: []string{"user_id", "channel_id"},
				rows: [][]driver.Value{{"u-500", "ch-2"}},
			},
		)
		got, err := VisibleChannels(context.Background(), db, "srv-1", users, []string{"ch-1", "ch-2"})
		require.NoError(t, err)
		assert.Len(t, drv.calls, 2)
		assert.Equal(t, map[string][]string{
			"u-0":   {"ch-1", "ch-2"},
			"u-500": {"ch-2"},
		}, got)
	})
}

func TestFilterUsersByChannels(t *testing.T) {
	t.Run("empty input skips query", func(t *testing.T) {
		db, drv := openScriptedQueryDB(t)
		got, err := FilterUsersByChannels(context.Background(), db, "srv-1", nil)
		require.NoError(t, err)
		assert.Empty(t, got)
		got, err = FilterUsersByChannels(context.Background(), db, "srv-1", []ChannelCandidates{{ChannelID: "ch-1"}})
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Empty(t, drv.calls)
	})

	t.Run("filters each channel to its own candidates", func(t *testing.T) {
		db, drv := openScriptedQueryDB(t, scriptedQueryResult{
			cols: []string{"user_id", "channel_id"},
			rows: [][]driver.Value{
				{"u-1", "ch-1"},
				{"u-2", "ch-1"},
				{"u-2", "ch-2"},
			},
		})
		got, err := FilterUsersByChannels(context.Background(), db, "srv-1", []ChannelCandidates{
			{ChannelID: "ch-1", UserIDs: []string{"u-1"}},
			{ChannelID: "ch-2", UserIDs: []string{"u-2"}},
		})
		require.NoError(t, err)
		assert.Len(t, drv.calls, 1)
		assert.Equal(t, map[string][]string{
			"ch-1": {"u-1"},
			"ch-2": {"u-2"},
		}, got)
	})

	t.Run("propagates query error", func(t *testing.T) {
		db, _ := openScriptedQueryDB(t, scriptedQueryResult{queryErr: errors.New("boom")})
		_, err := FilterUsersByChannels(context.Background(), db, "srv-1", []ChannelCandidates{
			{ChannelID: "ch-1", UserIDs: []string{"u-1"}},
		})
		require.ErrorContains(t, err, "query visible channels")
	})
}

func TestVisibleChannels_ErrorPaths(t *testing.T) {
	t.Run("query error", func(t *testing.T) {
		db, _ := openScriptedQueryDB(t, scriptedQueryResult{queryErr: errors.New("boom")})
		_, err := VisibleChannels(context.Background(), db, "srv-1", []string{"u-1"}, []string{"ch-1"})
		require.ErrorContains(t, err, "query visible channels")
	})
	t.Run("scan error", func(t *testing.T) {
		db, _ := openScriptedQueryDB(t, scriptedQueryResult{
			cols: []string{"user_id", "channel_id"},
			rows: [][]driver.Value{{"u-1", nil}},
		})
		_, err := VisibleChannels(context.Background(), db, "srv-1", []string{"u-1"}, []string{"ch-1"})
		require.ErrorContains(t, err, "scan visible channel row")
	})
	t.Run("iterate error", func(t *testing.T) {
		db, _ := openScriptedQueryDB(t, scriptedQueryResult{
			cols:    []string{"user_id", "channel_id"},
			nextErr: errors.New("stream broken"),
		})
		_, err := VisibleChannels(context.Background(), db, "srv-1", []string{"u-1"}, []string{"ch-1"})
		require.ErrorContains(t, err, "iterate visible channel rows")
	})
	t.Run("close error", func(t *testing.T) {
		db, _ := openScriptedQueryDB(t, scriptedQueryResult{
			cols:     []string{"user_id", "channel_id"},
			rows:     [][]driver.Value{{"u-1", "ch-1"}},
			closeErr: errors.New("close failed"),
		})
		_, err := VisibleChannels(context.Background(), db, "srv-1", []string{"u-1"}, []string{"ch-1"})
		require.ErrorContains(t, err, "close failed")
	})
}

func TestHistoryReaders_UsesViewAndHistoryBits(t *testing.T) {
	db, drv := openScriptedQueryDB(t, scriptedQueryResult{
		cols: []string{"user_id"},
		rows: [][]driver.Value{{"reader-1"}, {"reader-2"}},
	})

	got, err := HistoryReaders(context.Background(), db, "server-history", "channel-history")
	require.NoError(t, err)
	assert.Equal(t, []string{"reader-1", "reader-2"}, got)
	require.Len(t, drv.calls, 1)
	assert.Equal(t, true, drv.calls[0].args[2])
	assert.Equal(t, ViewTextChannels|ReadMessageHistory, drv.calls[0].args[5])
	assert.Equal(t, ViewVoiceChannels|ReadMessageHistory, drv.calls[0].args[6])
}
