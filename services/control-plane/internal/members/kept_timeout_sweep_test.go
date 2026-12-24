package members

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The integration test covers what the two sweep statements do to kept rows.
// This file covers how SweepLapsedKeptTimeouts handles batch results and
// errors. A scripted driver answers each Exec with the next step, so each
// failure reaches the code path it names.

type sweepStep struct {
	n       int64
	execErr error
	rowsErr error
	cancel  context.CancelFunc // called after this step's Exec returns
}

type sweepScript struct {
	steps   []sweepStep
	queries []string
}

type sweepConnector struct{ s *sweepScript }

func (c sweepConnector) Connect(context.Context) (driver.Conn, error) { return sweepConn(c), nil }
func (c sweepConnector) Driver() driver.Driver                        { return nil }

type sweepConn struct{ s *sweepScript }

func (sweepConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported")
}
func (sweepConn) Close() error              { return nil }
func (sweepConn) Begin() (driver.Tx, error) { return nil, errors.New("begin not supported") }

func (c sweepConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	i := len(c.s.queries)
	c.s.queries = append(c.s.queries, query)
	if i >= len(c.s.steps) {
		return nil, errors.New("unscripted exec")
	}
	st := c.s.steps[i]
	if st.cancel != nil {
		defer st.cancel()
	}
	if st.execErr != nil {
		return nil, st.execErr
	}
	return sweepResult(st), nil
}

type sweepResult sweepStep

func (sweepResult) LastInsertId() (int64, error)   { return 0, errors.New("no insert id") }
func (r sweepResult) RowsAffected() (int64, error) { return r.n, r.rowsErr }

func runSweep(ctx context.Context, t *testing.T, steps ...sweepStep) (int64, []string, error) {
	t.Helper()
	s := &sweepScript{steps: steps}
	db := sql.OpenDB(sweepConnector{s})
	t.Cleanup(func() { _ = db.Close() })
	n, err := SweepLapsedKeptTimeouts(ctx, db)
	return n, s.queries, err
}

func TestSweepLapsedKeptTimeouts_DrainsDeleteThenClear(t *testing.T) {
	n, queries, err := runSweep(context.Background(), t,
		sweepStep{n: keptTimeoutSweepBatchSize}, sweepStep{n: 3}, // delete: a full batch, then a short one
		sweepStep{n: 2}, // clear: one short batch
	)
	require.NoError(t, err)
	assert.Equal(t, int64(keptTimeoutSweepBatchSize+5), n)
	assert.Equal(t, []string{deleteLapsedTimeoutOnlySQL, deleteLapsedTimeoutOnlySQL, clearLapsedFlaggedTimeoutSQL}, queries)
}

func TestSweepLapsedKeptTimeouts_DeleteBatchFails(t *testing.T) {
	boom := errors.New("boom")
	n, queries, err := runSweep(context.Background(), t,
		sweepStep{n: keptTimeoutSweepBatchSize}, sweepStep{execErr: boom})
	require.ErrorIs(t, err, boom)
	assert.ErrorContains(t, err, "delete timeout-only rows: batch: boom")
	assert.Equal(t, int64(keptTimeoutSweepBatchSize), n, "the committed batch still counts")
	assert.Len(t, queries, 2, "the clear statement does not run")
}

func TestSweepLapsedKeptTimeouts_ClearBatchFails(t *testing.T) {
	boom := errors.New("boom")
	n, queries, err := runSweep(context.Background(), t,
		sweepStep{n: 4}, sweepStep{execErr: boom})
	require.ErrorIs(t, err, boom)
	assert.ErrorContains(t, err, "clear flagged rows: batch: boom")
	assert.Equal(t, int64(4), n, "rows the delete statement removed still count")
	assert.Equal(t, []string{deleteLapsedTimeoutOnlySQL, clearLapsedFlaggedTimeoutSQL}, queries)
}

func TestSweepLapsedKeptTimeouts_RowsAffectedFails(t *testing.T) {
	boom := errors.New("boom")
	n, _, err := runSweep(context.Background(), t, sweepStep{rowsErr: boom})
	require.ErrorIs(t, err, boom)
	assert.ErrorContains(t, err, "delete timeout-only rows: rows affected: boom")
	assert.Zero(t, n)
}

// A context that ends between batches stops the loop at its own check, before
// the next Exec, and the batches already committed still count.
func TestSweepLapsedKeptTimeouts_ContextEndsMidSweep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n, queries, err := runSweep(ctx, t, sweepStep{n: keptTimeoutSweepBatchSize, cancel: cancel})
	require.ErrorIs(t, err, context.Canceled)
	assert.ErrorContains(t, err, "delete timeout-only rows: context: context canceled")
	assert.Equal(t, int64(keptTimeoutSweepBatchSize), n)
	assert.Len(t, queries, 1)
}
