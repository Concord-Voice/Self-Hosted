package testdb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"os"
	"testing"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

// CommitStatement is the statement text OpenFaulty passes to its fault
// function when a transaction commits.
const CommitStatement = "COMMIT"

// ErrCommitLost is a CommitStatement fault that commits for real and still
// reports the error, like a connection that drops before the server's reply.
var ErrCommitLost = errors.New("commit reply lost")

// OpenFaulty opens a pool on the test database whose connections pass every
// statement through fail first. A non-nil result is returned to the caller
// instead of running the statement, so a test can drive the database-error
// branch of one query (matched by a substring of its text) or of a commit
// (CommitStatement) while every other statement runs for real. The pool is
// closed when the test ends.
func OpenFaulty(t *testing.T, fail func(query string) error) *sql.DB {
	t.Helper()
	inner, err := pq.NewConnector(os.Getenv("DATABASE_URL"))
	require.NoError(t, err)
	db := sql.OpenDB(&faultConnector{inner: inner, fail: fail})
	t.Cleanup(func() { _ = db.Close() })
	return db
}

type faultConnector struct {
	inner driver.Connector
	fail  func(string) error
}

func (c *faultConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &faultConn{Conn: conn, fail: c.fail}, nil
}

func (c *faultConnector) Driver() driver.Driver { return c.inner.Driver() }

type faultConn struct {
	driver.Conn
	fail func(string) error
}

func (c *faultConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &faultTx{Tx: tx, fail: c.fail}, nil
}

func (c *faultConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := c.fail(query); err != nil {
		return nil, err
	}
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (c *faultConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.fail(query); err != nil {
		return nil, err
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (c *faultConn) CheckNamedValue(v *driver.NamedValue) error {
	return c.Conn.(driver.NamedValueChecker).CheckNamedValue(v)
}

func (c *faultConn) Ping(ctx context.Context) error {
	return c.Conn.(driver.Pinger).Ping(ctx)
}

type faultTx struct {
	driver.Tx
	fail func(string) error
}

func (t *faultTx) Commit() error {
	if err := t.fail(CommitStatement); err != nil {
		if errors.Is(err, ErrCommitLost) {
			return errors.Join(err, t.Tx.Commit())
		}
		_ = t.Rollback()
		return err
	}
	return t.Tx.Commit()
}
