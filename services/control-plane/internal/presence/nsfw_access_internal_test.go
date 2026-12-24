package presence

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type nsfwPresenceStubConnector struct {
	failQuery bool
	isNSFW    bool
}

func (c nsfwPresenceStubConnector) Connect(context.Context) (driver.Conn, error) {
	return nsfwPresenceStubConn(c), nil
}
func (c nsfwPresenceStubConnector) Driver() driver.Driver { return c }
func (c nsfwPresenceStubConnector) Open(string) (driver.Conn, error) {
	return nsfwPresenceStubConn(c), nil
}

type nsfwPresenceStubConn struct {
	failQuery bool
	isNSFW    bool
}

func (nsfwPresenceStubConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not supported")
}
func (nsfwPresenceStubConn) Close() error              { return nil }
func (nsfwPresenceStubConn) Begin() (driver.Tx, error) { return nil, errors.New("tx not supported") }

func (c nsfwPresenceStubConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	if c.failQuery {
		return nil, errors.New("injected presence db failure")
	}
	return &nsfwPresenceBoolRows{val: c.isNSFW}, nil
}

var _ driver.QueryerContext = nsfwPresenceStubConn{}

type nsfwPresenceBoolRows struct {
	val      bool
	returned bool
}

func (nsfwPresenceBoolRows) Columns() []string { return []string{"is_nsfw"} }
func (nsfwPresenceBoolRows) Close() error      { return nil }
func (r *nsfwPresenceBoolRows) Next(dest []driver.Value) error {
	if r.returned {
		return io.EOF
	}
	r.returned = true
	dest[0] = r.val
	return nil
}

func TestFilterNSFWPresenceAudience_EdgeAndErrorBranches(t *testing.T) {
	ctx := context.Background()
	uid := uuid.New()

	emptyOut, err := filterNSFWPresenceAudience(ctx, nil, map[uuid.UUID]bool{})
	require.NoError(t, err)
	assert.Empty(t, emptyOut)

	failDB := sql.OpenDB(nsfwPresenceStubConnector{failQuery: true})
	defer func() { _ = failDB.Close() }()

	_, err = filterNSFWPresenceAudience(ctx, failDB, map[uuid.UUID]bool{uid: true})
	assert.Error(t, err)

	emptyRecipients, err := filterNSFWServerVoiceSettingsRecipients(ctx, nil, uuid.New(), uuid.New(), map[uuid.UUID]bool{})
	require.NoError(t, err)
	assert.Empty(t, emptyRecipients)

	_, err = filterNSFWServerVoiceSettingsRecipients(ctx, failDB, uuid.New(), uuid.New(), map[uuid.UUID]bool{uid: true})
	assert.Error(t, err)

	sfwDB := sql.OpenDB(nsfwPresenceStubConnector{isNSFW: false})
	defer func() { _ = sfwDB.Close() }()
	out, err := filterNSFWServerVoiceSettingsRecipients(ctx, sfwDB, uuid.New(), uuid.New(), map[uuid.UUID]bool{uid: true})
	require.NoError(t, err)
	assert.True(t, out[uid])
}
