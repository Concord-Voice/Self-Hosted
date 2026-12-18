package channels

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failingChannelsConnector struct{}

func (failingChannelsConnector) Connect(context.Context) (driver.Conn, error) {
	return failingChannelsConn{}, nil
}
func (failingChannelsConnector) Driver() driver.Driver { return failingChannelsConnector{} }
func (failingChannelsConnector) Open(string) (driver.Conn, error) {
	return failingChannelsConn{}, nil
}

type failingChannelsConn struct{}

func (failingChannelsConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("not supported")
}
func (failingChannelsConn) Close() error              { return nil }
func (failingChannelsConn) Begin() (driver.Tx, error) { return &failingChannelsTx{}, nil }
func (failingChannelsConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return nil, errors.New("injected channels db failure")
}

var _ driver.QueryerContext = failingChannelsConn{}

type failingChannelsTx struct{}

func (*failingChannelsTx) Commit() error   { return nil }
func (*failingChannelsTx) Rollback() error { return nil }

func TestNSFWInternalHelpers_EdgeAndErrorBranches(t *testing.T) {
	failDB := sql.OpenDB(failingChannelsConnector{})
	defer func() { _ = failDB.Close() }()

	h := &Handler{db: failDB, log: logger.New("test")}

	t.Run("recheck and revalidation helpers handle nil hub/enforcer and invalid UUIDs", func(_ *testing.T) {
		h.recheckNSFWVoiceChannel(uuid.NewString(), uuid.NewString(), false)
		h.recheckNSFWVoiceChannel(uuid.NewString(), uuid.NewString(), true)
		h.revalidateNSFWChannelSubscriptions("not-a-uuid", uuid.NewString())
		h.broadcastLinkedChannelNSFWUpdates(uuid.NewString(), uuid.NewString())
	})

	t.Run("canViewNSFWTargets returns true when no NSFW target and false on DB error", func(t *testing.T) {
		assert.True(t, h.canViewNSFWTargets(context.Background(), uuid.NewString(), []channelKeyTarget{
			{channelID: uuid.NewString(), isNSFW: false},
		}))
		assert.False(t, h.canViewNSFWTargets(context.Background(), uuid.NewString(), []channelKeyTarget{
			{channelID: uuid.NewString(), isNSFW: true},
		}))
	})

	t.Run("ComputeServerNSFWRatioTx and key recipient helpers fail closed on closed tx or DB error", func(t *testing.T) {
		allowed, err := canAccessChannelKeyNSFW(context.Background(), failDB, uuid.NewString(), uuid.NewString())
		assert.False(t, allowed)
		assert.Error(t, err)

		tx, err := failDB.Begin()
		require.NoError(t, err)
		require.NoError(t, tx.Rollback())

		_, err = ComputeServerNSFWRatioTx(context.Background(), tx, uuid.NewString())
		assert.Error(t, err)

		empty, err := filterNSFWKeyRecipientsTx(context.Background(), tx, uuid.NewString(), nil)
		require.NoError(t, err)
		assert.Empty(t, empty)

		_, err = filterNSFWKeyRecipientsTx(context.Background(), tx, uuid.NewString(), []string{uuid.NewString()})
		assert.Error(t, err)
	})
}
