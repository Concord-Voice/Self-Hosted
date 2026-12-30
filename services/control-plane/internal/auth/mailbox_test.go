package auth

import (
	"context"
	"testing"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeEmail(t *testing.T) {
	assert.Equal(t, "alice@example.com", NormalizeEmail("  Alice@Example.COM "))
}

func TestMailboxKey(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"Alice.Smith+work@googlemail.com", "alicesmith@gmail.com"},
		{"a.l.i.c.e@gmail.com", "alice@gmail.com"},
		{"bob+tag@me.com", "bob@icloud.com"},
		{"bob+tag@mac.com", "bob@icloud.com"},
		{"alice.smith+work@example.com", "alice.smith@example.com"},
		{"no-at-sign", "no-at-sign"},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, MailboxKey(tc.in), "input=%q", tc.in)
	}
}

func TestMailboxTxErrors(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	defer cleanup()

	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())

	assert.Error(t, AcquireEmailAddressLockTx(context.Background(), tx, "a@b.test"))
	assert.Error(t, CheckAddressAvailableTx(context.Background(), tx, "a@b.test", "", ""))
}
