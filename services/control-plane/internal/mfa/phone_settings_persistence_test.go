package mfa

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/stmthook"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests exercise the exact durable withdrawal sequence used by
// PhoneDisable.  A factor-removal request cannot turn a storage failure into
// a partial erasure: either its transaction commits every revocation and
// receipt update, or the previously active factor remains authoritative.
func TestPhoneSettingsPersistenceContractWithdrawalWriteFailureRollsBack(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	fixture := seedPhoneWithdrawalFixture(t, db, false)
	hook, wrapped := stmthook.Open(t)
	operations := disabledPhoneWithdrawalOperations(t, wrapped, nil)

	hook.Arm([]string{"UPDATE phone_mfa_operations SET"}, nil, stmthook.ErrInjected)
	tx, err := wrapped.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	err = operations.WithdrawTx(context.Background(), tx, fixture.userID)
	require.ErrorIs(t, err, stmthook.ErrInjected)
	require.NoError(t, tx.Rollback())
	seen, hookErr := hook.Report()
	require.NoError(t, hookErr)
	require.Equal(t, 1, seen, "the asserted write fault must have fired")

	var factors int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id=$1 AND factor_id=$2`, fixture.userID, fixture.factorID).Scan(&factors))
	assert.Equal(t, 1, factors, "a rejected withdrawal must retain the active factor")
	var state string
	var ciphertext []byte
	require.NoError(t, db.QueryRow(`SELECT state,phone_ciphertext FROM phone_mfa_operations WHERE operation_id=$1`, fixture.oldOperationID).Scan(&state, &ciphertext))
	assert.Equal(t, "pending", state)
	assert.NotEmpty(t, ciphertext, "candidate material must not be erased outside a committed withdrawal")
}

func TestPhoneSettingsPersistenceContractWithdrawalCommitFailureRollsBack(t *testing.T) {
	db, _ := testdb.SetupTestDB(t)
	fixture := seedPhoneWithdrawalFixture(t, db, false)
	hook, wrapped := stmthook.Open(t)
	operations := disabledPhoneWithdrawalOperations(t, wrapped, nil)

	hook.ArmCommit(false, stmthook.ErrInjected)
	tx, err := wrapped.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	require.NoError(t, operations.WithdrawTx(context.Background(), tx, fixture.userID))
	require.ErrorIs(t, tx.Commit(), stmthook.ErrInjected)

	var factors int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM user_mfa_phone_factors WHERE user_id=$1 AND factor_id=$2`, fixture.userID, fixture.factorID).Scan(&factors))
	assert.Equal(t, 1, factors, "a failed COMMIT must leave the active factor authoritative")
	var state string
	require.NoError(t, db.QueryRow(`SELECT state FROM phone_mfa_operations WHERE operation_id=$1`, fixture.oldOperationID).Scan(&state))
	assert.Equal(t, "pending", state, "rollback must preserve the unfinished enrollment ceremony")
}
