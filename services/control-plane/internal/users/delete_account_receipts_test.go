package users

import (
	"context"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A 000210 linked chat override receipt keeps a user target's ID with no FK,
// so erasure deletes the erased user's receipts. Another user's receipt, and a
// role receipt naming the same ID, stay.
func TestDeleteAccountDeletesLinkedChatOverrideReceipts(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	other := testdb.CreateUser(t, db)
	insert := func(targetType string, targetID uuid.UUID) uuid.UUID {
		id := uuid.New()
		_, err := db.Exec(`INSERT INTO linked_chat_override_receipts (id, channel_id, target_type, target_id, allow, deny)
			VALUES ($1, $2, $3, $4, 0, 0)`, id, uuid.New(), targetType, targetID)
		require.NoError(t, err)
		return id
	}
	erasedReceipt := insert("user", erased)
	otherReceipt := insert("user", other)
	roleReceipt := insert("role", erased)

	service := NewAccountService(db, logger.New("test"))
	require.NoError(t, service.DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String()))

	count := func(id uuid.UUID) (n int) {
		require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM linked_chat_override_receipts WHERE id = $1`, id).Scan(&n))
		return n
	}
	assert.Zero(t, count(erasedReceipt), "the erased user's receipt is deleted")
	assert.Equal(t, 1, count(otherReceipt), "another user's receipt stays")
	assert.Equal(t, 1, count(roleReceipt), "a role receipt stays")
}

// A failed receipt delete fails the erasure, and the whole transaction rolls
// back: the user and the receipt both stay.
func TestDeleteAccountRollsBackWhenReceiptDeleteFails(t *testing.T) {
	db, cleanup := testdb.SetupTestDB(t)
	t.Cleanup(cleanup)
	erased := testdb.CreateUser(t, db)
	receipt := uuid.New()
	_, err := db.Exec(`INSERT INTO linked_chat_override_receipts (id, channel_id, target_type, target_id, allow, deny)
		VALUES ($1, $2, 'user', $3, 0, 0)`, receipt, uuid.New(), erased)
	require.NoError(t, err)
	_, err = testdb.AdminDB(t).Exec(`
		CREATE FUNCTION account_erasure_receipt_failure_test() RETURNS trigger AS $$
		BEGIN
			RAISE EXCEPTION 'receipt delete sentinel';
		END;
		$$ LANGUAGE plpgsql;
		CREATE TRIGGER account_erasure_receipt_failure_test
		BEFORE DELETE ON linked_chat_override_receipts
		FOR EACH ROW EXECUTE FUNCTION account_erasure_receipt_failure_test();
	`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, dropErr := testdb.AdminDB(t).Exec(`
			DROP TRIGGER IF EXISTS account_erasure_receipt_failure_test ON linked_chat_override_receipts;
			DROP FUNCTION IF EXISTS account_erasure_receipt_failure_test();
		`)
		assert.NoError(t, dropErr)
	})

	service := NewAccountService(db, logger.New("test"))
	err = service.DeleteAccountForTest(testdb.ActorContext(context.Background(), t, db, erased.String()), erased.String())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "scrub linked chat override receipts")
	assert.Equal(t, 1, countUsers(t, db, erased), "the user stays")
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM linked_chat_override_receipts WHERE id = $1`, receipt).Scan(&n))
	assert.Equal(t, 1, n, "the receipt stays")
}
