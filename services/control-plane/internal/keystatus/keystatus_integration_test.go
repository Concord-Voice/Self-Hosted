package keystatus_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/keystatus"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var ksStatuses = []keystatus.Status{
	keystatus.Unenrolled, keystatus.Pending, keystatus.Active,
	keystatus.Blocked, keystatus.Superseded, keystatus.Suspended,
}

// ksBound is the bound set written out (decision 21), so a test never takes its
// expectation from the Bound method it checks.
var ksBound = map[keystatus.Status]bool{
	keystatus.Pending: true, keystatus.Active: true, keystatus.Blocked: true,
}

// ksBinding is the request half of a binding row as the test wrote it.
type ksBinding struct {
	realmID   uuid.UUID
	requestID uuid.UUID
}

// ksSetup returns the runtime pool, which the code under test uses, and an
// owner pool for fixtures: the runtime may insert only the marker columns.
func ksSetup(t *testing.T) (runtime, owner *sql.DB) {
	t.Helper()
	runtime, _ = testdb.SetupTestDB(t)
	return runtime, testdb.AdminDB(t)
}

// ksInsertBinding writes a well-formed binding in status for userID. The
// binding's transition trigger admits only an unenrolled INSERT, so the
// fixture writes the marker and walks the transitions the application makes:
// unenrolled to pending, then pending to the status. Nothing reaches the
// reserved suspended, so that row is forced past the trigger in one
// transaction that puts the trigger back before it commits.
func ksInsertBinding(t *testing.T, db *sql.DB, userID uuid.UUID, status keystatus.Status) ksBinding {
	t.Helper()
	if status == keystatus.Suspended {
		ksForceSuspended(t, db, userID)
		return ksBinding{}
	}
	_, err := db.Exec(`INSERT INTO account_key_bindings (user_id, status, registered_at)
		VALUES ($1, 'unenrolled', NOW())`, userID)
	require.NoError(t, err)
	if status == keystatus.Unenrolled {
		return ksBinding{}
	}
	b := ksBinding{realmID: uuid.New(), requestID: uuid.New()}
	digest := bytes.Repeat([]byte{0x2a}, 48)
	_, err = db.Exec(`UPDATE account_key_bindings
		SET status = 'pending', realm_id = $2, request_id = $3, intent_digest = $4, root_digest = $4,
		    ek_binding_digest = $4, key_version = 1, credential_epoch_digest = $5, updated_at = NOW()
		WHERE user_id = $1`, userID, b.realmID, b.requestID, digest, []byte{})
	require.NoError(t, err)
	if status == keystatus.Pending {
		return b
	}
	receipt, reason, activated := "verified", sql.NullString{}, false
	switch status {
	case keystatus.Active, keystatus.Superseded:
		activated = true
	case keystatus.Blocked:
		reason = sql.NullString{String: "credential_moved", Valid: true}
	}
	_, err = db.Exec(`UPDATE account_key_bindings
		SET status = $2, receipt = $3, blocked_reason = $4,
		    activated_at = CASE WHEN $5::boolean THEN NOW() END, updated_at = NOW()
		WHERE user_id = $1`, userID, string(status), receipt, reason, activated)
	require.NoError(t, err)
	return b
}

// ksForceSuspended writes a suspended binding past the transition trigger. The
// trigger is disabled, the row written and the trigger enabled ALWAYS again in
// one transaction, so a failure leaves the trigger as it was.
func ksForceSuspended(t *testing.T, db *sql.DB, userID uuid.UUID) {
	t.Helper()
	tx, err := db.Begin()
	require.NoError(t, err)
	defer ksRollback(t, tx)
	_, err = tx.Exec(`ALTER TABLE account_key_bindings DISABLE TRIGGER account_key_binding_transition`)
	require.NoError(t, err)
	_, err = tx.Exec(`INSERT INTO account_key_bindings (user_id, status, registered_at)
		VALUES ($1, 'suspended', NOW())`, userID)
	require.NoError(t, err)
	_, err = tx.Exec(`ALTER TABLE account_key_bindings ENABLE ALWAYS TRIGGER account_key_binding_transition`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
}

// ksRequireLocked asserts another transaction cannot take userID's binding
// FOR UPDATE while the caller's transaction holds its lock.
func ksRequireLocked(t *testing.T, db *sql.DB, userID uuid.UUID) {
	t.Helper()
	probe, err := db.Begin()
	require.NoError(t, err)
	defer func() { assert.NoError(t, probe.Rollback()) }()
	_, err = probe.Exec(`SELECT 1 FROM account_key_bindings WHERE user_id = $1 FOR UPDATE NOWAIT`, userID)
	var pqErr *pq.Error
	require.ErrorAs(t, err, &pqErr, "the binding must be locked")
	assert.Equal(t, "55P03", string(pqErr.Code))
}

func ksRollback(t *testing.T, tx *sql.Tx) {
	t.Helper()
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		t.Errorf("rollback: %v", err)
	}
}

func TestMarkRegisteredWritesUnenrolledWithMarker(t *testing.T) {
	db, owner := ksSetup(t)
	ctx := context.Background()
	userID := testdb.CreateUser(t, db)

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer ksRollback(t, tx)
	require.NoError(t, keystatus.MarkRegisteredTx(ctx, tx, userID.String()))
	require.NoError(t, tx.Commit())

	var (
		status, receipt                 string
		registered                      sql.NullTime
		realmID, requestID, activatedAt sql.NullString
		intentDigest, epochDigest       []byte
	)
	require.NoError(t, owner.QueryRow(`SELECT status, receipt, registered_at, realm_id, request_id,
			intent_digest, credential_epoch_digest, activated_at
		  FROM account_key_bindings WHERE user_id = $1`, userID).
		Scan(&status, &receipt, &registered, &realmID, &requestID, &intentDigest, &epochDigest, &activatedAt))
	assert.Equal(t, "unenrolled", status)
	assert.Equal(t, "none", receipt)
	assert.True(t, registered.Valid, "the row carries the registration marker")
	assert.False(t, realmID.Valid)
	assert.False(t, requestID.Valid)
	assert.Nil(t, intentDigest)
	assert.Nil(t, epochDigest)
	assert.False(t, activatedAt.Valid)

	t.Run("a second marker fails", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer ksRollback(t, tx)
		err = keystatus.MarkRegisteredTx(ctx, tx, userID.String())
		var pqErr *pq.Error
		require.ErrorAs(t, err, &pqErr)
		assert.Equal(t, "23505", string(pqErr.Code))
	})
}

func TestRefuseIfBoundTx(t *testing.T) {
	db, owner := ksSetup(t)
	ctx := context.Background()
	for _, status := range append([]keystatus.Status{""}, ksStatuses...) {
		name := string(status)
		if status == "" {
			name = "no row"
		}
		t.Run(name, func(t *testing.T) {
			userID := testdb.CreateUser(t, db)
			if status != "" {
				ksInsertBinding(t, owner, userID, status)
			}
			tx, err := db.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer ksRollback(t, tx)
			err = keystatus.RefuseIfBoundTx(ctx, tx, userID.String())
			if ksBound[status] {
				require.ErrorIs(t, err, keystatus.ErrBound)
			} else {
				require.NoError(t, err)
			}
			if status != "" {
				ksRequireLocked(t, db, userID)
			}
		})
	}

	t.Run("a read error is not a refusal", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer ksRollback(t, tx)
		err = keystatus.RefuseIfBoundTx(ctx, tx, "not-a-uuid")
		require.Error(t, err)
		assert.NotErrorIs(t, err, keystatus.ErrBound)
	})
}

func TestRefuseIfBoundPool(t *testing.T) {
	db, owner := ksSetup(t)
	ctx := context.Background()
	for _, status := range append([]keystatus.Status{""}, ksStatuses...) {
		name := string(status)
		if status == "" {
			name = "no row"
		}
		t.Run(name, func(t *testing.T) {
			userID := testdb.CreateUser(t, db)
			if status != "" {
				ksInsertBinding(t, owner, userID, status)
			}
			err := keystatus.RefuseIfBound(ctx, db, userID.String())
			if ksBound[status] {
				require.ErrorIs(t, err, keystatus.ErrBound)
			} else {
				require.NoError(t, err)
			}
		})
	}

	t.Run("a read error is not a refusal", func(t *testing.T) {
		err := keystatus.RefuseIfBound(ctx, db, "not-a-uuid")
		require.Error(t, err)
		assert.NotErrorIs(t, err, keystatus.ErrBound)
	})
}

// ksBindingRow reads the fields SupersedeTx may and may not change.
type ksBindingRow struct {
	status        string
	realmID       sql.NullString
	requestID     sql.NullString
	receipt       string
	blockedReason sql.NullString
	updatedAt     sql.NullTime
}

func ksReadBinding(t *testing.T, db *sql.DB, userID uuid.UUID) ksBindingRow {
	t.Helper()
	var r ksBindingRow
	require.NoError(t, db.QueryRow(`SELECT status, realm_id, request_id, receipt, blocked_reason, updated_at
		  FROM account_key_bindings WHERE user_id = $1`, userID).
		Scan(&r.status, &r.realmID, &r.requestID, &r.receipt, &r.blockedReason, &r.updatedAt))
	return r
}

func TestSupersedeKeepsRequestFields(t *testing.T) {
	db, owner := ksSetup(t)
	ctx := context.Background()

	for _, status := range []keystatus.Status{keystatus.Pending, keystatus.Active, keystatus.Blocked} {
		t.Run(string(status), func(t *testing.T) {
			userID := testdb.CreateUser(t, db)
			written := ksInsertBinding(t, owner, userID, status)
			_, err := db.Exec(`UPDATE account_key_bindings SET updated_at = NOW() - INTERVAL '1 hour' WHERE user_id = $1`, userID)
			require.NoError(t, err)
			before := ksReadBinding(t, db, userID)

			tx, err := db.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer ksRollback(t, tx)
			requestID, superseded, err := keystatus.SupersedeTx(ctx, tx, userID.String())
			require.NoError(t, err)
			assert.True(t, superseded)
			assert.Equal(t, written.requestID.String(), requestID)
			ksRequireLocked(t, db, userID)
			require.NoError(t, tx.Commit())

			after := ksReadBinding(t, db, userID)
			assert.Equal(t, "superseded", after.status)
			assert.Equal(t, written.realmID.String(), after.realmID.String)
			assert.Equal(t, written.requestID.String(), after.requestID.String)
			assert.Equal(t, before.receipt, after.receipt, "the receipt is kept")
			assert.False(t, after.blockedReason.Valid, "only a blocked binding has a reason")
			assert.True(t, after.updatedAt.Time.After(before.updatedAt.Time), "updated_at moves")
		})
	}

	for _, status := range []keystatus.Status{keystatus.Unenrolled, keystatus.Superseded, keystatus.Suspended} {
		t.Run(string(status)+" is unchanged", func(t *testing.T) {
			userID := testdb.CreateUser(t, db)
			ksInsertBinding(t, owner, userID, status)
			before := ksReadBinding(t, db, userID)

			tx, err := db.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer ksRollback(t, tx)
			requestID, superseded, err := keystatus.SupersedeTx(ctx, tx, userID.String())
			require.NoError(t, err)
			assert.False(t, superseded)
			assert.Empty(t, requestID)
			ksRequireLocked(t, db, userID)
			require.NoError(t, tx.Commit())

			assert.Equal(t, before, ksReadBinding(t, db, userID))
		})
	}

	t.Run("no row", func(t *testing.T) {
		userID := testdb.CreateUser(t, db)
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer ksRollback(t, tx)
		requestID, superseded, err := keystatus.SupersedeTx(ctx, tx, userID.String())
		require.NoError(t, err)
		assert.False(t, superseded)
		assert.Empty(t, requestID)
	})

	t.Run("a read error", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer ksRollback(t, tx)
		_, superseded, err := keystatus.SupersedeTx(ctx, tx, "not-a-uuid")
		require.Error(t, err)
		assert.False(t, superseded)
	})
}

func TestStatusOf(t *testing.T) {
	db, owner := ksSetup(t)
	ctx := context.Background()

	got, err := keystatus.StatusOf(ctx, db, testdb.CreateUser(t, db).String())
	require.NoError(t, err)
	assert.Equal(t, keystatus.Unenrolled, got, "no row reads unenrolled")

	for _, status := range ksStatuses {
		t.Run(string(status), func(t *testing.T) {
			userID := testdb.CreateUser(t, db)
			ksInsertBinding(t, owner, userID, status)
			got, err := keystatus.StatusOf(ctx, db, userID.String())
			require.NoError(t, err)
			assert.Equal(t, status, got)
		})
	}

	t.Run("a read error", func(t *testing.T) {
		_, err := keystatus.StatusOf(ctx, db, "not-a-uuid")
		require.Error(t, err)
	})
}

func TestSelectFragment(t *testing.T) {
	db, owner := ksSetup(t)
	query := `SELECT ` + keystatus.Select + `
		  FROM public_keys pk
		  LEFT JOIN account_key_bindings b ON b.user_id = pk.user_id
		 WHERE pk.user_id = $1`

	userID := testdb.CreateUser(t, db)
	_, err := db.Exec(`INSERT INTO public_keys (user_id, public_key, key_version) VALUES ($1, $2, 1)`,
		userID, []byte("ks-key"))
	require.NoError(t, err)

	var status string
	require.NoError(t, db.QueryRow(query, userID).Scan(&status))
	assert.Equal(t, string(keystatus.Unenrolled), status, "no binding reads unenrolled")

	ksInsertBinding(t, owner, userID, keystatus.Active)
	require.NoError(t, db.QueryRow(query, userID).Scan(&status))
	assert.Equal(t, string(keystatus.Active), status)
}

func TestRefuseIfPendingTx(t *testing.T) {
	runtime, owner := ksSetup(t)
	check := func(userID uuid.UUID) error {
		tx, err := runtime.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		return keystatus.RefuseIfPendingTx(t.Context(), tx, userID.String())
	}
	require.NoError(t, check(testdb.CreateUser(t, owner)), "no binding")
	for _, status := range ksStatuses {
		userID := testdb.CreateUser(t, owner)
		ksInsertBinding(t, owner, userID, status)
		if status == keystatus.Pending {
			require.ErrorIs(t, check(userID), keystatus.ErrPending)
		} else {
			require.NoError(t, check(userID), status)
		}
	}
	tx, err := runtime.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())
	require.ErrorIs(t, keystatus.RefuseIfPendingTx(t.Context(), tx, uuid.NewString()), sql.ErrTxDone)
}
